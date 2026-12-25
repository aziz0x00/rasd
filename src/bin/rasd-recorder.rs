//! The background half of Rasd: looks at the system once a second, keeps the history, and runs
//! the guard.

use rasd::disks;
use rasd::guard::{self, Roots};
use rasd::sample::Sampler;
use rasd::say;
use rasd::store::{Recorder, Store, default_dir};
use rasd::time;
use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn main() -> Result<(), Box<dyn Error>> {
    if std::env::args().len() > 1 {
        println!("Records system use until stopped. Set RASD_DIR to choose where.");
        return Ok(());
    }
    let handler = stop as extern "C" fn(libc::c_int);
    // SAFETY: the handler only stores to an atomic, and `action` is fully initialized.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as libc::sighandler_t;
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        // Let the kernel group this wake-up with others, which saves battery.
        libc::prctl(libc::PR_SET_TIMERSLACK, 50_000_000 as libc::c_ulong);
    }

    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let mut recorder = Recorder::open(Store::open(&dir), time::now())
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut sampler = Sampler::new()?;
    // The history matters even where the guard can't run.
    let guard = match Roots::of_user().ok_or("no home directory".to_string()).and_then(|roots| {
        guard::start(&dir, roots, &STOP).map_err(|e| e.to_string())
    }) {
        Ok(thread) => Some(thread),
        Err(e) => {
            say(&format!("the guard isn't running: {e}"));
            None
        }
    };
    let disks = disks::start(&dir, &STOP).map_err(|e| say(&format!("the disks aren't watched: {e}"))).ok();
    let mut complaint = String::new();
    let mut talks_due = time::awake() + 60.0;
    let mut next = time::awake() + time::to_next_second();
    while !STOP.load(Ordering::Relaxed) {
        let wait = next - time::awake();
        if wait > 0.0 {
            // std's sleep resumes after a signal, so wait in a call that doesn't.
            let ms = (wait * 1000.0) as libc::c_int + 1;
            // SAFETY: no descriptors are passed.
            unsafe { libc::poll(std::ptr::null_mut(), 0, ms) };
            continue;
        }
        next = time::awake() + time::to_next_second();
        // A failed look is made up for by the next one, and rows that can't be written wait in
        // memory. Say so once per problem.
        let now = time::now();
        let mut result = sampler.sample(now).and_then(|row| recorder.push(row));
        recorder.hear_names();
        if time::awake() >= talks_due {
            talks_due = time::awake() + 60.0;
            result = result.and(recorder.push_talks(now, sampler.talks()));
        }
        if let Err(e) = result {
            let e = e.to_string();
            if e != complaint {
                say(&format!("can't record, will keep trying: {e}"));
                complaint = e;
            }
        }
    }
    let closed = recorder.push_talks(time::now(), sampler.talks()).and(recorder.close());
    for thread in [guard, disks].into_iter().flatten() {
        let _ = thread.join();
    }
    closed?;
    Ok(())
}
