//! Usage of real processes. The numbers are compared with what this test makes them do.

use rasd::row::*;
use rasd::sample::Sampler;
use rasd::time;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

/// Starts a program that is grouped by what it is. Under a desktop app or in a terminal it would be
/// counted as part of that one, so it gets a unit of its own and no terminal, where systemd allows.
fn apart(program: &str) -> Command {
    let unit = ["--user", "--scope", "--quiet", "--"];
    let works = Command::new("systemd-run").args(unit).arg("true").stderr(Stdio::null()).status();
    if !works.is_ok_and(|s| s.success()) {
        return Command::new(program);
    }
    let mut command = Command::new("systemd-run");
    command.args(unit).args(["setsid", "--wait", program]);
    command
}

/// Runs a script from a file, so that its name becomes an app, and sums what the script and the
/// other `apps` used.
fn measure(name: &str, apps: &[&str], script: &str, millis: u64) -> [u64; APP_COLS] {
    // Not the usual temporary folder, which is often in memory, where writes don't count.
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rasd-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, script).unwrap();
    let mut sampler = Sampler::new().unwrap();
    // A parent that Rasd treats as a boundary keeps this apart from the test runner.
    let mut child = apart("bash")
        .args(["-c", "bash \"$0\" & wait"])
        .arg(&path)
        .current_dir(&dir)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let mut total = [0; APP_COLS];
    for _ in 0..millis / 250 {
        sleep(Duration::from_millis(250));
        let row = sampler.sample(time::now()).unwrap();
        for (_, c) in row.apps.iter().filter(|a| *a.0 == *name || apps.contains(&&*a.0)) {
            // From a rate back to an amount: hundredths of a percent over a quarter second.
            total[CPU] += c[CPU] / 4;
            total[MEM_PEAK] = total[MEM_PEAK].max(c[MEM_PEAK]);
            total[READ] += c[READ];
            total[WRITE] += c[WRITE];
        }
    }
    child.wait().unwrap();
    let _ = std::fs::remove_file(&path);
    total
}

#[test]
fn counts_programs_too_short_to_see() {
    // Hundreds of programs that each live for a few milliseconds, using about a second in total.
    let script = "end=$((SECONDS+3)); while [ $SECONDS -lt $end ]; do /bin/bash -c 'for i in {1..3000}; do :; done'; done";
    let used = measure("short.sh", &[], script, 4000);
    assert!(used[CPU] > 12_000, "only {} of about 25000 was found", used[CPU]);
    assert!(used[CPU] < 45_000, "{} is more than the script can use", used[CPU]);
}

#[test]
fn a_busy_thread_is_one_hundred_percent() {
    let script = "timeout 3 bash -c 'while :; do :; done'";
    let used = measure("busy.sh", &["bash"], script, 2000);
    // Over two seconds. Other work on the computer can only take some of it away.
    assert!((14_000..=21_000).contains(&used[CPU]), "{} of 20000", used[CPU]);
}

#[test]
fn counts_forked_memory_once() {
    // Four processes that share the same 50 MB.
    let script = "x=$(head -c 50000000 /dev/zero | tr '\\0' x); for i in 1 2 3; do (sleep 2; :) & done; wait";
    let used = measure("forks.sh", &["bash"], script, 3500);
    let mb = used[MEM_PEAK] >> 10;
    assert!((45..=160).contains(&mb), "{mb} MB");
}

#[test]
fn helpers_follow_a_program_that_becomes_another() {
    let script = "if (!fork) { exec 'sleep', '6' } sleep 1; exec 'tail', '-f', '/dev/null';";
    let path = std::env::temp_dir().join(format!("rasd-first-{}.pl", std::process::id()));
    std::fs::write(&path, script).unwrap();
    let mut child = Command::new("perl").arg(&path).stdin(Stdio::null()).spawn().unwrap();
    let pid = child.id() as i32;
    sleep(Duration::from_millis(500));
    let mut sampler = Sampler::new().unwrap();
    let helper = sampler.processes().find(|p| p.name == "sleep" && p.parent == pid).unwrap().pid;
    let app = |s: &Sampler, pid| s.processes().find(|p| p.pid == pid).unwrap().app.to_string();
    assert_eq!(app(&sampler, helper), app(&sampler, pid));
    let before = app(&sampler, helper);
    sleep(Duration::from_millis(1000));
    sampler.sample(time::now()).unwrap();
    let after = (app(&sampler, pid), app(&sampler, helper));
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(after.0, after.1);
    // Under a test runner, the runner itself may name the app both times.
    assert!(after.0 == "tail" || after.0 == before);
}

#[test]
fn counts_a_childs_writes_once() {
    // `dd` hands its writes to `bash`, which is seen alive and hands them to the script, which
    // then uses no processor time that would draw attention to it.
    let child = "bash -c 'dd if=/dev/zero of=out bs=1M count=10 conv=fsync 2>/dev/null; sleep 0.4; :'";
    // Several times, to end at different points of the cycle in which idle processes are read.
    let script = format!("for i in 1 2 3 4; do {child}; read -t 0.6 < <(sleep 1); done; sleep 1; rm out");
    let used = measure("writer.sh", &["bash", "dd"], &script, 7000);
    let mb = used[WRITE] >> 20;
    assert!((40..=41).contains(&mb), "{mb} MB");
}
