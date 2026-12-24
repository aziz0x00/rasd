//! Watches for a few things that malware does and ordinary use rarely does.
//!
//! Every check is a fixed rule: the same event always gives the same answer. The guard only
//! tells. It never stops a program, and it can't prove that a system is clean. Malware that has
//! root can hide from it.

mod install;
mod log;
mod programs;
mod shell;
mod startup;
mod watch;

pub use log::{findings, status};

use crate::{say, time};
use log::Log;
use startup::Outcome;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread::JoinHandle;
use std::time::Duration;
use watch::{Change, Watcher};

/// One thing that the guard found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub ts: i64,
    /// Which check found it.
    pub check: String,
    pub text: String,
}

/// Settings that only root may write, because malware would love to add itself.
const SETTINGS: &str = "/etc/rasd/guard.conf";
/// Seconds between looks for hidden processes.
const SWEEP_EVERY: f64 = 30.0;
/// Seconds of the clock, since a laptop sleeps most of the time.
const ASK_EVERY: i64 = 6 * 3600;
/// Seconds until the AUR is asked again after it didn't answer, doubled each time up to an hour.
const ASK_AGAIN: i64 = 60;
/// Seconds without news in a folder before it is read, so that a file is complete.
const SETTLE: f64 = 0.3;
/// The longest a change waits for a package manager to finish.
const LONGEST_WAIT: f64 = 600.0;
/// Notifications shown per minute. The rest are only written down.
const NOTIFY_PER_MINUTE: usize = 5;

pub struct Settings {
    /// Folders and programs that may run from anywhere.
    allow: Vec<String>,
    /// Whether to ask the AUR about maintainers.
    ask_aur: bool,
}

impl Settings {
    fn parse(text: &str) -> Self {
        let mut s = Settings { allow: Vec::new(), ask_aur: true };
        for line in text.lines().map(str::trim) {
            if let Some(path) = line.strip_prefix("allow ") {
                s.allow.push(path.trim().to_string());
            } else if line == "aur off" {
                s.ask_aur = false;
            }
        }
        s
    }

    fn load(path: &Path) -> Self {
        let text = if programs::only_root_writes(path) { fs::read_to_string(path).ok() } else { None };
        Settings::parse(&text.unwrap_or_default())
    }
}

pub struct Guard {
    log: Log,
    settings: Settings,
    /// Whether this is the first run, when what is already there is remembered, not reported.
    learning: bool,
    /// When notifications were shown in the last minute.
    shown: VecDeque<f64>,
    notify: bool,
    verified: startup::Verified,
    stop: &'static AtomicBool,
}

impl Guard {
    /// Reports something once for good, however often it is seen again. Returns whether it has
    /// been written down, now or before.
    fn report(&mut self, check: &str, key: &str, text: String) -> bool {
        let key = format!("{check} {key}");
        if self.log.memory.get("reported", &key).is_some() {
            return true;
        }
        let done = self.report_again(check, text);
        if done {
            self.log.memory.set_reported(&key, time::now());
        }
        done
    }

    /// Reports something each time. Returns whether there was room to write it down.
    fn report_again(&mut self, check: &str, text: String) -> bool {
        let finding = Finding { ts: time::now(), check: check.into(), text };
        let room = self.log.add(&finding).unwrap_or_else(|e| {
            say(&format!("can't write a finding down: {e}"));
            true
        });
        let now = time::awake();
        self.shown.retain(|t| now - t < 60.0);
        if room && self.notify && self.shown.len() < NOTIFY_PER_MINUTE {
            self.shown.push_back(now);
            notify(&finding);
        }
        room
    }

    fn allowed(&self, path: &str) -> bool {
        self.settings.allow.iter().any(|a| programs::matches(a, path))
    }
}

#[cfg(test)]
impl Guard {
    fn for_test(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rasd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Guard {
            log: Log::open(&dir).unwrap(),
            settings: Settings::parse(""),
            learning: false,
            shown: VecDeque::new(),
            notify: false,
            verified: Default::default(),
            stop: Box::leak(Box::default()),
        }
    }

    fn found(&self) -> Vec<String> {
        findings(self.log.dir().parent().unwrap()).unwrap().into_iter().map(|f| f.text).collect()
    }
}

/// Shows a finding on the desktop, if there is one.
fn notify(f: &Finding) {
    let text = log::short(&log::plain(&f.text), 300);
    // The text may be shown as markup.
    let text = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let child = Command::new("notify-send")
        .args(["-a", "Rasd", "-u", "critical", "--", &format!("Rasd: {}", f.check), &text])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Ok(mut child) = child {
        // It can wait for a desktop that doesn't answer, and must be collected when it ends.
        let _ = std::thread::Builder::new().spawn(move || child.wait());
    }
}

/// Where the guard looks, and whether it may show notifications. Tests use folders of their own.
pub struct Roots {
    pub root: PathBuf,
    pub home: PathBuf,
    pub cache: PathBuf,
    pub notify: bool,
}

impl Roots {
    pub fn of_user() -> Option<Self> {
        let var = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let home = var("HOME")?;
        let cache = var("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
        Some(Roots { root: "/".into(), home, cache, notify: true })
    }
}

/// Starts the guard on a thread of its own, so that it never delays the recorder. `dir` is the
/// directory of the history.
pub fn start(dir: &Path, roots: Roots, stop: &'static AtomicBool) -> io::Result<JoinHandle<()>> {
    let log = Log::open(dir)?;
    let learning = log.memory.get("state", "learned").is_none();
    let settings = Settings::load(Path::new(SETTINGS));
    let guard = Guard { log, settings, learning, shown: VecDeque::new(), notify: roots.notify, verified: Default::default(), stop };
    let watcher = Watcher::new()?;
    std::thread::Builder::new().name("guard".into()).spawn(move || Run::new(guard, watcher, roots).run())
}

/// A folder or place that changed and is about to be read.
struct Pending {
    what: Target,
    since: f64,
    due: f64,
}

#[derive(Clone, PartialEq, Eq)]
enum Target {
    Place(usize),
    Package(PathBuf),
}

struct Run {
    g: Guard,
    watcher: Watcher,
    places: Vec<(startup::Place, startup::Reach)>,
    helpers: Vec<PathBuf>,
    pending: Vec<Pending>,
    /// Places that can't be read without root.
    closed: HashSet<usize>,
    unwatched: usize,
    poll: programs::Poll,
    sweep: programs::Sweep,
    modules: String,
    asked: Option<Receiver<Result<install::Answer, String>>>,
    /// When to ask the AUR next, by the clock, and how long to wait if that fails.
    ask_at: i64,
    ask_again: i64,
    complaint: String,
}

impl Run {
    fn new(g: Guard, watcher: Watcher, roots: Roots) -> Self {
        Run {
            g,
            watcher,
            places: startup::places(&roots.root, &roots.home).into_iter().map(|p| (p, Default::default())).collect(),
            helpers: install::helper_dirs(&roots.cache),
            pending: Vec::new(),
            closed: HashSet::new(),
            unwatched: 0,
            poll: Default::default(),
            sweep: Default::default(),
            modules: String::new(),
            asked: None,
            ask_at: 0,
            ask_again: ASK_AGAIN,
            complaint: String::new(),
        }
    }

    fn run(mut self) {
        self.look_at_everything();
        self.g.log.memory.set("state", "learned", "yes");
        self.g.learning = false;
        let last = self.g.log.memory.get("state", "asked").and_then(|t| t.parse::<i64>().ok());
        self.ask_at = last.unwrap_or(0).min(time::now()) + ASK_EVERY;
        let (mut next_look, mut next_sweep) = (0.0, 0.0);
        while !self.g.stop.load(Ordering::Relaxed) {
            self.save();
            let due = self.pending.iter().map(|p| p.due).fold(next_look, f64::min);
            let wait = ((due - time::awake()) * 1000.0).clamp(0.0, 1000.0) as libc::c_int + 1;
            let mut fd = libc::pollfd { fd: self.watcher.fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: `fd` is one valid entry.
            if unsafe { libc::poll(&mut fd, 1, wait) } > 0 {
                // Let a burst of changes gather, so that it is one wake-up and not hundreds.
                std::thread::sleep(Duration::from_millis(50));
            }
            self.take_changes();
            self.work_off();
            let now = time::awake();
            if now >= next_look {
                next_look = now + 1.0;
                self.look_at_programs();
                self.ask_aur();
                self.hear_from_aur();
            }
            if now >= next_sweep {
                next_sweep = now + SWEEP_EVERY;
                self.look_for_hidden();
            }
        }
        self.save();
    }

    fn save(&mut self) {
        let problem = self.g.log.memory.save().err().map(|e| e.to_string()).unwrap_or_default();
        if problem != self.complaint {
            if !problem.is_empty() {
                say(&format!("can't save what the guard knows, will keep trying: {problem}"));
            }
            self.complaint = problem;
        }
    }

    /// Watches a directory if it is there. Running out of watches must not go unnoticed.
    fn watch(&mut self, dir: &Path) {
        if let Err(e) = self.watcher.add(dir)
            && e.raw_os_error() == Some(libc::ENOSPC)
        {
            self.unwatched += 1;
        }
    }

    /// Reads all places and packages, at the start and after losing track.
    fn look_at_everything(&mut self) {
        for i in 0..self.places.len() {
            self.look_at_place(i, true);
        }
        for dir in self.helpers.clone() {
            self.look_at_helper(&dir);
        }
        self.startup_status();
    }

    /// Returns whether it is settled.
    fn look_at_place(&mut self, i: usize, wait: bool) -> bool {
        // Watch first, so that nothing slips in between.
        let reach = startup::Reach::of(&self.places[i].0.path);
        reach.dirs.iter().for_each(|d| self.watch(d));
        self.places[i].1 = reach;
        let outcome = startup::check(&mut self.g, &self.places[i].0, wait);
        let changed = match outcome {
            Outcome::Closed => self.closed.insert(i),
            _ => self.closed.remove(&i),
        };
        if changed {
            self.startup_status();
        }
        if matches!(outcome, Outcome::Later) && !self.pending.iter().any(|p| p.what == Target::Place(i)) {
            let now = time::awake();
            self.pending.push(Pending { what: Target::Place(i), since: now, due: now + 1.0 });
        }
        !matches!(outcome, Outcome::Later)
    }

    fn look_at_helper(&mut self, dir: &Path) {
        // The folder may not be there yet.
        if let Some(near) = dir.ancestors().find(|p| p.is_dir()) {
            self.watch(near);
        }
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                self.watch(&e.path());
                install::check(&mut self.g, &e.path());
            }
        }
    }

    fn startup_status(&mut self) {
        let mut text = "services, scheduled jobs, shell startup files and logins, as they change".to_string();
        if !self.closed.is_empty() {
            let mut names: Vec<String> =
                self.closed.iter().map(|i| self.places[*i].0.path.display().to_string()).collect();
            names.sort();
            text += &format!(". Not {}, which only root can read", names.join(", "));
        }
        if self.unwatched > 0 {
            text += ". Some folders are missed, because the limit fs.inotify.max_user_watches is reached";
        }
        self.g.log.status(startup::CHECK, text);
    }

    fn take_changes(&mut self) {
        let now = time::awake();
        let mut everything = false;
        for change in self.watcher.changes() {
            let Change::In(dir, name) = change else {
                everything = true;
                continue;
            };
            for i in 0..self.places.len() {
                let (place, reach) = &self.places[i];
                if reach.concerns(&place.path, &dir, &name) {
                    self.soon(Target::Place(i), now);
                }
            }
            for helper in self.helpers.clone() {
                let changed = dir.join(&name);
                if helper.starts_with(&changed) {
                    // The helper's folder, or one above it, has just been made.
                    self.look_at_helper(&helper);
                } else if dir == helper {
                    self.watch(&changed);
                    self.soon(Target::Package(changed), now);
                } else if dir.parent() == Some(&helper) && install::may_be_script(&name) {
                    self.soon(Target::Package(dir.clone()), now);
                }
            }
        }
        if everything {
            self.look_at_everything();
        }
    }

    fn soon(&mut self, what: Target, now: f64) {
        match self.pending.iter_mut().find(|p| p.what == what) {
            // Steady changes must not put it off forever.
            Some(p) if now - p.since < 2.0 => p.due = now + SETTLE,
            Some(_) => {}
            None => self.pending.push(Pending { what, since: now, due: now + SETTLE }),
        }
    }

    fn work_off(&mut self) {
        let now = time::awake();
        for mut p in std::mem::take(&mut self.pending) {
            if p.due > now {
                self.pending.push(p);
                continue;
            }
            match &p.what {
                Target::Package(dir) => {
                    // An update is about to be built, so this is when a new maintainer matters.
                    if install::check(&mut self.g, dir) {
                        self.ask_at = self.ask_at.min(time::now());
                    }
                }
                Target::Place(i) => {
                    let i = *i;
                    if !self.look_at_place(i, now - p.since < LONGEST_WAIT) {
                        self.pending.retain(|q| q.what != Target::Place(i));
                        p.due = now + 1.0;
                        self.pending.push(p);
                    }
                }
            }
        }
    }

    fn look_at_programs(&mut self) {
        if let Ok(pids) = programs::pids() {
            for (pid, exe) in self.poll.started(&pids) {
                if programs::oddity(&exe).is_none() {
                    continue;
                }
                let parent = programs::parent(pid);
                // After an update, a running program's file is gone, and so is that of the
                // copies it makes of itself.
                if exe.ends_with(" (deleted)") && parent.and_then(programs::exe).as_ref() == Some(&exe) {
                    continue;
                }
                programs::check_start(&mut self.g, &exe, parent);
            }
        }
        let mut last = std::mem::take(&mut self.modules);
        let reach = programs::check_modules(&mut self.g, &mut last);
        self.modules = last;
        if !reach.is_empty() {
            self.g.log.status(programs::MODULES, reach);
        }
        self.g.log.status(
            programs::STARTS,
            "only yours, and only those that run for a second or longer".into(),
        );
    }

    fn look_for_hidden(&mut self) {
        if !programs::pids().is_ok_and(|p| programs::sees_all(&p)) {
            let text = "not checked: this system only shows you your own processes";
            return self.g.log.status(programs::HIDDEN, text.into());
        }
        for pid in self.sweep.step(programs::pids).unwrap_or_default() {
            let name = programs::name(pid);
            let name = if name.is_empty() { "A process".to_string() } else { name };
            let text = format!("{name} is running as process {pid}, but is missing from the system's process list");
            self.g.report(programs::HIDDEN, &format!("{pid} {name}"), text);
        }
        let text = match self.sweep.complete {
            true => "every process id, a part of them each half minute",
            false => "the first round over all process ids isn't finished",
        };
        self.g.log.status(programs::HIDDEN, text.into());
    }

    fn ask_aur(&mut self) {
        if !self.g.settings.ask_aur {
            return self.install_status("Maintainers aren't checked, as set in guard.conf");
        }
        let now = time::now();
        // A clock that was set back must not put it off for long.
        if self.asked.is_some() || now < self.ask_at && self.ask_at - now <= ASK_EVERY {
            return;
        }
        // Until the answer is here. Then the time is set again.
        self.ask_at = now + ASK_EVERY;
        let (send, receive) = channel();
        self.asked = Some(receive);
        // If it can't start, that shows as no answer.
        let _ = std::thread::Builder::new().spawn(move || send.send(install::maintainers()));
    }

    fn hear_from_aur(&mut self) {
        let Some(asked) = &self.asked else { return };
        let answer = match asked.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("asking the AUR failed".into()),
            Ok(answer) => answer,
        };
        self.asked = None;
        let now = time::now();
        match answer {
            Ok(answer) => {
                install::compare_maintainers(&mut self.g, &answer);
                self.g.log.memory.set("state", "asked", &now.to_string());
                self.ask_again = ASK_AGAIN;
                let (n, when) = (answer.maintainers.len(), time::format(now));
                self.install_status(&format!("Maintainers of {n} packages, last asked {when}"));
            }
            Err(e) => {
                self.ask_at = now + self.ask_again;
                self.ask_again = (self.ask_again * 2).min(3600);
                self.install_status(&format!("Maintainers weren't checked: {e}"));
            }
        }
    }

    fn install_status(&mut self, maintainers: &str) {
        let here = self.helpers.iter().any(|h| h.is_dir());
        let scripts = if here { "build scripts that yay or paru download" } else { "no yay or paru folder yet" };
        self.g.log.status(install::CHECK, format!("{scripts}. {maintainers}"));
    }
}
