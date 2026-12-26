//! Watches for a few things that malware does and ordinary use rarely does.
//!
//! Every check is a fixed rule: the same event always gives the same answer. The guard only
//! tells. It never stops a program, and it can't prove that a system is clean. Malware that has
//! root can hide from it.

pub mod ask;
pub mod bait;
mod built;
mod cause;
pub(crate) mod code;
mod connect;
mod containers;
pub mod defend;
mod folders;
mod install;
pub(crate) mod json;
mod log;
mod losses;
mod wired;
mod writers;
pub(crate) mod managers;
mod network;
mod origin;
mod own;
pub mod pause;
mod identity;
mod nix;
pub(crate) mod opens;
pub(crate) mod programs;
mod reads;
mod secrets;
mod settings;
pub(crate) mod shell;
pub(crate) mod starts;
pub(crate) mod startup;
mod story;
mod supply;
mod tampering;
mod watch;
mod ways;
mod weak;

pub use cause::{Cause, FILE as CAUSES, Parent, boot, causes};
pub use log::{findings, note, numbered, paused, quiet, status};
pub use log::plain;
pub(crate) use log::{short, write_private};

use crate::agent;
use crate::kernel::ring::Ring;
use crate::{say, time, vet};
use cause::Suspect;
use log::Log;
use startup::Outcome;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use watch::{Change, Watcher};

/// One thing that the guard found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub ts: i64,
    /// Which check found it.
    pub check: String,
    pub text: String,
}

/// Scripts that go from a download straight to a shell.
const SCRIPTS: &str = "Piped scripts";
/// Settings that only root may write, because malware would love to add itself.
const SETTINGS: &str = "/etc/rasd/guard.conf";
/// Seconds between looks for hidden processes.
const SWEEP_EVERY: f64 = 30.0;
/// Seconds between looks at who talks to the internet.
const CONNECT_EVERY: f64 = 2.0;
/// Programs noted by the kernel that are remembered, to name those that talk and have ended.
/// Numbers of written files that are kept until they are looked at.
const WRITTEN: usize = 50_000;
const WRITERS: usize = 1024;
const RECENT: usize = 4096;
/// The same for those that matter if they go on the network: from odd places, or compiled here.
const NOTABLE: usize = 1024;
/// Seconds until the AUR is asked again after it didn't answer, doubled each time.
const ASK_AGAIN: i64 = 60;
const LONGEST_ASK_AGAIN: i64 = 3600;
/// Seconds without news in a folder before it is read, so that a file is complete.
const SETTLE: f64 = 0.3;
/// The longest a change waits for a package manager to finish.
const LONGEST_WAIT: f64 = 600.0;
/// Notifications shown per minute. The rest are only written down.
const NOTIFY_PER_MINUTE: usize = 5;

pub struct Settings {
    /// Folders and programs that may run from anywhere.
    allow: Vec<String>,
    /// Whether to ask the AUR about maintainers, which tells it names of installed packages.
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

/// Whether nobody has looked yet at what was here before the guard. `dir` is the directory of the
/// history.
pub fn unscanned(dir: &Path) -> bool {
    crate::audit::Baseline::read(dir).is_ok_and(|b| b.ts.is_none())
}

/// Tells which paths root said may run from anywhere.
pub(crate) fn allowed() -> impl Fn(&str) -> bool {
    let settings = Settings::load(Path::new(SETTINGS));
    move |path| settings.allow.iter().any(|a| programs::matches(a, path))
}

pub struct Guard {
    log: Log,
    settings: Settings,
    /// Whether this is the first run, when what is already there is remembered, not reported.
    learning: bool,
    /// Whether it is seen who talks to the network. If not, a program in an odd place is all that
    /// there will ever be to see.
    sees_connections: bool,
    /// When notifications were shown in the last minute.
    shown: VecDeque<f64>,
    notify: bool,
    verified: startup::Verified,
    /// Units that were just reported, so that switching them on isn't reported again.
    reported_units: HashMap<PathBuf, Instant>,
    /// The process behind what is being looked at.
    suspect: Option<Suspect>,
    /// Who wrote files that start programs lately, by inode and name.
    writers: VecDeque<(u64, String, Suspect, String)>,
    /// Numbers of files that the kernel saw written, and that nothing has looked at since.
    written: HashMap<u64, bool>,
    /// Files of programs that ran as somebody deleted or replaced them.
    lost_files: Vec<opens::Open>,
    /// Names of units made on the fly that were told of.
    timers: HashSet<String>,
    /// How much had been missed at the last look.
    lost_before: u64,
    /// Those behind findings that still run.
    running: Vec<Cause>,
    /// Whether programs are paused, or only noted.
    pauses: bool,
    /// Whether the next finding is shown in another way, with buttons.
    asks: bool,
    stop: &'static AtomicBool,
}

impl Guard {
    /// Does something, and keeps a process as the cause of what that finds.
    fn blaming<T>(&mut self, suspect: Suspect, look: impl FnOnce(&mut Self) -> T) -> T {
        self.suspect = Some(suspect);
        let result = look(self);
        self.suspect = None;
        result
    }

    /// The process that last wrote the file at a path, if the kernel saw it.
    /// With what was above it, in words.
    fn writer(&self, path: &Path) -> Option<(Suspect, String)> {
        // The file that a link leads to, as that is the one that was written.
        let real = fs::canonicalize(path).ok()?;
        let inode = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&real).ok()?);
        let name = real.file_name()?.to_string_lossy();
        // The kernel keeps the start of a long name.
        let same = |noted: &str| noted == name || noted.len() >= 31 && name.starts_with(noted);
        let found = self.writers.iter().rev().find(|w| w.0 == inode && same(&w.1));
        found.map(|w| (w.2.clone(), w.3.clone()))
    }

    /// Keeps what is known about the process behind a finding.
    fn keep_cause(&mut self, f: &Finding) {
        let Some(cause) = self.suspect.as_ref().and_then(Cause::read) else { return };
        if let Err(e) = self.log.add_cause(f, &cause) {
            say(&format!("can't write down what caused a finding: {e}"));
        }
        if cause.runs() {
            self.running.push(cause);
        }
    }

    /// Notes when those that caused findings end.
    fn look_for_ends(&mut self) {
        let (running, ended) = std::mem::take(&mut self.running).into_iter().partition(Cause::runs);
        self.running = running;
        for cause in ended {
            if let Err(e) = self.log.add_end(&cause, time::now()) {
                say(&format!("can't write down when a process ended: {e}"));
            }
        }
    }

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
    fn report_again(&mut self, check: &str, mut text: String) -> bool {
        let of = self.suspect.iter().flat_map(|s| [&s.from, &s.path]).flatten().map(String::as_str);
        if let Some(note) = origin::note(of, &text) {
            text += &note;
        }
        let finding = Finding { ts: time::now(), check: check.into(), text };
        let room = self.log.add(&finding).unwrap_or_else(|e| {
            say(&format!("can't write a finding down: {e}"));
            true
        });
        if room {
            self.keep_cause(&finding);
        }
        let now = time::awake();
        self.shown.retain(|t| now - t < 60.0);
        if room && self.notify && !self.asks && self.shown.len() < NOTIFY_PER_MINUTE {
            self.shown.push_back(now);
            notify(&finding);
        }
        room
    }

    /// Notes a weak sign, once for good: something that attacks do, but ordinary work does as well.
    /// It goes to the quiet list. A check that sees such signs come together reports them instead.
    /// Returns whether it has been written down, now or before.
    fn note(&mut self, check: &str, key: &str, text: String) -> bool {
        // A later report must not count as told because of this.
        let key = format!("{check} {key}");
        if self.log.memory.get("noted", &key).is_some() {
            return true;
        }
        let done = self.log.add_quiet(&Finding { ts: time::now(), check: check.into(), text }).unwrap_or_else(|e| {
            say(&format!("can't write down a weak sign: {e}"));
            true
        });
        if done {
            self.log.memory.remember("noted", &key, time::now());
        }
        done
    }

    /// Whether a file was already here, as it is now, when the guard began to keep track. The
    /// time that the kernel gives for that can't be set back without root.
    fn was_here(&self, path: &str) -> bool {
        let since = self.log.memory.get("state", "since").and_then(|t| t.parse::<i64>().ok());
        since.zip(built::changed(path)).is_some_and(|(since, at)| at < since)
    }

    /// Whether a place is looked at for the first time ever. What is there then was there before a
    /// new version of Rasd began to look, so it is remembered and not reported.
    fn first_look(&mut self, place: &str) -> bool {
        let first = self.learning || self.log.memory.get("watched", place).is_none();
        self.log.memory.set("watched", place, "yes");
        first
    }

    fn allowed(&self, path: &str) -> bool {
        self.settings.allow.iter().any(|a| programs::matches(a, path))
    }
}

#[cfg(test)]
pub fn cause_of(pid: i32) -> Option<Cause> {
    Cause::read(&Suspect::of(pid))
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
            sees_connections: true,
            shown: VecDeque::new(),
            notify: false,
            verified: Default::default(),
            reported_units: HashMap::new(),
            suspect: None,
            writers: Default::default(),
            written: Default::default(),
            lost_files: Vec::new(),
            timers: Default::default(),
            lost_before: 0,
            running: Vec::new(),
            pauses: false,
            asks: false,
            stop: Box::leak(Box::default()),
        }
    }

    fn noted(&self) -> Vec<String> {
        quiet(self.log.dir().parent().unwrap()).unwrap().into_iter().map(|f| f.text).collect()
    }

    fn found(&self) -> Vec<String> {
        findings(self.log.dir().parent().unwrap()).unwrap().into_iter().map(|f| f.text).collect()
    }
}

/// Takes away what a test's guard wrote.
#[cfg(test)]
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(dir) = self.log.dir().parent().filter(|d| d.starts_with(std::env::temp_dir())) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Tells that a guard that should run can't, because something else holds its place.
pub fn warn_blocked() {
    let text = "The guard can't start, as another program holds the history that it writes. Stop that program".into();
    say(&format!("Guard: {text}"));
    notify(&Finding { ts: time::now(), check: "Guard".into(), text });
}

/// Shows a finding on the desktop, if there is one.
pub(crate) fn notify(f: &Finding) {
    let child = notifier()
        .args(["-a", "Rasd", "-u", "critical", "--", &format!("Rasd: {}", f.check), &markup(&f.text)])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Ok(mut child) = child {
        // It can wait for a desktop that doesn't answer, and must be collected when it ends.
        let _ = std::thread::Builder::new().spawn(move || child.wait());
    }
}

/// Text as it can be put into a notification, which may take it for markup.
fn markup(text: &str) -> String {
    log::short(&log::plain(text), 300).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// What shows notifications.
fn notifier() -> Command {
    let mut command = Command::new("notify-send");
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        // A system service doesn't get it, but it is always in the same place.
        // SAFETY: this can't fail.
        let uid = unsafe { libc::getuid() };
        command.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path=/run/user/{uid}/bus"));
    }
    command
}

/// While pausing is on, how often it is looked whether many files were lost, in milliseconds. The
/// sooner it is seen, the fewer are.
const HURRY: f64 = 100.0;
/// How many of the programs that started last may have asked for a timer that was just made.
const ASKERS: usize = 200;
/// Longer between two rounds means the guard was held still.
const STALLED: f64 = 120.0;
static BEAT: AtomicU64 = AtomicU64::new(0);

/// Whether the guard's thread has gone round lately. Before the first round is over, it has.
pub fn beating() -> bool {
    let at = BEAT.load(Ordering::Relaxed);
    at == 0 || time::awake() - (at as f64) < 5.0 * STALLED
}

/// Where the guard looks, and what it may do. Tests use folders of their own.
pub struct Roots {
    pub root: PathBuf,
    pub home: PathBuf,
    pub cache: PathBuf,
    /// Where `rasd-setup` puts what the kernel notes.
    pub kernel: PathBuf,
    /// Where `rasd-vet` writes down what it stopped.
    pub vet: PathBuf,
    /// Where Docker may listen.
    pub docker: Vec<PathBuf>,
    pub notify: bool,
    /// Whether it may ask servers anything.
    pub online: bool,
}

impl Roots {
    pub fn of_user() -> Option<Self> {
        let var = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let home = var("HOME")?;
        let cache = var("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
        Some(Roots {
            root: "/".into(),
            home,
            cache,
            kernel: crate::kernel::DIR.into(),
            vet: vet::DIR.into(),
            docker: crate::container::sockets(),
            notify: true,
            online: true,
        })
    }
}

/// Starts the guard on a thread of its own, so that it never delays the recorder. `dir` is the
/// directory of the history.
pub fn start(dir: &Path, roots: Roots, stop: &'static AtomicBool) -> io::Result<JoinHandle<()>> {
    let log = Log::open(dir)?;
    let learning = log.memory.get("state", "learned").is_none();
    let mut log = log;
    if log.memory.get("state", "since").is_none() {
        // An earlier version didn't write it down, but its folder was made then.
        let made = fs::metadata(log.dir()).and_then(|m| m.created()).ok();
        let made = made.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t| t.as_secs() as i64);
        log.memory.set("state", "since", &made.unwrap_or_else(time::now).to_string());
    }
    let mut settings = Settings::load(Path::new(SETTINGS));
    settings.ask_aur &= roots.online;
    let guard = Guard {
        log,
        settings,
        learning,
        sees_connections: false,
        shown: VecDeque::new(),
        notify: roots.notify,
        verified: Default::default(),
        reported_units: HashMap::new(),
        suspect: None,
        writers: Default::default(),
            written: Default::default(),
            lost_files: Vec::new(),
            timers: Default::default(),
            lost_before: 0,
        running: causes(dir).into_values().filter(|c| c.ended.is_none() && c.runs()).collect(),
        pauses: pause::is_on(),
        asks: false,
        stop,
    };
    let watcher = Watcher::new()?;
    let dir = dir.to_path_buf();
    std::thread::Builder::new().name("guard".into()).spawn(move || Run::new(guard, watcher, roots, &dir).run())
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
    /// How many of them are always watched. Those after are the command that alerts are passed to.
    fixed: usize,
    home: PathBuf,
    helpers: Vec<PathBuf>,
    pending: Vec<Pending>,
    /// Places that can't be read without root.
    closed: HashSet<usize>,
    unwatched: usize,
    poll: programs::Poll,
    kernel: PathBuf,
    starts: starts::Starts,
    /// With their start in nanoseconds after boot. The path is missing if it isn't known.
    recent: VecDeque<(u64, Suspect)>,
    notable: VecDeque<(u64, Suspect)>,
    builds: built::Builds,
    reads: reads::Reads,
    /// The group of processes that the guard itself can see.
    space: Option<u64>,
    connections: connect::Connections,
    wired: wired::Wired,
    writes: opens::Opens,
    /// Read, but not looked at yet.
    unjudged: Vec<opens::Open>,
    rights: opens::Rights,
    losses: losses::Losses,
    holding: pause::Holding,
    fleeting: Vec<startup::Fleeting>,
    /// Root's home folder, whose files can't be read.
    root_home: PathBuf,
    sweep: programs::Sweep,
    modules: String,
    supply: supply::Supply,
    containers: containers::Containers,
    ways: ways::Ways,
    networks: network::Networks,
    spots: weak::Spots,
    folders: folders::Folders,
    own: own::Own,
    tampering: tampering::Tampering,
    sys: PathBuf,
    firmware: PathBuf,
    vet: PathBuf,
    /// Packages that are being updated, and whose maintainers aren't checked yet.
    updated: BTreeSet<String>,
    /// Those of them that the AUR is being asked about, and where its answer will arrive.
    asking: BTreeSet<String>,
    asked: Option<Receiver<Result<install::Answer, String>>>,
    /// When to ask the AUR again after it didn't answer, by the clock, and how long to wait then.
    ask_at: i64,
    ask_again: i64,
    complaint: String,
}

impl Run {
    fn new(g: Guard, watcher: Watcher, roots: Roots, dir: &Path) -> Self {
        let places: Vec<_> = startup::places(&roots.root, &roots.home).into_iter().map(|p| (p, Default::default())).collect();
        Run {
            fixed: places.len(),
            home: roots.home.clone(),
            builds: built::Builds::new(&g),
            reads: reads::Reads::new(&roots.kernel, &roots.home),
            g,
            watcher,
            places,
            helpers: install::helper_dirs(&roots.cache),
            pending: Vec::new(),
            closed: HashSet::new(),
            unwatched: 0,
            poll: Default::default(),
            starts: starts::Starts::new(&roots.kernel),
            writes: opens::Opens::writes(&roots.kernel),
            unjudged: Vec::new(),
            rights: opens::Rights::new(&roots.kernel),
            losses: losses::Losses::new(&roots.kernel, &roots.home),
            holding: Default::default(),
            fleeting: Vec::new(),
            root_home: roots.root.join("root"),
            kernel: roots.kernel,
            recent: VecDeque::new(),
            notable: VecDeque::new(),
            space: programs::space("self"),
            connections: Default::default(),
            wired: Default::default(),
            sweep: Default::default(),
            modules: String::new(),
            supply: supply::Supply::new(&roots.root, &roots.home),
            containers: containers::Containers::new(&roots.docker, &roots.home),
            ways: Default::default(),
            networks: Default::default(),
            own: Default::default(),
            tampering: tampering::Tampering::new(&roots.root, &roots.home),
            spots: weak::Spots::new(&roots.root, &roots.home, dir),
            folders: folders::Folders::new(&roots.root, &roots.home),
            sys: roots.root.join("sys"),
            firmware: roots.root.join("sys/class/dmi/id"),
            vet: roots.vet,
            updated: BTreeSet::new(),
            asking: BTreeSet::new(),
            asked: None,
            ask_at: 0,
            ask_again: ASK_AGAIN,
            complaint: String::new(),
        }
    }

    fn run(mut self) {
        self.go_on_reading();
        self.look_at_everything();
        self.supply.look(&mut self.g);
        programs::check_firmware(&mut self.g, &self.firmware);
        self.g.log.memory.set("state", "learned", "yes");
        self.g.learning = false;
        self.own.started(&mut self.g);
        let (mut next_look, mut next_sweep, mut next_connect, mut next_ways) = (0.0, 0.0, 0.0, 0.0);
        let mut next_positions = 60.0;
        let mut last = time::awake();
        while !self.g.stop.load(Ordering::Relaxed) {
            // Held still, as a signal can do, it sees nothing. Time asleep doesn't count.
            let gap = time::awake() - last;
            last = time::awake();
            BEAT.store(last as u64, Ordering::Relaxed);
            if gap > STALLED {
                let text = format!("The guard stood still for {} s, and what happened meanwhile may have gone unnoticed", gap as u64);
                self.g.report_again(own::CHECK, text);
            }
            self.save();
            let due = self.pending.iter().map(|p| p.due).fold(next_look, f64::min);
            let wait = ((due - time::awake()) * 1000.0).clamp(0.0, if self.g.pauses { HURRY } else { 1000.0 }) as libc::c_int + 1;
            let mut fd = libc::pollfd { fd: self.watcher.fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: `fd` is one valid entry.
            if unsafe { libc::poll(&mut fd, 1, wait) } > 0 {
                // Let a burst of changes gather, so that it is one wake-up and not hundreds.
                std::thread::sleep(Duration::from_millis(50));
            }
            self.take_changes();
            self.work_off();
            let now = time::awake();
            if now >= next_look || self.g.pauses && (self.losses.are_many() || self.holding.slipped()) {
                next_look = now + 1.0;
                self.g.pauses = pause::is_on();
                self.g.look_for_ends();
                self.reads.take();
                let lost = self.losses.take();
                self.look_at_programs();
                self.losses.look(&mut self.g, lost, &self.recent);
                self.holding.look(&mut self.g);
                self.reads.look(&mut self.g, self.space, &self.recent, &self.builds, 1);
                self.supply.look(&mut self.g);
                self.containers.look(&mut self.g);
                self.ways.look_at_usb(&mut self.g, &self.sys);
                self.look_at_stopped();
                self.own.check_list(&mut self.g);
                self.look_for_lost();
                if !self.fleeting.is_empty() {
                    startup::tell_fleeting(&mut self.g, &mut self.fleeting, &startup::made_folders(self.places.iter().map(|p| &p.0)));
                }
                self.own.check_program(&mut self.g);
                if self.spots.look(&mut self.g) {
                    // Nothing tells of a change in a folder that only root can look into.
                    for i in self.closed.clone() {
                        self.look_at_place(i, true);
                    }
                }
                self.ask_aur();
                self.hear_from_aur();
            }
            if now >= next_ways {
                next_ways = now + ways::EVERY;
                // Now and then, for when it is ended without warning.
                if now >= next_positions {
                    next_positions = now + 60.0;
                    self.keep_positions();
                }
                self.ways.look(&mut self.g, &self.recent);
                self.own.check_disguises(&mut self.g);
                self.folders.look(&mut self.g);
                if self.tampering.look(&mut self.g) {
                    self.reads.saw_wiped();
                }
                self.networks.look(&mut self.g);
            }
            if now >= next_connect {
                next_connect = now + CONNECT_EVERY;
                self.look_at_connections();
                self.reads.look_at_talkers(&mut self.g, &self.recent);
            }
            if now >= next_sweep {
                self.look_for_hidden();
                // The first round is a quick one.
                next_sweep = now + if self.sweep.complete { SWEEP_EVERY } else { 1.0 };
            }
        }
        self.own.stopped(&mut self.g);
        self.keep_positions();
        self.save();
    }

    fn rings(&mut self) -> [&mut Ring; 5] {
        [self.starts.ring(), self.writes.ring(), self.reads.ring(), self.rights.ring(), self.losses.ring()]
    }

    /// Notes how far the kernel's lists were read, so that a restart doesn't judge them again.
    fn keep_positions(&mut self) {
        let boot = own::boot();
        let all: Vec<String> = self.rings().iter().map(|r| r.position().map_or("-".into(), |(a, b)| format!("{a}:{b}"))).collect();
        self.g.log.memory.set("state", "read to", &format!("{boot} {}", all.join(" ")));
    }

    fn go_on_reading(&mut self) {
        let Some(kept) = self.g.log.memory.get("state", "read to").map(String::from) else { return };
        let mut kept = kept.split(' ');
        if kept.next() != Some(own::boot().to_string().as_str()) {
            return;
        }
        for (ring, at) in self.rings().into_iter().zip(kept) {
            if let Some((setup, read)) = at.split_once(':').and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?))) {
                ring.resume((setup, read));
            }
        }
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
        self.follow_command();
        for i in 0..self.places.len() {
            self.look_at_place(i, true);
        }
        for dir in self.helpers.clone() {
            self.look_at_helper(&dir);
        }
        self.startup_status();
        self.g.log.status(crate::disks::CHECK, "no answer for 10 s, or 30 s if they spin".into());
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

    /// Watches the files of the command that alerts are passed to, as the settings now name it.
    fn follow_command(&mut self) {
        let home = self.home.to_string_lossy();
        self.follow(agent::Choice::parse(&agent::read_settings(), &home).files());
    }

    fn follow(&mut self, files: Vec<PathBuf>) {
        if self.places[self.fixed..].iter().map(|p| &p.0.path).eq(&files) {
            return;
        }
        self.places.truncate(self.fixed);
        self.pending.retain(|p| !matches!(p.what, Target::Place(i) if i >= self.fixed));
        self.closed.retain(|i| *i < self.fixed);
        for path in files {
            self.places.push((startup::Place { path, what: startup::COMMAND }, Default::default()));
            self.look_at_place(self.places.len() - 1, true);
        }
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
        let mut text = "services, scheduled jobs, shell files, logins".to_string();
        if !self.closed.is_empty() {
            let mut names: Vec<String> =
                self.closed.iter().map(|i| self.places[*i].0.path.display().to_string()).collect();
            names.sort();
            text += &format!("; not readable: {}", names.join(", "));
        }
        if self.unwatched > 0 {
            text += "; some folders missed: fs.inotify.max_user_watches reached";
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
            if dir.ends_with("etc/rasd") {
                self.follow_command();
            }
            for i in 0..self.places.len() {
                let (place, reach) = &self.places[i];
                if reach.concerns(&place.path, &dir, &name) {
                    self.soon(Target::Place(i), now);
                }
            }
            self.spots.heard(&dir, &name);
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
        // Who wrote what is about to be looked at, and what those were that have ended since.
        self.look_at_noted();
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
                        self.updated.extend(install::package_names(dir));
                        self.ask_at = 0;
                        self.ask_again = ASK_AGAIN;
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
        self.g.sees_connections = connect::sees(&self.kernel);
        let noted = self.look_at_noted();
        self.own.kernel(&mut self.g, noted);
        self.builds.save(&mut self.g);
        if let Ok(pids) = programs::pids() {
            for (pid, exe) in self.poll.started(&pids) {
                self.supply.saw(pid);
                if programs::oddity(&exe).is_none() {
                    continue;
                }
                // Who did that was noted before it was done.
                if exe.ends_with(" (deleted)") {
                    self.take_writes();
                }
                let parent = programs::parent(pid);
                // After an update, a running program's file is gone, and so is that of the
                // copies it makes of itself.
                if exe.ends_with(" (deleted)") && parent.and_then(programs::exe).as_ref() == Some(&exe) {
                    continue;
                }
                let suspect = Suspect { path: Some(exe.clone()), ..Suspect::of(pid) };
                let name = parent.map(programs::name).unwrap_or_default();
                let family = || built::Family::of(parent.map(|p| (p, name.clone())), &self.recent);
                let by = programs::Starter { pid: Some(pid), uid: programs::uid(pid), parent, name: &name, family: &family };
                self.g.blaming(suspect, |g| programs::check_start(g, &exe, &by));
            }
        }
        let mut last = std::mem::take(&mut self.modules);
        let reach = programs::check_modules(&mut self.g, &mut last);
        self.modules = last;
        if !reach.is_empty() {
            self.g.log.status(programs::MODULES, reach);
        }
        let mut text = match noted {
            true => "all users",
            false => "yours, running 1 s or longer; the rest needs rasd-setup",
        }
        .to_string();
        if self.starts.missed() > 0 {
            text += &format!("; {} missed", self.starts.missed());
        }
        self.g.log.status(programs::STARTS, text);
    }

    /// Looks at the programs that the kernel noted. Returns whether it does.
    fn look_at_noted(&mut self) -> bool {
        // Taken before the starts, so that whoever wrote has been noted as started.
        self.take_writes();
        let writes = std::mem::take(&mut self.unjudged);
        let Some(new) = self.starts.read() else { return false };
        for s in &new {
            // A container's paths are its own, and running odd things is what many are for.
            // A group of processes of its own with the same files is no container.
            if self.space.is_some_and(|own| own != s.space) && identity::is_container(s.root) {
                continue;
            }
            let claimed = programs::noted_path(&s.path);
            let real = identity::started_as(s);
            // One in a container has other files altogether, but here only the name is another's.
            if let (Some(real), Some(claimed)) = (&real, &claimed)
                && real != claimed
                && !s.interpreted
                && programs::in_system(claimed)
                && !identity::is_container(s.root)
                && !real.ends_with(" (deleted)")
            {
                let who = if identity::is_elsewhere(real) { "A program that is gone" } else { real };
                let text = format!("{who} passed itself off as {claimed}");
                let key = format!("borrowed {} {claimed}", ways::steady(real));
                self.g.blaming(Suspect::noted(s, Some(real.clone())), |g| g.report(programs::STARTS, &key, text));
            }
            let s = &match &real {
                Some(path) if real != claimed => starts::Start { path: path.clone(), ..s.clone() },
                _ => s.clone(),
            };
            self.builds.saw(s);
            self.connections.forget((s.pid, s.start));
            let mut suspect = Suspect::noted(s, programs::noted_path(&s.path).filter(|p| p.starts_with('/')));
            suspect.script = real.as_deref().filter(|_| !s.interpreted).and_then(|p| connect::script_given(s, p));
            let family = || built::Family::of(suspect.parent.clone(), &self.recent);
            // What pip builds runs `setup.py` in the folder it is started in, or in that of pip.
            if real.as_deref().is_some_and(|p| secrets::file_name(p).starts_with("python"))
                && (s.args.iter().any(|a| a == "pip" || a.ends_with("setup.py")) || family().stranger().is_some_and(|n| n.contains("pip")))
            {
                self.g.blaming(suspect.clone(), |g| [s.pid, s.parent].iter().for_each(|p| supply::python_build(g, *p)));
            }
            let path = self.g.blaming(suspect.clone(), |g| programs::check_noted(g, s, &family));
            // What a program in an odd place starts, directly or through a shell, talks for it.
            let above = [Some(s.parent), programs::parent(s.parent)];
            let near = |r: &(u64, Suspect)| (r.1.pid, r.0) == (s.pid, s.start) || above.contains(&Some(r.1.pid));
            if let Some(at) = self.notable.iter().rposition(|r| r.1.from.is_some() && near(r))
                && let Some(record) = self.notable.remove(at)
            {
                // The script stays remembered however many programs it starts.
                suspect.from = record.1.from.clone();
                self.notable.push_back(record);
            }
            if let Some(path) = path.filter(|p| !p.starts_with("/usr/")) {
                suspect.built = self.builds.is_own(&path, family);
                let odd = programs::oddity(&path).is_some()
                    && !programs::is_build(&path, None, &s.parent_name)
                    && !(path.starts_with("/tmp/") && programs::is_package_build(&path, s.parent));
                if odd && !suspect.built {
                    suspect.from = Some(path.clone());
                }
                suspect.path = Some(path);
            }
            if suspect.built || suspect.from.is_some() {
                self.notable.push_back((s.start, suspect.clone()));
            }
            if let Some(path) = suspect.path.clone() {
                self.g.blaming(suspect.clone(), |g| self.spots.check(g, Path::new(&path)));
            }
            if s.path.ends_with("/makepkg") {
                // A package that is built by hand, outside the helpers' folders.
                if let Ok(dir) = fs::read_link(format!("/proc/{}/cwd", s.pid))
                    && !self.helpers.iter().any(|h| dir.starts_with(h))
                {
                    self.g.blaming(suspect.clone(), |g| install::check(g, &dir));
                }
            }
            self.wired.saw(&suspect);
            let (pid, parent, exe) = (s.pid, s.parent, suspect.path.clone());
            self.recent.push_back((s.start, suspect));
            if let Some(exe) = exe {
                self.reads.saw_start(&mut self.g, pid, parent, &exe, &self.recent);
            }
        }
        self.wired.look(&mut self.g);
        self.keep_writers(writes);
        self.look_at_rights();
        self.recent.drain(..self.recent.len().saturating_sub(RECENT));
        self.notable.drain(..self.notable.len().saturating_sub(NOTABLE));
        // One that hides right away is found here, long before its id gets its turn.
        if !new.is_empty()
            && let Ok(listed) = programs::pids()
            && programs::sees_all(&listed)
        {
            let missing = new.iter().map(|s| s.pid).filter(|p| !listed.contains(p)).collect();
            for pid in programs::confirm_hidden(missing, programs::pids).unwrap_or_default() {
                self.report_hidden(pid);
            }
        }
        true
    }

    /// Reads what was written, and keeps who deleted the files of programs that run.
    fn take_writes(&mut self) {
        const LOST_FILES: usize = 256;
        let (lost, writes): (Vec<_>, Vec<_>) = self.writes.read().unwrap_or_default().into_iter().partition(|o| o.loss);
        self.unjudged.extend(writes);
        self.g.lost_files.extend(lost);
        self.g.lost_files.drain(..self.g.lost_files.len().saturating_sub(LOST_FILES));
    }

    /// Keeps who wrote files that start programs, to say so when one is found changed.
    fn keep_writers(&mut self, writes: Vec<opens::Open>) {
        for o in writes {
            // A container's files are its own.
            if self.space.is_some_and(|own| own != o.space) && identity::is_container(o.root) {
                continue;
            }
            let path = reads::opener(&o, &self.recent);
            let start = Some(o.start / (1_000_000_000 / crate::procfs::ticks_per_second().max(1)));
            let trail = writers::trail(&o, &self.recent);
            let mut above = trail.above.into_iter();
            let parent = above.next().or(Some((o.parents[0], String::new())));
            let suspect = Suspect { start, uid: Some(o.uid), path, parent, above: above.collect(), ..Suspect::of(o.pid) };
            if let Some((what, file)) = writers::of_root(&o, &self.root_home).filter(|_| !self.g.learning) {
                let by = startup::written(Some((&suspect, &trail.told)));
                let text = format!("Changed {what}: {}{by}", file.display());
                self.g.blaming(suspect.clone(), |g| g.report_again(startup::CHECK, text));
            }
            let closed = || self.closed.iter().find_map(|i| Some((&self.places[*i].0, writers::in_closed(&o, &self.places[*i].0.path)?)));
            if let Some((place, file)) = closed().filter(|_| !self.g.learning) {
                let by = startup::written(Some((&suspect, &trail.told)));
                self.g.blaming(suspect.clone(), |g| startup::tell_closed(g, place, &file, o.changes, &by));
            }
            if startup::is_made_timer(&o.names) {
                // The service manager writes them for whoever asks, most often this program.
                let asked = self.recent.iter().rev().map(|r| &r.1).take(ASKERS).find(|s| s.path.as_deref().is_some_and(|p| p.ends_with("/systemd-run")));
                let by = asked.unwrap_or(&suspect).clone();
                self.fleeting.push(startup::Fleeting { since: time::awake(), name: o.names[0].clone(), by });
            }
            *self.g.written.entry(o.inode).or_default() |= o.changes;
            let [name, ..] = o.names;
            if name == "randomize_va_space" {
                // What it was set to isn't noted, and it may be back before it is looked at.
                let by = startup::written(Some((&suspect, &trail.told)));
                let text = format!("The setting for random addresses was written to{by}");
                self.g.note(tampering::CHECK, &format!("aslr {}", o.start), text);
            }
            self.g.writers.push_back((o.inode, name, suspect, trail.told));
        }
        // So many at once push out what was to be looked at.
        if self.g.written.len() > WRITTEN {
            self.g.written.clear();
            self.lost("More files were written at once than the guard can keep track of");
        }
        let over = self.g.writers.len().saturating_sub(WRITERS);
        self.g.writers.drain(..over);
    }

    /// Looks at files that were made to lend their owner's rights.
    fn look_at_rights(&mut self) {
        let lends = |p: &Path| {
            let bits = |m: fs::Metadata| std::os::unix::fs::MetadataExt::mode(&m) & 0o6000 != 0;
            fs::metadata(p).is_ok_and(bits) || crate::audit::special::caps(p) != 0
        };
        for lent in self.rights.read() {
            let o = &lent.by;
            // As with writes, a container's files are its own.
            if self.space.is_some_and(|own| own != o.space) && identity::is_container(o.root) {
                continue;
            }
            if let Some(path) = lent.path().filter(|p| lends(p)) {
                self.spots.check(&mut self.g, &path);
            } else if !startup::packages_busy() {
                // Package managers put such files in place under other names first.
                let (path, key) = (lent.shown(), format!("lent {} {}", o.inode, o.start));
                if lent.has_place() {
                    let text = format!("{path} was made to run with its owner's or group's rights, and is so no more");
                    self.g.note(weak::RIGHTS, &key, text);
                } else {
                    let text = format!("{path} was made to run with its owner's or group's rights. It lies where Rasd can't look at it");
                    self.g.report(weak::RIGHTS, &key, text);
                }
            }
        }
    }

    /// Tells if the guard fell behind the kernel, so that something went by unseen.
    fn look_for_lost(&mut self) {
        let all = self.writes.missed() + self.rights.missed() + self.reads.missed() + self.starts.missed();
        if all > self.g.lost_before {
            self.g.lost_before = all;
            self.lost("The guard fell behind and missed some of what was started, read or changed");
        }
    }

    /// Says so, once an hour at most.
    fn lost(&mut self, text: &str) {
        self.g.report(own::CHECK, &format!("lost {}", time::now() / 3600), text.to_string());
    }

    /// Tells about downloaded scripts that `rasd-vet` didn't let run.
    fn look_at_stopped(&mut self) {
        let last = self.g.log.memory.get("state", "stopped").and_then(|t| t.parse().ok());
        // An older one was shown where it happened.
        let last: i64 = last.unwrap_or_else(|| time::now() - 60);
        let all = vet::stopped(&self.vet, last);
        if let Some((newest, _)) = all.last() {
            let newest = newest.to_string();
            for (_, text) in all {
                self.g.report_again(SCRIPTS, text);
            }
            self.g.log.memory.set("state", "stopped", &newest);
        }
        let text = if vet::is_on(&self.vet) { "read before a shell runs them" } else { "off: needs rasd-vet" };
        self.g.log.status(SCRIPTS, text.into());
    }

    fn look_at_connections(&mut self) {
        // The latest first, as a process can become another program.
        let noted = || self.recent.iter().rev().chain(self.notable.iter().rev());
        let path_of = |(pid, start): (i32, u64)| {
            // For a script this is the script, and not the shell that runs it.
            // A start of 0 stands for one that isn't known.
            let noted = noted().find(|r| r.1.pid == pid && (start == 0 || r.0 == start)).map(|r| r.1.clone());
            let mut suspect = noted.unwrap_or(Suspect::of(pid));
            if suspect.path.is_none() {
                suspect.path = programs::exe(pid).filter(|_| start == 0 || programs::is_same(pid, start));
            }
            suspect.path.is_some().then_some(suspect)
        };
        let reach = self.connections.look(&mut self.g, &self.kernel, path_of, CONNECT_EVERY as i64);
        self.g.log.status(connect::CHECK, reach);
    }

    fn report_hidden(&mut self, pid: i32) {
        let name = programs::name(pid);
        let name = if name.is_empty() { "A process".to_string() } else { name };
        let text = format!("{name} is running as process {pid}, but is missing from the system's process list");
        self.g.blaming(Suspect::of(pid), |g| g.report(programs::HIDDEN, &format!("{pid} {name}"), text));
    }

    fn look_for_hidden(&mut self) {
        if !programs::pids().is_ok_and(|p| programs::sees_all(&p)) {
            let text = "off: other users' processes not visible";
            return self.g.log.status(programs::HIDDEN, text.into());
        }
        for pid in self.sweep.step(programs::pids).unwrap_or_default() {
            self.report_hidden(pid);
        }
        let text = match self.sweep.complete {
            true => "new ones every 30 s, all in rounds",
            false => "first round",
        };
        self.g.log.status(programs::HIDDEN, text.into());
    }

    /// Asks the AUR about every package once, to know the maintainers, and from then on only about
    /// those that are being updated.
    fn ask_aur(&mut self) {
        if !self.g.settings.ask_aur {
            return self.install_status("off");
        }
        let now = time::now();
        // A clock that was set back must not put it off for long.
        if self.asked.is_some() || now < self.ask_at && self.ask_at - now <= LONGEST_ASK_AGAIN {
            return;
        }
        let last = self.g.log.memory.get("state", "asked").and_then(|t| t.parse().ok());
        if let (Some(last), true) = (last, self.updated.is_empty()) {
            return self.install_status(&format!("checked {}", time::format(last)));
        }
        self.asking = std::mem::take(&mut self.updated);
        let only = last.map(|_| self.asking.clone());
        let (send, receive) = channel();
        self.asked = Some(receive);
        // If it can't start, that shows as no answer.
        let _ = std::thread::Builder::new().spawn(move || send.send(install::maintainers(only.as_ref())));
    }

    fn hear_from_aur(&mut self) {
        let Some(asked) = &self.asked else { return };
        let answer = match asked.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("no answer".into()),
            Ok(answer) => answer,
        };
        self.asked = None;
        match answer {
            Ok(answer) => {
                install::compare_maintainers(&mut self.g, &answer);
                self.g.log.memory.set("state", "asked", &time::now().to_string());
                self.ask_again = ASK_AGAIN;
            }
            Err(e) => {
                self.updated.append(&mut self.asking);
                self.ask_at = time::now() + self.ask_again;
                self.ask_again = (self.ask_again * 2).min(LONGEST_ASK_AGAIN);
                self.install_status(&format!("not checked: {e}"));
            }
        }
    }

    fn install_status(&mut self, maintainers: &str) {
        let here = self.helpers.iter().any(|h| h.is_dir());
        let scripts = if here { "yay and paru build scripts" } else { "no yay or paru folder" };
        self.g.log.status(install::CHECK, format!("{scripts}; maintainers {maintainers}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The command that the settings name is watched, and no longer once they name another.
    #[test]
    fn watches_the_command_of_the_settings() {
        let g = Guard::for_test("follow");
        let top = g.log.dir().parent().unwrap().to_path_buf();
        let script = top.join("bin/judge");
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        fs::write(&script, "one").unwrap();
        let [root, home, cache, kernel, vet] = ["root", "home", "cache", "kernel", "vet"].map(|d| top.join(d));
        let roots = Roots { root, home, cache, kernel, vet, docker: Vec::new(), notify: false, online: false };
        let mut run = Run::new(g, Watcher::new().unwrap(), roots, &top);
        run.follow(vec![script.clone()]);
        assert_eq!(run.places.len(), run.fixed + 1);
        fs::write(&script, "two").unwrap();
        run.take_changes();
        assert!(run.pending.iter().any(|p| p.what == Target::Place(run.fixed)));
        run.follow(Vec::new());
        assert!(run.places.len() == run.fixed && !run.pending.iter().any(|p| p.what == Target::Place(run.fixed)));
        let _ = fs::remove_dir_all(top);
    }

    #[test]
    #[ignore]
    fn places_the_bait() {
        if let Some(home) = std::env::var_os("BAIT_HOME") {
            bait::place(Path::new(&home)).unwrap();
        }
    }

    #[test]
    #[ignore]
    fn sends_something() {
        if std::env::var_os("SEND").is_some() {
            let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            socket.send_to(b"x", "9.9.9.9:4444").unwrap();
            std::thread::sleep(Duration::from_secs(3));
        }
    }

    /// The whole way from the kernel to a finding. Needs root and a network that goes nowhere:
    /// `tests/vm.sh` runs it in a virtual machine. Nothing here is harmful: the keys are made up,
    /// and what reads them only says where it was.
    #[test]
    #[ignore]
    fn kernel_tells_of_theft() {
        static STOP: AtomicBool = AtomicBool::new(false);
        let top = Path::new("/tmp/theft");
        let [home, root] = ["home", "root"].map(|d| top.join(d));
        // Not under `/tmp`, where a test's guard takes its records away with it.
        let dir = PathBuf::from("/run/theft-data");
        for d in [&home.join(".ssh"), &home.join(".aws"), &root, &dir.join("guard")] {
            fs::create_dir_all(d).unwrap();
        }
        // As if it had learned long ago what is usual here.
        fs::write(dir.join("guard/known"), "state\treading\t999999\nstate\tlearned\tyes\nstate\tconnections\t999999\n").unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "made up").unwrap();
        fs::write(home.join(".aws/credentials"), "made up").unwrap();
        // Put in place by another program, as the guard would be told of its own reading here.
        let me = std::env::current_exe().unwrap();
        assert!(Command::new(me).arg("guard::tests::places_the_bait").args(["--ignored", "--exact"]).env("BAIT_HOME", &home).status().unwrap().success());
        let kernel = PathBuf::from("/run/rasd-theft");
        assert_eq!(crate::kernel::start(&kernel, 0).unwrap(), Vec::<String>::new());
        let roots = Roots {
            root,
            home: home.clone(),
            cache: home.join(".cache"),
            kernel: kernel.clone(),
            vet: top.join("vet"),
            docker: Vec::new(),
            notify: false,
            online: false,
        };
        let guard = start(&dir, roots, &STOP).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        let run = |name: &str, script: &str| {
            let at = home.join(name);
            fs::write(&at, script).unwrap();
            // Not as a child of the test, as programs started from a terminal aren't.
            let line = format!("sh {} >/dev/null 2>&1 &", at.display());
            assert!(Command::new("sh").args(["-c", &line]).status().unwrap().success());
            std::thread::sleep(Duration::from_secs(5));
        };
        let h = home.display();
        // One key read by a tool is only noted.
        run("one.sh", &format!("cat {h}/.ssh/id_ed25519; sleep 3\n"));
        // Then two kinds, one key and a way out, a bait file, and a program in a temporary folder.
        run("two.sh", &format!("cat {h}/.ssh/id_ed25519 {h}/.aws/credentials; sleep 3\n"));
        run("out.sh", &format!("cat {h}/.ssh/id_ed25519; SEND=itself {} guard::tests::sends_something --ignored --exact --nocapture; sleep 4\n", std::env::current_exe().unwrap().display()));
        run("bait.sh", &format!("cat {h}/.ssh/id_rsa.old; sleep 3\n"));
        run("odd.sh", &format!("cp /bin/busybox /tmp/theft/cat; /tmp/theft/cat {h}/.aws/credentials; sleep 3\n"));
        let me = std::env::current_exe().unwrap().display().to_string();
        run("fork.sh", &format!("cp {me} /tmp/theft/forks; SEND=copy /tmp/theft/forks guard::tests::sends_something --ignored --exact\n"));
        STOP.store(true, Ordering::Relaxed);
        guard.join().unwrap();
        let found: Vec<String> = findings(&dir).unwrap().into_iter().filter(|f| f.check == reads::CHECK).map(|f| f.text).collect();
        let quiet: Vec<String> = quiet(&dir).unwrap().into_iter().filter(|f| f.check == reads::CHECK).map(|f| f.text).collect();
        println!("found: {found:#?}\nnoted: {quiet:#?}");
        let has = |parts: &[&str]| found.iter().any(|f| parts.iter().all(|p| f.contains(p)));
        assert!(!has(&["one.sh"]));
        assert!(has(&["two.sh read SSH keys", "cloud keys"]));
        assert!(has(&["out.sh read SSH keys", "talks to 9.9.9.9:4444"]));
        assert!(has(&["cat read .ssh/id_rsa.old, a fake key"]) || has(&["busybox read .ssh/id_rsa.old, a fake key"]));
        assert!(has(&["/tmp/theft/cat", "read cloud keys"]));
        assert!(quiet.iter().any(|q| q.contains("read SSH keys (.ssh/id_ed25519)")));
        let all = findings(&dir).unwrap();
        assert!(all.iter().any(|f| f.check == connect::CHECK && f.text.starts_with("/tmp/theft/forks") && f.text.contains("9.9.9.9:4444")), "{all:#?}");
        crate::kernel::stop(&kernel).unwrap();
    }

    #[test]
    fn weak_signs_stay_quiet() {
        let mut g = Guard::for_test("quiet");
        for i in 0..200 {
            g.note("Programs", &i.to_string(), format!("weak {i}"));
        }
        g.note("Programs", "a", "weak a".into());
        assert!(g.found().is_empty());
        // Neither what was noted nor how much of it there was silences a finding.
        assert!(g.report("Programs", "a", "strong a".into()));
        assert_eq!(g.found(), ["strong a"]);
        let dir = g.log.dir().parent().unwrap().to_path_buf();
        assert_eq!((quiet(&dir).unwrap().len(), &*quiet(&dir).unwrap()[0].text), (50, "weak 0"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn keeps_what_caused_a_finding() {
        let mut g = Guard::for_test("cause");
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;
        g.blaming(Suspect::of(pid), |g| g.report("Programs", "a", "a\tb".into()));
        g.report("Programs", "c", "c".into());
        let dir = g.log.dir().parent().unwrap().to_path_buf();
        // Told once, so kept once, and only for what it is behind.
        g.blaming(Suspect::of(pid), |g| g.report("Programs", "a", "a\tb".into()));
        let all = causes(&dir);
        let f = &findings(&dir).unwrap()[0];
        let cause = &all[&format!("{}\t{}\t{}", f.ts, f.check, f.text)];
        assert_eq!((all.len(), cause.pid, cause.ended), (1, pid, None));
        g.look_for_ends();
        assert_eq!(g.running.len(), 1);
        child.kill().unwrap();
        child.wait().unwrap();
        g.look_for_ends();
        assert!(g.running.is_empty() && causes(&dir).values().all(|c| c.ended.is_some()));
        let _ = fs::remove_dir_all(dir);
    }
}
