pub mod ask;
pub mod bait;
mod built;
mod cause;
pub(crate) mod code;
pub(crate) mod connect;
mod containers;
pub mod notice;
pub mod undo;
mod folders;
mod install;
pub(crate) mod json;
mod log;
mod losses;
pub(crate) mod wired;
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
mod system;
mod tampering;
mod watch;
pub(crate) mod ways;
mod weak;

pub use cause::{Cause, FILE as CAUSES, Parent, boot, causes};
pub use log::{findings, note, numbered, paused, quiet, status};
pub use log::plain;
pub(crate) use log::{short, write_private};

use crate::agent;
use crate::kernel::ring::Ring;
use crate::{decide, say, time, vet};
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub ts: i64,
    pub check: String,
    pub text: String,
}

const SCRIPTS: &str = "Piped scripts";
const SETTINGS: &str = "/etc/rasd/guard.conf";
const SWEEP_EVERY: f64 = 30.0;
const CONNECT_EVERY: f64 = 2.0;
const WRITTEN: usize = 50_000;
const WRITERS: usize = 1024;
const RECENT: usize = 4096;
const NOTABLE: usize = 1024;
const ASK_AGAIN: i64 = 60;
const LONGEST_ASK_AGAIN: i64 = 3600;
const SETTLE: f64 = 0.3;
const LONGEST_WAIT: f64 = 600.0;
const NOTIFY_PER_MINUTE: usize = 5;

pub struct Settings {
    allow: Vec<String>,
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

pub fn unscanned(dir: &Path) -> bool {
    crate::audit::Baseline::read(dir).is_ok_and(|b| b.ts.is_none())
}

pub(crate) fn allowed() -> impl Fn(&str) -> bool {
    let settings = Settings::load(Path::new(SETTINGS));
    move |path| settings.allow.iter().any(|a| programs::matches(a, path))
}

pub struct Guard {
    log: Log,
    settings: Settings,
    learning: bool,
    sees_connections: bool,
    shown: VecDeque<f64>,
    notify: bool,
    strong: bool,
    urgent: bool,
    doers: pause::Doers,
    verified: startup::Verified,
    reported_units: HashMap<PathBuf, Instant>,
    suspect: Option<Suspect>,
    writers: VecDeque<(u64, String, Suspect, String)>,
    written: HashMap<u64, bool>,
    touched: HashMap<PathBuf, u32>,
    lost_files: Vec<opens::Open>,
    timers: HashSet<String>,
    lost_before: u64,
    running: Vec<Cause>,
    pauses: bool,
    asks: bool,
    stop: &'static AtomicBool,
}

impl Guard {
    fn blaming<T>(&mut self, suspect: Suspect, look: impl FnOnce(&mut Self) -> T) -> T {
        self.suspect = Some(suspect);
        let result = look(self);
        self.suspect = None;
        self.urgent = false;
        self.doers = Default::default();
        result
    }

    fn writer(&self, path: &Path) -> Option<(Suspect, String)> {
        let real = fs::canonicalize(path).ok()?;
        let inode = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&real).ok()?);
        let name = real.file_name()?.to_string_lossy();
        let same = |noted: &str| noted == name || noted.len() >= 31 && name.starts_with(noted);
        let found = self.writers.iter().rev().find(|w| w.0 == inode && same(&w.1));
        found.map(|w| (w.2.clone(), w.3.clone()))
    }

    fn keep_cause(&mut self, f: &Finding) {
        let Some(mut cause) = self.suspect.as_ref().and_then(Cause::read) else { return };
        cause.with = self.doers.clone();
        if let Err(e) = self.log.add_cause(f, &cause) {
            say(&format!("can't write down what caused a finding: {e}"));
        }
        if cause.runs() {
            self.running.push(cause);
        }
    }

    fn look_for_ends(&mut self) {
        let (running, ended) = std::mem::take(&mut self.running).into_iter().partition(Cause::runs);
        self.running = running;
        for cause in ended {
            if let Err(e) = self.log.add_end(&cause, time::now()) {
                say(&format!("can't write down when a process ended: {e}"));
            }
        }
    }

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

    fn strongly<T>(&mut self, strong: bool, look: impl FnOnce(&mut Self) -> T) -> T {
        let before = self.strong;
        self.strong |= strong;
        let result = look(self);
        self.strong = before;
        result
    }

    fn report_again(&mut self, check: &str, mut text: String) -> bool {
        let of = self.suspect.iter().flat_map(|s| [&s.from, &s.path]).flatten().map(String::as_str);
        if let Some(note) = origin::note(of, &text) {
            text += &note;
        }
        let finding = Finding { ts: time::now(), check: check.into(), text };
        let strong = self.strong || [losses::CHECK, tampering::CHECK].contains(&check);
        let pins = if strong { None } else { notice::pins(self.suspect.as_ref(), &finding.text) };
        let dir = self.log.dir().parent().map(Path::to_path_buf).unwrap_or_default();
        if pins.as_ref().is_some_and(|p| notice::knows(&dir, check, &finding.text, p)) {
            let text = format!("{} (learned as a false alarm)", finding.text);
            return self.log.add_quiet(&Finding { text, ..finding }).map(|_| true).unwrap_or(true);
        }
        if let Some(pins) = &pins
            && let Err(e) = notice::pin(&dir, &finding, pins)
        {
            say(&format!("can't write down what made a finding: {e}"));
        }
        let grade = match () {
            _ if self.urgent => notice::Grade::Urgent,
            _ if strong => notice::Grade::Strong,
            _ => notice::Grade::Plain,
        };
        let doers = match self.doers.all.is_empty() {
            true => pause::Doers { all: self.suspect.as_ref().and_then(Suspect::runs_as).into_iter().collect(), more: 0 },
            false => self.doers.clone(),
        };
        notice::grade(&dir, &finding, grade, doers);
        let room = self.log.add(&finding).unwrap_or_else(|e| {
            say(&format!("can't write a finding down: {e}"));
            true
        });
        if room {
            self.keep_cause(&finding);
        } else {
            notice::take_grade(&dir, &finding);
        }
        let now = time::awake();
        self.shown.retain(|t| now - t < 60.0);
        if room && self.notify && !self.asks {
            let too_many = self.shown.len() >= NOTIFY_PER_MINUTE;
            let held = decide::notice_waits(check, strong, notice::holds(), too_many) && notice::owe(&dir, &finding).is_ok();
            if !held && (strong || !too_many) {
                self.shown.push_back(now);
                notify(&finding);
            }
        }
        room
    }

    fn note(&mut self, check: &str, key: &str, text: String) -> bool {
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

    fn was_here(&self, path: &str) -> bool {
        let since = self.log.memory.get("state", "since").and_then(|t| t.parse::<i64>().ok());
        since.zip(built::changed(path)).is_some_and(|(since, at)| at < since)
    }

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
            strong: false,
            urgent: false,
            doers: Default::default(),
            verified: Default::default(),
            reported_units: HashMap::new(),
            suspect: None,
            writers: Default::default(),
            written: Default::default(),
            touched: Default::default(),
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

#[cfg(test)]
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(dir) = self.log.dir().parent().filter(|d| d.starts_with(std::env::temp_dir())) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

pub fn warn_blocked() {
    let text = "The guard can't start, as another program holds the history that it writes. Stop that program".into();
    say(&format!("Guard: {text}"));
    notify(&Finding { ts: time::now(), check: "Guard".into(), text });
}

pub(crate) fn notify(f: &Finding) {
    let child = notifier()
        .args(["-a", "Rasd", "-u", "critical", "--", &format!("Rasd: {}", f.check), &markup(&f.text)])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Ok(mut child) = child {
        let _ = std::thread::Builder::new().spawn(move || child.wait());
    }
}

fn markup(text: &str) -> String {
    log::short(&log::plain(text), 300).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub(crate) fn notifier() -> Command {
    let mut command = Command::new("notify-send");
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        let uid = unsafe { libc::getuid() };
        command.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path=/run/user/{uid}/bus"));
    }
    command
}

const HURRY: f64 = 100.0;
const ASKERS: usize = 200;
const STALLED: f64 = 120.0;
static BEAT: AtomicU64 = AtomicU64::new(0);

pub fn beating() -> bool {
    let at = BEAT.load(Ordering::Relaxed);
    at == 0 || time::awake() - (at as f64) < 5.0 * STALLED
}

pub struct Roots {
    pub root: PathBuf,
    pub home: PathBuf,
    pub cache: PathBuf,
    pub kernel: PathBuf,
    pub vet: PathBuf,
    pub docker: Vec<PathBuf>,
    pub notify: bool,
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

pub fn start(dir: &Path, roots: Roots, stop: &'static AtomicBool) -> io::Result<JoinHandle<()>> {
    let log = Log::open(dir)?;
    let learning = log.memory.get("state", "learned").is_none();
    let mut log = log;
    if log.memory.get("state", "since").is_none() {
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
        strong: false,
        urgent: false,
        doers: Default::default(),
        verified: Default::default(),
        reported_units: HashMap::new(),
        suspect: None,
        writers: Default::default(),
            written: Default::default(),
            touched: Default::default(),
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

struct Unseen {
    since: f64,
    inode: u64,
    place: usize,
    file: PathBuf,
    changed: bool,
    passing: bool,
    by: Suspect,
    told: String,
}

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
    fixed: usize,
    home: PathBuf,
    helpers: Vec<PathBuf>,
    pending: Vec<Pending>,
    closed: HashSet<usize>,
    unwatched: usize,
    poll: programs::Poll,
    kernel: PathBuf,
    starts: starts::Starts,
    recent: VecDeque<(u64, Suspect)>,
    notable: VecDeque<(u64, Suspect)>,
    builds: built::Builds,
    reads: reads::Reads,
    space: Option<u64>,
    connections: connect::Connections,
    wired: wired::Wired,
    writes: opens::Opens,
    unjudged: Vec<opens::Open>,
    rights: opens::Rights,
    linked: opens::Rights,
    commands: opens::Opens,
    loaded: opens::Rights,
    system: system::System,
    services: system::Services,
    losses: losses::Losses,
    holding: pause::Holding,
    fleeting: Vec<startup::Fleeting>,
    unseen: Vec<Unseen>,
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
    updated: BTreeSet<String>,
    asking: BTreeSet<String>,
    asked: Option<Receiver<Result<install::Answer, String>>>,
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
            linked: opens::Rights::linked(&roots.kernel),
            commands: opens::Opens::commands(&roots.kernel),
            loaded: opens::Rights::modules(&roots.kernel),
            system: system::System::new(&roots.root),
            services: Default::default(),
            losses: losses::Losses::new(&roots.kernel, &roots.home),
            holding: Default::default(),
            fleeting: Vec::new(),
            unseen: Vec::new(),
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
            if unsafe { libc::poll(&mut fd, 1, wait) } > 0 {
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
                self.tell_unseen();
                self.look_at_system();
                self.own.check_program(&mut self.g);
                if self.spots.look(&mut self.g) {
                    for i in self.closed.clone() {
                        self.look_at_place(i, true);
                    }
                }
                self.ask_aur();
                self.hear_from_aur();
            }
            if now >= next_ways {
                next_ways = now + ways::EVERY;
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
                next_sweep = now + if self.sweep.complete { SWEEP_EVERY } else { 1.0 };
            }
        }
        self.unseen.iter_mut().for_each(|u| u.since = f64::MIN);
        self.tell_unseen();
        self.system.settle(&mut self.g);
        self.reads.settle(&mut self.g, 0.0);
        self.own.stopped(&mut self.g);
        self.keep_positions();
        self.save();
    }

    fn rings(&mut self) -> [&mut Ring; 7] {
        [self.starts.ring(), self.writes.ring(), self.reads.ring(), self.rights.ring(), self.losses.ring(), self.commands.ring(), self.loaded.ring()]
    }

    fn keep_positions(&mut self) {
        let boot = own::boot();
        let all: Vec<String> = self.rings().iter().map(|r| r.position().map_or("-".into(), |(a, b)| format!("{a}:{b}"))).collect();
        self.g.log.memory.set("state", "read to", &format!("{boot} {}", all.join(" ")));
    }

    fn go_on_reading(&mut self) {
        let Some(kept) = self.g.log.memory.get("state", "read to").map(String::from) else { return };
        let mut kept = kept.split(' ');
        if kept.next() != Some(own::boot().as_str()) {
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

    fn watch(&mut self, dir: &Path) {
        if let Err(e) = self.watcher.add(dir)
            && e.raw_os_error() == Some(libc::ENOSPC)
        {
            self.unwatched += 1;
        }
    }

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

    fn look_at_place(&mut self, i: usize, wait: bool) -> bool {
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
        self.unseen.retain(|u| u.place < self.fixed);
        for path in files {
            self.places.push((startup::Place { path, what: startup::COMMAND }, Default::default()));
            self.look_at_place(self.places.len() - 1, true);
        }
    }

    fn look_at_helper(&mut self, dir: &Path) {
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
            Some(p) if now - p.since < 2.0 => p.due = now + SETTLE,
            Some(_) => {}
            None => self.pending.push(Pending { what, since: now, due: now + SETTLE }),
        }
    }

    fn work_off(&mut self) {
        self.look_at_noted();
        let now = time::awake();
        for mut p in std::mem::take(&mut self.pending) {
            if p.due > now {
                self.pending.push(p);
                continue;
            }
            match &p.what {
                Target::Package(dir) => {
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
        self.own.check_part(&mut self.g, &self.kernel);
        self.builds.save(&mut self.g);
        if let Ok(pids) = programs::pids() {
            for (pid, exe) in self.poll.started(&pids) {
                self.supply.saw(pid);
                if programs::oddity(&exe).is_none() {
                    continue;
                }
                if exe.ends_with(" (deleted)") {
                    self.take_writes();
                }
                let parent = programs::parent(pid);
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

    fn look_at_noted(&mut self) -> bool {
        self.take_writes();
        let writes = std::mem::take(&mut self.unjudged);
        let Some(new) = self.starts.read() else { return false };
        self.builds.wrote(self.linked.read_all());
        for s in &new {
            if self.space.is_some_and(|own| own != s.space) && identity::is_container(s.root) {
                continue;
            }
            let claimed = programs::noted_path(&s.path);
            let real = identity::started_as(s);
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
            self.builds.saw(s, &self.recent);
            self.connections.forget((s.pid, s.start));
            let mut suspect = Suspect::noted(s, programs::noted_path(&s.path).filter(|p| p.starts_with('/')));
            suspect.script = real.as_deref().filter(|_| !s.interpreted).and_then(|p| connect::script_given(s, p));
            let family = || built::Family::of(suspect.parent.clone(), &self.recent);
            if real.as_deref().is_some_and(|p| secrets::file_name(p).starts_with("python"))
                && (s.args.iter().any(|a| a == "pip" || a.ends_with("setup.py")) || family().stranger().is_some_and(|n| n.contains("pip")))
            {
                self.g.blaming(suspect.clone(), |g| [s.pid, s.parent].iter().for_each(|p| supply::python_build(g, *p)));
            }
            let path = self.g.blaming(suspect.clone(), |g| programs::check_noted(g, s, &family));
            let above = [Some(s.parent), programs::parent(s.parent)];
            let near = |r: &(u64, Suspect)| (r.1.pid, r.0) == (s.pid, s.start) || above.contains(&Some(r.1.pid));
            if let Some(at) = self.notable.iter().rposition(|r| r.1.from.is_some() && near(r))
                && let Some(record) = self.notable.remove(at)
            {
                suspect.from = record.1.from.clone();
                self.notable.push_back(record);
            }
            if let Some(path) = path.filter(|p| !p.starts_with("/usr/")) {
                suspect.built = self.builds.is_own(&path, family);
                let odd = programs::oddity(&path).is_some()
                    && !programs::is_build(&path, None, &s.parent_name)
                    && !(path.starts_with("/tmp/") && programs::is_package_build(&path, s.parent));
                if odd && !suspect.built && !self.g.allowed(&path) && self.services.has(&path) {
                    let text = format!("{path} has the name of a program of the system, and isn't it");
                    self.g.blaming(suspect.clone(), |g| g.report(programs::STARTS, &format!("poses {}", ways::steady(&path)), text));
                }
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
            if s.path.ends_with("/makepkg")
                && let Ok(dir) = fs::read_link(format!("/proc/{}/cwd", s.pid))
                && !self.helpers.iter().any(|h| dir.starts_with(h))
            {
                self.g.blaming(suspect.clone(), |g| install::check(g, &dir));
            }
            self.wired.saw(&suspect);
            self.wired.saw_pipes(s, &suspect);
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

    fn take_writes(&mut self) {
        const LOST_FILES: usize = 256;
        let (lost, writes): (Vec<_>, Vec<_>) = self.writes.read().unwrap_or_default().into_iter().partition(|o| o.loss);
        self.unjudged.extend(writes);
        self.g.lost_files.extend(lost);
        self.g.lost_files.drain(..self.g.lost_files.len().saturating_sub(LOST_FILES));
    }

    fn keep_writers(&mut self, writes: Vec<opens::Open>) {
        for o in writes {
            if system::is_others(&o, self.space) {
                continue;
            }
            let (suspect, trail) = system::suspect(&o, &self.recent);
            if let Some((what, file)) = writers::of_root(&o, &self.root_home).filter(|_| !self.g.learning && !o.written) {
                let by = startup::written(Some((&suspect, &trail)));
                let text = format!("Changed {what}: {}{by}", file.display());
                self.g.blaming(suspect.clone(), |g| g.report_again(startup::CHECK, text));
            }
            let closed = || self.closed.iter().find_map(|i| Some((*i, writers::in_closed(&o, &self.places[*i].0.path)?)));
            if let Some((place, file)) = closed().filter(|_| !self.g.learning) {
                let told = startup::written(Some((&suspect, &trail)));
                let new = Unseen { since: time::awake(), inode: o.inode, place, file, changed: o.changes, passing: false, by: suspect.clone(), told };
                match self.unseen.iter_mut().find(|u| (u.inode, u.place) == (o.inode, place)) {
                    Some(u) => *u = Unseen { since: u.since, changed: u.changed || o.changes, ..new },
                    None => self.unseen.push(new),
                }
            }
            if o.changes && !self.g.learning && !system::is_manager(&o) {
                self.keep_passing(&o, &suspect, &trail);
            }
            if startup::is_made_timer(&o.names) {
                let asked = self.recent.iter().rev().map(|r| &r.1).take(ASKERS).find(|s| s.path.as_deref().is_some_and(|p| p.ends_with("/systemd-run")));
                let by = asked.unwrap_or(&suspect).clone();
                self.fleeting.push(startup::Fleeting { since: time::awake(), name: o.names[0].clone(), by });
            }
            *self.g.written.entry(o.inode).or_default() |= o.changes;
            let [name, ..] = o.names;
            if name == "randomize_va_space" {
                let by = startup::written(Some((&suspect, &trail)));
                let text = format!("The setting for random addresses was written to{by}");
                self.g.note(tampering::CHECK, &format!("aslr {}", o.start), text);
            }
            self.g.writers.push_back((o.inode, name, suspect, trail));
        }
        if self.g.written.len() > WRITTEN {
            self.g.written.clear();
            self.lost("More files were written at once than the guard can keep track of");
        }
        let over = self.g.writers.len().saturating_sub(WRITERS);
        self.g.writers.drain(..over);
    }

    fn keep_passing(&mut self, o: &opens::Open, by: &Suspect, trail: &str) {
        const MOST: usize = 2048;
        if self.unseen.len() >= MOST {
            return self.lost("More startup files changed at once than the guard can keep track of");
        }
        let find = |(i, (place, reach)): (usize, &(startup::Place, startup::Reach))| {
            let near = reach.dirs.iter().filter(|d| d.starts_with(&place.path) || Some(d.as_path()) == place.path.parent());
            let file = system::place_of(o, near)?;
            file.starts_with(&place.path).then_some((i, file))
        };
        let Some((place, file)) = self.places.iter().enumerate().filter(|(i, _)| !self.closed.contains(i)).find_map(find) else { return };
        if let Some(moved) = self.unseen.iter().position(|u| u.passing && u.inode == o.inode && u.file != file) {
            let old = self.unseen.remove(moved);
            self.g.touched.remove(&old.file);
        }
        *self.g.touched.entry(file.clone()).or_default() += 1;
        if self.unseen.iter().any(|u| u.passing && u.file == file) {
            return;
        }
        let told = system::told(by, trail);
        self.unseen.push(Unseen { since: time::awake(), inode: o.inode, place, file, changed: true, passing: true, by: by.clone(), told });
    }

    fn look_at_system(&mut self) {
        for o in self.commands.read().unwrap_or_default() {
            if !system::is_others(&o, self.space) && !self.g.learning {
                let (who, trail) = system::suspect(&o, &self.recent);
                if !self.system.saw(&o, &who, &system::told(&who, &trail)) {
                    self.lost("More programs of the system changed at once than the guard can keep track of");
                }
            }
        }
        for lent in self.loaded.read() {
            if !system::is_others(&lent.by, self.space) && !self.g.learning {
                let (who, trail) = system::suspect(&lent.by, &self.recent);
                system::check_module(&mut self.g, &lent, &who, &trail);
            }
        }
        self.system.look(&mut self.g);
    }

    fn tell_unseen(&mut self) {
        const SETTLED: f64 = 2.0;
        const PASSED: f64 = 4.0;
        let now = time::awake();
        if self.unseen.iter().any(|u| u.passing) && startup::packages_busy() {
            self.unseen.iter_mut().filter(|u| u.passing).for_each(|u| u.since = now);
        }
        let (done, rest) = std::mem::take(&mut self.unseen).into_iter().partition(|u| now - u.since >= if u.passing { PASSED } else { SETTLED });
        self.unseen = rest;
        for u in done {
            let place = &self.places[u.place].0;
            if u.passing {
                if self.g.touched.remove(&u.file).is_some() && u.changed && !system::exists(&u.file) {
                    self.g.blaming(u.by, |g| startup::tell_gone(g, place, &u.file, &u.told));
                }
                continue;
            }
            self.g.blaming(u.by, |g| startup::tell_closed(g, place, &u.file, u.changed, &u.told));
        }
    }

    fn look_at_rights(&mut self) {
        let lends = |p: &Path| {
            let bits = |m: fs::Metadata| std::os::unix::fs::MetadataExt::mode(&m) & 0o6000 != 0;
            fs::metadata(p).is_ok_and(bits) || crate::audit::special::caps(p) != 0
        };
        for lent in self.rights.read() {
            let o = &lent.by;
            if self.space.is_some_and(|own| own != o.space) && identity::is_container(o.root) {
                continue;
            }
            if let Some(path) = lent.path().filter(|p| lends(p)) {
                self.spots.check(&mut self.g, &path);
            } else if !startup::packages_busy() {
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

    fn look_for_lost(&mut self) {
        let all = self.writes.missed() + self.rights.missed() + self.reads.missed() + self.starts.missed();
        if all > self.g.lost_before {
            self.g.lost_before = all;
            self.lost("The guard fell behind and missed some of what was started, read or changed");
        }
    }

    fn lost(&mut self, text: &str) {
        self.g.report(own::CHECK, &format!("lost {}", time::now() / 3600), text.to_string());
    }

    fn look_at_stopped(&mut self) {
        let last = self.g.log.memory.get("state", "stopped").and_then(|t| t.parse().ok());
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
        let noted = || self.recent.iter().rev().chain(self.notable.iter().rev());
        let path_of = |(pid, start): (i32, u64)| {
            let noted = noted().find(|r| r.1.pid == pid && (start == 0 || r.0 == start)).map(|r| r.1.clone());
            let mut suspect = noted.unwrap_or(Suspect::of(pid));
            if suspect.path.is_none() {
                suspect.path = programs::exe(pid).filter(|_| start == 0 || programs::is_same(pid, start));
            }
            suspect.path.is_some().then_some(suspect)
        };
        let reach = self.connections.look(&mut self.g, &self.kernel, path_of, CONNECT_EVERY as i64);
        self.wired.match_fed(&mut self.g, &self.connections.talking);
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

    fn ask_aur(&mut self) {
        if !self.g.settings.ask_aur {
            return self.install_status("off");
        }
        let now = time::now();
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

    #[test]
    #[ignore]
    fn kernel_tells_of_theft() {
        static STOP: AtomicBool = AtomicBool::new(false);
        let top = Path::new("/tmp/theft");
        let [home, root] = ["home", "root"].map(|d| top.join(d));
        let dir = PathBuf::from("/run/theft-data");
        for d in [&home.join(".ssh"), &home.join(".aws"), &root, &dir.join("guard")] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(dir.join("guard/known"), "state\treading\t999999\nstate\tlearned\tyes\nstate\tconnections\t999999\n").unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "made up").unwrap();
        fs::write(home.join(".aws/credentials"), "made up").unwrap();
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
            let line = format!("sh {} >/dev/null 2>&1 &", at.display());
            assert!(Command::new("sh").args(["-c", &line]).status().unwrap().success());
            std::thread::sleep(Duration::from_secs(5));
        };
        let h = home.display();
        run("one.sh", &format!("cat {h}/.ssh/id_ed25519; sleep 3\n"));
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
