//! What the pages show: the last minutes from this program's own look at the system, and
//! everything older from the recorder's files.

use crate::disks::{self, Hang, Hangs, Space};
use crate::machine::{Machine, Machinist};
use crate::net::counters::{Peer, Talk};
use crate::net::log::OTHERS;
use crate::net::names::Names;
use crate::procfs::{self, Stat};
use crate::row::*;
use crate::sample::Sampler;
use crate::store::{HOURS, MINUTES, SECONDS, Store, TALKS_DAYS};
use crate::time;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

pub const HOUR: i64 = 3600;
pub const DAY: i64 = 24 * HOUR;

/// Processor (percent of the whole computer), memory (KiB), disk and network (bytes).
pub type Uses = [f64; 4];

pub const NET: usize = 3;

/// Percent of the whole computer. Values in files are rounded, so they can be a little too high.
pub fn share(cpu: u64, cpus: u64) -> f64 {
    (cpu as f64 / 100.0 / cpus.max(1) as f64).min(100.0)
}

fn uses(cols: &[u64], cpus: u64) -> Uses {
    let both = |a, b| (cols[a] + cols[b]) as f64;
    [share(cols[CPU], cpus), cols[MEM] as f64, both(READ, WRITE), both(NET_RX, NET_TX)]
}

/// What an app used. Its network use is not a number while that wasn't counted per app.
pub fn app_uses(row: &Row, cols: &[u64; APP_COLS]) -> Uses {
    let mut u = uses(cols, row.sys[CPUS]);
    if row.sys[NET_SECS] == 0 {
        u[NET] = f64::NAN;
    }
    u
}

/// One process, as a list shows it.
#[derive(Clone)]
pub struct Task {
    pub pid: i32,
    pub parent: i32,
    pub app: App,
    pub name: String,
    /// Its path in the cgroup tree.
    pub cgroup: Rc<str>,
    pub user: Rc<str>,
    /// With its arguments. Empty for the kernel's own threads.
    pub command: Rc<str>,
    pub stat: Stat,
    /// Percent of the whole computer.
    pub cpu: f64,
    /// In memory, and the part of it that others may share, in KiB.
    pub mem: f64,
    pub shared: f64,
    /// In KiB, if it was asked for.
    pub swap: f64,
    /// Bytes read from and written to disk per second. Not a number if that may not be known.
    pub disk: [f64; 2],
}

/// What is read about processes only while a page shows it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    pub tasks: bool,
    /// Only the processes of this app.
    pub only: Option<App>,
    pub swap: bool,
    /// The process whose threads are shown.
    pub threads: Option<i32>,
    /// Whose connections are shown.
    pub talks: Option<Side>,
}

/// One side of connections: a process here, or an address elsewhere.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Process(i32),
    Address(IpAddr),
    All,
}

/// What changes rarely about a process: when it started, its name, user and command, and until
/// when that is good enough.
type About = (u64, String, Rc<str>, Rc<str>, f64);

/// What a process had used at one moment: when it started, its clock ticks and its disk use.
type Used = (u64, u64, Option<[u64; 2]>);

/// When it was taken, and what each process had used.
type Look = (f64, HashMap<i32, Used>);

/// The present.
pub struct Live {
    sampler: Option<Sampler>,
    /// Where the sampler comes from. Its first look at every process takes a few hundred
    /// milliseconds on a full desktop, so it happens in the background.
    starting: Receiver<io::Result<Sampler>>,
    /// The last few seconds. Showing their average keeps the list from jumping around.
    recent: VecDeque<Row>,
    /// Time, seconds covered and totals, for the last five minutes.
    pub trail: VecDeque<(i64, u32, [u64; SYS_COLS])>,
    store: Store,
    /// What the recorder had yet to write when this started.
    late: Late,
    pub now: Option<Row>,
    machinist: Machinist,
    pub machine: Machine,
    /// For how many seconds a lot has been moved to or from swap.
    pub swapping: u32,
    /// The threads that are stuck, and which app keeps each of them busy.
    pub stuck: Vec<(u32, Option<App>)>,
    hangs: Hangs,
    /// Disks that don't answer right now.
    pub hanging: Vec<Hang>,
    /// File systems, looked at in the background, because a disk may not answer.
    pub spaces: Vec<Space>,
    looking: Receiver<Vec<Space>>,
    /// What each process had used at the start of the last few seconds, and at each of them.
    looks: VecDeque<Look>,
    /// When the present one was taken.
    taken: f64,
    wanted: Wanted,
    /// Whether the processes stay as they are.
    still: bool,
    pub tasks: Vec<Task>,
    about: HashMap<i32, About>,
    users: HashMap<u32, Rc<str>>,
    /// Processor use of each process in the last seconds, in percent of the whole computer.
    pub trails: HashMap<i32, (u64, VecDeque<f32>)>,
    /// Swap used by each app in KiB, while that is wanted.
    pub swaps: HashMap<App, f64>,
    /// Id, name and processor use of the threads of one process.
    pub threads: Vec<(i32, String, f64)>,
    thread_ticks: (f64, HashMap<i32, u64>),
    /// The connections of what was asked for, since they are counted.
    pub talks: Vec<Talk>,
}

/// The recorder writes once a minute, so the last seconds before the start may come later.
#[derive(Default)]
struct Late {
    /// The first second that was measured here.
    from: Option<i64>,
    /// What the newest file was like when it was last read.
    read: Option<(PathBuf, u64)>,
    done: bool,
}

/// After this many seconds, what has not been written never will be.
const LATE: i64 = 150;

pub const TRAIL: usize = 300;
pub const TASK_TRAIL: usize = 120;
const RECENT: usize = 4;
/// How often to look how full the disks are.
const SPACES_EVERY: Duration = Duration::from_secs(10);
/// Bytes per second to and from swap that slow a computer down.
const SWAPPING: f64 = 1048576.0;

impl Live {
    /// Starts with what the recorder wrote last, which is at most about a minute old.
    pub fn start(store: &Store) -> Self {
        let now = time::now();
        store.ask_for_seconds();
        let past = store.range(&SECONDS, now - TRAIL as i64, now).unwrap_or_default();
        let last = past.last().filter(|r| r.ts > now - 90).map_or(i64::MAX, |r| r.ts);
        let (send, starting) = mpsc::channel();
        thread::spawn(move || drop(send.send(Sampler::new())));
        let (send, looking) = mpsc::channel();
        thread::spawn(move || {
            while send.send(disks::spaces()).is_ok() {
                thread::sleep(SPACES_EVERY);
            }
        });
        let mut machinist = Machinist::new();
        Live {
            store: store.clone(),
            late: Late::default(),
            looks: VecDeque::new(),
            taken: time::awake(),
            sampler: None,
            starting,
            recent: VecDeque::new(),
            trail: past.iter().map(|r| (r.ts, r.secs, r.sys)).collect(),
            now: average(past.iter().filter(|r| r.ts > last.saturating_sub(RECENT as i64)), now),
            machine: machinist.look(),
            machinist,
            swapping: 0,
            stuck: Vec::new(),
            hangs: Hangs::default(),
            hanging: Vec::new(),
            spaces: Vec::new(),
            looking,
            wanted: Wanted::default(),
            still: false,
            tasks: Vec::new(),
            about: HashMap::new(),
            users: users(&std::fs::read_to_string("/etc/passwd").unwrap_or_default()),
            trails: HashMap::new(),
            swaps: HashMap::new(),
            threads: Vec::new(),
            thread_ticks: Default::default(),
            talks: Vec::new(),
        }
    }

    /// Whether the present is measured, and not only read from what the recorder wrote.
    pub fn is_ready(&mut self) -> io::Result<bool> {
        if let Some(spaces) = self.looking.try_iter().last() {
            self.spaces = spaces;
        }
        if self.sampler.is_none() {
            match self.starting.try_recv() {
                Ok(sampler) => self.looks.push_back(used(self.sampler.insert(sampler?))),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => return Err(io::Error::other("the sampler did not start")),
            }
        }
        Ok(self.sampler.is_some())
    }

    /// When a running process started, its name and its app.
    pub fn find(&self, pid: i32) -> Option<(u64, String, App)> {
        let mut all = self.sampler.iter().flat_map(|s| s.processes());
        all.find(|p| p.pid == pid).map(|p| (p.stat.start, p.name.into(), p.app.into()))
    }

    /// The process that runs this program, the newest if there are several.
    pub fn running(&self, path: &str) -> Option<i32> {
        let all = self.sampler.iter().flat_map(|s| s.processes());
        let same = |pid: i32| std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|e| e.as_os_str() == path);
        all.filter(|p| same(p.pid)).max_by_key(|p| p.stat.start).map(|p| p.pid)
    }

    pub fn processes(&self) -> usize {
        self.sampler.as_ref().map_or(0, |s| s.processes().count())
    }

    pub fn tick(&mut self) -> io::Result<()> {
        let Some(sampler) = &mut self.sampler else { return Ok(()) };
        let row = sampler.sample(time::now())?;
        self.taken = time::awake();
        self.trail.push_back((row.ts, row.secs, row.sys));
        self.catch_up(row.ts);
        // Seconds before a pause are older than their number says.
        self.trail.retain(|t| (0..TRAIL as i64).contains(&(row.ts - t.0)));
        // After a pause, the average of the pause would hide what happens now.
        if row.secs > 2 {
            self.recent.clear();
            self.looks.drain(..self.looks.len() - 1);
        }
        self.recent.push_back(row);
        self.recent.drain(..self.recent.len().saturating_sub(RECENT));
        self.now = average(self.recent.iter(), time::now());
        self.machine = self.machinist.look();
        let moved = self.machine.swapped.iter().sum::<f64>();
        self.swapping = if moved > SWAPPING { self.swapping + 1 } else { 0 };
        self.hanging = self.hangs.look();
        self.hanging.retain(|h| !h.over);
        self.follow();
        self.list();
        self.looks.extend(self.sampler.as_ref().map(used));
        self.looks.drain(..self.looks.len().saturating_sub(RECENT));
        Ok(())
    }

    /// Takes what the recorder wrote about the time before the first second measured here.
    fn catch_up(&mut self, now: i64) {
        let from = *self.late.from.get_or_insert(now);
        if self.late.done {
            return;
        }
        self.late.done = now - from >= LATE;
        let newest = self.store.newest_seconds();
        if newest == self.late.read {
            return;
        }
        let Ok(past) = self.store.range(&SECONDS, now - TRAIL as i64 + 1, from) else { return };
        self.late.read = newest;
        self.late.done |= past.last().is_some_and(|r| r.ts + r.secs as i64 >= from);
        self.trail.retain(|t| t.0 >= from);
        for r in past.iter().rev() {
            self.trail.push_front((r.ts, r.secs, r.sys));
        }
    }

    /// Chooses what to read about processes.
    pub fn want(&mut self, wanted: Wanted) {
        if self.wanted != wanted {
            if self.wanted.threads != wanted.threads {
                (self.threads, self.thread_ticks) = Default::default();
            }
            self.wanted = wanted;
            self.list();
        }
    }

    /// Keeps the processes as they are, or brings them up to date again.
    pub fn hold(&mut self, still: bool) {
        if std::mem::replace(&mut self.still, still) && !still {
            self.list();
        }
    }

    /// When the numbers were read.
    pub fn taken(&self) -> f64 {
        self.taken
    }

    /// Percent of the whole computer for clock ticks since `then`.
    fn percent(&self, ticks: u64, then: f64) -> f64 {
        let cpus = self.now.as_ref().map_or(1, |r| r.sys[CPUS].max(1)) as f64;
        // Right after the start, the time in between is shorter than a clock tick.
        (ticks as f64 * 100.0 / procfs::ticks_per_second() as f64 / (self.taken - then).max(0.01) / cpus).min(100.0)
    }

    /// Adds to the trail of each process what it used since the last look.
    fn follow(&mut self) {
        let mut trails = std::mem::take(&mut self.trails);
        let mut stuck: Vec<(u32, f64, Option<App>)> =
            self.machine.stuck.iter().map(|n| (*n, 0.0, None)).collect();
        let empty = (self.taken, HashMap::new());
        let (then, before) = self.looks.back().unwrap_or(&empty);
        for p in self.sampler.iter().flat_map(|s| s.processes()) {
            let had = before.get(&p.pid).filter(|b| b.0 == p.stat.start).map_or(p.stat.time, |b| b.1);
            let cpu = self.percent(p.stat.time.saturating_sub(had), *then);
            let trail = trails.entry(p.pid).or_default();
            if trail.0 != p.stat.start {
                *trail = (p.stat.start, VecDeque::new());
            }
            trail.1.push_back(cpu as f32);
            trail.1.drain(..trail.1.len().saturating_sub(TASK_TRAIL));
            for s in stuck.iter_mut().filter(|s| s.0 == p.stat.cpu && s.1 < cpu) {
                (s.1, s.2) = (cpu, Some(p.app.into()));
            }
        }
        if let Some(sampler) = &self.sampler {
            let alive: std::collections::HashSet<i32> = sampler.processes().map(|p| p.pid).collect();
            trails.retain(|pid, _| alive.contains(pid));
            self.about.retain(|pid, _| alive.contains(pid));
        }
        (self.trails, self.stuck) = (trails, stuck.into_iter().map(|s| (s.0, s.2)).collect());
    }

    /// Reads about processes what a page wants to show.
    fn list(&mut self) {
        let Some(mut sampler) = self.sampler.take() else { return };
        let still = self.still && self.wanted.tasks && !self.tasks.is_empty();
        if !still {
            self.tasks.clear();
            self.swaps.clear();
        }
        if !still && (self.wanted.tasks || self.wanted.swap) {
            let empty = (self.taken, HashMap::new());
            let (then, before) = self.looks.front().unwrap_or(&empty);
            let secs = (self.taken - then).max(0.01);
            let mut tasks: Vec<Task> = Vec::new();
            let only = self.wanted.only.as_ref();
            for p in sampler.processes().filter(|p| only.is_none_or(|a| self.wanted.swap || **a == *p.app)) {
                let (_, had, io) = before.get(&p.pid).filter(|b| b.0 == p.stat.start).copied().unwrap_or_default();
                let disk = match (p.io, io) {
                    (Some(new), Some(old)) => [0, 1].map(|i| new[i].saturating_sub(old[i]) as f64 / secs),
                    _ => [f64::NAN; 2],
                };
                tasks.push(Task {
                    pid: p.pid, parent: p.parent, app: p.app.into(), name: p.name.into(), cgroup: p.cgroup.into(), stat: *p.stat,
                    cpu: self.percent(p.stat.time.saturating_sub(had), *then),
                    mem: 0.0, shared: 0.0, swap: 0.0, disk, user: "".into(), command: "".into(),
                });
            }
            let proc = sampler.proc();
            for t in &mut tasks {
                if self.wanted.swap {
                    t.swap = proc.user_and_swap(t.pid).map_or(0.0, |s| s.1 as f64);
                    *self.swaps.entry(t.app.clone()).or_default() += t.swap;
                }
                if !self.wanted.tasks {
                    continue;
                }
                let [mem, shared] = proc.resident_kib(t.pid).unwrap_or_default();
                (t.mem, t.shared) = (mem as f64, shared as f64);
                let known = self.about.get(&t.pid).filter(|a| a.0 == t.stat.start && a.1 == t.name && a.4 > self.taken);
                let (user, command) = match known {
                    Some(a) => (a.2.clone(), a.3.clone()),
                    None => {
                        let id = proc.user_and_swap(t.pid).map_or(0, |s| s.0);
                        let user = self.users.entry(id).or_insert_with(|| id.to_string().into()).clone();
                        let command: Rc<str> = proc.command(t.pid).unwrap_or_default().into();
                        // Some write what they do there. Not all are read again at once.
                        let until = self.taken + 10.0 + (t.pid % 7) as f64;
                        let about = (t.stat.start, t.name.clone(), user.clone(), command.clone(), until);
                        self.about.insert(t.pid, about);
                        (user, command)
                    }
                };
                (t.user, t.command) = (user, command);
            }
            if self.wanted.tasks {
                self.tasks = tasks;
            }
        }
        if let Some(pid) = self.wanted.threads {
            let threads = sampler.proc().threads(pid);
            let (then, before) = std::mem::replace(
                &mut self.thread_ticks,
                (self.taken, threads.iter().map(|t| (t.0, t.2)).collect()),
            );
            let used = |(id, _, ticks): &(i32, String, u64)| {
                before.get(id).map_or(0.0, |had| self.percent(ticks.saturating_sub(*had), then))
            };
            self.threads = threads.iter().map(|t| (t.0, t.1.clone(), used(t))).collect();
            self.threads.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
        }
        self.talks.clear();
        if let Some(side) = self.wanted.talks {
            // Brings the totals up to date.
            sampler.talks();
            self.talks = match side {
                Side::Process(pid) => sampler.peers(pid),
                Side::All => sampler.net().total_talks(),
                Side::Address(addr) => {
                    sampler.net().total_talks().into_iter().filter(|t| t.peer.addr == addr).collect()
                }
            };
        }
        self.sampler = Some(sampler);
    }
}

/// The names in `/etc/passwd`, by number.
fn users(passwd: &str) -> HashMap<u32, Rc<str>> {
    let line = |l: &str| {
        let mut f = l.split(':');
        let name = f.next()?;
        Some((f.nth(1)?.parse().ok()?, name.into()))
    };
    passwd.lines().filter_map(line).collect()
}

fn average<'a>(rows: impl Iterator<Item = &'a Row>, now: i64) -> Option<Row> {
    let mut sum = Rollup::default();
    rows.for_each(|r| sum.add(r));
    sum.take(now)
}

fn used(sampler: &Sampler) -> Look {
    (time::awake(), sampler.processes().map(|p| (p.pid, (p.stat.start, p.stat.time, p.io))).collect())
}

/// What is kept in memory of one hour. A year of these is under a megabyte.
#[derive(Clone, Debug)]
pub struct Hour {
    pub secs: u32,
    pub uses: Uses,
}

/// One app over a stretch of time. Sums are weighted by the seconds they cover.
#[derive(Clone, Default)]
pub struct Use {
    pub hours: usize,
    pub secs: f64,
    pub sum: Uses,
    /// Seconds of one processor thread.
    pub threads: f64,
    pub read: f64,
    pub written: f64,
    pub received: f64,
    pub sent: f64,
    pub cpu_peak: f64,
    pub mem_peak: f64,
    /// In half the precision, as there are hundreds of these for each app, and they are only drawn.
    pub strip: Vec<[f32; 4]>,
    pub week: Vec<[f32; 4]>,
}

impl Use {
    fn add(&mut self, at: (usize, usize), len: usize, secs: f64, u: Uses) {
        if self.strip.is_empty() {
            (self.strip, self.week) = (vec![[0.0; 4]; len], vec![[0.0; 4]; 7 * 24]);
        }
        self.hours += 1;
        self.secs += secs;
        let net = if u[NET].is_nan() { 0.0 } else { u[NET] };
        let sums = [u[0] * secs, u[1] * secs, u[2], net];
        (0..4).for_each(|k| self.sum[k] += sums[k]);
        for to in [&mut self.strip[at.0], &mut self.week[at.1]] {
            (0..4).for_each(|k| to[k] += sums[k] as f32);
        }
    }
}

/// A day, a week or more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stretch {
    pub from: i64,
    pub to: i64,
    /// Rows from here on are left out, for a stretch that ends later, such as today.
    pub until: i64,
    /// Where each of the parts starts that are also added up on their own.
    pub marks: Vec<i64>,
}

/// Every app over a stretch of time.
#[derive(Default)]
pub struct Usage {
    pub time: Stretch,
    pub apps: HashMap<App, Use>,
    pub all: Use,
    /// Seconds recorded in each part of the strip, and in each hour of the week, and the seconds
    /// of them in which network use was counted per app.
    pub strip_secs: Vec<[f64; 2]>,
    pub week_secs: Vec<[f64; 2]>,
    version: u64,
    todo: Vec<(i64, i64)>,
}

impl Usage {
    pub fn is_done(&self) -> bool {
        self.todo.is_empty()
    }

    /// How much of the recorded time network use was counted per app.
    pub fn net_share(&self) -> f64 {
        let sum = |i: usize| self.week_secs.iter().map(|s| s[i]).sum::<f64>();
        sum(1) / sum(0).max(1.0)
    }

    fn covers(&self, time: &Stretch) -> bool {
        self.time == *time && !self.strip_secs.is_empty()
    }

    fn add(&mut self, row: &Row) {
        let n = self.strip_secs.len();
        let part = self.time.marks.partition_point(|m| hour_of(*m) <= row.ts).max(1) - 1;
        let t = time::local(row.ts);
        let at = (part, (t.weekday * 24 + t.hour) as usize);
        let (secs, cpus) = (row.secs as f64, row.sys[CPUS]);
        for to in [&mut self.strip_secs[at.0], &mut self.week_secs[at.1]] {
            *to = [to[0] + secs, to[1] + row.sys[NET_SECS] as f64];
        }
        self.all.add(at, n, secs, uses(&row.sys, cpus));
        for (app, cols) in &row.apps {
            let app = match self.apps.get_mut(app) {
                Some(u) => u,
                None => self.apps.entry(app.clone()).or_default(),
            };
            app.add(at, n, secs, app_uses(row, cols));
            app.threads += cols[CPU] as f64 / 10_000.0 * secs;
            app.read += cols[READ] as f64;
            app.written += cols[WRITE] as f64;
            app.received += cols[NET_RX] as f64;
            app.sent += cols[NET_TX] as f64;
            app.cpu_peak = app.cpu_peak.max(share(cols[CPU_PEAK], cpus));
            app.mem_peak = app.mem_peak.max(cols[MEM_PEAK] as f64);
        }
    }
}

/// The past.
pub struct History {
    pub store: Store,
    pub recording: bool,
    /// Every recorded hour, by its start.
    pub hours: BTreeMap<i64, Hour>,
    /// Hours that are only in the finer files so far: the current one, or after a crash more.
    tail: Vec<Row>,
    /// Goes up whenever something new was read.
    pub version: u64,
    todo: Vec<PathBuf>,
    refreshed: i64,
    pub around: Around,
    pub usage: Usage,
    job: Option<Usage>,
    pub talks: Talks,
    talks_job: Option<Talks>,
    known: Known,
    known_job: Option<Known>,
    pub names: Names,
}

/// Received and sent bytes, and the first and last hour of it.
pub type Contact = ([u64; 2], i64, i64);

/// Which apps talked to an address, as far back as that is kept.
#[derive(Default)]
struct Known {
    key: Option<(IpAddr, i64)>,
    /// The days that are left to read.
    todo: Vec<i64>,
    apps: HashMap<(App, Peer), Contact>,
}

/// Who the apps talked to in a stretch of time.
#[derive(Default)]
pub struct Talks {
    key: (i64, i64, i64),
    todo: Vec<i64>,
    sums: HashMap<(App, Peer), [u64; 2]>,
    /// The peers of each app, with those it exchanged most with first.
    pub by_app: HashMap<App, Vec<(Peer, [u64; 2])>>,
}

/// Full rows of the days before the hour being looked at.
#[derive(Default)]
pub struct Around {
    key: (i64, i64, u64),
    pub rows: Vec<Row>,
    apps: HashMap<App, Vec<(i64, Uses)>>,
}

impl Around {
    pub fn row(&self, ts: i64) -> Option<&Row> {
        self.rows.binary_search_by_key(&ts, |r| r.ts).ok().map(|i| &self.rows[i])
    }

    /// What an app used in the hour of `ts`: nothing if there is no record, and zero if there is
    /// one without the app.
    pub fn app(&self, app: &str, ts: i64) -> Option<Uses> {
        let found = self.apps.get(app).and_then(|v| {
            v.binary_search_by_key(&ts, |r| r.0).ok().map(|i| v[i].1)
        });
        found.or_else(|| self.row(ts).map(|r| app_uses(r, &[0; APP_COLS])))
    }

    pub fn names(&self) -> impl Iterator<Item = &App> {
        self.apps.keys()
    }
}

impl History {
    pub fn open(store: Store) -> Self {
        let mut h = History {
            recording: false,
            hours: BTreeMap::new(),
            tail: Vec::new(),
            version: 0,
            todo: hour_files(&store),
            refreshed: 0,
            around: Around::default(),
            usage: Usage::default(),
            job: None,
            talks: Talks::default(),
            talks_job: None,
            known: Known::default(),
            known_job: None,
            names: Names::default(),
            store,
        };
        h.read_newest();
        h.refresh(time::now());
        h
    }

    /// The start of the first recorded hour, or of its month while that is still being read.
    pub fn first(&self) -> Option<i64> {
        let month = self.todo.first().and_then(|f| month_of(f)).map(|m| m.0);
        month.or_else(|| self.hours.keys().next().copied())
    }

    /// Looks again at once whether it records.
    pub fn look_again(&mut self) {
        self.recording = self.store.is_recording();
    }

    /// Reads what the recorder added since the last time. It writes once a minute.
    pub fn refresh(&mut self, now: i64) {
        // A little after the full minute, so that the recorder is done.
        let minute = (now - 5).div_euclid(60);
        if minute == self.refreshed {
            return;
        }
        let new_hour = minute.div_euclid(60) != self.refreshed.div_euclid(60);
        self.refreshed = minute;
        self.recording = self.store.is_recording();
        // Without them, there are still the addresses.
        let _ = self.names.refresh(self.store.dir());
        if new_hour && self.version > 0 {
            self.todo.extend(hour_files(&self.store).pop());
            self.read_newest();
        }
        let tail: Vec<i64> = self.tail.iter().map(|r| r.ts).collect();
        let written = self.hours.keys().rev().find(|t| !tail.contains(t)).copied();
        let from = written.map_or(0, |t| t + HOUR);
        let minutes = self.store.range(&MINUTES, from, now + 1).unwrap_or_default();
        let hour = |r: &Row| r.ts - r.ts.rem_euclid(HOUR);
        self.tail = minutes
            .chunk_by(|a, b| hour(a) == hour(b))
            .filter_map(|rows| {
                let mut sum = Rollup::default();
                rows.iter().for_each(|r| sum.add(r));
                sum.take(hour(&rows[0]))
            })
            .collect();
        for i in 0..self.tail.len() {
            let row = self.tail[i].clone();
            self.keep(&row);
        }
        self.version += 1;
    }

    fn keep(&mut self, row: &Row) {
        self.hours.insert(row.ts, Hour { secs: row.secs, uses: uses(&row.sys, row.sys[CPUS]) });
    }

    /// What the whole computer used within `from..to`: averages of processor and memory, and sums
    /// of the others. Nothing if there is no record.
    pub fn over(&self, from: i64, to: i64) -> Option<Uses> {
        let (mut sum, mut secs) = ([0.0; 4], 0.0);
        for h in self.hours.range(hour_of(from)..to.max(hour_of(from) + 1)).map(|h| h.1) {
            let s = h.secs as f64;
            secs += s;
            (0..4).for_each(|k| sum[k] += h.uses[k] * if k < 2 { s } else { 1.0 });
        }
        (secs > 0.0).then(|| [sum[0] / secs, sum[1] / secs, sum[2], sum[3]])
    }

    fn read_newest(&mut self) {
        let Some(file) = self.todo.pop() else { return };
        let Some((from, to)) = month_of(&file) else { return };
        // A damaged file must not keep the others from being shown.
        for row in self.store.range(&HOURS, from, (to - 1).min(time::now() + 1)).unwrap_or_default() {
            self.tail.retain(|t| t.ts != row.ts);
            self.keep(&row);
        }
        self.version += 1;
    }

    /// Rows for hours that start within `from..to`.
    fn rows(&self, from: i64, to: i64) -> Vec<Row> {
        let to = to.min(time::now() + 1);
        if from >= to {
            return Vec::new();
        }
        // Hours start on full hours, so this only saves opening the file of the next month.
        let end = to - (to % HOUR == 0) as i64;
        let mut rows = self.store.range(&HOURS, from, end).unwrap_or_default();
        let last = rows.last().map_or(i64::MIN, |r| r.ts);
        rows.extend(self.tail.iter().filter(|r| r.ts > last && (from..to).contains(&r.ts)).cloned());
        rows
    }

    /// Loads the `days` before `hour`.
    pub fn look_at(&mut self, hour: i64, days: i64) {
        // Older months being read don't change what is near, but any refresh may.
        let key = (hour, days, self.refreshed as u64);
        if self.around.key == key {
            return;
        }
        let rows = self.rows(hour - days * DAY, hour + HOUR);
        let mut apps: HashMap<App, Vec<(i64, Uses)>> = HashMap::new();
        for r in &rows {
            for (app, cols) in &r.apps {
                let entry = (r.ts, app_uses(r, cols));
                match apps.get_mut(app) {
                    Some(v) => v.push(entry),
                    None => drop(apps.insert(app.clone(), vec![entry])),
                }
            }
        }
        self.around = Around { key, rows, apps };
    }

    /// Starts adding up a stretch, unless that is already there.
    pub fn add_up(&mut self, time: &Stretch) {
        // A year doesn't look different after a minute.
        let every = if time.to - time.from > 40 * DAY { 60 } else { 1 };
        let version = (self.refreshed / every) as u64;
        let fresh = |u: &Usage| u.covers(time) && u.version == version;
        if fresh(&self.usage) || self.job.as_ref().is_some_and(fresh) {
            return;
        }
        let end = time.until.min(time.to);
        let mut todo = Vec::new();
        let mut start = time.from;
        while start < end {
            let next = next_month(start).min(end);
            todo.push((start, next));
            start = next;
        }
        self.job = Some(Usage {
            version, todo,
            strip_secs: vec![[0.0; 2]; time.marks.len().max(1)],
            week_secs: vec![[0.0; 2]; 7 * 24],
            time: time.clone(),
            ..Usage::default()
        });
    }

    /// Starts looking up who the apps talked to within `from..to`.
    pub fn listen(&mut self, from: i64, to: i64) {
        // The recorder writes it every ten minutes, and keeps it for a while only.
        let from = from.max(self.refreshed * 60 - (TALKS_DAYS + 1) * DAY);
        let key = (from, to, self.refreshed / 10);
        if self.talks.key == key || self.talks_job.as_ref().is_some_and(|t| t.key == key) {
            return;
        }
        // It is filed by UTC days.
        let todo = (from - from.rem_euclid(DAY)..to).step_by(DAY as usize).collect();
        self.talks_job = Some(Talks { key, todo, ..Talks::default() });
    }

    /// Whether the talks being shown are not those asked for yet.
    pub fn is_listening(&self) -> bool {
        self.talks_job.is_some()
    }

    /// Starts looking up who talked to an address.
    pub fn ask(&mut self, addr: IpAddr) {
        let key = Some((addr, self.refreshed / 10));
        if self.known.key == key || self.known_job.as_ref().is_some_and(|k| k.key == key) {
            return;
        }
        let now = self.refreshed * 60;
        let today = now - now.rem_euclid(DAY);
        let todo = (0..=TALKS_DAYS + 1).rev().map(|d| today - d * DAY).collect();
        self.known_job = Some(Known { key, todo, ..Known::default() });
    }

    /// The apps that talked to an address, or nothing while that isn't known yet.
    pub fn contacts(&self, addr: IpAddr) -> Option<&HashMap<(App, Peer), Contact>> {
        self.known.key.is_some_and(|k| k.0 == addr).then_some(&self.known.apps)
    }

    /// Reads one more day about an address.
    fn learn(&mut self, mut job: Known) {
        let (Some(day), Some((addr, _))) = (job.todo.pop(), job.key) else {
            self.known = job;
            return;
        };
        for (ts, talks) in self.store.talks(day, day + DAY).unwrap_or_default() {
            for t in talks.into_iter().filter(|t| t.peer.addr == addr) {
                let (sum, first, last) = job.apps.entry((t.app, t.peer)).or_insert(([0; 2], ts, ts));
                *sum = [0, 1].map(|i| sum[i].saturating_add(t.bytes[i]));
                (*first, *last) = ((*first).min(ts), (*last).max(ts));
            }
        }
        self.known_job = Some(job);
    }

    /// Reads one more day of talks.
    fn hear(&mut self, mut job: Talks) {
        if let Some(day) = job.todo.pop() {
            let (from, to) = (day.max(job.key.0), (day + DAY).min(job.key.1));
            for t in self.store.talks(from, to).unwrap_or_default().into_iter().flat_map(|h| h.1) {
                let sum = job.sums.entry((t.app, t.peer)).or_default();
                *sum = [0, 1].map(|i| sum[i].saturating_add(t.bytes[i]));
            }
            self.talks_job = Some(job);
            return;
        }
        for ((app, peer), bytes) in job.sums.drain() {
            job.by_app.entry(app).or_default().push((peer, bytes));
        }
        for peers in job.by_app.values_mut() {
            // Those that were added up when they were stored go last.
            peers.sort_by_key(|(p, b)| (*p == OTHERS, Reverse(b[0].saturating_add(b[1])), *p));
        }
        self.talks = job;
    }

    /// Does some of the reading that is left, for about `time`. Returns whether there is more.
    pub fn work(&mut self, time: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < time {
            // What is being looked at goes before the overview.
            if let Some(mut job) = self.job.take() {
                match job.todo.pop() {
                    Some((from, to)) => {
                        self.rows(from, to).iter().for_each(|r| job.add(r));
                        self.job = Some(job);
                    }
                    None => self.usage = job,
                }
            } else if let Some(job) = self.talks_job.take() {
                self.hear(job);
            } else if let Some(job) = self.known_job.take() {
                self.learn(job);
            } else if !self.todo.is_empty() {
                self.read_newest();
            } else {
                return false;
            }
        }
        true
    }

    /// The stretch being shown, which may still be incomplete.
    pub fn usage_for(&self, time: &Stretch) -> &Usage {
        match &self.job {
            Some(job) if !self.usage.covers(time) => job,
            _ => &self.usage,
        }
    }
}

/// Local midnight, `days` before or after the day of `ts`.
pub fn midnight(ts: i64, days: i64) -> i64 {
    let t = time::local(ts);
    time::at(t.year, t.month, t.day + days, 0)
}

/// The start of the hour that is recorded for `ts`.
pub fn hour_of(ts: i64) -> i64 {
    ts - ts.rem_euclid(HOUR)
}

/// The start of a month in UTC, which is how the hours are filed.
fn month_start(year: i64, month: i64) -> i64 {
    // Days since 1970, counting years from March so that the leap day comes last.
    let (y, m) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = 365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + (153 * m + 2) / 5;
    (days - 719_468) * DAY
}

/// The files with hours, oldest first. A clock that was ahead once may have left some that are
/// dated in the future.
fn hour_files(store: &Store) -> Vec<PathBuf> {
    let mut files = store.files(&HOURS).unwrap_or_default();
    files.retain(|f| month_of(f).is_some_and(|m| m.0 <= time::now()));
    files
}

/// The time that a file named like `2026-12.rasd` covers.
fn month_of(file: &Path) -> Option<(i64, i64)> {
    let (year, month) = file.file_stem()?.to_str()?.split_once('-')?;
    let from = month_start(year.parse().ok()?, month.parse().ok()?);
    Some((from, next_month(from)))
}

/// The name of the file that holds the hour of `ts`, without its ending.
#[cfg(test)]
pub fn file_name(ts: i64) -> String {
    let n = (0..).find(|n| month_start(1970 + n / 12, n % 12 + 1) > ts).unwrap_or(0) - 1;
    let (year, month) = (1970 + n / 12, n % 12 + 1);
    format!("{year:04}-{month:02}-{:02}", (ts - month_start(year, month)) / DAY + 1)
}

fn next_month(ts: i64) -> i64 {
    // Months have 28 to 31 days, so a guess is off by at most a few.
    let mut months = ts.div_euclid(DAY) * 400 * 12 / 146_097;
    let start = |n: i64| month_start(1970 + n.div_euclid(12), n.rem_euclid(12) + 1);
    while start(months) > ts {
        months -= 1;
    }
    while start(months) <= ts {
        months += 1;
    }
    start(months)
}

/// Spreads values over `n` places, as averages that count each value for as much as it covers.
/// Places that no value reaches stay empty.
pub fn spread(values: &[Option<f64>], n: usize) -> Vec<Option<f64>> {
    let each = values.len() as f64 / n as f64;
    (0..n)
        .map(|i| {
            let (from, to) = (i as f64 * each, (i + 1) as f64 * each);
            let (mut sum, mut weight) = (0.0, 0.0);
            for (j, v) in values.iter().enumerate().take(to.ceil() as usize).skip(from as usize) {
                if let Some(v) = v {
                    let w = (to.min(j as f64 + 1.0) - from.max(j as f64)).max(1e-9);
                    sum += v * w;
                    weight += w;
                }
            }
            (weight > 0.0).then(|| sum / weight)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_the_months() {
        assert_eq!(month_start(1970, 1), 0);
        assert_eq!(month_start(2024, 3), 1_709_251_200);
        assert_eq!(month_of("x/2025-12.rasd".as_ref()), Some((1_764_547_200, 1_767_225_600)));
        let mut ts = 0;
        for i in 0..12 * 80 {
            assert_eq!(ts, month_start(1970 + i / 12, i % 12 + 1));
            assert_eq!(next_month(ts + 5), next_month(ts));
            ts = next_month(ts);
        }
    }

    #[test]
    fn reads_user_names() {
        let users = users("root:x:0:0::/root:/bin/bash\nbad\nme:x:1000:1000:Me:/home/me:/bin/zsh\n");
        assert_eq!((users.len(), &*users[&1000]), (2, "me"));
    }

    #[test]
    fn spreads_evenly() {
        let v = [Some(1.0), Some(3.0), None, None];
        assert_eq!(spread(&v, 2), [Some(2.0), None]);
        assert_eq!(spread(&v, 1), [Some(2.0)]);
        assert_eq!(spread(&v[..2], 4), [Some(1.0), Some(1.0), Some(3.0), Some(3.0)]);
        assert_eq!(spread(&v[..2], 0), []);
    }

    #[test]
    fn fills_in_what_was_written_late() {
        let dir = std::env::temp_dir().join(format!("rasd-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let now = time::now();
        let row = |ts| Row { ts, secs: 1, sys: [0; SYS_COLS], peak_ts: ts, peak_app: None, apps: Vec::new() };
        let mut recorder = crate::store::Recorder::open(Store::open(&dir), now - 60).unwrap();
        (now - 60..now - 30).for_each(|ts| recorder.push(row(ts)).unwrap());
        let mut live = Live::start(&Store::open(&dir));
        // The first second measured here, before the recorder wrote what it holds.
        live.trail = VecDeque::from([(now, 1, [0; SYS_COLS])]);
        live.catch_up(now);
        (now - 30..now).for_each(|ts| recorder.push(row(ts)).unwrap());
        recorder.answer().unwrap();
        live.catch_up(now + 1);
        let seconds: Vec<i64> = live.trail.iter().map(|t| t.0).collect();
        assert_eq!(seconds, (now - 60..=now).collect::<Vec<_>>());
        assert!(live.late.done);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
