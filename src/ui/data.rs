//! What the pages show: the last minutes from this program's own look at the system, and
//! everything older from the recorder's files.

use crate::guard::{self, Finding};
use crate::net::counters::Peer;
use crate::net::log::OTHERS;
use crate::procfs;
use crate::row::*;
use crate::sample::Sampler;
use crate::store::{HOURS, MINUTES, SECONDS, Store, TALKS_DAYS};
use crate::time;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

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

/// Processes of one app that have the same name.
pub struct Program {
    pub name: String,
    pub count: usize,
    pub cpu: f64,
    pub mem: f64,
}

/// When it was taken, and for each process when it started and the ticks it had used.
type Look = (f64, HashMap<i32, (u64, u64)>);

/// The present.
pub struct Live {
    sampler: Option<Sampler>,
    /// Where the sampler comes from. Its first look at every process takes a few hundred
    /// milliseconds on a full desktop, so it happens in the background.
    starting: Receiver<io::Result<Sampler>>,
    /// The last few seconds. Showing their average keeps the list from jumping around.
    recent: VecDeque<Row>,
    /// Time, seconds covered and totals, for the last two minutes.
    pub trail: VecDeque<(i64, u32, [u64; SYS_COLS])>,
    pub now: Option<Row>,
    /// What each process had used at the start of the last few seconds, and at each of them.
    looks: VecDeque<Look>,
    /// When the present one was taken.
    taken: f64,
    /// The app whose processes are shown.
    watched: Option<App>,
    pub programs: Vec<Program>,
    pub processes: usize,
}

const TRAIL: usize = 120;
const RECENT: usize = 4;

impl Live {
    /// Starts with what the recorder wrote last, which is at most about a minute old.
    pub fn start(store: &Store) -> Self {
        let now = time::now();
        let past = store.range(&SECONDS, now - TRAIL as i64, now).unwrap_or_default();
        let last = past.last().filter(|r| r.ts > now - 90).map_or(i64::MAX, |r| r.ts);
        let (send, starting) = mpsc::channel();
        thread::spawn(move || drop(send.send(Sampler::new())));
        Live {
            looks: VecDeque::new(),
            taken: time::awake(),
            sampler: None,
            starting,
            recent: VecDeque::new(),
            trail: past.iter().map(|r| (r.ts, r.secs, r.sys)).collect(),
            now: average(past.iter().filter(|r| r.ts > last.saturating_sub(RECENT as i64)), now),
            watched: None,
            programs: Vec::new(),
            processes: 0,
        }
    }

    /// Whether the present is measured, and not only read from what the recorder wrote.
    pub fn is_ready(&mut self) -> io::Result<bool> {
        if self.sampler.is_none() {
            match self.starting.try_recv() {
                Ok(sampler) => self.looks.push_back(times(self.sampler.insert(sampler?))),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => return Err(io::Error::other("the sampler did not start")),
            }
        }
        Ok(self.sampler.is_some())
    }

    /// Whether the processes of apps are known yet.
    pub fn knows_processes(&self) -> bool {
        self.sampler.is_some()
    }

    pub fn tick(&mut self) -> io::Result<()> {
        let Some(sampler) = &mut self.sampler else { return Ok(()) };
        let row = sampler.sample(time::now())?;
        self.taken = time::awake();
        self.trail.push_back((row.ts, row.secs, row.sys));
        self.trail.drain(..self.trail.len().saturating_sub(TRAIL));
        // After a pause, the average of the pause would hide what happens now.
        if row.secs > 2 {
            self.recent.clear();
            self.looks.drain(..self.looks.len() - 1);
        }
        self.recent.push_back(row);
        self.recent.drain(..self.recent.len().saturating_sub(RECENT));
        self.now = average(self.recent.iter(), time::now());
        self.look();
        self.looks.extend(self.sampler.as_ref().map(times));
        self.looks.drain(..self.looks.len().saturating_sub(RECENT));
        Ok(())
    }

    /// Chooses the app whose processes are shown.
    pub fn watch(&mut self, app: Option<&App>) {
        if self.watched.as_ref() != app {
            self.watched = app.cloned();
            self.look();
        }
    }

    fn look(&mut self) {
        (self.processes, self.programs) = (0, Vec::new());
        let (Some(app), Some((then, before))) = (&self.watched, self.looks.front()) else { return };
        let cpus = self.now.as_ref().map_or(1, |r| r.sys[CPUS].max(1)) as f64;
        let ticks = procfs::ticks_per_second() as f64 * (self.taken - then).max(0.01);
        let mut programs: HashMap<&str, Program> = HashMap::new();
        for p in self.sampler.iter().flat_map(|s| s.processes()).filter(|p| p.app == &**app) {
            self.processes += 1;
            let had = before.get(&p.pid).filter(|b| b.0 == p.start).map_or(0, |b| b.1);
            let e = programs.entry(p.name).or_insert_with(|| Program {
                name: p.name.into(), count: 0, cpu: 0.0, mem: 0.0,
            });
            e.count += 1;
            e.cpu += p.ticks.saturating_sub(had) as f64 * 100.0 / ticks / cpus;
            e.mem += p.mem_kib as f64;
        }
        self.programs = programs.into_values().collect();
        self.programs.sort_by(|a, b| {
            b.cpu.total_cmp(&a.cpu).then(b.mem.total_cmp(&a.mem)).then_with(|| a.name.cmp(&b.name))
        });
    }
}

fn average<'a>(rows: impl Iterator<Item = &'a Row>, now: i64) -> Option<Row> {
    let mut sum = Rollup::default();
    rows.for_each(|r| sum.add(r));
    sum.take(now)
}

fn times(sampler: &Sampler) -> Look {
    (time::awake(), sampler.processes().map(|p| (p.pid, (p.start, p.ticks))).collect())
}

/// What is kept in memory of one hour. A year of these is under a megabyte.
#[derive(Clone, Debug)]
pub struct Hour {
    pub secs: u32,
    pub uses: Uses,
    /// Seconds of one processor thread.
    pub threads: f64,
    pub mem_total: f64,
    pub peak: f64,
    pub peak_ts: i64,
    pub peak_app: Option<App>,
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
    pub strip: Vec<Uses>,
    pub week: Vec<Uses>,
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
        for to in [&mut self.sum, &mut self.strip[at.0], &mut self.week[at.1]] {
            (0..4).for_each(|k| to[k] += sums[k]);
        }
    }
}

/// Every app over a stretch of time.
#[derive(Default)]
pub struct Usage {
    pub from: i64,
    pub to: i64,
    /// Rows after this are left out, for a stretch that ends later, such as today.
    until: i64,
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

    fn covers(&self, from: i64, to: i64, until: i64) -> bool {
        (self.from, self.to, self.until) == (from, to, until) && !self.strip_secs.is_empty()
    }

    fn add(&mut self, row: &Row) {
        let n = self.strip_secs.len();
        let part = ((row.ts - self.from) * n as i64 / (self.to - self.from)).clamp(0, n as i64 - 1);
        let t = time::local(row.ts);
        let at = (part as usize, (t.weekday * 24 + t.hour) as usize);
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
    /// Processor time of each local day, in seconds of one thread, by its midnight.
    pub days: BTreeMap<i64, f64>,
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

/// Full rows of the eight days before the hour being looked at.
#[derive(Default)]
pub struct Around {
    key: (i64, u64),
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

    /// An app's average processor use per recorded hour.
    pub fn usual(&self, app: &str) -> f64 {
        let sum: f64 = self.apps.get(app).map_or(0.0, |v| v.iter().map(|r| r.1[0]).sum());
        sum / self.rows.len().max(1) as f64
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
            days: BTreeMap::new(),
            tail: Vec::new(),
            version: 0,
            todo: hour_files(&store),
            refreshed: 0,
            around: Around::default(),
            usage: Usage::default(),
            job: None,
            talks: Talks::default(),
            talks_job: None,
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
        let u = uses(&row.sys, row.sys[CPUS]);
        let hour = Hour {
            secs: row.secs,
            uses: u,
            threads: row.sys[CPU] as f64 / 10_000.0 * row.secs as f64,
            mem_total: row.sys[MEM_TOTAL] as f64,
            peak: share(row.sys[CPU_PEAK], row.sys[CPUS]),
            peak_ts: row.peak_ts,
            peak_app: row.peak_app.clone(),
        };
        let added = hour.threads;
        let old = self.hours.insert(row.ts, hour).map_or(0.0, |h| h.threads);
        *self.days.entry(midnight(row.ts, 0)).or_default() += added - old;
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

    /// Loads the days before `hour`.
    pub fn look_at(&mut self, hour: i64) {
        // Older months being read don't change what is near, but any refresh may.
        let key = (hour, self.refreshed as u64);
        if self.around.key == key {
            return;
        }
        let rows = self.rows(hour - 8 * DAY, hour + HOUR);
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

    /// Starts adding up `from..to`, unless that is already there. `until` is the last moment of
    /// it to look at.
    pub fn add_up(&mut self, from: i64, to: i64, until: i64) {
        // A year doesn't look different after a minute.
        let every = if to - from > 40 * DAY { 60 } else { 1 };
        let version = (self.refreshed / every) as u64;
        let fresh = |u: &Usage| u.covers(from, to, until) && u.version == version;
        if fresh(&self.usage) || self.job.as_ref().is_some_and(fresh) {
            return;
        }
        let parts = ((to - from) / HOUR).clamp(1, 168) as usize;
        let mut todo = Vec::new();
        let mut start = from;
        while start < until.min(to) {
            let end = next_month(start).min(until).min(to);
            todo.push((start, end));
            start = end;
        }
        self.job = Some(Usage {
            from, to, until, version, todo,
            strip_secs: vec![[0.0; 2]; parts],
            week_secs: vec![[0.0; 2]; 7 * 24],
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
            } else if !self.todo.is_empty() {
                self.read_newest();
            } else {
                return false;
            }
        }
        true
    }

    /// The stretch being shown, which may still be incomplete.
    pub fn usage_for(&self, from: i64, to: i64, until: i64) -> &Usage {
        match &self.job {
            Some(job) if !self.usage.covers(from, to, until) => job,
            _ => &self.usage,
        }
    }
}

/// What the guard found, and what it looks at.
#[derive(Default)]
pub struct Alerts {
    /// The newest first.
    pub found: Vec<Finding>,
    /// Each check, and how far it reaches. This is from when the recorder last ran.
    pub checks: Vec<(String, String)>,
    /// When the files behind these were last changed.
    changed: Option<[Option<SystemTime>; 2]>,
}

impl Alerts {
    /// Reads the files again if they changed. Returns how many findings are new.
    pub fn refresh(&mut self, dir: &Path) -> usize {
        let time = |name| std::fs::metadata(dir.join("guard").join(name)).and_then(|m| m.modified()).ok();
        let changed = Some(["findings", "status"].map(time));
        if self.changed == changed {
            return 0;
        }
        let had = self.found.len();
        self.found = guard::findings(dir).unwrap_or_default();
        self.found.reverse();
        self.checks = guard::status(dir).unwrap_or_default();
        self.changed = changed;
        self.found.len().saturating_sub(had)
    }

    /// How many findings there are since `ts`.
    pub fn since(&self, ts: i64) -> usize {
        self.found.iter().filter(|f| f.ts >= ts).count()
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
    fn spreads_evenly() {
        let v = [Some(1.0), Some(3.0), None, None];
        assert_eq!(spread(&v, 2), [Some(2.0), None]);
        assert_eq!(spread(&v, 1), [Some(2.0)]);
        assert_eq!(spread(&v[..2], 4), [Some(1.0), Some(1.0), Some(3.0), Some(3.0)]);
        assert_eq!(spread(&v[..2], 0), []);
    }
}
