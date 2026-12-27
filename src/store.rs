use crate::memory;
use crate::codec;
use crate::net::counters::{Talk, merge};
use crate::net::log;
use crate::net::names::{self, Listener};
use crate::row::{Rollup, Row};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub struct Tier {
    pub name: &'static str,
    pub step: i64,
    name_len: usize,
    keep: usize,
    top: usize,
}

pub const SECONDS: Tier = Tier { name: "seconds", step: 1, name_len: 13, keep: 25, top: 10 };
pub const MINUTES: Tier = Tier { name: "minutes", step: 60, name_len: 10, keep: 32, top: 20 };
pub const HOURS: Tier = Tier { name: "hours", step: 3600, name_len: 7, keep: usize::MAX, top: 40 };
pub const TALKS: Tier = Tier { name: "talks", step: 3600, name_len: 10, keep: usize::MAX, top: 200 };
pub const TALKS_DAYS: i64 = 90;
pub const TIERS: [&Tier; 3] = [&SECONDS, &MINUTES, &HOURS];

const ASKED: &str = "flush";

const TALKS_EVERY: i64 = 600;
const MAX_WAITING_TALKS: usize = 12;

const MAX_WAITING: usize = 600;

pub fn default_dir() -> Option<PathBuf> {
    let var = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    var("RASD_DIR")
        .or_else(|| var("XDG_STATE_HOME").map(|d| d.join("rasd")))
        .or_else(|| var("HOME").map(|d| d.join(".local/state/rasd")))
}

#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>) -> Self {
        Store { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, tier: &Tier, ts: i64) -> PathBuf {
        self.dir.join(tier.name).join(format!("{}.rasd", &utc(ts)[..tier.name_len]))
    }

    pub fn files(&self, tier: &Tier) -> io::Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(self.dir.join(tier.name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries?,
        };
        let mut files = Vec::new();
        for e in entries {
            let path = e?.path();
            if path.extension().is_some_and(|x| x == "rasd") {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }

    pub fn range(&self, tier: &Tier, from: i64, to: i64) -> io::Result<Vec<Row>> {
        let (first, last) = (self.path(tier, from), self.path(tier, to));
        let mut rows = Vec::new();
        for file in self.files(tier)? {
            if file >= first && file <= last {
                rows.extend(codec::read(&fs::read(file)?).rows);
            }
        }
        rows.retain(|r| (from..to).contains(&r.ts));
        Ok(tidy(rows))
    }

    pub fn talks(&self, from: i64, to: i64) -> io::Result<Vec<(i64, Vec<Talk>)>> {
        let (first, last) = (self.path(&TALKS, from), self.path(&TALKS, to));
        let mut hours = Vec::new();
        for file in self.files(&TALKS)?.into_iter().filter(|f| *f >= first && *f <= last) {
            hours.extend(log::read(&fs::read(file)?).rows);
        }
        hours.retain(|h| (from..to).contains(&h.0));
        Ok(log::tidy(hours))
    }

    pub fn at(&self, tier: &Tier, ts: i64) -> io::Result<Option<Row>> {
        let start = ts - ts.rem_euclid(tier.step);
        if let Some(row) = self.range(tier, start, start + tier.step)?.into_iter().next() {
            return Ok(Some(row));
        }
        let finer = match tier.step {
            3600 => &MINUTES,
            60 => &SECONDS,
            _ => return Ok(None),
        };
        let mut sum = Rollup::default();
        self.range(finer, start, start + tier.step)?.iter().for_each(|r| sum.add(r));
        Ok(sum.take(start))
    }

    pub fn is_recording(&self) -> bool {
        File::open(self.dir.join("lock")).is_ok_and(|f| !try_lock(&f))
    }

    pub fn ask_for_seconds(&self) {
        let _ = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(self.dir.join(ASKED));
    }

    pub fn newest_seconds(&self) -> Option<(PathBuf, u64)> {
        let file = self.files(&SECONDS).ok()?.pop()?;
        let size = fs::metadata(&file).ok()?.len();
        Some((file, size))
    }

    fn expire_talks(&self, now: i64) -> io::Result<()> {
        let oldest = self.path(&TALKS, now - TALKS_DAYS * 86400);
        self.files(&TALKS)?.iter().filter(|f| **f < oldest).try_for_each(fs::remove_file)?;
        names::expire(&self.dir, &utc(now - TALKS_DAYS * 86400)[..10])
    }

    fn append(&self, tier: &Tier, path: &Path, frame: &[u8]) -> io::Result<()> {
        let mut f = OpenOptions::new().append(true).create(true).mode(0o600).open(path)?;
        let before = f.metadata()?.len();
        let written = f.write_all(frame).and_then(|()| {
            if tier.name == HOURS.name { f.sync_all() } else { Ok(()) }
        });
        if written.is_err() {
            let _ = if before == 0 { fs::remove_file(path) } else { f.set_len(before) };
        }
        written
    }

    fn compact(
        &self,
        tier: &Tier,
        current: &Path,
        rewrite: impl Fn(&[u8]) -> io::Result<Option<Vec<u8>>>,
    ) -> io::Result<()> {
        let (past, future): (Vec<_>, Vec<_>) =
            self.files(tier)?.into_iter().partition(|p| p.as_path() <= current);
        let mut files = Vec::new();
        for mut group in [past, future] {
            for old in group.drain(..group.len().saturating_sub(tier.keep)) {
                fs::remove_file(old)?;
            }
            files.append(&mut group);
        }
        for path in files.iter().filter(|p| *p != current) {
            if is_single(path)? {
                continue;
            }
            if let Some(frame) = rewrite(&fs::read(path)?)? {
                replace(path, &frame)?;
            }
        }
        Ok(())
    }
}

fn tidy(mut rows: Vec<Row>) -> Vec<Row> {
    rows.sort_by_key(|r| r.ts);
    let mut out = Vec::with_capacity(rows.len());
    for same in rows.chunk_by(|a, b| a.ts == b.ts) {
        match same {
            [one] => out.push(one.clone()),
            many => {
                let mut sum = Rollup::default();
                many.iter().for_each(|r| sum.add(r));
                out.extend(sum.take(many[0].ts));
            }
        }
    }
    out
}

fn is_single(path: &Path) -> io::Result<bool> {
    let mut head = [0; 8];
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    if size < 8 {
        return Ok(false);
    }
    io::Read::read_exact(&mut f, &mut head)?;
    let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    Ok(size == 8 + len as u64)
}

fn replace(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    let written = f.write_all(data).and_then(|()| f.sync_all());
    if let Err(e) = written.and_then(|()| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    File::open(path.parent().unwrap_or(path))?.sync_all()
}

fn try_lock(f: &File) -> bool {
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

fn utc(ts: i64) -> String {
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&(ts as libc::time_t), &mut t);
        t
    };
    format!("{:04}-{:02}-{:02}T{:02}", t.tm_year as i64 + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour)
}

struct Queue {
    tier: &'static Tier,
    waiting: Vec<Row>,
    file: Option<PathBuf>,
}

impl Queue {
    fn push(&mut self, mut row: Row) {
        row.keep_top(self.tier.top);
        if self.waiting.len() >= MAX_WAITING {
            self.waiting.remove(0);
        }
        self.waiting.push(row);
    }

    fn flush(&mut self, store: &Store) -> io::Result<()> {
        while let Some(first) = self.waiting.first() {
            let file = store.path(self.tier, first.ts);
            let n = self.waiting.iter().take_while(|r| store.path(self.tier, r.ts) == file).count();
            store.append(self.tier, &file, &codec::encode(&self.waiting[..n], 3)?)?;
            self.waiting.drain(..n);
            if self.waiting.is_empty() && self.file.as_ref() != Some(&file) {
                store.compact(self.tier, &file, |data| {
                    let read = codec::read(data);
                    let whole = read.damaged == 0 && !read.rows.is_empty();
                    whole.then(|| codec::encode(&tidy(read.rows), 19)).transpose()
                })?;
                memory::release();
                self.file = Some(file);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct TalkQueue {
    waiting: BTreeMap<i64, Vec<Talk>>,
    written: i64,
    file: Option<PathBuf>,
}

impl TalkQueue {
    fn push(&mut self, ts: i64, new: Vec<Talk>) {
        let hour = self.waiting.entry(ts - ts.rem_euclid(TALKS.step)).or_default();
        if !new.is_empty() {
            *hour = merge(hour.drain(..).chain(new));
        }
        if self.waiting.len() > MAX_WAITING_TALKS {
            self.waiting.pop_first();
        }
    }

    fn flush(&mut self, store: &Store) -> io::Result<()> {
        while let Some(hour) = self.waiting.first_entry() {
            if hour.get().is_empty() {
                hour.remove();
                continue;
            }
            let ts = *hour.key();
            let file = store.path(&TALKS, ts);
            let rows = [(ts, log::keep_top(hour.get().clone(), TALKS.top))];
            store.append(&TALKS, &file, &log::encode(&rows, 3)?)?;
            hour.remove();
            if self.waiting.is_empty() && self.file.as_ref() != Some(&file) {
                store.compact(&TALKS, &file, |data| {
                    let read = log::read(data);
                    let whole = read.damaged == 0 && !read.rows.is_empty();
                    let top = |(ts, talks)| (ts, log::keep_top(talks, TALKS.top));
                    let rows = || log::tidy(read.rows).into_iter().map(top).collect::<Vec<_>>();
                    whole.then(|| log::encode(&rows(), 19)).transpose()
                })?;
                memory::release();
                self.file = Some(file);
            }
        }
        Ok(())
    }
}

pub struct Recorder {
    store: Store,
    seconds: Queue,
    minutes: Queue,
    hours: Queue,
    talks: TalkQueue,
    names: Listener,
    minute: Rollup,
    hour: Rollup,
    minute_start: i64,
    hour_start: i64,
    _lock: File,
}

impl Recorder {
    pub fn open(store: Store, now: i64) -> io::Result<Self> {
        let private = |d: &Path| fs::DirBuilder::new().recursive(true).mode(0o700).create(d);
        TIERS.iter().chain([&&TALKS]).try_for_each(|t| private(&store.dir.join(t.name)))?;
        let lock = store.dir.join("lock");
        let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(lock)?;
        if !try_lock(&lock) {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "another recorder is running"));
        }
        let queue = |tier| Queue { tier, waiting: Vec::new(), file: None };
        let mut r = Recorder {
            seconds: queue(&SECONDS),
            minutes: queue(&MINUTES),
            hours: queue(&HOURS),
            talks: TalkQueue { written: now, ..TalkQueue::default() },
            names: Listener::default(),
            minute: Rollup::default(),
            hour: Rollup::default(),
            minute_start: now - now.rem_euclid(60),
            hour_start: now - now.rem_euclid(3600),
            store,
            _lock: lock,
        };
        r.store.expire_talks(now)?;
        r.resume()?;
        Ok(r)
    }

    fn resume(&mut self) -> io::Result<()> {
        let minutes = self.store.files(&MINUTES)?;
        let Some(first) = minutes.first().and_then(|f| f.file_name()?.to_str()) else {
            return Ok(());
        };
        let first = self.store.dir.join(HOURS.name).join(&first[..HOURS.name_len.min(first.len())]);
        let mut written = HashSet::new();
        for file in self.store.files(&HOURS)?.into_iter().filter(|f| *f >= first) {
            written.extend(codec::read(&fs::read(file)?).rows.iter().map(|r| r.ts));
        }
        let hour = |r: &Row| r.ts - r.ts.rem_euclid(3600);
        for file in minutes {
            let rows = tidy(codec::read(&fs::read(file)?).rows);
            for rows in rows.chunk_by(|a, b| hour(a) == hour(b)) {
                let start = hour(&rows[0]);
                if written.contains(&start) {
                    continue;
                }
                let mut sum = Rollup::default();
                rows.iter().for_each(|r| sum.add(r));
                if start == self.hour_start {
                    self.hour = sum;
                } else if let Some(row) = sum.take(start) {
                    self.hours.push(row);
                }
            }
            let _ = self.hours.flush(&self.store);
        }
        memory::release();
        Ok(())
    }

    fn roll_hour(&mut self, start: i64) {
        if start != self.hour_start {
            if let Some(row) = self.hour.take(self.hour_start) {
                self.hours.push(row);
            }
            self.hour_start = start;
        }
    }

    pub fn push(&mut self, row: Row) -> io::Result<()> {
        let minute = row.ts - row.ts.rem_euclid(60);
        let mut result = Ok(());
        if minute != self.minute_start {
            self.end_minute();
            self.minute_start = minute;
            self.roll_hour(minute - minute.rem_euclid(3600));
            result = self.flush();
        }
        self.minute.add(&row);
        self.seconds.push(row);
        result
    }

    pub fn answer(&mut self) -> io::Result<()> {
        if fs::remove_file(self.store.dir.join(ASKED)).is_err() {
            return Ok(());
        }
        self.seconds.flush(&self.store)
    }

    pub fn hear_names(&mut self) {
        self.names.listen(crate::time::awake());
    }

    pub fn push_talks(&mut self, ts: i64, talks: Vec<Talk>) -> io::Result<()> {
        let named = self.names.note(&self.store.dir, &utc(ts)[..10], &talks);
        self.talks.push(ts, talks);
        named?;
        if (ts - self.talks.written).unsigned_abs() < TALKS_EVERY as u64 {
            return Ok(());
        }
        self.talks.written = ts;
        self.talks.flush(&self.store).and(self.store.expire_talks(ts))
    }

    fn end_minute(&mut self) {
        if let Some(row) = self.minute.take(self.minute_start) {
            self.hour.add(&row);
            self.minutes.push(row);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let results = [&mut self.seconds, &mut self.minutes, &mut self.hours]
            .map(|q| q.flush(&self.store));
        results.into_iter().collect()
    }

    pub fn close(mut self) -> io::Result<()> {
        self.end_minute();
        self.flush().and(self.talks.flush(&self.store))
    }
}
