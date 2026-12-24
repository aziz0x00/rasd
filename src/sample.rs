//! Turns two looks at the system into one row, with usage given to apps.

use crate::app::{self, Group, Info};
use crate::procfs::{self, Proc, Stat, System};
use crate::row::*;
use crate::time;
use std::collections::{HashMap, HashSet};
use std::io;

/// How often, in samples, a known process's unit is checked again. Desktops move a new app into
/// its own unit shortly after starting it, so young processes are checked every time.
const RECHECK: u64 = 60;
const YOUNG: u64 = 3;
/// Forked copies of smaller processes aren't worth the cost of measuring what they share.
const LARGE_KIB: u64 = 8 << 10;

struct Process {
    stat: Stat,
    comm: Vec<u8>,
    info: Info,
    app: App,
    via: app::Via,
    mem_kib: u64,
    /// The part of `mem_kib` that belongs to other processes, as last measured.
    shared_kib: u64,
    /// The last totals that could be read, and whether they still can be.
    io: Option<[u64; 2]>,
    io_readable: bool,
    first_seen: u64,
    last_seen: u64,
}

/// Usage already given to a process that ended. Linux adds a child's totals to its parent when
/// the parent collects it, so this much of the parent's increase isn't new.
#[derive(Clone, Copy, Default)]
struct Known {
    ticks: u64,
    io: [u64; 2],
    since: u64,
}

pub struct Sampler {
    proc: Proc,
    procs: HashMap<i32, Process>,
    names: HashSet<App>,
    ended: HashMap<i32, Known>,
    system: System,
    awake: f64,
    tick: u64,
    hz: u64,
}

/// One process and the app it was given to.
pub struct Assigned<'a> {
    pub pid: i32,
    pub parent: i32,
    pub name: &'a str,
    pub cgroup: &'a str,
    pub app: &'a str,
    pub via: app::Via,
}

impl Sampler {
    /// Takes the first look, which later ones are compared with.
    pub fn new() -> io::Result<Self> {
        let mut s = Sampler {
            proc: Proc::open()?,
            procs: HashMap::new(),
            names: HashSet::new(),
            ended: HashMap::new(),
            system: procfs::system()?,
            awake: time::awake(),
            tick: 0,
            hz: procfs::ticks_per_second(),
        };
        s.scan()?;
        Ok(s)
    }

    pub fn processes(&self) -> impl Iterator<Item = Assigned<'_>> {
        self.procs.iter().map(|(&pid, p)| Assigned {
            pid,
            parent: p.info.ppid,
            name: &p.info.name,
            cgroup: &p.info.cgroup,
            app: &p.app,
            via: p.via,
        })
    }

    /// Returns what happened since the last call, which is `now` or a little before it.
    pub fn sample(&mut self, now: i64) -> io::Result<Row> {
        self.tick += 1;
        let system = procfs::system()?;
        let awake = time::awake();
        let secs = (awake - self.awake).max(0.001);
        let used = self.scan()?;
        let before = std::mem::replace(&mut self.system, system);
        self.awake = awake;

        let whole = secs.round().max(1.0) as u32;
        let ts = now + 1 - whole as i64;
        let per_sec = |v: u64| (v as f64 / secs).round() as u64;
        let cpu = |ticks: u64| (ticks as f64 * 10_000.0 / (self.hz as f64 * secs)).round() as u64;
        let mut apps: HashMap<App, [u64; APP_COLS]> = HashMap::new();
        let mut given = 0;
        for (app, u) in used {
            let c = apps.entry(app).or_default();
            given += u.ticks;
            c[CPU] += u.ticks;
            c[READ] += u.io[0];
            c[WRITE] += u.io[1];
        }
        for p in self.procs.values() {
            // An entry would copy the name, and most apps have many processes.
            let mem = p.mem_kib.saturating_sub(p.shared_kib);
            match apps.get_mut(&p.app) {
                Some(c) => c[MEM] += mem,
                None => apps.entry(p.app.clone()).or_default()[MEM] += mem,
            }
        }
        for c in apps.values_mut() {
            c[CPU] = cpu(c[CPU]);
            (c[CPU_PEAK], c[MEM_PEAK]) = (c[CPU], c[MEM]);
        }

        let busy = system.busy.saturating_sub(before.busy);
        let diff = |a: [u64; 2], b: [u64; 2]| [0, 1].map(|i| a[i].saturating_sub(b[i]));
        let disk = diff(system.disk, before.disk);
        let net = diff(system.net, before.net);
        let mut sys = [0; SYS_COLS];
        sys[CPU] = cpu(busy);
        sys[CPU_PEAK] = sys[CPU];
        sys[CPU_UNKNOWN] = cpu(busy.saturating_sub(given));
        (sys[MEM], sys[MEM_PEAK]) = (system.mem_used_kib, system.mem_used_kib);
        (sys[READ], sys[WRITE]) = (disk[0], disk[1]);
        (sys[NET_RX], sys[NET_TX]) = (net[0], net[1]);
        (sys[NET_RX_PEAK], sys[NET_TX_PEAK]) = (per_sec(net[0]), per_sec(net[1]));
        sys[SWAP] = system.swap_used_kib;
        sys[CPUS] = system.cpus;
        sys[MEM_TOTAL] = system.mem_total_kib;
        let top = apps.iter().filter(|a| a.1[CPU] > 0).max_by_key(|a| a.1[CPU]);
        Ok(Row {
            ts,
            secs: whole,
            sys,
            peak_ts: ts,
            peak_app: top.map(|a| a.0.clone()),
            apps: apps.into_iter().collect(),
        })
    }

    /// Reads every process, and returns what each app used since the last scan.
    fn scan(&mut self) -> io::Result<HashMap<App, Known>> {
        let first = self.procs.is_empty();
        let tick = self.tick;
        // What each process used, including children it collected.
        let mut used: Vec<(i32, u64, u64, [u64; 2])> = Vec::with_capacity(self.procs.len());
        let mut fresh = Vec::new();
        let mut measure = HashSet::new();
        let mut gone: HashMap<i32, (i32, Known)> = HashMap::new();
        for pid in self.proc.pids()? {
            let mut comm = match self.procs.get_mut(&pid) {
                Some(p) => std::mem::take(&mut p.comm),
                None => Vec::new(),
            };
            let had = comm.clone();
            // A process that ended since the listing is handled below.
            let Some(stat) = self.proc.stat(pid, &mut comm) else {
                self.procs.entry(pid).and_modify(|p| p.comm = comm);
                continue;
            };
            let mem_kib = self.proc.anon_kib(pid).unwrap_or(0);
            let known = self.procs.get(&pid);
            let same = known.is_some_and(|p| p.stat.start == stat.start);
            // Once refused, a process's disk use stays unreadable until it runs a new program.
            let readable = !same || comm != had || known.is_some_and(|p| p.io_readable);
            let io = if readable { self.proc.io(pid).ok() } else { None };
            if !same {
                if let Some(old) = self.procs.remove(&pid) {
                    gone.insert(pid, old.total());
                }
                let info = Info { ppid: stat.ppid, tty: stat.tty, ..Info::default() };
                self.procs.insert(pid, Process {
                    stat, comm, info, app: "?".into(), via: app::Via::Ancestry, mem_kib,
                    shared_kib: 0, io, io_readable: io.is_some(), first_seen: tick, last_seen: tick,
                });
                fresh.push(pid);
                if mem_kib > LARGE_KIB {
                    // If it was just forked, its parent now shares its memory too.
                    measure.extend([pid, stat.ppid]);
                }
                used.push((pid, stat.time, stat.child_time, io.unwrap_or_default()));
                continue;
            }
            let Some(p) = self.procs.get_mut(&pid) else { continue };
            let io_used = match (io, p.io) {
                (Some(new), Some(old)) => [0, 1].map(|i| new[i].saturating_sub(old[i])),
                _ => [0; 2],
            };
            used.push((
                pid,
                stat.time.saturating_sub(p.stat.time),
                stat.child_time.saturating_sub(p.stat.child_time),
                io_used,
            ));
            let age = tick - p.first_seen;
            let due = (tick + pid as u64).is_multiple_of(RECHECK);
            if comm != had || age <= YOUNG || due {
                fresh.push(pid);
            }
            if mem_kib > LARGE_KIB && (comm != had || due) {
                measure.insert(pid);
            }
            (p.info.ppid, p.info.tty) = (stat.ppid, stat.tty);
            (p.stat, p.comm, p.mem_kib, p.last_seen) = (stat, comm, mem_kib, tick);
            // The old totals stay, because they are part of what the parent will collect.
            (p.io, p.io_readable) = (io.or(p.io), io.is_some());
        }

        for (&pid, p) in self.procs.iter().filter(|(_, p)| p.last_seen != tick) {
            gone.insert(pid, p.total());
        }
        self.procs.retain(|_, p| p.last_seen == tick);
        for pid in measure {
            let Some(p) = self.procs.get_mut(&pid) else { continue };
            if let Some(fair) = self.proc.fair_anon_kib(pid) {
                p.shared_kib = p.mem_kib.saturating_sub(fair);
            }
        }
        self.identify(&fresh);
        self.settle(gone);

        let mut by_app: HashMap<App, Known> = HashMap::new();
        if first {
            return Ok(by_app);
        }
        for (pid, own, children, mut io) in used {
            let p = &self.procs[&pid];
            let mut ticks = own;
            let mut collected = children;
            if let Some(k) = self.ended.get_mut(&pid) {
                collected = take(collected, &mut k.ticks);
                io = [0, 1].map(|i| take(io[i], &mut k.io[i]));
            }
            // What is left came from children too short-lived to be seen. A service manager also
            // collects orphans that it has nothing to do with, so those stay unknown.
            if pid != 1 && p.comm != b"systemd" {
                ticks += collected;
            } else {
                io = [0; 2];
            }
            if ticks > 0 || io != [0; 2] {
                let u = by_app.entry(p.app.clone()).or_default();
                u.ticks += ticks;
                u.io = [0, 1].map(|i| u.io[i] + io[i]);
            }
        }
        // The parent's totals arrive with the end of the child, or one scan later.
        self.ended.retain(|_, k| tick - k.since < 2);
        Ok(by_app)
    }

    /// Works out the app of new and changed processes.
    fn identify(&mut self, pids: &[i32]) {
        let mut changed = Vec::new();
        let mut moved = HashSet::new();
        for &pid in pids {
            let comm = match self.procs.get(&pid) {
                Some(p) => String::from_utf8_lossy(&p.comm).into_owned(),
                None => continue,
            };
            let cgroup = self.proc.cgroup(pid).unwrap_or_default();
            let exe = self.proc.exe(pid);
            let name = app::program_name(exe.as_deref(), &comm, || self.proc.first_arg(pid));
            let shell = app::is_shell(exe.as_deref(), &comm);
            let Some(p) = self.procs.get_mut(&pid) else { continue };
            // A process keeps its app when its parent ends, so only its own changes count.
            if p.info.name != name || p.info.cgroup != cgroup {
                (p.info.name, p.info.cgroup, p.info.shell) = (name, cgroup, shell);
                changed.push(pid);
                if p.first_seen != self.tick {
                    moved.insert(pid);
                }
            }
        }
        if !moved.is_empty() {
            // What a process started goes along with it, as when a desktop app moves to its own
            // unit after starting its helpers.
            let above = |p: &Process| Some(p.info.ppid).filter(|q| *q > 1);
            changed.extend(self.procs.iter().filter_map(|(&pid, p)| {
                std::iter::successors(above(p), |q| above(self.procs.get(q)?))
                    .take(64)
                    .any(|q| moved.contains(&q))
                    .then_some(pid)
            }));
        }
        // Resolved after all names are known, because a parent can come later in the list.
        for pid in changed {
            let group = app::resolve(pid, |q| self.procs.get(&q).map(|p| &p.info));
            let Some(Group { key, via }) = group else { continue };
            let app = match self.names.get(key.as_str()) {
                Some(app) => app.clone(),
                None => {
                    // Names nothing uses any more are dropped, so this can't grow forever.
                    self.names.retain(|n| std::rc::Rc::strong_count(n) > 1);
                    let app: App = key.into();
                    self.names.insert(app.clone());
                    app
                }
            };
            if let Some(p) = self.procs.get_mut(&pid) {
                (p.app, p.via) = (app, via);
            }
        }
    }

    /// Passes the totals of ended processes to the ancestor that collects them.
    fn settle(&mut self, gone: HashMap<i32, (i32, Known)>) {
        for (parent, k) in gone.values() {
            let mut heir = *parent;
            for _ in 0..64 {
                match gone.get(&heir) {
                    Some((next, _)) if !self.procs.contains_key(&heir) => heir = *next,
                    _ => break,
                }
            }
            let e = self.ended.entry(heir).or_default();
            e.ticks += k.ticks;
            e.io = [0, 1].map(|i| e.io[i] + k.io[i]);
            e.since = self.tick;
        }
    }
}

impl Process {
    /// The parent, and what this process has been seen to use, with the children it collected.
    /// That is what Linux adds to the parent when this process is collected in turn.
    fn total(&self) -> (i32, Known) {
        let ticks = self.stat.time + self.stat.child_time;
        (self.stat.ppid, Known { ticks, io: self.io.unwrap_or_default(), since: 0 })
    }
}

/// Uses up `known` against `amount`, and returns the part that is new.
fn take(amount: u64, known: &mut u64) -> u64 {
    let old = amount.min(*known);
    *known -= old;
    amount - old
}
