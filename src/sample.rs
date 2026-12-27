use crate::app::{self, Group, Info};
use crate::container;
use crate::net::counters::{Counters, Origin, Owner, Talk};
use crate::procfs::{self, Proc, Stat, System};
use crate::row::*;
use crate::time;
use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::OwnedFd;

const RECHECK: u64 = 60;
const IDLE: u64 = 5;
const REMEASURE: u64 = 300;
const SPARE_FILES: usize = 64;
const YOUNG: u64 = 3;
const LARGE_KIB: u64 = 8 << 10;

struct Process {
    stat: Stat,
    stat_file: Option<OwnedFd>,
    comm: Vec<u8>,
    info: Info,
    app: App,
    via: app::Via,
    mem_kib: u64,
    shared_kib: u64,
    io: Option<[u64; 2]>,
    io_readable: bool,
    io_busy: bool,
    first_seen: u64,
    last_seen: u64,
}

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
    containers: container::Names,
    ended: HashMap<i32, Known>,
    system: System,
    net: Counters,
    awake: f64,
    tick: u64,
    hz: u64,
    max_open: usize,
}

pub struct Assigned<'a> {
    pub pid: i32,
    pub parent: i32,
    pub name: &'a str,
    pub cgroup: &'a str,
    pub app: &'a str,
    pub via: app::Via,
    pub stat: &'a Stat,
    pub io: Option<[u64; 2]>,
    pub mem_kib: u64,
}

impl Sampler {
    pub fn new() -> io::Result<Self> {
        Self::with_net(crate::kernel::DIR)
    }

    pub fn with_net(dir: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let mut proc = Proc::open()?;
        let system = proc.system()?;
        let mut s = Sampler {
            proc,
            procs: HashMap::new(),
            names: HashSet::new(),
            containers: container::Names::default(),
            ended: HashMap::new(),
            system,
            net: Counters::new(dir),
            awake: time::awake(),
            tick: 0,
            hz: procfs::ticks_per_second(),
            max_open: procfs::max_open_files().saturating_sub(SPARE_FILES),
        };
        s.scan(true)?;
        s.count_net(|_, _| {});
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
            stat: &p.stat,
            io: p.io,
            mem_kib: p.mem_kib.saturating_sub(p.shared_kib),
        })
    }

    pub fn proc(&mut self) -> &mut Proc {
        &mut self.proc
    }

    pub fn sample(&mut self, now: i64) -> io::Result<Row> {
        self.tick += 1;
        let system = self.proc.system()?;
        let awake = time::awake();
        let secs = (awake - self.awake).max(0.001);
        let used = self.scan(system.started != self.system.started)?;
        let before = std::mem::replace(&mut self.system, system);
        self.awake = awake;

        let whole = secs.round().max(1.0) as u32;
        let ts = now + 1 - whole as i64;
        let hz = self.hz as f64;
        let per_sec = |v: u64| (v as f64 / secs).round() as u64;
        let cpu = |ticks: u64| (ticks as f64 * 10_000.0 / (hz * secs)).round() as u64;
        let mut apps: HashMap<App, [u64; APP_COLS]> = HashMap::new();
        let mut given = 0;
        for (app, u) in used {
            let c = apps.entry(app).or_default();
            given += u.ticks;
            c[CPU] += u.ticks;
            c[READ] += u.io[0];
            c[WRITE] += u.io[1];
        }
        let counted = self.count_net(|app, bytes| {
            let c = match apps.get_mut(app) {
                Some(c) => c,
                None => apps.entry(app.clone()).or_default(),
            };
            c[NET_RX] += bytes[0];
            c[NET_TX] += bytes[1];
        });
        for p in self.procs.values() {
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
        sys[NET_SECS] = if counted { whole as u64 } else { 0 };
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

    pub fn net(&self) -> &Counters {
        &self.net
    }

    pub fn talks(&mut self) -> Vec<Talk> {
        self.net.talks()
    }

    pub fn peers(&self, pid: i32) -> Vec<Talk> {
        let start = self.procs.get(&pid).map(|p| p.stat.start);
        self.net.talks_of(|o| o.pid == pid && Some(o.start / (1_000_000_000 / self.hz)) == start)
    }

    fn count_net(&mut self, used: impl FnMut(&App, [u64; 2])) -> bool {
        let Sampler { net, procs, names, containers, tick, hz, .. } = self;
        let started = |o: Owner| o.start / (1_000_000_000 / *hz);
        net.apps(
            |owner, known, origin| match procs.get(&owner.pid) {
                Some(p) if p.stat.start == started(owner) => p.app.clone(),
                _ => known.cloned().unwrap_or_else(|| {
                    let key = containers.rename(ended_app(owner.pid, origin, procs), *tick);
                    shared_name(names, key)
                }),
            },
            used,
        )
    }

    fn scan(&mut self, started: bool) -> io::Result<HashMap<App, Known>> {
        let first = self.procs.is_empty();
        let tick = self.tick;
        let mut used: Vec<(i32, u64, u64, [u64; 2])> = Vec::with_capacity(self.procs.len());
        let mut fresh = Vec::new();
        let mut measure = HashSet::new();
        let mut gone: HashMap<i32, (i32, Known)> = HashMap::new();
        let pids = if started { self.proc.pids()? } else { self.procs.keys().copied().collect() };
        for pid in pids {
            let (mut file, mut comm) = match self.procs.get_mut(&pid) {
                Some(p) => (p.stat_file.take(), std::mem::take(&mut p.comm)),
                None => Default::default(),
            };
            let Some((stat, renamed)) = self.proc.stat(pid, &mut file, &mut comm) else {
                self.procs.entry(pid).and_modify(|p| p.comm = comm);
                continue;
            };
            if self.procs.len() >= self.max_open {
                file = None;
            }
            let known = self.procs.get(&pid);
            let same = known.is_some_and(|p| p.stat.start == stat.start);
            let due = |every: u64| (tick + pid as u64).is_multiple_of(every);
            let idle = same && !renamed && known.is_some_and(|p| p.stat.time == stat.time);
            let kernel = known.is_some_and(|p| p.via == app::Via::Kernel);
            let read_anyway = due(if kernel { RECHECK } else { IDLE });
            let same_mem = idle && !read_anyway && known.is_some_and(|p| p.stat.rss == stat.rss);
            let same_io = idle
                && !read_anyway
                && !self.ended.contains_key(&pid)
                && known.is_some_and(|p| !p.io_busy);
            let mem_kib = match known {
                Some(p) if same_mem => p.mem_kib,
                _ => self.proc.anon_kib(pid).unwrap_or(0),
            };
            let readable = !same || renamed || known.is_some_and(|p| p.io_readable);
            let io = match known {
                Some(p) if same_io => p.io,
                _ if readable => self.proc.io(pid).ok(),
                _ => None,
            };
            if !same {
                if let Some(old) = self.procs.remove(&pid) {
                    gone.insert(pid, old.total());
                }
                let info = Info { ppid: stat.ppid, tty: stat.tty, ..Info::default() };
                self.procs.insert(pid, Process {
                    stat, stat_file: file, comm, info, app: "?".into(), via: app::Via::Ancestry, mem_kib,
                    shared_kib: 0, io, io_readable: io.is_some(),
                    io_busy: true, first_seen: tick, last_seen: tick,
                });
                fresh.push(pid);
                if mem_kib > LARGE_KIB {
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
            if renamed || age <= YOUNG || due(RECHECK) {
                fresh.push(pid);
            }
            if mem_kib > LARGE_KIB && (renamed || due(REMEASURE)) {
                measure.insert(pid);
            }
            (p.info.ppid, p.info.tty) = (stat.ppid, stat.tty);
            (p.stat, p.stat_file, p.comm) = (stat, file, comm);
            (p.mem_kib, p.last_seen) = (mem_kib, tick);
            if !same_io {
                (p.io, p.io_readable) = (io.or(p.io), io.is_some());
                p.io_busy = io_used != [0; 2];
            }
        }

        for (&pid, p) in self.procs.iter().filter(|(_, p)| p.last_seen != tick) {
            gone.insert(pid, p.total());
            if p.shared_kib > 0 {
                measure.insert(p.stat.ppid);
            }
        }
        self.procs.retain(|_, p| p.last_seen == tick);
        for pid in measure {
            let Some(p) = self.procs.get_mut(&pid) else { continue };
            if let Some(fair) = self.proc.fair_anon_kib(pid) {
                p.shared_kib = p.mem_kib.saturating_sub(fair);
            }
        }
        self.identify(&fresh);
        self.name_containers();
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
        self.ended.retain(|_, k| tick - k.since < 2);
        Ok(by_app)
    }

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
            if p.info.name != name || p.info.cgroup != cgroup {
                (p.info.name, p.info.cgroup, p.info.shell) = (name, cgroup, shell);
                changed.push(pid);
                if p.first_seen != self.tick {
                    moved.insert(pid);
                }
            }
        }
        if !moved.is_empty() {
            let above = |p: &Process| Some(p.info.ppid).filter(|q| *q > 1);
            changed.extend(self.procs.iter().filter_map(|(&pid, p)| {
                std::iter::successors(above(p), |q| above(self.procs.get(q)?))
                    .take(64)
                    .any(|q| moved.contains(&q))
                    .then_some(pid)
            }));
        }
        for pid in changed {
            let group = app::resolve(pid, |q| self.procs.get(&q).map(|p| &p.info));
            let Some(Group { key, via }) = group else { continue };
            let key = self.containers.rename(key, self.tick);
            let app = shared_name(&mut self.names, key);
            if let Some(p) = self.procs.get_mut(&pid) {
                (p.app, p.via) = (app, via);
            }
        }
    }

    fn name_containers(&mut self) {
        let procs = &self.procs;
        let running = |id: &str| {
            procs.values().any(|p| p.app.strip_prefix("container:").is_some_and(|c| c == id))
        };
        for (id, name) in self.containers.retry(self.tick, running) {
            let app = shared_name(&mut self.names, format!("container:{name}"));
            let old = format!("container:{id}");
            self.procs.values_mut().filter(|p| *p.app == *old).for_each(|p| p.app = app.clone());
        }
    }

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

fn shared_name(names: &mut HashSet<App>, name: String) -> App {
    if let Some(app) = names.get(name.as_str()) {
        return app.clone();
    }
    names.retain(|n| std::sync::Arc::strong_count(n) > 1);
    let app: App = name.into();
    names.insert(app.clone());
    app
}

fn ended_app(pid: i32, origin: Origin, procs: &HashMap<i32, Process>) -> String {
    let parent = origin.parents.iter().find_map(|p| Some((*p, procs.get(p)?)));
    let info = Info {
        ppid: parent.map_or(1, |p| p.0),
        tty: parent.map_or(0, |p| p.1.info.tty),
        name: app::program_name(None, &origin.comm, || None),
        shell: app::is_shell(None, &origin.comm),
        cgroup: parent.map_or_else(String::new, |p| p.1.info.cgroup.clone()),
    };
    let look_up = |q| if q == pid { Some(&info) } else { procs.get(&q).map(|p| &p.info) };
    app::resolve(pid, look_up).map_or_else(|| "?".into(), |g| g.key)
}

impl Process {
    fn total(&self) -> (i32, Known) {
        let ticks = self.stat.time + self.stat.child_time;
        (self.stat.ppid, Known { ticks, io: self.io.unwrap_or_default(), since: 0 })
    }
}

fn take(amount: u64, known: &mut u64) -> u64 {
    let old = amount.min(*known);
    *known -= old;
    amount - old
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_programs_that_ended() {
        let service = "/system.slice/backup.service";
        let process = |ppid, tty, name: &str, cgroup: &str| Process {
            stat: Stat::default(),
            stat_file: None,
            comm: name.into(),
            info: Info { ppid, tty, name: name.into(), shell: name == "bash", cgroup: cgroup.into() },
            app: name.into(),
            via: app::Via::Ancestry,
            mem_kib: 0,
            shared_kib: 0,
            io: None,
            io_readable: false,
            io_busy: false,
            first_seen: 0,
            last_seen: 0,
        };
        let tty = 136 << 8;
        let procs = HashMap::from([
            (10, process(1, tty, "bash", "/")),
            (11, process(10, tty, "cargo", "/")),
            (20, process(1, 0, "sh", service)),
        ]);
        let name = |parents, comm: &str| ended_app(99, Origin { parents, comm: comm.into() }, &procs);
        assert_eq!(name([11, 10, 1, 0], "git"), "cargo");
        assert_eq!(name([98, 11, 10, 1], "git-remote-http"), "cargo");
        assert_eq!(name([10, 1, 0, 0], "curl"), "curl");
        assert_eq!(name([20, 1, 0, 0], "curl"), "service:backup");
        assert_eq!(name([97, 98, 1, 0], "cu\x1b[2Jrl"), "cu?[2jrl");
    }
}
