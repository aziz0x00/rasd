use crate::gpu::{Gpu, Gpus};
use crate::procfs::{arc_kib, fields, page_kib, value};
use crate::sensors::{Battery, self};
use crate::store::Store;
use std::sync::mpsc::Receiver;
use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;

const STUCK: usize = 10;
const HEAT: f64 = 60.0;
const KINDS: usize = 4;

#[derive(Clone, Debug, Default)]
pub struct Machine {
    pub cores: Vec<(u32, f64)>,
    pub stuck: Vec<u32>,
    pub cpu: [f64; 4],
    pub mem_total: u64,
    pub mem_used: u64,
    pub mem_cached: u64,
    pub mem_free: u64,
    pub mem_parts: [u64; 5],
    pub swap_total: u64,
    pub swap_used: u64,
    pub swap_cached: u64,
    pub swapped: [f64; 2],
    pub load: [f64; 3],
    pub running: u64,
    pub threads: u64,
    pub up: f64,
    pub temperature: Option<f64>,
    pub slowed: bool,
    pub gpus: Vec<Gpu>,
    pub battery: Option<Battery>,
    pub fan: Option<u64>,
}

pub struct Machinist {
    at: f64,
    cores: Vec<(u32, [u64; 2])>,
    busy: VecDeque<Vec<(u32, f64)>>,
    kinds: VecDeque<([u64; 4], u64)>,
    swapped: [u64; 2],
    sensors: Vec<PathBuf>,
    throttle: Vec<PathBuf>,
    slowed: VecDeque<(f64, u64)>,
    gpus: Gpus,
    fans: Vec<PathBuf>,
    battery: Option<Battery>,
    batteries: Receiver<Option<Battery>>,
}

impl Default for Machinist {
    fn default() -> Self {
        Self::new(None)
    }
}

impl Machinist {
    pub fn new(history: Option<Store>) -> Self {
        let packages = matching("/sys/devices/system/cpu", "cpu", "thermal_throttle/package_throttle_total_time_ms");
        let mut m = Machinist {
            at: 0.0,
            cores: Vec::new(),
            busy: VecDeque::new(),
            kinds: VecDeque::new(),
            swapped: [0; 2],
            sensors: heat(),
            throttle: packages,
            slowed: VecDeque::new(),
            gpus: Gpus::new(),
            fans: sensors::fans(),
            battery: None,
            batteries: sensors::foretell_battery(history),
        };
        m.look();
        m
    }

    pub fn look(&mut self) -> Machine {
        let read = |path: &str| fs::read(path).unwrap_or_default();
        let mut m = Machine::default();
        let now = crate::time::awake();
        let secs = (now - std::mem::replace(&mut self.at, now)).max(0.001);

        let stat = read("/proc/stat");
        self.kinds.extend(kinds(&stat));
        self.kinds.drain(..self.kinds.len().saturating_sub(KINDS + 1));
        if let (Some(old), Some(new)) = (self.kinds.front(), self.kinds.back()) {
            let all = new.1.saturating_sub(old.1).max(1) as f64;
            m.cpu = [0, 1, 2, 3].map(|i| new.0[i].saturating_sub(old.0[i]) as f64 / all);
        }
        let cores = cores(&stat);
        for (n, [busy, all]) in &cores {
            let old = self.cores.iter().find(|c| c.0 == *n).map_or([0; 2], |c| c.1);
            let all = all.saturating_sub(old[1]).max(1);
            m.cores.push((*n, (busy.saturating_sub(old[0]) as f64 / all as f64).min(1.0)));
        }
        self.cores = cores;
        self.busy.push_back(m.cores.clone());
        self.busy.drain(..self.busy.len().saturating_sub(STUCK));
        m.stuck = stuck(&self.busy);

        let mem = read("/proc/meminfo");
        let kib = |key: &str| value(&mem, key.as_bytes());
        let arc = arc_kib(&read("/proc/spl/kstat/zfs/arcstats"));
        let available = kib("MemAvailable:") + arc;
        m.mem_total = kib("MemTotal:");
        m.mem_free = kib("MemFree:");
        m.mem_used = m.mem_total.saturating_sub(available);
        m.mem_cached = available.saturating_sub(m.mem_free);
        let (shared, compressed, buffers) = (kib("Shmem:"), kib("Zswap:"), kib("Buffers:"));
        let cache = (kib("Cached:") + kib("SReclaimable:") + arc).saturating_sub(shared);
        let others = m.mem_free + shared + compressed + buffers + cache;
        m.mem_parts = [m.mem_total.saturating_sub(others), shared, compressed, buffers, cache];
        m.swap_cached = kib("SwapCached:");
        m.swap_total = kib("SwapTotal:");
        m.swap_used = m.swap_total.saturating_sub(kib("SwapFree:"));
        let pages = read("/proc/vmstat");
        let swapped = [value(&pages, b"pswpin "), value(&pages, b"pswpout ")];
        let old = std::mem::replace(&mut self.swapped, swapped);
        m.swapped = [0, 1].map(|i| (swapped[i].saturating_sub(old[i]) * page_kib() * 1024) as f64 / secs);

        let load = String::from_utf8(read("/proc/loadavg")).unwrap_or_default();
        let mut words = load.split_whitespace();
        m.load = [(); 3].map(|()| words.next().and_then(|w| w.parse().ok()).unwrap_or(0.0));
        let (running, threads) = words.next().and_then(|w| w.split_once('/')).unwrap_or_default();
        m.running = running.parse::<u64>().unwrap_or(1).saturating_sub(1);
        m.threads = threads.parse().unwrap_or(0);
        let up = String::from_utf8(read("/proc/uptime")).unwrap_or_default();
        m.up = up.split_whitespace().next().and_then(|w| w.parse().ok()).unwrap_or(0.0);

        let number = |p: &PathBuf| fs::read_to_string(p).ok()?.trim().parse::<i64>().ok();
        m.temperature = self.sensors.iter().filter_map(number).max().map(|t| t as f64 / 1000.0);
        let slowed = self.throttle.iter().filter_map(number).max().unwrap_or(0) as u64;
        self.slowed.push_back((now, slowed));
        while self.slowed.front().is_some_and(|s| now - s.0 > HEAT) {
            self.slowed.pop_front();
        }
        let since = self.slowed.front().map_or(slowed, |s| s.1);
        m.slowed = slowed.saturating_sub(since) as f64 >= HEAT * 1000.0 / 2.0;
        m.gpus = self.gpus.look(now);
        self.battery = self.batteries.try_iter().last().unwrap_or(self.battery);
        m.battery = self.battery;
        m.fan = sensors::fastest(&self.fans);
        m
    }
}

fn matching(dir: &str, start: &str, file: &str) -> Vec<PathBuf> {
    let all = fs::read_dir(dir).into_iter().flatten().flatten();
    let numbered = all.filter(|e| {
        let name = e.file_name();
        let rest = name.to_str().and_then(|n| n.strip_prefix(start));
        rest.is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
    });
    numbered.map(|e| e.path().join(file)).filter(|p| p.exists()).collect()
}

fn heat() -> Vec<PathBuf> {
    let chips = matching("/sys/class/hwmon", "hwmon", "name");
    let named = |names: &[&str]| -> Vec<PathBuf> {
        let is = |p: &&PathBuf| fs::read_to_string(p).is_ok_and(|n| names.contains(&n.trim()));
        chips.iter().filter(is).filter_map(|p| p.parent().map(|p| p.join("temp1_input"))).filter(|p| p.exists()).collect()
    };
    let found = named(&["coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu"]);
    if !found.is_empty() {
        return found;
    }
    let zones = matching("/sys/class/thermal", "thermal_zone", "type").into_iter();
    let cpu = |p: &PathBuf| fs::read_to_string(p).is_ok_and(|t| t.contains("cpu") || t.contains("x86_pkg"));
    zones.filter(cpu).filter_map(|p| p.parent().map(|p| p.join("temp"))).collect()
}

fn kinds(stat: &[u8]) -> Option<([u64; 4], u64)> {
    let line = stat.split(|b| *b == b'\n').find_map(|l| l.strip_prefix(b"cpu "))?;
    let t: Vec<u64> = fields(line).collect();
    let at = |i: usize| t.get(i).copied().unwrap_or(0);
    let kinds = [at(1).saturating_sub(at(9)), at(0).saturating_sub(at(8)), at(2) + at(5) + at(6), at(7) + at(8) + at(9)];
    Some((kinds, t.iter().take(8).sum()))
}

pub fn cores(stat: &[u8]) -> Vec<(u32, [u64; 2])> {
    stat.split(|b| *b == b'\n')
        .filter_map(|l| {
            let mut f = fields(l.strip_prefix(b"cpu").filter(|l| l.first() != Some(&b' '))?);
            let n = f.next()? as u32;
            let times: Vec<u64> = f.take(8).collect();
            let all = times.iter().sum::<u64>();
            let idle = [3, 4, 7].iter().filter_map(|i| times.get(*i)).sum::<u64>();
            Some((n, [all - idle, all]))
        })
        .collect()
}

fn stuck(looks: &VecDeque<Vec<(u32, f64)>>) -> Vec<u32> {
    let Some(last) = looks.back().filter(|_| looks.len() >= STUCK) else { return Vec::new() };
    let busy = |n: u32| looks.iter().all(|l| l.iter().any(|c| c.0 == n && c.1 >= 0.95));
    let all: f64 = last.iter().map(|c| c.1).sum();
    if last.len() < 2 || all > last.len() as f64 / 2.0 + 0.5 {
        return Vec::new();
    }
    last.iter().map(|c| c.0).filter(|n| busy(*n)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_a_stuck_thread_from_work() {
        let text = b"cpu  9 9 9 9\ncpu0 10 0 5 80 5 0 0 0 0 0\ncpu3 1 1 1 1 1 1 1 1 5 0\nintr 5\n";
        assert_eq!(cores(text), [(0, [15, 100]), (3, [5, 8])]);
        assert_eq!(kinds(b"cpu  50 20 7 100 9 1 2 3 10 5\ncpu0 1\n"), Some(([15, 40, 10, 18], 192)));
        let looks = |busy: [f64; 4], n: usize| {
            VecDeque::from(vec![(0..4).zip(busy).collect::<Vec<(u32, f64)>>(); n])
        };
        assert_eq!(stuck(&looks([0.1, 1.0, 0.0, 0.2], STUCK)), [1]);
        assert!(stuck(&looks([0.1, 1.0, 0.0, 0.2], STUCK - 1)).is_empty());
        assert!(stuck(&looks([1.0; 4], STUCK)).is_empty());
        let mut changing = looks([0.0, 1.0, 0.0, 0.0], STUCK);
        changing[4][1].1 = 0.5;
        assert!(stuck(&changing).is_empty());
    }

    #[test]
    fn looks_at_this_computer() {
        let mut machinist = Machinist::new(None);
        std::thread::sleep(std::time::Duration::from_millis(100));
        let m = machinist.look();
        assert!(!m.cores.is_empty() && m.cores.iter().all(|c| (0.0..=1.0).contains(&c.1)));
        assert_eq!(m.mem_used + m.mem_cached + m.mem_free, m.mem_total);
        assert!(m.mem_parts.iter().sum::<u64>() <= m.mem_total && m.cpu.iter().sum::<f64>() <= 1.0);
        assert!(m.up > 0.0 && m.threads > 0);
    }
}
