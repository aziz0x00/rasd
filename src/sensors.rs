use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

const LOOK: f64 = 10.0;
pub const POWER_EVERY: Duration = Duration::from_secs(5);

type Engine = (String, String);

#[derive(Default)]
pub struct Gpu {
    told: Vec<PathBuf>,
    open: Vec<PathBuf>,
    looked: Option<f64>,
    before: Option<(f64, HashMap<Engine, u64>)>,
}

impl Gpu {
    pub fn new() -> Self {
        let cards = fs::read_dir("/sys/class/drm").into_iter().flatten().flatten();
        let told = cards.map(|c| c.path().join("device/gpu_busy_percent")).filter(|p| number(p).is_some());
        Gpu { told: told.collect(), ..Gpu::default() }
    }

    pub fn look(&mut self, now: f64) -> Option<f64> {
        if !self.told.is_empty() {
            return self.told.iter().filter_map(|p| number(p)).max().map(|v| v as f64 / 100.0);
        }
        if self.looked.is_none_or(|then| now - then >= LOOK) {
            (self.looked, self.open) = (Some(now), users());
        }
        let mut worked = HashMap::new();
        for path in &self.open {
            let Ok(text) = fs::read_to_string(path) else { continue };
            worked.extend(engines(&text));
        }
        if worked.is_empty() {
            self.before = None;
            return None;
        }
        let before = self.before.replace((now, worked));
        let ((then, before), (_, worked)) = (before?, self.before.as_ref()?);
        Some(busiest(&before, worked, now - then))
    }
}

fn busiest(before: &HashMap<Engine, u64>, now: &HashMap<Engine, u64>, secs: f64) -> f64 {
    let mut kinds: HashMap<&str, u64> = HashMap::new();
    for (engine, ns) in now {
        let had = before.get(engine).unwrap_or(ns);
        *kinds.entry(&engine.1).or_default() += ns.saturating_sub(*had);
    }
    let most = kinds.into_values().max().unwrap_or(0);
    (most as f64 / 1e9 / secs.max(0.001)).min(1.0)
}

fn users() -> Vec<PathBuf> {
    let mut found = Vec::new();
    for process in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let name = process.file_name();
        if !name.to_str().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let files = fs::read_dir(process.path().join("fd")).into_iter().flatten().flatten();
        let cards = files.filter(|f| fs::read_link(f.path()).is_ok_and(|to| to.starts_with("/dev/dri")));
        found.extend(cards.map(|f| process.path().join("fdinfo").join(f.file_name())));
    }
    found
}

fn engines(text: &str) -> Vec<(Engine, u64)> {
    let of = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(':')).map(str::trim);
    let Some(id) = of("drm-client-id") else { return Vec::new() };
    let who = format!("{} {id}", of("drm-pdev").unwrap_or_default());
    let worked = text.lines().filter_map(|l| {
        let (kind, ns) = l.strip_prefix("drm-engine-")?.split_once(':')?;
        let ns: u64 = ns.trim().strip_suffix(" ns")?.parse().ok()?;
        let many = of(&format!("drm-engine-capacity-{kind}")).and_then(|n| n.parse().ok()).unwrap_or(1u64);
        Some(((who.clone(), kind.to_string()), ns / many.max(1)))
    });
    worked.collect()
}

fn number(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    Draining,
    Charging,
    Plugged,
}

#[derive(Clone, Copy, Debug)]
pub struct Battery {
    pub level: f64,
    pub state: State,
    pub watts: Option<f64>,
    pub hours: Option<f64>,
}

pub fn watch_battery(every: Duration) -> Receiver<Option<Battery>> {
    let (send, battery) = mpsc::channel();
    let _ = thread::Builder::new().name("battery".into()).spawn(move || {
        let supplies = Path::new("/sys/class/power_supply");
        while send.send(self::battery(supplies)).is_ok() {
            thread::sleep(every);
        }
    });
    battery
}

struct Cell {
    state: State,
    level: f64,
    stored: Option<(f64, f64)>,
    watts: f64,
}

fn battery(supplies: &Path) -> Option<Battery> {
    let supplies = fs::read_dir(supplies).into_iter().flatten().flatten().map(|s| s.path());
    let cells: Vec<Cell> = supplies.filter_map(|s| cell(&s)).collect();
    let has = |state| cells.iter().any(|c| c.state == state);
    let state = match (has(State::Draining), has(State::Charging)) {
        (true, _) => State::Draining,
        (_, true) => State::Charging,
        _ if cells.is_empty() => return None,
        _ => State::Plugged,
    };
    let weight = |c: &Cell| c.stored.map_or(1.0, |s| s.1);
    let level = cells.iter().map(|c| c.level * weight(c)).sum::<f64>() / cells.iter().map(weight).sum::<f64>();
    let watts: f64 = cells.iter().filter(|c| c.state == state && state != State::Plugged).map(|c| c.watts).sum();
    let watts = (watts >= 0.1).then_some(watts);
    let left: Option<f64> = cells.iter().map(|c| {
        let (now, full) = c.stored?;
        Some(if state == State::Draining { now } else { (full - now).max(0.0) })
    }).sum();
    let hours = left.zip(watts).map(|(left, watts)| left / watts).filter(|h| (1.0 / 60.0..48.0).contains(h));
    Some(Battery { level, state, watts, hours })
}

fn cell(supply: &Path) -> Option<Cell> {
    let text = |file: &str| fs::read_to_string(supply.join(file)).map(|t| t.trim().to_string()).ok();
    let is = |file: &str, what: &str| text(file).is_some_and(|t| t == what);
    if !is("type", "Battery") || is("scope", "Device") || is("present", "0") {
        return None;
    }
    // Some drivers tell a current out of the battery as a negative one.
    let of = |file: &str| text(file)?.parse::<i64>().ok().map(|v| v.unsigned_abs() as f64 / 1e6);
    let volts = of("voltage_now");
    let energy = || Some((of("energy_now")?, of("energy_full")?));
    let charge = || Some((of("charge_now")? * volts?, of("charge_full")? * volts?));
    let stored = energy().or_else(charge).filter(|s| s.1 > 0.0);
    let capacity = number(&supply.join("capacity")).map(|v| v as f64 / 100.0);
    let level = capacity.or_else(|| stored.map(|s| s.0 / s.1))?.min(1.0);
    let stops = number(&supply.join("charge_control_end_threshold")).filter(|v| (1..100).contains(v));
    let stored = stored.map(|(now, full)| (now, full * stops.map_or(1.0, |v| v as f64 / 100.0)));
    let state = match text("status").as_deref() {
        Some("Discharging") => State::Draining,
        Some("Charging") => State::Charging,
        _ => State::Plugged,
    };
    let watts = of("power_now").or_else(|| Some(of("current_now")? * volts?)).unwrap_or(0.0);
    Some(Cell { state, level, stored, watts })
}

pub fn fans() -> Vec<PathBuf> {
    let chips = fs::read_dir("/sys/class/hwmon").into_iter().flatten().flatten();
    let files = chips.flat_map(|c| fs::read_dir(c.path()).into_iter().flatten().flatten()).map(|f| f.path());
    let is_fan = |p: &PathBuf| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        name.starts_with("fan") && name.ends_with("_input")
    };
    files.filter(is_fan).collect()
}

pub fn fastest(fans: &[PathBuf]) -> Option<u64> {
    fans.iter().filter_map(|f| number(f)).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_up_what_programs_use_of_a_card() {
        let info = |id: u32, render: u64| {
            format!("pos:\t0\ndrm-driver:\ti915\ndrm-client-id:\t{id}\ndrm-pdev:\t0000:00:02.0\n\
                drm-engine-render:\t{render} ns\ndrm-engine-video:\t80000000 ns\ndrm-engine-capacity-video:\t2\n")
        };
        let read = |all: &[(u32, u64)]| -> HashMap<Engine, u64> { all.iter().flat_map(|a| engines(&info(a.0, a.1))).collect() };
        let before = read(&[(7, 1_000_000_000), (9, 0)]);
        assert_eq!(before[&("0000:00:02.0 7".to_string(), "video".to_string())], 40_000_000);
        let now = read(&[(7, 1_300_000_000), (7, 1_300_000_000), (9, 200_000_000), (11, 5_000_000_000)]);
        assert!((busiest(&before, &now, 1.0) - 0.5).abs() < 1e-9);
        assert_eq!(busiest(&before, &now, 0.1), 1.0);
        assert!(engines("pos:\t0\nflags:\t02\n").is_empty());
    }

    #[test]
    fn tells_of_the_batteries_of_the_computer() {
        let dir = std::env::temp_dir().join(format!("rasd-power-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let set = |supply: &str, file: &str, text: &str| {
            fs::create_dir_all(dir.join(supply)).unwrap();
            fs::write(dir.join(supply).join(file), text).unwrap();
        };
        set("AC", "type", "Mains\n");
        set("mouse", "type", "Battery\n");
        set("mouse", "scope", "Device\n");
        set("mouse", "capacity", "5\n");
        assert!(battery(&dir).is_none());

        set("BAT0", "type", "Battery\n");
        set("BAT0", "status", "Charging\n");
        set("BAT0", "capacity", "70\n");
        set("BAT0", "energy_now", "28000000\n");
        set("BAT0", "energy_full", "40000000\n");
        let b = battery(&dir).unwrap();
        assert_eq!((b.level, b.state, b.watts, b.hours), (0.7, State::Charging, None, None));
        set("BAT0", "power_now", "12000000\n");
        assert_eq!(battery(&dir).unwrap().hours, Some(1.0));
        set("BAT0", "charge_control_end_threshold", "85\n");
        assert_eq!(battery(&dir).unwrap().hours, Some(0.5));

        set("BAT0", "status", "Discharging\n");
        let b = battery(&dir).unwrap();
        assert_eq!((b.state, b.watts, b.hours), (State::Draining, Some(12.0), Some(28.0 / 12.0)));

        set("BAT1", "type", "Battery\n");
        set("BAT1", "status", "Unknown\n");
        set("BAT1", "charge_now", "1000000\n");
        set("BAT1", "charge_full", "2000000\n");
        set("BAT1", "voltage_now", "10000000\n");
        set("BAT1", "current_now", "-500000\n");
        let b = battery(&dir).unwrap();
        assert_eq!((b.watts, b.hours), (Some(12.0), Some(38.0 / 12.0)));
        assert!((b.level - (0.7 * 34.0 + 0.5 * 20.0) / 54.0).abs() < 1e-9);

        set("BAT0", "status", "Not charging\n");
        let b = battery(&dir).unwrap();
        assert_eq!((b.state, b.watts, b.hours), (State::Plugged, None, None));
        fs::remove_dir_all(&dir).unwrap();
    }
}
