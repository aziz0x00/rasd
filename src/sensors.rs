use crate::forecast::{self, Forecast, Minute};
use crate::machine::cores;
use crate::store::Store;
use crate::time;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

const POWER_EVERY: Duration = Duration::from_secs(5);
const CALM: f64 = 600.0;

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
    pub rough: bool,
}

pub fn watch_battery(every: Duration) -> Receiver<Option<Battery>> {
    let (send, battery) = mpsc::channel();
    let _ = thread::Builder::new().name("battery".into()).spawn(move || {
        let supplies = Path::new("/sys/class/power_supply");
        while send.send(self::battery(supplies).map(|b| b.0)).is_ok() {
            thread::sleep(every);
        }
    });
    battery
}

pub fn foretell_battery(history: Option<Store>) -> Receiver<Option<Battery>> {
    let (send, batteries) = mpsc::channel();
    let _ = thread::Builder::new().name("battery".into()).spawn(move || {
        let supplies = Path::new("/sys/class/power_supply");
        let busy = || {
            let cores = cores(&fs::read("/proc/stat").unwrap_or_default());
            let sum = |i: usize| cores.iter().map(|c| c.1[i]).sum::<u64>() as f64;
            (sum(0), sum(1) / cores.len().max(1) as f64)
        };
        let mut seer = Forecast::default();
        let (mut since, mut minute, mut fresh) = (busy(), time::now().div_euclid(60), true);
        let (mut hours, mut watts, mut looked) = (None, None, time::since_start());
        loop {
            let found = self::battery(supplies);
            let Some((mut b, goal)) = found else {
                if send.send(None).is_err() {
                    return;
                }
                thread::sleep(POWER_EVERY);
                continue;
            };
            let up = match b.state {
                State::Draining => Some(false),
                State::Charging => Some(true),
                State::Plugged => None,
            };
            let mut again = seer.turn(up) || fresh;
            if again && let Some(store) = &history {
                let _ = send.send(Some(b));
                let past = forecast::history(store, time::now());
                seer.learn(&past);
                if fresh && let Some(up) = up {
                    seer.resume(&past, up, time::now());
                }
                drop(past);
                crate::memory::release();
            }
            if again {
                watts = None;
            }
            fresh = false;
            let now = time::now().div_euclid(60);
            if now != minute {
                let seen = busy();
                let load = forecast::load((seen.0 - since.0) / (seen.1 - since.1).max(1.0));
                seer.add(Minute { ts: now * 60, level: (b.level * 100.0).round(), load });
                (since, minute, again) = (seen, now, true);
            }
            if again {
                hours = seer.minutes(b.level * 100.0, if b.state == State::Charging { goal } else { 0.0 }).filter(|m| *m > 0.0).map(|m| m / 60.0);
            }
            let secs = time::since_start() - std::mem::replace(&mut looked, time::since_start());
            let kept = (-secs / CALM).exp();
            watts = b.watts.map(|w| watts.map_or(w, |old: f64| old * kept + w * (1.0 - kept)));
            if b.state == State::Draining && let (Some(now), Some(calm)) = (b.watts, watts) {
                b.hours = b.hours.map(|h| h * now / calm);
            } else if hours.is_some() && b.state != State::Plugged {
                (b.hours, b.rough) = (hours, true);
            }
            if send.send(Some(b)).is_err() {
                return;
            }
            thread::sleep(POWER_EVERY);
        }
    });
    batteries
}

struct Cell {
    state: State,
    level: f64,
    stored: Option<(f64, f64)>,
    watts: f64,
    stops: f64,
}

fn battery(supplies: &Path) -> Option<(Battery, f64)> {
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
    let goal = cells.iter().map(|c| c.stops * weight(c)).sum::<f64>() / cells.iter().map(weight).sum::<f64>();
    Some((Battery { level, state, watts, hours, rough: false }, goal.max(level * 100.0)))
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
    let stops = stops.map_or(100.0, |v| v as f64);
    let stored = stored.map(|(now, full)| (now, full * stops / 100.0));
    let state = match text("status").as_deref() {
        Some("Discharging") => State::Draining,
        Some("Charging") => State::Charging,
        _ => State::Plugged,
    };
    let watts = of("power_now").or_else(|| Some(of("current_now")? * volts?)).unwrap_or(0.0);
    Some(Cell { state, level, stored, watts, stops })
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
        let b = battery(&dir).unwrap().0;
        assert_eq!((b.level, b.state, b.watts, b.hours), (0.7, State::Charging, None, None));
        set("BAT0", "power_now", "12000000\n");
        assert_eq!(battery(&dir).unwrap().0.hours, Some(1.0));
        set("BAT0", "charge_control_end_threshold", "85\n");
        assert_eq!(battery(&dir).unwrap().0.hours, Some(0.5));

        set("BAT0", "status", "Discharging\n");
        let b = battery(&dir).unwrap().0;
        assert_eq!((b.state, b.watts, b.hours), (State::Draining, Some(12.0), Some(28.0 / 12.0)));

        set("BAT1", "type", "Battery\n");
        set("BAT1", "status", "Unknown\n");
        set("BAT1", "charge_now", "1000000\n");
        set("BAT1", "charge_full", "2000000\n");
        set("BAT1", "voltage_now", "10000000\n");
        set("BAT1", "current_now", "-500000\n");
        let b = battery(&dir).unwrap().0;
        assert_eq!((b.watts, b.hours), (Some(12.0), Some(38.0 / 12.0)));
        assert!((b.level - (0.7 * 34.0 + 0.5 * 20.0) / 54.0).abs() < 1e-9);

        set("BAT0", "status", "Not charging\n");
        let b = battery(&dir).unwrap().0;
        assert_eq!((b.state, b.watts, b.hours), (State::Plugged, None, None));
        fs::remove_dir_all(&dir).unwrap();
    }
}
