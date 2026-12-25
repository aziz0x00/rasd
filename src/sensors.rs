//! What the graphics card, the power supply and the fans tell without being root. A computer that
//! lacks one of them, or keeps it to root, says nothing about it.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

/// Seconds after which to look again for programs that use the graphics card.
const LOOK: f64 = 10.0;
const POWER_EVERY: Duration = Duration::from_secs(5);

/// The card and the number of a program that uses it, and the kind of engine.
type Engine = (String, String);

/// How busy the graphics card is.
#[derive(Default)]
pub struct Gpu {
    /// Files in which the driver itself tells, in percent.
    told: Vec<PathBuf>,
    /// Otherwise what the driver tells about each open card of each program.
    open: Vec<PathBuf>,
    looked: Option<f64>,
    /// When that was read last, and for how many nanoseconds each engine had worked.
    before: Option<(f64, HashMap<Engine, u64>)>,
}

impl Gpu {
    pub fn new() -> Self {
        let cards = fs::read_dir("/sys/class/drm").into_iter().flatten().flatten();
        let told = cards.map(|c| c.path().join("device/gpu_busy_percent")).filter(|p| number(p).is_some());
        Gpu { told: told.collect(), ..Gpu::default() }
    }

    /// From 0 to 1, for the busiest engine since the last look.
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
            // A card that is open several times tells the same each time.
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

/// The busiest kind of engine, over all programs. One that wasn't there before had no time yet.
fn busiest(before: &HashMap<Engine, u64>, now: &HashMap<Engine, u64>, secs: f64) -> f64 {
    let mut kinds: HashMap<&str, u64> = HashMap::new();
    for (engine, ns) in now {
        let had = before.get(engine).unwrap_or(ns);
        *kinds.entry(&engine.1).or_default() += ns.saturating_sub(*had);
    }
    let most = kinds.into_values().max().unwrap_or(0);
    (most as f64 / 1e9 / secs.max(0.001)).min(1.0)
}

/// Where the kernel tells about each graphics card that a program has open.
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

/// For how long each engine worked for one program: its card and number, the kind of engine, and
/// nanoseconds. With several engines of a kind, this is the share of all of them.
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

/// Looks at the battery every few seconds, on a thread of its own: the firmware of some laptops
/// takes a tenth of a second for each value.
pub fn watch_power() -> Receiver<Option<f64>> {
    let (send, power) = mpsc::channel();
    let _ = thread::Builder::new().name("battery".into()).spawn(move || {
        while send.send(self::power()).is_ok() {
            thread::sleep(POWER_EVERY);
        }
    });
    power
}

/// What the whole computer draws from its battery, in watts. Nothing while it is plugged in.
fn power() -> Option<f64> {
    let supplies = fs::read_dir("/sys/class/power_supply").into_iter().flatten().flatten().map(|s| s.path());
    let draws: Vec<f64> = supplies.filter_map(|s| draw(&s)).collect();
    (!draws.is_empty()).then(|| draws.iter().sum())
}

fn draw(supply: &Path) -> Option<f64> {
    let is = |file: &str, what: &str| fs::read_to_string(supply.join(file)).is_ok_and(|t| t.trim() == what);
    // A mouse has a battery as well.
    if !is("type", "Battery") || is("scope", "Device") || !is("status", "Discharging") {
        return None;
    }
    let of = |file: &str| number(&supply.join(file)).map(|v| v as f64 / 1e6);
    of("power_now").or_else(|| Some(of("current_now")? * of("voltage_now")?)).filter(|w| *w > 0.0)
}

/// The files with the speed of each fan.
pub fn fans() -> Vec<PathBuf> {
    let chips = fs::read_dir("/sys/class/hwmon").into_iter().flatten().flatten();
    let files = chips.flat_map(|c| fs::read_dir(c.path()).into_iter().flatten().flatten()).map(|f| f.path());
    let is_fan = |p: &PathBuf| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        name.starts_with("fan") && name.ends_with("_input")
    };
    files.filter(is_fan).collect()
}

/// Turns per minute of the fastest one.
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
        // The second time that a program has the same card open isn't counted again.
        let now = read(&[(7, 1_300_000_000), (7, 1_300_000_000), (9, 200_000_000), (11, 5_000_000_000)]);
        assert!((busiest(&before, &now, 1.0) - 0.5).abs() < 1e-9);
        assert_eq!(busiest(&before, &now, 0.1), 1.0);
        assert!(engines("pos:\t0\nflags:\t02\n").is_empty());
    }

    #[test]
    fn only_a_battery_in_use_tells_the_power() {
        let dir = std::env::temp_dir().join(format!("rasd-power-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let set = |file: &str, text: &str| fs::write(dir.join(file), text).unwrap();
        set("type", "Battery\n");
        set("status", "Charging\n");
        set("current_now", "1500000\n");
        set("voltage_now", "12000000\n");
        assert_eq!(draw(&dir), None);
        set("status", "Discharging\n");
        assert_eq!(draw(&dir), Some(18.0));
        set("power_now", "9500000\n");
        assert_eq!(draw(&dir), Some(9.5));
        set("scope", "Device\n");
        assert_eq!(draw(&dir), None);
        fs::remove_dir_all(&dir).unwrap();
    }
}
