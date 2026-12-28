use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

const LOOK: f64 = 10.0;
const QUIET: f64 = 10.0;
const REST: f64 = 20.0;
const WAIT: Duration = Duration::from_millis(50);

type Engine = (String, String);

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Load {
    Busy(f64),
    Idle,
    Asleep,
    Unread,
}

struct Card {
    name: String,
    device: PathBuf,
    slot: String,
    vendor: Option<&'static str>,
    nvml: Option<usize>,
    worked: Option<f64>,
    resting: f64,
    told: Load,
}

type Loads = Vec<(String, Load)>;

pub struct Watch {
    ask: Sender<f64>,
    answers: Receiver<Loads>,
    waiting: bool,
    last: Loads,
}

impl Watch {
    pub fn start() -> Self {
        let (ask, asked) = mpsc::channel();
        let (answer, answers) = mpsc::channel();
        let _ = thread::Builder::new().name("gpu".into()).spawn(move || {
            let mut gpus = Gpus::new();
            while let Ok(now) = asked.recv() {
                if answer.send(gpus.look(now)).is_err() {
                    return;
                }
            }
        });
        Watch { ask, answers, waiting: false, last: Vec::new() }
    }

    // NVIDIA's library can take seconds to start, and the screen must not stand still for it.
    pub fn look(&mut self, now: f64) -> Loads {
        let wait = if self.waiting { Duration::ZERO } else { WAIT };
        if !self.waiting {
            self.waiting = self.ask.send(now).is_ok();
        }
        if let Ok(loads) = self.answers.recv_timeout(wait) {
            (self.last, self.waiting) = (loads, false);
        }
        self.last.clone()
    }
}

#[derive(Default)]
struct Gpus {
    cards: Vec<Card>,
    nvml: Option<Nvml>,
    open: Vec<PathBuf>,
    looked: Option<f64>,
    before: Option<(f64, HashMap<Engine, u64>)>,
}

impl Gpus {
    fn new() -> Self {
        let mut gpus = Self::of(Path::new("/sys/class/drm"));
        if gpus.cards.iter().any(|c| c.vendor == Some("NVIDIA")) {
            gpus.nvml = Nvml::load();
        }
        gpus
    }

    fn of(drm: &Path) -> Self {
        let number = |p: &PathBuf| p.file_name()?.to_str()?.strip_prefix("card")?.parse::<u32>().ok();
        let entries = fs::read_dir(drm).into_iter().flatten().flatten().map(|e| e.path());
        let mut found: Vec<(u32, PathBuf)> = entries.filter_map(|p| Some((number(&p)?, p.join("device")))).collect();
        found.sort();
        let mut cards: Vec<Card> = found.into_iter().map(|(_, device)| {
            let vendor = match text(&device.join("vendor")).as_deref() {
                Some("0x8086") => Some("Intel"),
                Some("0x10de") => Some("NVIDIA"),
                Some("0x1002") => Some("AMD"),
                _ => None,
            };
            let real = fs::canonicalize(&device).unwrap_or_else(|_| device.clone());
            let slot = real.file_name().and_then(|n| n.to_str()).filter(|n| n.contains(':')).unwrap_or_default().to_string();
            Card { name: String::new(), device, slot, vendor, nvml: None, worked: None, resting: 0.0, told: Load::Unread }
        }).collect();
        let vendors: Vec<_> = cards.iter().map(|c| c.vendor).collect();
        for (i, card) in cards.iter_mut().enumerate() {
            let alike = vendors.iter().filter(|v| **v == card.vendor).count();
            let nth = vendors[..i].iter().filter(|v| **v == card.vendor).count() + 1;
            let number = if alike > 1 { format!(" {nth}") } else { String::new() };
            card.name = match card.vendor {
                Some(vendor) if vendors.len() > 1 => format!("{vendor} GPU{number}"),
                _ => format!("GPU{number}"),
            };
        }
        Gpus { cards, ..Gpus::default() }
    }

    fn look(&mut self, now: f64) -> Loads {
        let worked = self.programs(now);
        let mut all = Vec::new();
        for card in &mut self.cards {
            let asleep = matches!(text(&card.device.join("power/runtime_status")).as_deref(), Some("suspended" | "suspending"));
            let told = card.device.join("gpu_busy_percent");
            let load = if asleep {
                (card.worked, card.resting) = (None, 0.0);
                card.close(self.nvml.as_ref());
                Load::Asleep
            } else if told.exists() {
                card.ask(now, |_| number(&told).map(|v| v as f64 / 100.0))
            } else if card.vendor == Some("NVIDIA") && self.nvml.is_some() {
                let nvml = self.nvml.as_ref();
                let load = card.ask(now, |card| nvml?.busy(card));
                // An open session can hold the card awake by itself.
                if card.resting > now {
                    card.close(nvml);
                }
                load
            } else {
                worked.get(&card.slot).map_or(Load::Unread, |v| Load::Busy(*v))
            };
            if card.vendor.is_some() || load != Load::Unread {
                all.push((card.name.clone(), load));
            }
        }
        all
    }

    fn programs(&mut self, now: f64) -> HashMap<String, f64> {
        if self.cards.iter().all(|c| c.device.join("gpu_busy_percent").exists()) {
            return HashMap::new();
        }
        if self.looked.is_none_or(|then| now - then >= LOOK) {
            (self.looked, self.open) = (Some(now), users());
        }
        let mut worked = HashMap::new();
        for path in &self.open {
            let Ok(text) = fs::read_to_string(path) else { continue };
            worked.extend(engines(&text));
        }
        let Some((then, before)) = self.before.replace((now, worked)) else { return HashMap::new() };
        let worked = self.before.as_ref().map(|b| &b.1);
        worked.map_or_else(HashMap::new, |worked| busiest(&before, worked, now - then))
    }
}

impl Card {
    // Asking keeps a card awake, so one that may sleep is left alone for a while once it does nothing.
    fn ask(&mut self, now: f64, read: impl FnOnce(&mut Card) -> Option<f64>) -> Load {
        if now < self.resting {
            return self.told;
        }
        let busy = read(self);
        let since = *self.worked.get_or_insert(now);
        self.told = match busy {
            None => Load::Unread,
            Some(0.0) if now - since >= QUIET && self.may_sleep() => Load::Idle,
            Some(busy) => Load::Busy(busy.min(1.0)),
        };
        match self.told {
            Load::Busy(busy) if busy > 0.0 => self.worked = Some(now),
            Load::Busy(_) => {}
            _ => self.resting = now + REST,
        }
        self.told
    }

    fn may_sleep(&self) -> bool {
        let is = |file: &str, what: &str| text(&self.device.join(file)).as_deref() == Some(what);
        is("power/control", "auto") && !is("boot_vga", "1")
    }

    fn close(&mut self, nvml: Option<&Nvml>) {
        if let (Some(_), Some(nvml)) = (self.nvml.take(), nvml) {
            unsafe { (nvml.shutdown)() };
        }
    }
}

#[repr(C)]
struct Rates {
    gpu: u32,
    memory: u32,
}

struct Nvml {
    init: unsafe extern "C" fn() -> i32,
    shutdown: unsafe extern "C" fn() -> i32,
    handle: unsafe extern "C" fn(*const libc::c_char, *mut usize) -> i32,
    rates: unsafe extern "C" fn(usize, *mut Rates) -> i32,
}

impl Nvml {
    fn load() -> Option<Nvml> {
        unsafe {
            let library = libc::dlopen(c"libnvidia-ml.so.1".as_ptr(), libc::RTLD_NOW);
            if library.is_null() {
                return None;
            }
            let symbol = |name: &CStr| Some(libc::dlsym(library, name.as_ptr())).filter(|s| !s.is_null());
            Some(Nvml {
                init: std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn() -> i32>(symbol(c"nvmlInit_v2")?),
                shutdown: std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn() -> i32>(symbol(c"nvmlShutdown")?),
                handle: std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn(*const libc::c_char, *mut usize) -> i32>(
                    symbol(c"nvmlDeviceGetHandleByPciBusId_v2")?,
                ),
                rates: std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn(usize, *mut Rates) -> i32>(
                    symbol(c"nvmlDeviceGetUtilizationRates")?,
                ),
            })
        }
    }

    fn busy(&self, card: &mut Card) -> Option<f64> {
        let slot = CString::new(card.slot.as_str()).ok()?;
        unsafe {
            if card.nvml.is_none() {
                if (self.init)() != 0 {
                    return None;
                }
                let mut handle = 0;
                if (self.handle)(slot.as_ptr(), &mut handle) != 0 {
                    (self.shutdown)();
                    return None;
                }
                card.nvml = Some(handle);
            }
            let mut rates = Rates { gpu: 0, memory: 0 };
            ((self.rates)(card.nvml?, &mut rates) == 0).then(|| rates.gpu as f64 / 100.0)
        }
    }
}

fn busiest(before: &HashMap<Engine, u64>, now: &HashMap<Engine, u64>, secs: f64) -> HashMap<String, f64> {
    let mut kinds: HashMap<(&str, &str), u64> = HashMap::new();
    for (engine, ns) in now {
        let had = before.get(engine).unwrap_or(ns);
        let card = engine.0.split(' ').next().unwrap_or_default();
        *kinds.entry((card, &engine.1)).or_default() += ns.saturating_sub(*had);
    }
    let mut cards: HashMap<String, f64> = HashMap::new();
    for ((card, _), ns) in kinds {
        let share = (ns as f64 / 1e9 / secs.max(0.001)).min(1.0);
        let most = cards.entry(card.to_string()).or_default();
        *most = most.max(share);
    }
    cards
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

fn text(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|t| t.trim().to_string())
}

fn number(path: &Path) -> Option<u64> {
    text(path)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_up_what_programs_use_of_each_card() {
        let info = |card: &str, id: u32, render: u64| {
            format!("pos:\t0\ndrm-driver:\ti915\ndrm-client-id:\t{id}\ndrm-pdev:\t{card}\n\
                drm-engine-render:\t{render} ns\ndrm-engine-video:\t80000000 ns\ndrm-engine-capacity-video:\t2\n")
        };
        let (a, b) = ("0000:00:02.0", "0000:01:00.0");
        let read = |all: &[(&str, u32, u64)]| -> HashMap<Engine, u64> {
            all.iter().flat_map(|c| engines(&info(c.0, c.1, c.2))).collect()
        };
        let before = read(&[(a, 7, 1_000_000_000), (a, 9, 0), (b, 3, 0)]);
        assert_eq!(before[&(format!("{a} 7"), "video".to_string())], 40_000_000);
        let now = read(&[(a, 7, 1_300_000_000), (a, 7, 1_300_000_000), (a, 9, 200_000_000), (a, 11, 5_000_000_000), (b, 3, 900_000_000)]);
        let busy = busiest(&before, &now, 1.0);
        assert!((busy[a] - 0.5).abs() < 1e-9 && (busy[b] - 0.9).abs() < 1e-9);
        assert_eq!(busiest(&before, &now, 0.1)[a], 1.0);
        assert!(engines("pos:\t0\nflags:\t02\n").is_empty());
    }

    #[test]
    fn tells_of_each_card_and_lets_one_sleep() {
        let dir = std::env::temp_dir().join(format!("rasd-gpu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let set = |card: &str, file: &str, text: &str| {
            let path = dir.join(card).join("device").join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        set("card0", "vendor", "0x8086\n");
        set("card1", "vendor", "0x10de\n");
        set("card1", "power/runtime_status", "suspended\n");
        set("card2", "vendor", "0x1af4\n");
        set("card0-eDP-1", "vendor", "0x8086\n");
        let mut gpus = Gpus::of(&dir);
        let told = gpus.look(0.0);
        assert_eq!(told, [("Intel GPU".to_string(), Load::Unread), ("NVIDIA GPU".to_string(), Load::Asleep)]);

        set("card1", "vendor", "0x1002\n");
        set("card1", "power/runtime_status", "active\n");
        set("card1", "power/control", "auto\n");
        set("card1", "gpu_busy_percent", "40\n");
        let mut gpus = Gpus::of(&dir);
        let mut at = |secs: f64| gpus.look(secs)[1].1;
        assert_eq!(at(0.0), Load::Busy(0.4));
        set("card1", "gpu_busy_percent", "0\n");
        assert_eq!(at(9.0), Load::Busy(0.0));
        assert_eq!(at(10.0), Load::Idle);
        set("card1", "gpu_busy_percent", "70\n");
        assert_eq!(at(29.0), Load::Idle);
        assert_eq!(at(30.0), Load::Busy(0.7));
        set("card1", "gpu_busy_percent", "0\n");
        assert_eq!(at(39.0), Load::Busy(0.0));
        assert_eq!(at(40.0), Load::Idle);
        assert_eq!(at(60.0), Load::Idle);
        set("card1", "gpu_busy_percent", "70\n");
        assert_eq!(at(79.0), Load::Idle);
        assert_eq!(at(80.0), Load::Busy(0.7));
        set("card1", "power/control", "on\n");
        set("card1", "gpu_busy_percent", "0\n");
        assert_eq!(at(95.0), Load::Busy(0.0));
        set("card1", "power/control", "auto\n");
        set("card1", "boot_vga", "1\n");
        assert_eq!(at(96.0), Load::Busy(0.0));
        set("card1", "gpu_busy_percent", "\n");
        assert_eq!(at(97.0), Load::Unread);
        fs::remove_dir_all(&dir).unwrap();
    }
}
