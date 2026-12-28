use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

const LOOK: f64 = 10.0;
const QUIET: f64 = 10.0;
const REST: f64 = 20.0;
const SILENT: f64 = 10.0;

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
    smi: Option<Smi>,
    ended: Option<Child>,
    worked: Option<f64>,
    resting: f64,
    told: Option<Load>,
}

type Loads = Vec<(String, Load)>;

#[derive(Default)]
pub struct Gpus {
    cards: Vec<Card>,
    open: Vec<PathBuf>,
    looked: Option<f64>,
    before: Option<(f64, HashMap<Engine, u64>)>,
}

impl Gpus {
    pub fn new() -> Self {
        Self::of(Path::new("/sys/class/drm"))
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
            Card { name: String::new(), device, slot, vendor, smi: None, ended: None, worked: None, resting: 0.0, told: None }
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

    pub fn look(&mut self, now: f64) -> Loads {
        let worked = self.programs(now);
        let mut all = Vec::new();
        for card in &mut self.cards {
            let asleep = matches!(text(&card.device.join("power/runtime_status")).as_deref(), Some("suspended" | "suspending"));
            let told = card.device.join("gpu_busy_percent");
            let load = if asleep {
                (card.worked, card.resting) = (None, 0.0);
                card.stop();
                Some(Load::Asleep)
            } else if told.exists() {
                card.ask(now, |_| Some(number(&told).map(|v| v as f64 / 100.0)))
            } else if fs::read_link(card.device.join("driver")).is_ok_and(|d| d.ends_with("nvidia")) {
                let load = card.ask(now, |card| card.hear(now));
                // A running nvidia-smi can hold the card awake by itself.
                if card.resting > now {
                    card.stop();
                }
                load
            } else {
                Some(worked.get(&card.slot).map_or(Load::Unread, |v| Load::Busy(*v)))
            };
            let Some(load) = load else { continue };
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
    fn ask(&mut self, now: f64, read: impl FnOnce(&mut Card) -> Option<Option<f64>>) -> Option<Load> {
        if now < self.resting {
            return self.told;
        }
        let Some(busy) = read(self) else { return self.told };
        let since = *self.worked.get_or_insert(now);
        let told = match busy {
            None => Load::Unread,
            Some(0.0) if now - since >= QUIET && self.may_sleep() => Load::Idle,
            Some(busy) => Load::Busy(busy.min(1.0)),
        };
        match told {
            Load::Busy(busy) if busy > 0.0 => self.worked = Some(now),
            Load::Busy(_) => {}
            _ => self.resting = now + REST,
        }
        self.told = Some(told);
        self.told
    }

    fn may_sleep(&self) -> bool {
        let is = |file: &str, what: &str| text(&self.device.join(file)).as_deref() == Some(what);
        is("power/control", "auto") && !is("boot_vga", "1")
    }

    fn hear(&mut self, now: f64) -> Option<Option<f64>> {
        if self.smi.is_none() {
            // One that hangs in the driver cannot be killed, so no other is started until it is gone.
            if self.ended.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None))) {
                return Some(None);
            }
            self.ended = None;
            self.smi = Smi::start(&self.slot, now);
        }
        self.smi.as_mut().map_or(Some(None), |smi| smi.hear(now))
    }

    fn stop(&mut self) {
        if let Some(smi) = self.smi.take() {
            let mut child = smi.child;
            let _ = child.kill();
            self.ended = Some(child);
        }
        if self.ended.as_mut().is_some_and(|c| !matches!(c.try_wait(), Ok(None))) {
            self.ended = None;
        }
    }
}

impl Drop for Card {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Smi {
    child: Child,
    out: ChildStdout,
    text: Vec<u8>,
    heard: f64,
}

impl Smi {
    fn start(slot: &str, now: f64) -> Option<Smi> {
        let mut command = Command::new("nvidia-smi");
        command.args(["-i", slot, "--query-gpu=utilization.gpu", "--format=csv,noheader,nounits", "-l", "1"]);
        Self::run(command, now)
    }

    fn run(mut command: Command, now: f64) -> Option<Smi> {
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        unsafe {
            command.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
        let mut child = command.spawn().ok()?;
        let out = child.stdout.take()?;
        unsafe { libc::fcntl(out.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        Some(Smi { child, out, text: Vec::new(), heard: now })
    }

    fn hear(&mut self, now: f64) -> Option<Option<f64>> {
        let mut part = [0; 512];
        let open = loop {
            match self.out.read(&mut part) {
                Ok(0) => break false,
                Ok(n) => self.text.extend(&part[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => break e.kind() == ErrorKind::WouldBlock,
            }
        };
        let Some(end) = self.text.iter().rposition(|b| *b == b'\n').filter(|_| open) else {
            return (!open || now - self.heard >= SILENT).then_some(None);
        };
        let lines: Vec<u8> = self.text.drain(..=end).collect();
        self.heard = now;
        let last = String::from_utf8_lossy(&lines).lines().last().and_then(|l| l.trim().parse::<u32>().ok());
        Some(last.map(|v| v as f64 / 100.0))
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
    fn hears_whole_lines_and_gives_up_on_silence() {
        let run = |script: &str| {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            Smi::run(command, 0.0).unwrap()
        };
        let wait = |smi: &mut Smi| (0..500).find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            smi.hear(1.0)
        });
        let mut smi = run("printf '12\\n40\\n7'; exec sleep 20");
        assert_eq!(wait(&mut smi), Some(Some(0.4)));
        assert_eq!(smi.hear(10.0), None);
        assert_eq!(smi.hear(11.0), Some(None));
        let _ = (smi.child.kill(), smi.child.wait());
        let mut smi = run("echo '[N/A]'; exec sleep 20");
        assert_eq!(wait(&mut smi), Some(None));
        let _ = (smi.child.kill(), smi.child.wait());
        let mut smi = run("exit 9");
        assert_eq!(wait(&mut smi), Some(None));
        let _ = smi.child.wait();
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
