//! Tells when a new way into this computer opens: a port, a tunnel, a paired Bluetooth device, or
//! something plugged in.
//!
//! People open ports by hand, to move a file from one device to another, so an open port is only an
//! alert where it is unusual and others can get to it. The rest is on the quiet list.

use super::cause::Suspect;
use super::programs::{self, without_numbers};
use super::reads::{self, Recent};
use super::{Guard, connect};
use crate::app::WRAPPERS;
use crate::time;
use crate::ways::bluetooth::{self, Device};
use crate::ways::firewall::{self, Access, Firewall};
use crate::ways::ports::{self, Owner, Owners, Port, Reach};
use crate::ways::tunnels::{Tunnel, Tunnels};
use crate::ways::usb;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const PORTS: &str = "Open ports";
pub const BLUETOOTH: &str = "Bluetooth";
pub const USB: &str = "USB devices";

/// Seconds between looks at everything but USB.
pub const EVERY: f64 = 5.0;
/// Seconds between looks at paired devices while no connection comes or goes.
const PAIRED_EVERY: f64 = 60.0;
/// Seconds that Bluetooth may be visible. Settings make it so for up to three minutes to pair.
const VISIBLE: f64 = 300.0;
/// Looks at a new USB device, one each second, until it is known what the kernel made of it.
const USB_LOOKS: u8 = 10;

#[derive(Default)]
pub struct Ways {
    owners: Owners,
    tunnels: Tunnels,
    /// What was open at the last look. What is gone by the next one isn't told.
    before: HashSet<String>,
    links: Vec<String>,
    next_paired: f64,
    visible_since: Option<f64>,
    /// What is plugged in, how often it was looked at, and how it looked while it was new.
    usb: HashMap<(PathBuf, String), (u8, Option<usb::Device>)>,
}

/// Something open, by the name to remember it by.
struct Open {
    key: String,
    text: String,
    pid: Option<i32>,
    /// Whether the firewall keeps others out, if its rules were read.
    blocked: Option<bool>,
    /// The program's file, where a port is what it opened.
    program: Option<String>,
}

/// Programs that do what whoever starts them says, so that having opened a port before says
/// nothing of the next time.
const DOES_ANYTHING: &[&str] = &["nc", "ncat", "netcat", "socat", "busybox"];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "fish", "dash", "ksh", "ash"];

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether someone typed the command that runs as this process. What else is between it and the
/// shell, such as an agent or a script, started it by itself.
fn by_hand(pid: i32, recent: &Recent) -> bool {
    let above = reads::chain(pid, &[], recent).into_iter().skip(1).map(|p| (p, programs::name(p)));
    let mut started_by = above.skip_while(|p| WRAPPERS.contains(&p.1.as_str()));
    started_by.next().is_some_and(|p| reads::typed_into(p.0, &p.1))
}

/// Why a port that this opened is nothing to tell of, if it isn't.
fn usual(g: &Guard, o: &Open, recent: &Recent) -> Option<&'static str> {
    let path = o.program.as_deref()?;
    let name = file_name(path);
    let script = o.pid.filter(|_| connect::is_interpreter(path)).and_then(connect::script_of);
    // A bare shell that takes connections is how one is let in.
    if SHELLS.contains(&name) || programs::oddity(path).is_some() || script.is_some_and(|s| programs::oddity(&s).is_some()) {
        return None;
    }
    if o.pid.is_some_and(|pid| by_hand(pid, recent)) {
        return Some("started from your terminal");
    }
    let any = connect::is_interpreter(path) || DOES_ANYTHING.contains(&name);
    let before = !any && g.log.memory.get("opener", &steady(path)).is_some();
    before.then_some("a program that has opened ports before")
}

/// A name or path without what is another after each start or build: numbers, hashes, and the
/// folder that an AppImage runs from.
pub fn steady(text: &str) -> String {
    const HASH: usize = 8;
    let text = match text.strip_prefix("/tmp/.mount_") {
        Some(rest) => rest.split_once('/').map_or("", |r| r.1),
        None => text,
    };
    let parts = text.split_inclusive(['/', '-', '_', '.']).map(|p| {
        let word = p.trim_end_matches(['/', '-', '_', '.']);
        let hash = word.len() >= HASH && word.bytes().all(|b| b.is_ascii_hexdigit());
        if hash { format!("#{}", &p[word.len()..]) } else { p.to_string() }
    });
    without_numbers(&parts.collect::<String>())
}

/// Notes a program as one that opens ports, once that is known to the user or usual.
fn remember_opener(g: &mut Guard, o: &Open) {
    if let Some(path) = &o.program {
        g.log.memory.set("opener", &steady(path), "yes");
    }
}

fn open_port(p: &Port, owner: &Owner) -> Open {
    let kind = if p.tcp { "TCP" } else { "UDP" };
    let path = owner.path.as_deref();
    // A program that lets the kernel pick has another port each time.
    let port = if p.picked { "any".to_string() } else { p.port.to_string() };
    let key = format!("{kind} {port} {} {}", steady(&owner.name), path.map(steady).unwrap_or_default());
    let at = if p.addr.is_unspecified() { String::new() } else { format!(" at {}", p.addr) };
    let from = path.map(|p| format!(": {p}")).unwrap_or_default();
    let text = format!("{} opened {kind} port {} to the network{at}{from}", owner.name, p.port);
    Open { key, text, pid: owner.pid, blocked: None, program: owner.path.clone() }
}

fn open_tunnel(t: &Tunnel) -> Open {
    let from = if t.public { "the internet" } else { "another computer" };
    let to = t.to.as_deref().unwrap_or("this computer");
    let text = format!("{} opened a tunnel from {from} to {to}", t.program);
    Open { key: format!("tunnel {} {to}", t.program), text, pid: Some(t.pid), blocked: None, program: None }
}

impl Ways {
    pub fn look(&mut self, g: &mut Guard, recent: &Recent) {
        self.look_at_ports(g, recent);
        self.look_at_bluetooth(g);
    }

    fn look_at_ports(&mut self, g: &mut Guard, recent: &Recent) {
        let ports = match ports::open() {
            Ok(ports) => ports,
            Err(e) => return g.log.status(PORTS, format!("not checked: {e}")),
        };
        self.owners.refresh(&ports);
        let ports = ports.iter().filter(|p| p.reach == Reach::Network);
        let owned = ports.map(|p| (p, self.owners.of(p)));
        let ports = owned.filter(|(_, o)| !o.path.as_deref().is_some_and(|p| g.allowed(p)));
        let (rules, links) = (Firewall::read(), firewall::links());
        let mut open: Vec<Open> = ports
            .map(|(p, o)| {
                let blocked = rules.as_ref().map(|r| r.of(p, &links) == Access::Blocked);
                Open { blocked, ..open_port(p, &o) }
            })
            .collect();
        open.extend(self.tunnels.look().iter().map(open_tunnel));
        self.compare(g, open, recent);
        let firewall = if rules.is_some() { "with what the firewall blocks" } else { "firewall not read" };
        g.log.status(PORTS, format!("TCP, UDP, tunnels, open 5 s or longer; {firewall}"));
    }

    fn compare(&mut self, g: &mut Guard, open: Vec<Open>, recent: &Recent) {
        let first = g.first_look("open");
        for o in &open {
            let known = g.log.memory.get("open", &o.key);
            // One that was kept out, and that the firewall now lets in, is looked at again.
            let let_in = known == Some("blocked") && o.blocked == Some(false);
            if known.is_some() && !let_in {
                if known != Some("blocked") {
                    remember_opener(g, o);
                }
                continue;
            }
            if !first && !self.before.contains(&o.key) {
                continue;
            }
            let blocked = o.blocked == Some(true);
            let why = if blocked { Some("which the firewall blocks") } else { usual(g, o, recent) };
            let state = match why {
                _ if first => "before",
                Some(why) => {
                    if !g.note(PORTS, &o.key, format!("{}, {why}", o.text)) {
                        continue;
                    }
                    if blocked { "blocked" } else { "quiet" }
                }
                None => {
                    let now = if let_in { ", which the firewall now lets in" } else { "" };
                    let text = format!("{}{now}", o.text);
                    let tell = |g: &mut Guard| g.report_again(PORTS, text);
                    let told = match o.pid {
                        Some(pid) => g.blaming(Suspect::of(pid), tell),
                        None => tell(g),
                    };
                    if !told {
                        continue;
                    }
                    "told"
                }
            };
            g.log.memory.set("open", &o.key, state);
            if state != "blocked" {
                remember_opener(g, o);
            }
        }
        self.before = open.into_iter().map(|o| o.key).collect();
    }

    fn look_at_bluetooth(&mut self, g: &mut Guard) {
        let links = bluetooth::links();
        let numbers = links.iter().filter_map(|l| l.strip_prefix("hci")?.parse().ok());
        let mut adapters = numbers.map(bluetooth::adapter).peekable();
        if adapters.peek().is_none() {
            self.visible_since = None;
            return g.log.status(BLUETOOTH, "no adapter".into());
        }
        // One that was just plugged in may not answer yet.
        let (adapters, silent): (Vec<_>, Vec<_>) = adapters.partition(Result::is_ok);
        let adapters: Vec<_> = adapters.into_iter().flatten().collect();
        let now = time::awake();
        self.check_visible(g, adapters.iter().any(|a| a.visible), now);
        let service = bluetooth::has_service();
        let mut text = if adapters.iter().any(|a| a.on) { "on" } else { "adapter off" }.to_string();
        if service {
            // Pairing makes a connection, so that is when to look.
            if links != self.links || now >= self.next_paired {
                self.next_paired = now + PAIRED_EVERY;
                match bluetooth::devices() {
                    Some((adapters, devices)) => {
                        check_paired(g, &adapters, &devices);
                        self.links = links;
                    }
                    None => return g.log.status(BLUETOOTH, "paired devices not checked: no answer from bluez".into()),
                }
            }
            text += "; pairing, visibility";
        } else {
            text += "; visibility; no bluez, so no pairing";
        }
        if !silent.is_empty() {
            text += "; visibility of an adapter not checked: no answer";
        }
        g.log.status(BLUETOOTH, text);
    }

    fn check_visible(&mut self, g: &mut Guard, visible: bool, now: f64) {
        if !visible {
            self.visible_since = None;
        } else if now - *self.visible_since.get_or_insert(now) >= VISIBLE {
            g.report_again(BLUETOOTH, "This computer has been visible to every device nearby for 5 minutes".into());
            // Not again before it was hidden.
            self.visible_since = Some(f64::INFINITY);
        }
    }

    /// Looks for new USB devices. This is cheap enough for every second, which matters, because one
    /// that types needs no longer than a few.
    pub fn look_at_usb(&mut self, g: &mut Guard, sys: &Path) {
        let first = g.first_look("usb");
        let places = usb::places(sys);
        let mut done = Vec::new();
        self.usb.retain(|place, device| {
            let there = places.contains(place);
            if !there {
                // It was only there for a moment.
                done.extend(device.1.take());
            }
            there
        });
        for place in places {
            match self.usb.get_mut(&place) {
                None => {
                    // The kernel needs a moment to make a keyboard of it.
                    let device = usb::read(sys, &place.0);
                    if first {
                        done.extend(device.clone());
                    }
                    self.usb.insert(place, (0, device));
                }
                Some((looks, device)) if *looks < USB_LOOKS => {
                    *looks += 1;
                    *device = usb::read(sys, &place.0).or(device.take());
                    // Drivers can take a while, but a keyboard can't wait.
                    if device.as_ref().is_some_and(|d| d.keyboard) || looks.is_multiple_of(USB_LOOKS / 2) {
                        done.extend(device.clone());
                    }
                    if *looks == USB_LOOKS {
                        *device = None;
                    }
                }
                Some(_) => {}
            }
        }
        for d in done {
            check_usb(g, &d, first);
        }
        g.log.status(USB, "new devices, keyboards".into());
    }
}

fn check_usb(g: &mut Guard, d: &usb::Device, first: bool) {
    let powers = d.powers().join(", ");
    let key = format!("{} {}", d.id, d.serial);
    let known = g.log.memory.get("usb", &key).map(String::from);
    // One that is known and suddenly types is another matter.
    let old = known.as_deref().unwrap_or_default();
    if known.is_some() && d.powers().iter().all(|p| old.contains(p)) {
        return;
    }
    let as_what = if powers.is_empty() { String::new() } else { format!(" as {powers}") };
    if first || g.report_again(USB, format!("New device{as_what}: {} ({})", d.name, d.id)) {
        let all = if old.is_empty() || powers.contains(old) { powers } else { format!("{old}, {powers}") };
        g.log.memory.set("usb", &key, &all);
    }
}

/// `adapters` are those that the list of devices covers.
fn check_paired(g: &mut Guard, adapters: &[String], devices: &[Device]) {
    if adapters.is_empty() {
        return;
    }
    let first = g.first_look("paired");
    let known = g.log.memory.names("paired");
    // One that was removed is new when it comes back, but not one whose adapter is unplugged.
    for gone in known.iter().filter(|k| !devices.iter().any(|d| d.paired && d.address == **k)) {
        if g.log.memory.get("paired", gone).is_some_and(|a| adapters.iter().any(|b| a == b)) {
            g.log.memory.remove("paired", gone);
        }
    }
    for d in devices.iter().filter(|d| d.paired && !known.contains(&d.address)) {
        let what = if d.keyboard { "keyboard" } else { "device" };
        if first || g.report_again(BLUETOOTH, format!("New paired {what}: {} ({})", d.name, d.address)) {
            g.log.memory.set("paired", &d.address, &d.adapter);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn done(g: Guard) {
        fs::remove_dir_all(g.log.dir().parent().unwrap()).unwrap();
    }

    fn port(name: &str, program: Option<&str>, blocked: Option<bool>) -> Open {
        Open { key: name.into(), text: name.into(), pid: None, blocked, program: program.map(String::from) }
    }

    /// Two looks, as a port has to stay open.
    fn look(w: &mut Ways, g: &mut Guard, open: impl Fn() -> Vec<Open>) {
        for _ in 0..2 {
            w.compare(g, open(), &Recent::new());
        }
    }

    #[test]
    fn tells_of_a_new_port_only_where_it_is_unusual() {
        let mut g = Guard::for_test("unusual-ports");
        let mut w = Ways::default();
        look(&mut w, &mut g, || vec![port("there", Some("/usr/bin/syncthing"), None)]);
        // It has opened ports before. Python runs whatever it is given, so for it that says nothing.
        look(&mut w, &mut g, || vec![port("again", Some("/usr/bin/syncthing"), Some(false))]);
        look(&mut w, &mut g, || vec![port("first", Some("/usr/bin/python3"), None)]);
        look(&mut w, &mut g, || vec![port("second", Some("/usr/bin/python3"), None)]);
        look(&mut w, &mut g, || vec![port("temporary", Some("/tmp/x"), None)]);
        assert_eq!(g.found(), ["first", "second", "temporary"]);
        assert_eq!(g.noted(), ["again, a program that has opened ports before"]);
        done(g);
    }

    #[test]
    fn tells_of_a_port_once_the_firewall_lets_it_in() {
        let mut g = Guard::for_test("let-in-ports");
        let mut w = Ways::default();
        look(&mut w, &mut g, Vec::new);
        look(&mut w, &mut g, || vec![port("web", Some("/tmp/web"), Some(true))]);
        assert_eq!(g.found(), [""; 0]);
        assert_eq!(g.noted(), ["web, which the firewall blocks"]);
        // Not knowing the rules for a while, as right after a start, changes nothing.
        look(&mut w, &mut g, || vec![port("web", Some("/tmp/web"), None)]);
        assert_eq!(g.found(), [""; 0]);
        for _ in 0..2 {
            look(&mut w, &mut g, || vec![port("web", Some("/tmp/web"), Some(false))]);
        }
        assert_eq!(g.found(), ["web, which the firewall now lets in"]);
        done(g);
    }

    #[test]
    fn tells_of_ports_that_stay_open() {
        let mut g = Guard::for_test("open-ports");
        let mut w = Ways::default();
        let open = |names: &[&str]| -> Vec<Open> { names.iter().map(|n| port(n, None, None)).collect() };
        w.compare(&mut g, open(&["sshd"]), &Recent::new());
        // Gone by the next look.
        w.compare(&mut g, open(&["sshd", "test"]), &Recent::new());
        w.compare(&mut g, open(&["sshd", "web"]), &Recent::new());
        assert_eq!(g.found(), [""; 0]);
        for _ in 0..3 {
            w.compare(&mut g, open(&["sshd", "web"]), &Recent::new());
        }
        assert_eq!(g.found(), ["web"]);
        done(g);
    }

    #[test]
    fn knows_a_program_after_a_new_build() {
        for (a, b) in [
            ("/tmp/.mount_ChatAbCdEf/usr/bin/chat", "/tmp/.mount_ChatXyZaBc/usr/bin/chat"),
            ("/home/me/t/deps/web-0a1b2c3d4e5f6071", "/home/me/t/deps/web-ffeeddccbbaa0011"),
        ] {
            assert_eq!(steady(a), steady(b));
        }
        assert_ne!(steady("/usr/bin/a"), steady("/usr/bin/b"));
    }

    #[test]
    fn tells_of_new_devices() {
        let mut g = Guard::for_test("devices");
        let mut stick = usb::Device { name: "Stick".into(), id: "1:2".into(), serial: String::new(), keyboard: false, network: false, storage: true };
        check_usb(&mut g, &stick, true);
        check_usb(&mut g, &stick, false);
        stick.keyboard = true;
        check_usb(&mut g, &stick, false);
        check_usb(&mut g, &stick, false);
        let phone = Device { name: "Phone".into(), address: "AA".into(), adapter: "A1".into(), paired: true, ..Default::default() };
        let mut look = |adapter: &str, all: &[Device]| check_paired(&mut g, &[adapter.to_string()], all);
        look("A1", &[]);
        look("A1", std::slice::from_ref(&phone));
        look("A1", std::slice::from_ref(&phone));
        // The adapter is unplugged for a while.
        look("B2", &[]);
        look("A1", std::slice::from_ref(&phone));
        let mut w = Ways::default();
        for (visible, now) in [(true, 0.0), (true, 200.0), (false, 250.0), (true, 260.0), (true, 560.0), (true, 900.0)] {
            w.check_visible(&mut g, visible, now);
        }
        assert_eq!(g.found(), [
            "New device as keyboard, storage: Stick (1:2)",
            "New paired device: Phone (AA)",
            "This computer has been visible to every device nearby for 5 minutes",
        ]);
        done(g);
    }
}
