//! Tells when a new way into this computer opens: a port, a tunnel, a paired Bluetooth device, a
//! network that isn't what it was, or something plugged in.

use super::Guard;
use super::cause::Suspect;
use super::programs::without_numbers;
use crate::time;
use crate::ways::bluetooth::{self, Device};
use crate::ways::network::{self, Lock, Network};
use crate::ways::ports::{self, Owner, Owners, Port, Reach};
use crate::ways::tunnels::{Tunnel, Tunnels};
use crate::ways::usb;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const PORTS: &str = "Open ports";
pub const BLUETOOTH: &str = "Bluetooth";
pub const NETWORK: &str = "Network";
pub const USB: &str = "USB devices";

/// Seconds between looks at everything but USB.
pub const EVERY: f64 = 5.0;
/// Seconds between looks at paired devices while no connection comes or goes.
const PAIRED_EVERY: f64 = 60.0;
/// Seconds that Bluetooth may be visible. Settings make it so for up to three minutes to pair.
const VISIBLE: f64 = 300.0;
/// Looks at a new USB device, one each second, until it is known what the kernel made of it.
const USB_LOOKS: u8 = 10;
/// Seconds before the same takeover of a router's address is told again.
const MOVED_EVERY: i64 = 3600;
/// Seconds during which what a new network brings is remembered, because it doesn't come at once.
const SETTLING: i64 = 120;
/// A network with this many routers is in many places, as those of cafés and universities are.
const MANY: usize = 3;

#[derive(Default)]
pub struct Ways {
    owners: Owners,
    tunnels: Tunnels,
    /// What was open at the last look. What is gone by the next one isn't told.
    before: HashSet<String>,
    links: Vec<String>,
    next_paired: f64,
    visible_since: Option<f64>,
    network: Network,
    /// What is plugged in, how often it was looked at, and how it looked while it was new.
    usb: HashMap<(PathBuf, String), (u8, Option<usb::Device>)>,
}

/// Something open, by the name to remember it by.
struct Open {
    key: String,
    text: String,
    pid: Option<i32>,
}

/// A name or path without what is another after each start or build: numbers, hashes, and the
/// folder that an AppImage runs from.
fn steady(text: &str) -> String {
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

fn open_port(p: &Port, owner: &Owner) -> Open {
    let kind = if p.tcp { "TCP" } else { "UDP" };
    let path = owner.path.as_deref();
    // A program that lets the kernel pick has another port each time.
    let port = if p.picked { "any".to_string() } else { p.port.to_string() };
    let key = format!("{kind} {port} {} {}", steady(&owner.name), path.map(steady).unwrap_or_default());
    let at = if p.addr.is_unspecified() { String::new() } else { format!(" at {}", p.addr) };
    let from = path.map(|p| format!(": {p}")).unwrap_or_default();
    Open { key, text: format!("{} opened {kind} port {} to the network{at}{from}", owner.name, p.port), pid: owner.pid }
}

fn open_tunnel(t: &Tunnel) -> Open {
    let from = if t.public { "the internet" } else { "another computer" };
    let to = t.to.as_deref().unwrap_or("this computer");
    Open { key: format!("tunnel {} {to}", t.program), text: format!("{} opened a tunnel from {from} to {to}", t.program), pid: Some(t.pid) }
}

impl Ways {
    pub fn look(&mut self, g: &mut Guard) {
        self.look_at_ports(g);
        self.look_at_bluetooth(g);
        let now = network::now();
        // A connection is made step by step, so only what stays is looked at.
        if now == self.network {
            check_network(g, &now, None);
        } else {
            let before = std::mem::replace(&mut self.network, now);
            check_network(g, &self.network, Some(&before));
        }
        g.log.status(NETWORK, "Wi-Fi encryption, DNS servers, IPv4 gateway".into());
    }

    fn look_at_ports(&mut self, g: &mut Guard) {
        let ports = match ports::open() {
            Ok(ports) => ports,
            Err(e) => return g.log.status(PORTS, format!("not checked: {e}")),
        };
        self.owners.refresh(&ports);
        let ports = ports.iter().filter(|p| p.reach == Reach::Network);
        let owned = ports.map(|p| (p, self.owners.of(p)));
        let ports = owned.filter(|(_, o)| !o.path.as_deref().is_some_and(|p| g.allowed(p)));
        let mut open: Vec<Open> = ports.map(|(p, o)| open_port(p, &o)).collect();
        open.extend(self.tunnels.look().iter().map(open_tunnel));
        self.compare(g, open);
        g.log.status(PORTS, "TCP, UDP, tunnels, open 5 s or longer; firewall not readable".into());
    }

    fn compare(&mut self, g: &mut Guard, open: Vec<Open>) {
        let first = g.first_look("open");
        for o in &open {
            if g.log.memory.get("open", &o.key).is_some() || !first && !self.before.contains(&o.key) {
                continue;
            }
            let tell = |g: &mut Guard| g.report_again(PORTS, o.text.clone());
            let told = first || match o.pid {
                Some(pid) => g.blaming(Suspect::of(pid), tell),
                None => tell(g),
            };
            if told {
                g.log.memory.set("open", &o.key, if first { "before" } else { "told" });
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

/// `before` is what the last look saw, if that was something else.
fn check_network(g: &mut Guard, now: &Network, before: Option<&Network>) {
    let Some(name) = now.name() else { return };
    let place = name.strip_prefix("Wi-Fi ").unwrap_or("wired network").to_string();
    // The same connection, but another device answers for the router's address.
    if let (Some(old), Some(new)) = (before.and_then(|b| b.gateway.as_ref()), &now.gateway)
        && (&old.device, old.addr, &old.changes) == (&new.device, new.addr, &new.changes)
        && old.mac != new.mac
    {
        let last = |g: &Guard, mac: &str| g.log.memory.get("moved", &format!("{name} {mac}")).and_then(|t| t.parse::<i64>().ok());
        // When the right one answers again, that is no news.
        if last(g, &old.mac).is_none() && last(g, &new.mac).is_none_or(|t| (time::now() - t).abs() >= MOVED_EVERY) {
            let text = format!("{place}: gateway {} moved from {} to {} while connected", new.addr, old.mac, new.mac);
            if g.report_again(NETWORK, text) {
                g.log.memory.set("moved", &format!("{name} {}", new.mac), &time::now().to_string());
            }
        }
        remember_gateway(g, &name, &new.mac);
    }
    if before.is_some() {
        return;
    }
    let first = g.first_look("network");
    if let Some(wifi) = &now.wifi
        && wifi.lock != Lock::Good
    {
        let how = if wifi.lock == Lock::Open { "no encryption" } else { "WEP, which is broken" };
        if first {
            g.log.memory.set_reported(&format!("{NETWORK} open {name}"), time::now());
        } else {
            g.report(NETWORK, &format!("open {name}"), format!("{place}: Wi-Fi with {how}"));
        }
    }
    let since = g.log.memory.get("network", &name).and_then(|t| t.parse::<i64>().ok());
    if since.is_none() {
        g.log.memory.set("network", &name, &time::now().to_string());
    }
    let settling = since.is_none_or(|t| (time::now() - t).abs() < SETTLING);
    if let Some(gateway) = &now.gateway {
        let known: Vec<String> = known_gateways(g, &name);
        if !known.contains(&gateway.mac) {
            let told = settling || known.is_empty() || known.len() >= MANY || {
                let text = format!("{place}: new gateway {} with address {}, before {}", gateway.mac, gateway.addr, known.join(", "));
                g.report_again(NETWORK, text)
            };
            if told {
                remember_gateway(g, &name, &gateway.mac);
            }
        }
    }
    let prefixes = network::own_prefixes();
    for server in &now.dns {
        let server = match server {
            // Providers hand out new addresses all the time, and the router has one of them.
            IpAddr::V6(a) if a.octets().first_chunk().is_some_and(|p| prefixes.contains(p)) => continue,
            // A phone that shares its connection has another address each time.
            a if now.gateway.as_ref().is_some_and(|g| *a == g.addr) => continue,
            a => a.to_string(),
        };
        let key = format!("{name} {server}");
        if g.log.memory.get("dns", &key).is_some() {
            continue;
        }
        // One that was told of in one network is no news in the next, as with those of a VPN.
        let told = settling || g.report(NETWORK, &format!("dns {server}"), format!("{place}: new DNS server {server}"));
        if told {
            g.log.memory.set("dns", &key, "yes");
        }
    }
}

fn known_gateways(g: &Guard, name: &str) -> Vec<String> {
    let known = g.log.memory.get("gateway", name).unwrap_or_default();
    known.split(' ').filter(|m| !m.is_empty()).map(String::from).collect()
}

fn remember_gateway(g: &mut Guard, name: &str, mac: &str) {
    let mut known = known_gateways(g, name);
    if known.len() < MANY && !known.iter().any(|m| m == mac) {
        known.push(mac.to_string());
        g.log.memory.set("gateway", name, &known.join(" "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ways::network::{Gateway, Wifi};
    use std::fs;

    fn done(g: Guard) {
        fs::remove_dir_all(g.log.dir().parent().unwrap()).unwrap();
    }

    #[test]
    fn tells_of_ports_that_stay_open() {
        let mut g = Guard::for_test("open-ports");
        let mut w = Ways::default();
        let open = |names: &[&str]| -> Vec<Open> { names.iter().map(|n| Open { key: n.to_string(), text: n.to_string(), pid: None }).collect() };
        w.compare(&mut g, open(&["sshd"]));
        // Gone by the next look.
        w.compare(&mut g, open(&["sshd", "test"]));
        w.compare(&mut g, open(&["sshd", "web"]));
        assert_eq!(g.found(), [""; 0]);
        for _ in 0..3 {
            w.compare(&mut g, open(&["sshd", "web"]));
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
    fn tells_of_strange_networks() {
        let mut g = Guard::for_test("networks");
        let net = |wifi: &str, lock, mac: &str, changes: &str, dns: &str| Network {
            wifi: Some(Wifi { name: wifi.into(), lock }),
            gateway: Some(Gateway { device: "wlan0".into(), addr: "10.0.0.1".parse().unwrap(), mac: mac.into(), changes: changes.into() }),
            dns: dns.split(' ').map(|d| d.parse().unwrap()).collect(),
        };
        let home = net("home", Lock::Good, "aa", "1", "10.0.0.1 1.1.1.1");
        check_network(&mut g, &home, None);
        // Long known by now.
        g.log.memory.set("network", "Wi-Fi home", "5");
        check_network(&mut g, &home, None);
        assert_eq!(g.found(), [""; 0]);
        let spoofed = net("home", Lock::Good, "bb", "1", "10.0.0.1 1.1.1.1");
        check_network(&mut g, &spoofed, Some(&home));
        check_network(&mut g, &spoofed, None);
        // The router and the other device take turns.
        check_network(&mut g, &home, Some(&spoofed));
        check_network(&mut g, &spoofed, Some(&home));
        assert_eq!(g.found(), ["home: gateway 10.0.0.1 moved from aa to bb while connected"]);
        check_network(&mut g, &net("home", Lock::Good, "cc", "3", "6.6.6.6"), None);
        check_network(&mut g, &net("cafe", Lock::Open, "dd", "5", "9.9.9.9"), None);
        check_network(&mut g, &net("cafe", Lock::Open, "dd", "5", "9.9.9.9"), None);
        // By now it is known to be in many places.
        check_network(&mut g, &net("home", Lock::Good, "ee", "7", "1.1.1.1"), None);
        assert_eq!(g.found()[1..], [
            "home: new gateway cc with address 10.0.0.1, before aa, bb",
            "home: new DNS server 6.6.6.6",
            "cafe: Wi-Fi with no encryption",
        ]);
        done(g);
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
