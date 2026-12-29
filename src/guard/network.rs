use super::Guard;
use super::cause::Suspect;
use crate::time;
use crate::ways::logins;
use crate::ways::network::{self, Gateway, Lock, Neighbor, Network, is_far};
use crate::ways::ports::{self, Owners};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;

pub const NETWORK: &str = "Network";
pub const LOGINS: &str = "Logins from outside";

const AGAIN: i64 = 24 * 3600;
const TRIAL: f64 = 300.0;
const SETTLING: i64 = 120;
const JOINING: f64 = 30.0;
const MANY: usize = 3;
const SEARCH_IN: i64 = 200;
const SEARCH_OUT: usize = 32;

struct Connection {
    name: String,
    device: String,
    changes: String,
    since: f64,
    watched: Vec<(IpAddr, String)>,
    gateways: Vec<IpAddr>,
    trial: Vec<String>,
}

impl Connection {
    fn card(&self) -> Option<u32> {
        self.changes.split(' ').next()?.parse().ok()
    }

    fn is_of(&self, g: &Gateway) -> bool {
        (&self.device, &self.changes) == (&g.device, &g.changes)
    }
}

#[derive(Default)]
pub struct Networks {
    before: Network,
    connection: Option<Connection>,
    refused: Option<i64>,
    redirects: Option<u64>,
    received: Option<(i64, i64)>,
    missing: HashSet<IpAddr>,
    owners: Owners,
}

fn place(name: &str) -> &str {
    name.strip_prefix("Wi-Fi ").unwrap_or("wired network")
}

fn is_due(g: &mut Guard, key: &str) -> bool {
    let last = g.log.memory.get("told", key).and_then(|t| t.parse::<i64>().ok());
    let due = last.is_none_or(|t| (time::now() - t).abs() >= AGAIN);
    if due {
        g.log.memory.set("told", key, &time::now().to_string());
    }
    due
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

impl Networks {
    pub fn look(&mut self, g: &mut Guard) {
        let (now, near) = network::look();
        self.compare(g, now, &near);
        self.look_for_searches(g, &near);
        g.log.status(NETWORK, "routers, DNS servers, Wi-Fi encryption, port scans of hundreds; none that a firewall drops".into());
        look_at_logins(g, Path::new("/run"));
    }

    fn compare(&mut self, g: &mut Guard, now: Network, near: &[Neighbor]) {
        self.check_moved(g, &now, near);
        if now == self.before
            && let (Some(first), Some(name)) = (&now.gateway, now.name())
        {
            if !self.connection.as_ref().is_some_and(|c| c.is_of(first)) {
                let (device, changes) = (first.device.clone(), first.changes.clone());
                let since = time::awake();
                self.connection = Some(Connection { name, device, changes, since, watched: Vec::new(), gateways: Vec::new(), trial: Vec::new() });
            }
            if let Some(c) = &mut self.connection {
                check(g, c, &now, near);
            }
        }
        self.before = now;
    }

    fn check_moved(&mut self, g: &mut Guard, now: &Network, near: &[Neighbor]) {
        let still = |c: &&mut Connection| now.gateway.as_ref().is_some_and(|g| c.is_of(g));
        let Some(c) = self.connection.as_mut().filter(still) else { return };
        let routers = now.gateways().filter(|n| c.is_of(n)).map(|n| (n.addr, n.mac.clone()));
        let servers = near.iter().filter(|n| now.dns.contains(&n.addr) && c.card() == Some(n.card));
        let all: Vec<(IpAddr, String)> = routers.chain(servers.filter_map(|n| Some((n.addr, n.mac.clone()?)))).collect();
        for (addr, mac) in all {
            let Some(old) = c.watched.iter_mut().find(|o| o.0 == addr) else {
                c.watched.push((addr, mac));
                continue;
            };
            if old.1 == mac {
                continue;
            }
            let from = std::mem::replace(&mut old.1, mac.clone());
            let back = known_gateways(g, &c.name).contains(&mac) && !c.trial.contains(&from);
            c.trial.retain(|m| *m != from && *m != mac);
            if !back && is_due(g, &format!("moved {} {addr}", c.name)) {
                g.report_again(NETWORK, format!("{}: {addr} moved from {from} to {mac} while connected", place(&c.name)));
            }
        }
    }

    fn look_for_searches(&mut self, g: &mut Guard, near: &[Neighbor]) {
        let refused = network::refused();
        let more = refused.zip(self.refused).map_or(0, |(now, before)| now - before);
        self.refused = refused;
        let received = network::received();
        let (own, others) = received.zip(self.received).map_or((0, 0), |(now, then)| (now.0 - then.0, now.1 - then.1));
        self.received = received;
        let outside = (more - own).min(others.max(0));
        if outside >= SEARCH_IN && is_due(g, "scan in") {
            let text = format!("{outside} connections from outside were refused within seconds, as when another computer tries many ports of this one");
            if self.before.gateway.as_ref().is_some_and(|g| is_far(g.addr, 32)) {
                g.note(NETWORK, "scan in", text);
            } else {
                g.report_again(NETWORK, text);
            }
        }
        if outside < SEARCH_IN && more >= SEARCH_IN && is_due(g, "refused") {
            g.note(NETWORK, "refused", format!("{more} connections were refused within seconds, which programs here may have done"));
        }
        let card = self.before.gateway.as_ref().and_then(|g| g.changes.split(' ').next()?.parse::<u32>().ok());
        let missing: HashSet<IpAddr> = near.iter().filter(|n| n.mac.is_none() && n.addr.is_ipv4() && Some(n.card) == card).map(|n| n.addr).collect();
        let new: HashSet<IpAddr> = missing.difference(&self.missing).copied().collect();
        self.missing = missing;
        if new.len() >= SEARCH_OUT {
            self.tell_of_search(g, &new);
        }
        let redirects = network::redirects();
        if self.redirects.replace(redirects).is_some_and(|before| redirects > before)
            && let Some(c) = &self.connection
        {
            g.note(NETWORK, &format!("redirect {}", c.name), format!("{}: a router said to send elsewhere (ICMP redirect)", place(&c.name)));
        }
    }

    fn tell_of_search(&mut self, g: &mut Guard, missing: &HashSet<IpAddr>) {
        if !is_due(g, "scan out") {
            return;
        }
        let mut trying = ports::unanswered().unwrap_or_default();
        trying.retain(|p| missing.contains(&p.peer));
        trying.truncate(1);
        self.owners.refresh(&trying);
        let owner = trying.first().map(|p| self.owners.of(p));
        let who = owner.as_ref().map_or("A program", |o| &o.name).to_string();
        let count = missing.len();
        let tell = |g: &mut Guard| g.report_again(NETWORK, format!("{who} searches the network for computers: {count} addresses that nobody has"));
        match owner.and_then(|o| o.pid) {
            Some(pid) => g.blaming(Suspect::of(pid), tell),
            None => tell(g),
        };
    }
}

fn check(g: &mut Guard, c: &mut Connection, now: &Network, near: &[Neighbor]) {
    let first = g.first_look("network");
    check_lock(g, c, now, first);
    let since = g.log.memory.get("network", &c.name).and_then(|t| t.parse::<i64>().ok());
    if since.is_none() {
        g.log.memory.set("network", &c.name, &time::now().to_string());
    }
    let settling = since.is_none_or(|t| (time::now() - t).abs() < SETTLING);
    check_gateways(g, c, now, near, settling);
    check_dns(g, c, now, near, settling);
}

fn check_lock(g: &mut Guard, c: &Connection, now: &Network, first: bool) {
    let Some(wifi) = &now.wifi else { return };
    let how = match wifi.lock {
        Lock::Good => return g.log.memory.set("lock", &c.name, "good"),
        Lock::Open => "no encryption",
        Lock::Wep => "WEP, which is broken",
    };
    let text = format!("{}: Wi-Fi with {how}", place(&c.name));
    if g.log.memory.get("lock", &c.name).is_some() {
        if is_due(g, &format!("lock {}", c.name)) {
            g.report_again(NETWORK, format!("{text}, but it had a good one before"));
        }
    } else if !first {
        g.note(NETWORK, &format!("open {}", c.name), text);
    }
}

fn check_gateways(g: &mut Guard, c: &mut Connection, now: &Network, near: &[Neighbor], settling: bool) {
    let joining = time::awake() - c.since < JOINING;
    for new in now.gateways() {
        if c.gateways.contains(&new.addr) {
            continue;
        }
        let joined = joining && !c.gateways.iter().any(|o| o.is_ipv4() == new.addr.is_ipv4());
        c.gateways.push(new.addr);
        let known = known_gateways(g, &c.name);
        if known.contains(&new.mac) || c.trial.contains(&new.mac) || known.len() >= MANY {
            continue;
        }
        if !settling && !known.is_empty() {
            let text = format!("{}: new gateway {} with address {}, before {}", place(&c.name), new.mac, new.addr, known.join(", "));
            let beside = now.gateways().any(|o| known.contains(&o.mac));
            let double = near.iter().any(|n| n.addr.is_ipv4() && n.addr != new.addr && n.mac.as_ref() == Some(&new.mac));
            if joined && !beside && !double {
                c.trial.push(new.mac.clone());
                g.note(NETWORK, &format!("gateway {} {}", c.name, new.mac), text);
                continue;
            } else if !g.report_again(NETWORK, text) {
                c.gateways.pop();
                continue;
            }
        }
        remember_gateway(g, &c.name, &new.mac);
    }
    if time::awake() - c.since >= TRIAL {
        for mac in std::mem::take(&mut c.trial) {
            remember_gateway(g, &c.name, &mac);
        }
    }
}

fn check_dns(g: &mut Guard, c: &Connection, now: &Network, near: &[Neighbor], settling: bool) {
    let known = known_gateways(g, &c.name);
    let elsewhere = time::awake() - c.since < JOINING && !now.gateways().any(|g| known.contains(&g.mac));
    let prefixes = network::own_prefixes();
    for server in &now.dns {
        let ours = matches!(server, IpAddr::V6(a) if a.octets().first_chunk().is_some_and(|p| prefixes.contains(p)));
        let macs = |a: &IpAddr| near.iter().find(|n| n.addr == *a).and_then(|n| n.mac.as_ref());
        let another = macs(server).filter(|m| ours && !now.gateways().any(|g| g.mac == **m));
        if ours && another.is_none() || now.gateways().any(|g| g.addr == *server) {
            continue;
        }
        let key = format!("{} {}", c.name, another.cloned().unwrap_or_else(|| server.to_string()));
        if g.log.memory.get("dns", &key).is_some() || network::is_inside(*server) {
            continue;
        }
        let text = format!("{}: new DNS server {server}", place(&c.name));
        let told = settling
            || if elsewhere { g.note(NETWORK, &format!("dns {server}"), text) } else { g.report(NETWORK, &format!("dns {server}"), text) };
        if told {
            g.log.memory.set("dns", &key, "yes");
        }
    }
}

fn steady(from: &str) -> String {
    match from.split('%').next().and_then(|a| a.parse::<Ipv6Addr>().ok()).map(|a| a.to_canonical()) {
        Some(IpAddr::V6(a)) if a.segments()[0] & 0xffc0 != 0xfe80 => {
            let [a, b, c, d, ..] = a.segments();
            format!("{}/64", Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        Some(a) => a.to_string(),
        None => from.to_string(),
    }
}

fn look_at_logins(g: &mut Guard, run: &Path) {
    let Some(logins) = logins::from_outside(run) else {
        return g.log.status(LOGINS, "off: needs systemd".into());
    };
    let first = g.first_look("logins");
    for l in logins {
        let key = format!("{} {}", l.user, steady(&l.from));
        if g.log.memory.get("login", &key).is_none()
            && (first || g.report_again(LOGINS, format!("{} logged in from {} with {}, for the first time from there", l.user, l.from, l.service)))
        {
            g.log.memory.set("login", &key, "yes");
        }
    }
    g.log.status(LOGINS, "from new places, if longer than 5 s; no failed ones".into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ways::network::Wifi;
    use std::fs;

    fn done(g: Guard) {
        fs::remove_dir_all(g.log.dir().parent().unwrap()).unwrap();
    }

    fn net(wifi: &str, lock: Lock, mac: &str, changes: &str) -> Network {
        let gateway = Gateway { device: "wlan0".into(), addr: "10.0.0.1".parse().unwrap(), mac: mac.into(), changes: changes.into() };
        Network { wifi: Some(Wifi { name: wifi.into(), lock }), gateway: Some(gateway), ..Default::default() }
    }

    fn join(g: &mut Guard, n: &mut Networks, net: &Network) {
        n.compare(g, net.clone(), &[]);
        n.compare(g, net.clone(), &[]);
    }

    #[test]
    fn tells_of_strange_networks() {
        let mut g = Guard::for_test("networks");
        let mut n = Networks::default();
        let home = net("home", Lock::Good, "aa", "1");
        join(&mut g, &mut n, &home);
        g.log.memory.set("network", "Wi-Fi home", "5");
        let spoofed = net("home", Lock::Good, "bb", "1");
        for now in [&spoofed, &spoofed, &home, &spoofed] {
            n.compare(&mut g, now.clone(), &[]);
        }
        let mut found = vec!["home: 10.0.0.1 moved from aa to bb while connected"];
        assert_eq!(g.found(), found);
        join(&mut g, &mut n, &net("home", Lock::Good, "cc", "3"));
        join(&mut g, &mut n, &net("cafe", Lock::Open, "dd", "5"));
        assert_eq!(g.found(), found);
        join(&mut g, &mut n, &net("home", Lock::Open, "cc", "7"));
        found.push("home: Wi-Fi with no encryption, but it had a good one before");
        assert_eq!(g.found(), found);
        let near = Neighbor::for_test("10.0.0.66", "ee");
        let taken = net("home", Lock::Good, "ee", "9");
        n.compare(&mut g, taken.clone(), std::slice::from_ref(&near));
        n.compare(&mut g, taken, &[near]);
        found.push("home: new gateway ee with address 10.0.0.1, before aa");
        assert_eq!(g.found(), found);
        assert_eq!(g.unnamed(), [""; 0]);
        done(g);
    }

    #[test]
    fn tells_of_logins_from_new_places() {
        let mut g = Guard::for_test("logins");
        let dir = g.log.dir().join("systemd/sessions");
        fs::create_dir_all(&dir).unwrap();
        let run = g.log.dir().to_path_buf();
        let login = |id: &str, from: &str| fs::write(dir.join(id), format!("USER=me\nREMOTE=1\nREMOTE_HOST={from}\nSERVICE=sshd\n")).unwrap();
        login("1", "10.0.0.8");
        look_at_logins(&mut g, &run);
        login("2", "10.0.0.8");
        login("3", "2001:db8:1:2:3::4");
        look_at_logins(&mut g, &run);
        login("4", "2001:db8:1:2:9::9");
        look_at_logins(&mut g, &run);
        assert_eq!(g.found(), ["me logged in from 2001:db8:1:2:3::4 with sshd, for the first time from there"]);
        assert_eq!(g.unnamed(), [""; 0]);
        done(g);
    }
}
