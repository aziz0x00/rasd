use crate::guard::plain;
use crate::ways::bluetooth::{self, Adapter};
use crate::ways::network::{self, Network};
use crate::ways::firewall::{self, Access, Firewall};
use crate::ways::ports::{self, Owner, Owners, Reach};
use crate::ways::tunnels::{Tunnel, Tunnels};
use crate::ways::usb;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(3);
const DEVICES: u32 = 5;
const FIRST: Duration = Duration::from_millis(80);

#[derive(Clone, PartialEq, Eq)]
pub struct Port {
    pub tcp: bool,
    pub port: u16,
    pub addr: String,
    pub reach: Reach,
    pub access: Option<Access>,
    pub owner: Owner,
}

impl Port {
    pub fn word(&self) -> &'static str {
        self.access.map_or(self.reach.name(), Access::name)
    }
}

#[derive(Clone, Default)]
pub struct Ways {
    pub ports: Vec<Port>,
    pub firewall: Option<bool>,
    pub tunnels: Vec<Tunnel>,
    pub network: Option<Network>,
    pub adapters: Vec<(String, Option<Adapter>)>,
    pub paired: Vec<(String, bool)>,
    pub usb: Vec<(String, String, Option<bool>)>,
}

#[derive(Default)]
struct Looker {
    owners: Owners,
    tunnels: Tunnels,
    looks: u32,
    ways: Ways,
}

#[derive(Default)]
pub struct Outside {
    pub ways: Option<Ways>,
    looker: Option<Looker>,
    coming: Option<Receiver<(Ways, Option<Looker>)>>,
    asked: Option<Instant>,
}

impl Outside {
    pub fn look(&mut self) {
        if self.coming.is_none() && self.asked.is_none_or(|t| t.elapsed() >= EVERY) {
            let (send, coming) = mpsc::channel();
            let mut looker = self.looker.take().unwrap_or_default();
            thread::spawn(move || {
                looker.quick();
                let _ = send.send((looker.ways.clone(), None));
                if looker.looks.is_multiple_of(DEVICES) {
                    looker.slow();
                }
                looker.looks += 1;
                let _ = send.send((looker.ways.clone(), Some(looker)));
            });
            (self.coming, self.asked) = (Some(coming), Some(Instant::now()));
        }
        let Some(coming) = &self.coming else { return };
        let first = if self.ways.is_none() { coming.recv_timeout(FIRST).ok() } else { None };
        for (ways, looker) in first.into_iter().chain(coming.try_iter()).collect::<Vec<_>>() {
            self.ways = Some(ways);
            if looker.is_some() {
                (self.looker, self.coming) = (looker, None);
            }
        }
    }
}

impl Looker {
    fn quick(&mut self) {
        if let Ok(open) = ports::open() {
            self.owners.refresh(&open);
            let (rules, links) = (Firewall::read(), firewall::links());
            self.ways.firewall = rules.as_ref().and_then(|r| r.on(&links));
            let mut all: Vec<Port> = Vec::new();
            for p in &open {
                let addr = if p.addr.is_unspecified() { "any".into() } else { p.addr.to_string() };
                let access = (p.reach != Reach::Local).then(|| rules.as_ref().map_or(Access::Unknown, |r| r.of(p, &links)));
                let port = Port { tcp: p.tcp, port: p.port, addr, reach: p.reach, access, owner: self.owners.of(p) };
                let same = |a: &&mut Port| (a.tcp, a.port, &a.addr, a.reach, &a.owner) == (port.tcp, port.port, &port.addr, port.reach, &port.owner);
                match all.iter_mut().find(same) {
                    Some(there) => there.access = there.access.max(access),
                    None => all.push(port),
                }
            }
            let place = |p: &Port| {
                let reach = [Reach::Network, Reach::Discovery, Reach::Temporary, Reach::Local].iter().position(|o| *o == p.reach);
                (p.access.is_none(), std::cmp::Reverse(p.access), reach, !p.tcp, p.port)
            };
            all.sort_by(|a, b| (place(a), &a.addr).cmp(&(place(b), &b.addr)));
            self.ways.ports = all;
        }
        self.ways.tunnels = self.tunnels.look();
        let sys = Path::new("/sys");
        let device = |place: &Path| {
            let (d, built_in) = (usb::read(sys, place)?, usb::built_in(place));
            Some((plain(&d.name), d.powers().join(", "), built_in))
        };
        self.ways.usb = usb::places(sys).iter().filter_map(|p| device(&p.0)).collect();
        self.ways.usb.sort_by_key(|d| d.2.map_or(1, |built_in| 2 * built_in as u8));
    }

    fn slow(&mut self) {
        self.ways.network = Some(network::now());
        let adapter = |name: String| {
            let number = name.strip_prefix("hci")?.parse().ok()?;
            Some((name, bluetooth::adapter(number).ok()))
        };
        self.ways.adapters = bluetooth::links().into_iter().filter_map(adapter).collect();
        self.ways.paired.clear();
        if bluetooth::has_service() {
            let known = bluetooth::devices().unwrap_or_default().1.into_iter().filter(|d| d.paired || d.connected);
            self.ways.paired = known.map(|d| (plain(&d.name), d.connected)).collect();
            self.ways.paired.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        }
    }
}
