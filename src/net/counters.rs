use super::*;
use crate::kernel::bpf::{Reader, open_map};
use crate::row::App;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::time::SystemTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Owner {
    pub pid: i32,
    pub start: u64,
}

pub struct Origin {
    pub parents: [i32; 4],
    pub comm: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Peer {
    pub addr: IpAddr,
    pub port: u16,
    pub udp: bool,
    pub incoming: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Talk {
    pub app: App,
    pub peer: Peer,
    pub bytes: [u64; 2],
}

struct Seen<T> {
    bytes: [u64; 2],
    round: u64,
    more: T,
}

struct Tables {
    apps: OwnedFd,
    peers: OwnedFd,
    id: (u64, u64),
}

pub struct Counters {
    dir: PathBuf,
    tables: Option<Tables>,
    app_reader: Reader<APP_KEY, APP_VALUE>,
    apps: HashMap<Owner, Seen<App>>,
    peers: HashMap<(Owner, Peer), Seen<Option<App>>>,
    round: u64,
}

fn number<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&b[at..at + N]);
    out
}

fn both(v: &[u8]) -> [u64; 2] {
    [0, 8].map(|at| u64::from_ne_bytes(number(v, at)))
}

fn since(now: [u64; 2], before: [u64; 2]) -> [u64; 2] {
    if now[0] < before[0] || now[1] < before[1] { now } else { [now[0] - before[0], now[1] - before[1]] }
}

fn owner(key: &[u8]) -> Owner {
    Owner { pid: i32::from_ne_bytes(number(key, 0)), start: u64::from_ne_bytes(number(key, 8)) }
}

impl Counters {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Counters {
            dir: dir.into(),
            tables: None,
            app_reader: Reader::new(APPS),
            apps: HashMap::new(),
            peers: HashMap::new(),
            round: 0,
        }
    }

    pub fn since(&self) -> Option<SystemTime> {
        self.tables.as_ref()?;
        fs::metadata(app_pin(&self.dir)).ok()?.modified().ok()
    }

    pub fn is_on(&self) -> bool {
        [app_pin(&self.dir), peer_pin(&self.dir)].iter().all(|pin| open_map(pin).is_ok())
    }

    pub fn is_for_another(&self) -> bool {
        self.tables.is_none() && app_pin(&self.dir).exists()
    }

    pub fn apps(
        &mut self,
        mut app: impl FnMut(Owner, Option<&App>, Origin) -> App,
        mut used: impl FnMut(&App, [u64; 2]),
    ) -> bool {
        let id = fs::metadata(app_pin(&self.dir)).ok().map(|m| (m.dev(), m.ino()));
        let same = id.is_some() && id == self.tables.as_ref().map(|t| t.id);
        if !same {
            self.apps.clear();
            self.peers.clear();
            self.tables = id.and_then(|id| {
                let (apps, peers) = (open_map(&app_pin(&self.dir)), open_map(&peer_pin(&self.dir)));
                Some(Tables { apps: apps.ok()?, peers: peers.ok()?, id })
            });
        }
        let Some(tables) = &self.tables else { return false };
        self.round += 1;
        let (round, seen) = (self.round, &mut self.apps);
        let read = self.app_reader.read(&tables.apps, |k, v| {
            let (owner, bytes) = (owner(k), both(v));
            let old = seen.get_mut(&owner);
            if let Some(s) = old.filter(|s| s.bytes == bytes) {
                s.round = round;
                return;
            }
            let comm = v[32..].split(|b| *b == 0).next().unwrap_or_default();
            let origin = Origin {
                parents: [16, 20, 24, 28].map(|at| i32::from_ne_bytes(number(v, at))),
                comm: String::from_utf8_lossy(comm).into_owned(),
            };
            let old = seen.get(&owner);
            let name = app(owner, old.map(|s| &s.more), origin);
            let new = since(bytes, old.map_or([0; 2], |s| s.bytes));
            if same {
                used(&name, new);
            }
            seen.insert(owner, Seen { bytes, round, more: name });
        });
        if read.is_ok() {
            self.apps.retain(|_, s| s.round == round);
        }
        if !same {
            self.read_peers(true);
        }
        same && read.is_ok()
    }

    pub fn total_apps(&self) -> HashMap<App, [u64; 2]> {
        let mut out: HashMap<App, [u64; 2]> = HashMap::new();
        for s in self.apps.values() {
            let t = out.entry(s.more.clone()).or_default();
            *t = [t[0] + s.bytes[0], t[1] + s.bytes[1]];
        }
        out
    }

    pub fn total_talks(&self) -> Vec<Talk> {
        self.talks_of(|_| true)
    }

    pub fn talks_of(&self, is: impl Fn(Owner) -> bool) -> Vec<Talk> {
        let all = self.peers.iter().filter(|((o, _), _)| is(*o)).filter_map(|((owner, peer), s)| {
            let app = self.apps.get(owner).map(|a| &a.more).or(s.more.as_ref())?;
            Some(Talk { app: app.clone(), peer: *peer, bytes: s.bytes })
        });
        merge(all)
    }

    pub fn talks(&mut self) -> Vec<Talk> {
        self.read_peers(false)
    }

    fn read_peers(&mut self, first: bool) -> Vec<Talk> {
        let Some(tables) = &self.tables else { return Vec::new() };
        self.round += 1;
        let (round, apps, seen) = (self.round, &self.apps, &mut self.peers);
        let mut new = Vec::new();
        let read = Reader::<PEER_KEY, PEER_VALUE>::new(PEERS).read(&tables.peers, |k, v| {
            let (owner, bytes) = (owner(k), both(v));
            let peer = Peer {
                addr: Ipv6Addr::from(number::<16>(k, 16)).to_canonical(),
                port: u16::from_ne_bytes(number(k, 4)),
                udp: k[6] != 0,
                incoming: k[7] != 0,
            };
            let old = seen.get_mut(&(owner, peer));
            let app = apps.get(&owner).map(|s| &s.more).or(old.as_ref().and_then(|s| s.more.as_ref()));
            let app = app.cloned();
            if app.is_none() && !first {
                if let Some(s) = old {
                    s.round = round;
                }
                return;
            }
            let before = old.map(|s| s.bytes);
            if let Some(app) = app.as_ref().filter(|_| !first && before != Some(bytes)) {
                new.push(Talk { app: app.clone(), peer, bytes: since(bytes, before.unwrap_or_default()) });
            }
            seen.insert((owner, peer), Seen { bytes, round, more: app });
        });
        if read.is_ok() {
            seen.retain(|_, s| s.round == round);
        }
        merge(new)
    }
}

pub fn merge(talks: impl IntoIterator<Item = Talk>) -> Vec<Talk> {
    let mut sum: HashMap<(App, Peer), [u64; 2]> = HashMap::new();
    for t in talks {
        let s = sum.entry((t.app, t.peer)).or_default();
        *s = [s[0].saturating_add(t.bytes[0]), s[1].saturating_add(t.bytes[1])];
    }
    sum.into_iter().map(|((app, peer), bytes)| Talk { app, peer, bytes }).collect()
}
