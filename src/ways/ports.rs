//! Which ports are open, to whom, and which program opened them.

use super::netlink::{Netlink, attrs, u32_at};
use super::{args, pids, text};
use crate::app;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Who can get to a port, if no firewall is in the way. Only root may read the firewall's rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    Network,
    /// Only what is sent to a whole group of devices, which is how they find each other.
    Discovery,
    /// A UDP port that the kernel picked, most often to send something and hear the answer.
    Temporary,
    /// Only programs on this computer.
    Local,
}

impl Reach {
    pub fn name(self) -> &'static str {
        match self {
            Reach::Network => "network",
            Reach::Discovery => "discovery",
            Reach::Temporary => "temporary",
            Reach::Local => "local",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub tcp: bool,
    pub port: u16,
    pub addr: IpAddr,
    pub reach: Reach,
    /// Whether the number is one of those that the kernel picks, so that it is another each time.
    pub picked: bool,
    /// The other side, of a connection that waits for its answer.
    pub peer: IpAddr,
    socket: u64,
    /// Zero if the kernel didn't say.
    cgroup: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    /// The program, script or service.
    pub name: String,
    /// The program's file, where that may be known.
    pub path: Option<String>,
    /// The process that has it open, or the first one of the service.
    pub pid: Option<i32>,
}

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const CGROUP_ID: u16 = 21;
const LISTENING: u32 = 1 << 10;
/// Waiting for the other side's first answer.
const ASKING: u32 = 1 << 2;
/// What the kernel calls a UDP socket that isn't tied to one other side.
const UNCONNECTED: u32 = 1 << 7;
const LOOPBACK: u32 = 1;
/// How a computer asks for its own address, over IPv4 and IPv6.
const DHCP: [u16; 2] = [68, 546];

/// Every open port.
pub fn open() -> io::Result<Vec<Port>> {
    let range = text("/proc/sys/net/ipv4/ip_local_port_range");
    let mut range = range.split_whitespace().filter_map(|n| n.parse().ok());
    let range = (range.next().unwrap_or(32768), range.next().unwrap_or(60999));
    let netlink = Netlink::open(libc::NETLINK_SOCK_DIAG)?;
    let mut out = Vec::new();
    for (tcp, states) in [(true, LISTENING), (false, UNCONNECTED)] {
        for family in [libc::AF_INET, libc::AF_INET6] {
            let protocol = if tcp { libc::IPPROTO_TCP } else { libc::IPPROTO_UDP };
            let mut ask = vec![family as u8, protocol as u8, 0, 0];
            ask.extend(states.to_ne_bytes());
            ask.extend([0; 48]);
            let asked = netlink.ask(SOCK_DIAG_BY_FAMILY, true, &ask, |b| out.extend(read(b, tcp, range)));
            // A kernel without IPv6 has no such ports.
            if family == libc::AF_INET {
                asked?;
            }
        }
    }
    out.sort_by_key(|p| (p.reach, !p.tcp, p.port, p.addr));
    Ok(out)
}

/// The connections to other computers that got no answer yet, by the port on this side.
pub fn unanswered() -> io::Result<Vec<Port>> {
    let mut ask = vec![libc::AF_INET as u8, libc::IPPROTO_TCP as u8, 0, 0];
    ask.extend(ASKING.to_ne_bytes());
    ask.extend([0; 48]);
    let mut out = Vec::new();
    Netlink::open(libc::NETLINK_SOCK_DIAG)?.ask(SOCK_DIAG_BY_FAMILY, true, &ask, |b| out.extend(read(b, true, (0, 0))))?;
    Ok(out)
}

fn read(b: &[u8], tcp: bool, range: (u16, u16)) -> Option<Port> {
    let port = u16::from_be_bytes(*b.get(4..)?.first_chunk()?);
    let addr = b.get(8..)?.first_chunk::<16>()?;
    let addr = match b[0] as i32 {
        libc::AF_INET => IpAddr::from(Ipv4Addr::from(*addr.first_chunk()?)),
        _ => Ipv6Addr::from(*addr).to_canonical(),
    };
    let peer = b.get(24..)?.first_chunk::<16>()?;
    let peer = match b[0] as i32 {
        libc::AF_INET => IpAddr::from(Ipv4Addr::from(*peer.first_chunk()?)),
        _ => Ipv6Addr::from(*peer).to_canonical(),
    };
    let device = u32_at(b, 40)?;
    let socket = u32_at(b, 68)?.into();
    let cgroup = attrs(b.get(72..)?).find(|a| a.0 == CGROUP_ID);
    let cgroup = cgroup.and_then(|a| Some(u64::from_ne_bytes(*a.1.first_chunk()?))).unwrap_or(0);
    let picked = (range.0..=range.1).contains(&port);
    let reach = reach(tcp, addr, port, device, picked);
    (port != 0).then_some(Port { tcp, port, addr, reach, picked, peer, socket, cgroup })
}

fn reach(tcp: bool, addr: IpAddr, port: u16, device: u32, picked: bool) -> Reach {
    if addr.is_loopback() || device == LOOPBACK {
        Reach::Local
    } else if addr.is_multicast() {
        Reach::Discovery
    } else if !tcp && (picked || DHCP.contains(&port)) {
        Reach::Temporary
    } else {
        Reach::Network
    }
}

/// Finds the owners of ports, and remembers them for as long as the port is open.
#[derive(Default)]
pub struct Owners {
    known: HashMap<u64, Owner>,
}

impl Owners {
    /// Looks for the owners that aren't known yet. That takes some milliseconds, so without a new
    /// port nothing is done.
    pub fn refresh(&mut self, ports: &[Port]) {
        self.known.retain(|s, _| ports.iter().any(|p| p.socket == *s));
        let mut new: Vec<&Port> = ports.iter().filter(|p| !self.known.contains_key(&p.socket)).collect();
        if new.is_empty() {
            return;
        }
        // Only one's own processes show their sockets, or everyone's to root.
        for pid in pids() {
            for e in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
                let Ok(to) = fs::read_link(e.path()) else { continue };
                let socket = to.to_str().and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok());
                let Some(i) = socket.and_then(|s: u64| new.iter().position(|p| p.socket == s)) else { continue };
                self.known.insert(new.swap_remove(i).socket, program(pid));
            }
            if new.is_empty() {
                return;
            }
        }
        // For the others, the kernel tells the unit.
        let mut units = HashMap::new();
        list_units(Path::new("/sys/fs/cgroup"), 0, &mut units);
        for p in new {
            let owner = units.get(&p.cgroup).and_then(|dir| service(dir));
            let owner = owner.unwrap_or_else(unknown);
            self.known.insert(p.socket, owner);
        }
    }

    pub fn of(&self, port: &Port) -> Owner {
        self.known.get(&port.socket).cloned().unwrap_or_else(unknown)
    }
}

fn unknown() -> Owner {
    Owner { name: "unknown".into(), path: None, pid: None }
}

fn program(pid: i32) -> Owner {
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned());
    // An update replaced the file while the program runs.
    let path = path.map(|p| p.strip_suffix(" (deleted)").unwrap_or(&p).to_string());
    let name = app::program_name(path.as_deref(), &text(format!("/proc/{pid}/comm")), || args(pid).into_iter().nth(1));
    Owner { name, path, pid: Some(pid) }
}

fn list_units(dir: &Path, depth: usize, out: &mut HashMap<u64, PathBuf>) {
    const DEEPEST: usize = 10;
    let Ok(m) = fs::metadata(dir) else { return };
    out.insert(m.ino(), dir.to_path_buf());
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if depth < DEEPEST && e.file_type().is_ok_and(|t| t.is_dir()) {
            list_units(&e.path(), depth + 1, out);
        }
    }
}

/// The service that a unit's folder belongs to, or else the program in it if there is one alone.
fn service(dir: &Path) -> Option<Owner> {
    let pids = text(dir.join("cgroup.procs"));
    let mut pids = pids.lines().filter_map(|l| l.parse().ok());
    let unit = dir.ancestors().find_map(|d| d.file_name()?.to_str()?.strip_suffix(".service"));
    if let Some(name) = unit.filter(|u| !u.starts_with("user@")) {
        return Some(Owner { name: name.to_string(), path: None, pid: pids.next() });
    }
    match (pids.next(), pids.next()) {
        (Some(pid), None) => Some(program(pid)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    #[test]
    fn tells_who_can_get_in() {
        for (tcp, addr, port, device, want) in [
            (true, "0.0.0.0", 22, 0, Reach::Network),
            (true, "::", 40000, 0, Reach::Network),
            (true, "192.168.1.5", 80, 0, Reach::Network),
            (true, "127.0.0.54", 53, 0, Reach::Local),
            (false, "0.0.0.0", 53, LOOPBACK, Reach::Local),
            (true, "::1", 631, 0, Reach::Local),
            (false, "224.0.0.251", 5353, 0, Reach::Discovery),
            (false, "0.0.0.0", 40000, 0, Reach::Temporary),
            (false, "fe80::1", 546, 3, Reach::Temporary),
            (false, "0.0.0.0", 21027, 0, Reach::Network),
        ] {
            assert_eq!(reach(tcp, addr.parse().unwrap(), port, device, port == 40000), want, "{addr} {port}");
        }
    }

    #[test]
    fn finds_our_own_ports() {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("[::1]:0").or_else(|_| UdpSocket::bind("127.0.0.1:0")).unwrap();
        let ports = open().unwrap();
        let mut owners = Owners::default();
        owners.refresh(&ports);
        for (is_tcp, addr) in [(true, tcp.local_addr().unwrap()), (false, udp.local_addr().unwrap())] {
            let port = ports.iter().find(|p| (p.tcp, p.port, p.addr) == (is_tcp, addr.port(), addr.ip())).unwrap();
            assert_eq!(port.reach, Reach::Local);
            let me = std::env::current_exe().unwrap();
            assert_eq!(owners.of(port).path.as_deref(), me.to_str());
        }
    }
}
