//! The network that this computer is on: its Wi-Fi, the router that everything goes through, and
//! the servers that turn names into addresses.

use super::netlink::{Netlink, attr, attrs, u16_at, u32_at};
use super::text;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    /// Nobody needs a password, and what is sent can be read by everyone nearby.
    Open,
    /// A lock that takes minutes to break.
    Wep,
    Good,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wifi {
    pub name: String,
    pub lock: Lock,
}

/// A device that passes on what is sent to the internet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gateway {
    pub device: String,
    pub addr: IpAddr,
    /// Which device answers for that address.
    pub mac: String,
    /// The network card, and how often it was disconnected or connected, to tell one connection
    /// from the next.
    pub changes: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Network {
    pub wifi: Option<Wifi>,
    /// The one that is used first, over IPv4 if there is one.
    pub gateway: Option<Gateway>,
    /// Others of the same network card, as for IPv6 or for a part of the internet.
    pub others: Vec<Gateway>,
    pub dns: Vec<IpAddr>,
}

impl Network {
    /// What to remember it by. Networks over cable have no name, but each has its own router.
    pub fn name(&self) -> Option<String> {
        match (&self.wifi, &self.gateway) {
            (Some(w), _) => Some(format!("Wi-Fi {}", w.name)),
            (_, Some(g)) => Some(format!("cable {}", g.mac)),
            _ => None,
        }
    }

    pub fn gateways(&self) -> impl Iterator<Item = &Gateway> {
        self.gateway.iter().chain(&self.others)
    }
}

/// Another computer nearby that this one had to do with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub card: u32,
    pub addr: IpAddr,
    /// Missing if nobody answers for the address.
    pub mac: Option<String>,
}

#[cfg(test)]
impl Neighbor {
    pub fn for_test(addr: &str, mac: &str) -> Self {
        Neighbor { card: 1, addr: addr.parse().unwrap(), mac: Some(mac.into()) }
    }
}

pub fn now() -> Network {
    look().0
}

/// The network, and the computers in it that the kernel knows of.
pub fn look() -> (Network, Vec<Neighbor>) {
    let near = neighbors().unwrap_or_default();
    let mut gateways = gateways(&near);
    let gateway = (!gateways.is_empty()).then(|| gateways.remove(0));
    gateways.retain(|g| gateway.as_ref().is_some_and(|first| first.device == g.device));
    let wifi = gateway.as_ref().and_then(|g| wifi(&g.device).ok().flatten());
    (Network { dns: dns(), wifi, gateway, others: gateways }, near)
}

/// Whether what goes out through this device leaves through a real network card, and not through a
/// VPN or to a container. A bridge or a bond counts if a real card is part of it.
fn is_real(device: &str) -> bool {
    let dir = Path::new("/sys/class/net").join(device);
    let parts = || fs::read_dir(&dir).into_iter().flatten().flatten();
    dir.join("device").exists()
        || parts().any(|e| e.file_name().to_str().and_then(|n| n.strip_prefix("lower_")).is_some_and(|d| d != device && is_real(d)))
}

/// A way out to the internet, or to a part of it.
#[derive(Debug, PartialEq, Eq)]
struct Route {
    metric: u32,
    device: String,
    via: IpAddr,
}

/// Every device that something for the internet is sent to, the most used one first.
fn gateways(near: &[Neighbor]) -> Vec<Gateway> {
    let read = |path| fs::read_to_string(path).unwrap_or_default();
    let mut routes = routes_4(&read("/proc/net/route"));
    routes.sort_by_key(|r| r.metric);
    let mut routes_6 = routes_6(&read("/proc/net/ipv6_route"));
    routes_6.sort_by_key(|r| r.metric);
    routes.append(&mut routes_6);
    let mut out: Vec<Gateway> = Vec::new();
    for r in routes.into_iter().filter(|r| is_real(&r.device)) {
        let dir = Path::new("/sys/class/net").join(&r.device);
        let card = text(dir.join("ifindex"));
        let at = near.iter().find(|n| n.addr == r.via && n.card.to_string() == card);
        let Some(mac) = at.and_then(|n| n.mac.clone()) else { continue };
        if !out.iter().any(|g| g.device == r.device && g.addr == r.via) {
            let changes = format!("{card} {}", text(dir.join("carrier_changes")));
            out.push(Gateway { device: r.device, addr: r.via, mac, changes });
        }
    }
    out
}

/// Whether a route leads to the internet, and not only to other networks of the same owner.
/// `bits` is the size of the part of the address that has to match.
pub fn is_far(to: IpAddr, bits: u32) -> bool {
    match to {
        // No private network is this large.
        IpAddr::V4(_) if bits < 8 => true,
        IpAddr::V4(a) => {
            let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || shared)
        }
        IpAddr::V6(a) => bits < 3 || a.segments()[0] & 0xe000 == 0x2000,
    }
}

fn routes_4(table: &str) -> Vec<Route> {
    let read = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let number = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok();
        let addr = |i| Some(IpAddr::from(Ipv4Addr::from(number(i)?.to_ne_bytes())));
        let via = addr(2).filter(|a| !a.is_unspecified())?;
        let metric = f.get(6)?.parse().ok()?;
        is_far(addr(1)?, number(7)?.count_ones()).then(|| Route { metric, device: f[0].into(), via })
    };
    table.lines().skip(1).filter_map(read).collect()
}

fn routes_6(table: &str) -> Vec<Route> {
    const REJECT: u32 = 0x200;
    let read = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let number = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok();
        let addr = |i: usize| Some(IpAddr::from(Ipv6Addr::from(u128::from_str_radix(f.get(i)?, 16).ok()?)));
        let via = addr(4).filter(|a| !a.is_unspecified())?;
        let far = is_far(addr(0)?, number(1)?) && number(8)? & REJECT == 0;
        far.then_some(Route { metric: number(5)?, device: f.get(9)?.to_string(), via })
    };
    table.lines().filter_map(read).collect()
}

fn neighbors() -> io::Result<Vec<Neighbor>> {
    const GET_NEIGHBORS: u16 = 30;
    let mut out = Vec::new();
    let ask = [0; 12];
    Netlink::open(libc::NETLINK_ROUTE)?.ask(GET_NEIGHBORS, true, &ask, |b| out.extend(neighbor(b)))?;
    Ok(out)
}

fn neighbor(b: &[u8]) -> Option<Neighbor> {
    /// Asked for without an answer, now or before.
    const MISSING: u16 = 0x01 | 0x20;
    /// Those that never had to be asked for, such as groups of devices.
    const FIXED: u16 = 0x40;
    const ADDRESS: u16 = 1;
    const MAC: u16 = 2;
    let state = u16_at(b, 8)?;
    let get = |kind| attrs(b.get(12..)?).find(|a| a.0 == kind).map(|a| a.1);
    let addr = address(get(ADDRESS)?)?;
    let mac = get(MAC).filter(|m| m.len() == 6 && state & MISSING == 0);
    let mac = mac.map(|m| m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"));
    (state & FIXED == 0).then_some(Neighbor { card: u32_at(b, 4)?, addr, mac })
}

fn address(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(<[u8; 4]>::try_from(b).ok()?.into()),
        16 => Some(<[u8; 16]>::try_from(b).ok()?.into()),
        _ => None,
    }
}

/// Whether what is sent to this address goes through a VPN or stays on this computer.
pub fn is_inside(addr: IpAddr) -> bool {
    device_to(addr).ok().flatten().is_some_and(|d| !is_real(&d))
}

/// The device that the kernel would send something through.
fn device_to(addr: IpAddr) -> io::Result<Option<String>> {
    const GET_ROUTE: u16 = 26;
    const TO: u16 = 1;
    const DEVICE: u16 = 4;
    let (family, bytes) = match addr {
        IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
    };
    let mut ask = vec![0; 12];
    ask[..2].copy_from_slice(&[family as u8, 8 * bytes.len() as u8]);
    ask.extend(attr(TO, &bytes));
    let mut card = None;
    Netlink::open(libc::NETLINK_ROUTE)?.ask(GET_ROUTE, false, &ask, |b| {
        card = attrs(b.get(12..).unwrap_or_default()).find(|a| a.0 == DEVICE).and_then(|a| u32_at(a.1, 0));
    })?;
    let Some(card) = card.map(|c| c.to_string()) else { return Ok(None) };
    let mut all = fs::read_dir("/sys/class/net")?.flatten().filter_map(|e| e.file_name().into_string().ok());
    Ok(all.find(|d| text(format!("/sys/class/net/{d}/ifindex")) == card))
}

/// How many connections this computer has refused since it started, without those that programs on
/// it made or gave up themselves. It can also go down.
pub fn refused() -> Option<i64> {
    let sum = |path, group, names: &[&str]| {
        let table = fs::read_to_string(path).ok()?;
        let mut lines = table.lines().filter_map(|l| l.strip_prefix(group));
        let (all, values) = (lines.next()?, lines.next()?);
        let counts = all.split(' ').zip(values.split(' ')).filter(|c| names.contains(&c.0));
        Some(counts.filter_map(|c| c.1.parse::<i64>().ok()).sum::<i64>())
    };
    let all = sum("/proc/net/snmp", "Tcp:", &["OutRsts"])?;
    // A program that is refused by its own computer counts on both sides.
    let own = sum("/proc/net/snmp", "Tcp:", &["AttemptFails"])?;
    let ended = ["TCPAbortOnData", "TCPAbortOnClose", "TCPAbortOnMemory", "TCPAbortOnTimeout", "TCPAbortOnLinger"];
    Some(all - own - sum("/proc/net/netstat", "TcpExt:", &ended)?)
}

/// Packets received so far: those that this computer sent to itself, and those from others.
pub fn received() -> Option<(i64, i64)> {
    let table = fs::read_to_string("/proc/net/dev").ok()?;
    let lines = table.lines().filter_map(|l| l.split_once(':'));
    let counts = lines.filter_map(|(card, rest)| Some((card.trim() == "lo", rest.split_whitespace().nth(1)?.parse::<i64>().ok()?)));
    Some(counts.fold((0, 0), |(own, others), (lo, n)| if lo { (own + n, others) } else { (own, others + n) }))
}

/// How often this computer was told to send something through another device instead.
pub fn redirects() -> u64 {
    let count = |path, name: &str| -> Option<u64> {
        let table = fs::read_to_string(path).ok()?;
        table.lines().find_map(|l| l.strip_prefix(name))?.trim().parse().ok()
    };
    let four = || {
        let table = fs::read_to_string("/proc/net/snmp").ok()?;
        let mut lines = table.lines().filter_map(|l| l.strip_prefix("Icmp: "));
        let at = lines.next()?.split(' ').position(|n| n == "InRedirects")?;
        lines.next()?.split(' ').nth(at)?.parse::<u64>().ok()
    };
    four().unwrap_or(0) + count("/proc/net/snmp6", "Icmp6InRedirects").unwrap_or(0)
}

/// The servers that this computer asks for names, and not the helper on it that passes them on.
fn dns() -> Vec<IpAddr> {
    let files = ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf"];
    let mut all = files.iter().map(|f| servers(&fs::read_to_string(f).unwrap_or_default()));
    all.find(|s| !s.is_empty()).unwrap_or_default()
}

fn servers(text: &str) -> Vec<IpAddr> {
    let named = text.lines().filter_map(|l| l.trim().strip_prefix("nameserver"));
    let addrs = named.filter_map(|a| a.trim().split('%').next()?.parse().ok());
    addrs.filter(|a: &IpAddr| !a.is_loopback() && !a.is_unspecified()).collect()
}

/// This computer's own IPv6 networks, as the first half of their addresses.
pub fn own_prefixes() -> Vec<[u8; 8]> {
    let table = fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    let addrs = table.lines().filter_map(|l| u128::from_str_radix(l.split_whitespace().next()?, 16).ok());
    let global = addrs.map(Ipv6Addr::from).filter(|a| a.segments()[0] & 0xe000 == 0x2000);
    global.filter_map(|a| a.octets().first_chunk().copied()).collect()
}

/// The Wi-Fi network that a network card is in, or `None` if it isn't in one.
fn wifi(device: &str) -> io::Result<Option<Wifi>> {
    const CONTROL: u16 = 16;
    const GET_FAMILY: u8 = 3;
    const GET_INTERFACE: u8 = 5;
    const GET_SCAN: u8 = 32;
    const INDEX: u16 = 3;
    const NAME: u16 = 52;
    const BSS: u16 = 47;
    let Ok(index) = text(format!("/sys/class/net/{device}/ifindex")).parse::<u32>() else { return Ok(None) };
    if !Path::new("/sys/class/net").join(device).join("phy80211").exists() {
        return Ok(None);
    }
    let netlink = Netlink::open(libc::NETLINK_GENERIC)?;
    let ask = |command: u8, attr: Vec<u8>| [vec![command, 1, 0, 0], attr].concat();
    let mut family = 0;
    netlink.ask(CONTROL, false, &ask(GET_FAMILY, attr(2, b"nl80211\0")), |b| {
        family = attrs(b.get(4..).unwrap_or_default()).find(|a| a.0 == 1).and_then(|a| u16_at(a.1, 0)).unwrap_or(family);
    })?;
    let card = attr(INDEX, &index.to_ne_bytes());
    let mut name = None;
    netlink.ask(family, false, &ask(GET_INTERFACE, card.clone()), |b| {
        name = attrs(b.get(4..).unwrap_or_default()).find(|a| a.0 == NAME).map(|a| String::from_utf8_lossy(a.1).into_owned());
    })?;
    let Some(name) = name else { return Ok(None) };
    let mut lock = None;
    netlink.ask(family, true, &ask(GET_SCAN, card), |b| {
        let found = attrs(b.get(4..).unwrap_or_default()).find(|a| a.0 == BSS);
        lock = found.and_then(|a| joined(a.1)).or(lock);
    })?;
    Ok(lock.map(|lock| Wifi { name, lock }))
}

/// How a network in the list of those nearby is locked, if it is the one that we are in.
fn joined(station: &[u8]) -> Option<Lock> {
    const CAPABILITY: u16 = 5;
    const ELEMENTS: u16 = 6;
    const STATE: u16 = 9;
    const ASSOCIATED: u32 = 1;
    const PRIVACY: u16 = 0x10;
    let get = |kind| attrs(station).find(|a| a.0 == kind).map(|a| a.1);
    if u32_at(get(STATE)?, 0)? != ASSOCIATED {
        return None;
    }
    let private = u16_at(get(CAPABILITY)?, 0)? & PRIVACY != 0;
    let mut elements = get(ELEMENTS).unwrap_or_default();
    let mut good = false;
    while let [kind, size, rest @ ..] = elements {
        let value = rest.get(..*size as usize).unwrap_or(rest);
        // WPA2 and later have a kind of their own. The first WPA was an addition by Microsoft.
        good |= *kind == 48 || *kind == 221 && value.starts_with(&[0, 0x50, 0xf2, 1]);
        elements = rest.get(*size as usize..).unwrap_or_default();
    }
    Some(match (good, private) {
        (true, _) => Lock::Good,
        (false, true) => Lock::Wep,
        (false, false) => Lock::Open,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ways_out() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n\
            eth0\t00000000\t4201A8C0\t0003\t0\t0\t0\t00000080\n\
            eth0\t0000000A\t0201A8C0\t0003\t0\t0\t0\t000000FF\n\
            eth0\t0001A8C0\t00000000\t0001\t0\t0\t10\t00FFFFFF\n";
        let route = |metric, via: &str| Route { metric, device: "eth0".into(), via: via.parse().unwrap() };
        // The kernel writes these numbers in the computer's own order.
        if cfg!(target_endian = "little") {
            assert_eq!(routes_4(table), [route(100, "192.168.1.1"), route(0, "192.168.1.66")]);
        }
        let line = |to: &str, bits: &str, via: &str| {
            let hex = |a: &str| format!("{:032x}", u128::from(a.parse::<Ipv6Addr>().unwrap()));
            format!("{} {bits} {} 00 {} 00000400 00000001 00000000 00000003     eth0\n", hex(to), hex("::"), hex(via))
        };
        let table = [line("::", "00", "fe80::1"), line("2001:db8::", "40", "::"), line("fd00::", "40", "fe80::2")].concat();
        assert_eq!(routes_6(&table), [route(1024, "fe80::1")]);
    }

    #[test]
    fn reads_neighbors() {
        let entry = |state: u16, mac: &[u8]| {
            let head = [&[2, 0, 0, 0][..], &3u32.to_ne_bytes(), &state.to_ne_bytes(), &[0, 1]].concat();
            neighbor(&[head, attr(1, &[10, 0, 0, 1]), attr(2, mac)].concat())
        };
        let of = |mac: Option<&str>| Some(Neighbor { card: 3, addr: "10.0.0.1".parse().unwrap(), mac: mac.map(String::from) });
        assert_eq!(entry(2, &[0xaa, 1, 2, 3, 4, 5]), of(Some("aa:01:02:03:04:05")));
        assert_eq!((entry(0x20, &[0; 6]), entry(0x40, &[0; 6])), (of(None), None));
        assert_eq!(neighbor(&[1, 2, 3]), None);
    }

    #[test]
    fn reads_name_servers() {
        let text = "# x\nnameserver 127.0.0.53\nnameserver 1.1.1.1\nnameserver fe80::1%eth0\nsearch .\n";
        assert_eq!(servers(text), ["1.1.1.1".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
    }

    #[test]
    fn tells_open_networks() {
        let station = |state: u32, capability: u16, elements: &[u8]| {
            [attr(5, &capability.to_ne_bytes()), attr(6, elements), attr(9, &state.to_ne_bytes())].concat()
        };
        let name = [0, 2, b'h', b'i'];
        let wpa2 = [&name[..], &[48, 2, 1, 0]].concat();
        let wpa = [&name[..], &[221, 5, 0, 0x50, 0xf2, 1, 1]].concat();
        assert_eq!(joined(&station(1, 0x11, &wpa2)), Some(Lock::Good));
        assert_eq!(joined(&station(1, 0x11, &wpa)), Some(Lock::Good));
        assert_eq!(joined(&station(1, 0x11, &name)), Some(Lock::Wep));
        assert_eq!(joined(&station(1, 0x01, &name)), Some(Lock::Open));
        assert_eq!(joined(&station(0, 0x01, &name)), None);
        assert_eq!(joined(&[1, 2, 3]), None);
    }
}
