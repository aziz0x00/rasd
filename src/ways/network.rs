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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gateway {
    pub device: String,
    pub addr: Ipv4Addr,
    /// Which device answers for that address.
    pub mac: String,
    /// How often this computer was disconnected or connected, to tell one connection from the next.
    pub changes: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Network {
    pub wifi: Option<Wifi>,
    /// Only over IPv4.
    pub gateway: Option<Gateway>,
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
}

pub fn now() -> Network {
    let gateway = gateway();
    let wifi = gateway.as_ref().and_then(|g| wifi(&g.device).ok().flatten());
    Network { dns: dns(), wifi, gateway }
}

fn gateway() -> Option<Gateway> {
    let real = |device: &str| Path::new("/sys/class/net").join(device).join("device").exists();
    let (device, addr) = default_route(&fs::read_to_string("/proc/net/route").ok()?, real)?;
    let mac = neighbor(&fs::read_to_string("/proc/net/arp").ok()?, addr, &device)?;
    let changes = text(format!("/sys/class/net/{device}/carrier_changes"));
    Some(Gateway { device, addr, mac, changes })
}

/// The preferred way out through a real network card, and not through a VPN.
fn default_route(table: &str, real: impl Fn(&str) -> bool) -> Option<(String, Ipv4Addr)> {
    let routes = table.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let gateway = u32::from_str_radix(f.get(2)?, 16).ok()?;
        let metric: u32 = f.get(6)?.parse().ok()?;
        let is_default = f[1] == "00000000" && f.get(7) == Some(&"00000000") && gateway != 0;
        (is_default && real(f[0])).then(|| (metric, f[0].to_string(), Ipv4Addr::from(gateway.to_ne_bytes())))
    });
    routes.min_by_key(|r| r.0).map(|r| (r.1, r.2))
}

fn neighbor(table: &str, addr: Ipv4Addr, device: &str) -> Option<String> {
    let addr = addr.to_string();
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let known = f.len() >= 6 && f[0] == addr && f[5] == device && f[3] != "00:00:00:00:00:00";
        known.then(|| f[3].to_string())
    })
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
    fn finds_the_router() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            tun0\t00000000\t0100000A\t0003\t0\t0\t50\t00000000\n\
            wlan0\t00000000\t0164A8C0\t0003\t0\t0\t600\t00000000\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n\
            eth0\t0001A8C0\t00000000\t0001\t0\t0\t10\t00FFFFFF\n";
        // The kernel writes these numbers in the computer's own order.
        if cfg!(target_endian = "little") {
            assert_eq!(default_route(table, |d| d != "tun0"), Some(("eth0".into(), Ipv4Addr::new(192, 168, 1, 1))));
        }
        let table = "IP address HW type Flags HW address Mask Device\n\
            192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * wlan0\n192.168.1.1 0x1 0x2 11:bb:cc:dd:ee:ff * eth0\n\
            192.168.1.2 0x1 0x0 00:00:00:00:00:00 * eth0\n";
        let of = |last| neighbor(table, Ipv4Addr::new(192, 168, 1, last), "eth0");
        assert_eq!((of(1).as_deref(), of(2)), (Some("11:bb:cc:dd:ee:ff"), None));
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
