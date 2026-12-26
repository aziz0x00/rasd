//! Attacks on a network that doesn't exist, and the ordinary events that look like them.
//!
//! Each test makes a small network inside the kernel: a switch, a router, another computer that
//! may turn hostile, and this computer, where the real guard runs. It needs no root and can't reach
//! any real network. What would come from the hardware or the system, such as whether a network card
//! is a real one, is staged in folders that only the test sees.
//!
//! Run it with `cargo test --test network -- --nocapture`. Each case prints a line with tabs: kind,
//! name, result, seconds and what was told.

use rasd::guard::{self, Finding, Roots};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{JoinHandle, sleep};
use std::time::{Duration, Instant};

const INSIDE: &str = "RASD_SIMULATED";
/// The guard looks every 5 seconds, and needs two looks for what isn't there at once.
const TOLD_WITHIN: Duration = Duration::from_secs(16);
/// Long enough for a wrong alert to come.
const QUIET_FOR: Duration = Duration::from_secs(13);

const ROUTER: &str = "02:00:00:00:00:01";
const ME: &str = "02:00:00:00:00:02";
const OTHER: &str = "02:00:00:00:00:66";

const ME_4: Ipv4Addr = Ipv4Addr::new(192, 168, 7, 2);
const ROUTER_4: Ipv4Addr = Ipv4Addr::new(192, 168, 7, 1);
const OTHER_4: Ipv4Addr = Ipv4Addr::new(192, 168, 7, 66);

/// Runs a test in namespaces of its own: users, network, mounts and processes.
fn simulate(name: &str, test: impl FnOnce(&mut Net)) {
    if std::env::var_os(INSIDE).is_some() {
        let mut net = Net::new(name);
        test(&mut net);
        return net.end();
    }
    let new = ["--user", "--map-root-user", "--net", "--mount", "--propagation", "private", "--pid", "--fork", "--kill-child", "--mount-proc"];
    if !Command::new("unshare").args(new).arg("true").output().is_ok_and(|o| o.status.success()) {
        return println!("skipped\t{name}\tthis system allows no namespaces without root");
    }
    let me = std::env::current_exe().unwrap();
    let ok = Command::new("unshare").args(new).arg(me).args(["--exact", name, "--nocapture", "--test-threads=1"]).env(INSIDE, "1").status().unwrap();
    assert!(ok.success(), "{name} failed");
}

fn run(line: &str) {
    let mut words = line.split_whitespace();
    let out = Command::new(words.next().unwrap()).args(words).output().unwrap();
    assert!(out.status.success(), "{line}: {}", String::from_utf8_lossy(&out.stderr));
}

fn mac(text: &str) -> [u8; 6] {
    let all: Vec<u8> = text.split(':').map(|b| u8::from_str_radix(b, 16).unwrap()).collect();
    all.try_into().unwrap()
}

/// Does something as another computer of the network.
fn at<T: Send>(computer: &str, what: impl FnOnce() -> T + Send) -> T {
    let space = fs::File::open(format!("/run/netns/{computer}")).unwrap();
    std::thread::scope(|s| {
        let thread = s.spawn(move || {
            // SAFETY: only this thread moves, and the descriptor is open.
            assert_eq!(unsafe { libc::setns(space.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
            what()
        });
        thread.join().unwrap()
    })
}

/// Sends one frame as it is.
fn send(computer: &str, frame: &[u8]) {
    at(computer, || {
        // SAFETY: a new descriptor that nothing else owns, and an address that is valid for its size.
        unsafe {
            let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
            assert!(fd >= 0);
            let fd = OwnedFd::from_raw_fd(fd);
            let mut to: libc::sockaddr_ll = std::mem::zeroed();
            to.sll_family = libc::AF_PACKET as u16;
            to.sll_ifindex = libc::if_nametoindex(c"eth0".as_ptr()) as i32;
            let n = libc::sendto(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0, (&raw const to).cast(), size_of_val(&to) as u32);
            assert_eq!(n, frame.len() as isize);
        }
    });
}

/// "`addr` is at `at`", said to this computer without being asked.
fn arp(from: &str, addr: Ipv4Addr, at: &str) {
    let head = [&mac(ME)[..], &mac(at), &[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]].concat();
    send(from, &[&head[..], &mac(at), &addr.octets(), &mac(ME), &ME_4.octets()].concat());
}

/// A message about neighbors or routers over IPv6.
fn icmp6(from: &str, at: &str, source: Ipv6Addr, to: Ipv6Addr, body: &[u8]) {
    let mut sum: u32 = body.len() as u32 + 58;
    let all = [&source.octets()[..], &to.octets(), body].concat();
    for pair in all.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let mut body = body.to_vec();
    body[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let to_mac = if to.is_multicast() { [&[0x33, 0x33], &to.octets()[12..]].concat() } else { mac(ME).to_vec() };
    let ip = [&[0x60, 0, 0, 0][..], &(body.len() as u16).to_be_bytes(), &[58, 255], &source.octets(), &to.octets()].concat();
    send(from, &[&to_mac[..], &mac(at), &[0x86, 0xdd], &ip, &body].concat());
}

/// The address that a computer gives itself from its hardware address.
fn link_local(text: &str) -> Ipv6Addr {
    let m = mac(text);
    let mut a = [0; 16];
    a[..2].copy_from_slice(&[0xfe, 0x80]);
    a[8..].copy_from_slice(&[m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]);
    a.into()
}

/// "I am a router for this /64."
fn router_message(from: &str, at: &str, prefix: &str) {
    let prefix: Ipv6Addr = prefix.parse().unwrap();
    let mut body = vec![134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
    body.extend([&[1, 1][..], &mac(at)].concat());
    body.extend([3, 4, 64, 0xc0, 0, 0, 14, 16, 0, 0, 7, 8, 0, 0, 0, 0]);
    body.extend(prefix.octets());
    icmp6(from, at, link_local(at), "ff02::1".parse().unwrap(), &body);
}

/// "`addr` is at `at`" over IPv6.
fn neighbor_message(from: &str, addr: Ipv6Addr, at: &str) {
    let body = [&[136, 0, 0, 0, 0xa0, 0, 0, 0][..], &addr.octets(), &[2, 1], &mac(at)].concat();
    icmp6(from, at, addr, "ff02::1".parse().unwrap(), &body);
}

/// The simulated network, and the guard in it.
struct Net {
    dir: PathBuf,
    stop: &'static AtomicBool,
    guard: Option<JoinHandle<()>>,
}

impl Net {
    fn new(name: &str) -> Self {
        // Not in /tmp, where every program is odd.
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("net-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("root/etc")).unwrap();
        fs::create_dir_all(dir.join("home")).unwrap();
        // Also hides the desktop, Docker and the system's own resolver.
        run("mount -t tmpfs none /run");
        fs::create_dir_all("/run/systemd/resolve").unwrap();
        fs::create_dir_all("/run/systemd/sessions").unwrap();
        fs::create_dir_all("/run/sys").unwrap();
        if fs::symlink_metadata("/etc/resolv.conf").is_ok_and(|m| m.is_file()) {
            fs::write("/run/none", "").unwrap();
            run("mount --bind /run/none /etc/resolv.conf");
        }
        run("mount -t sysfs none /run/sys");
        run("mount -t tmpfs none /sys/class/net");
        run("ip link set lo up");
        for computer in ["switch", "router", "other"] {
            run(&format!("ip netns add {computer}"));
            at(computer, || run("ip link set lo up"));
        }
        at("switch", || {
            run("ip link add br0 type bridge mcast_snooping 0");
            run("ip link set br0 up");
        });
        let net = Net { dir, stop: Box::leak(Box::default()), guard: None };
        net.plug_in("router", ROUTER, "192.168.7.1/24");
        net.plug_in("other", OTHER, "192.168.7.66/24");
        net.plug_in_me();
        net.dns("192.168.7.1");
        net
    }

    /// Connects a computer to the switch.
    fn plug_in(&self, computer: &str, mac: &str, addr: &str) {
        at("switch", || {
            run(&format!("ip link add {computer} type veth peer name eth0 address {mac} netns {computer}"));
            run(&format!("ip link set {computer} master br0 up"));
        });
        at(computer, || {
            run("ip link set eth0 up");
            run(&format!("ip addr add {addr} dev eth0"));
        });
    }

    fn plug_in_me(&self) {
        run(&format!("ip link add eth0 address {ME} type veth peer name me netns switch"));
        at("switch", || run("ip link set me master br0 up"));
        run("ip link set eth0 up");
        self.show_card("eth0", true);
        self.address();
    }

    /// Puts a network card where the guard looks for them. A real one has a device behind it.
    fn show_card(&self, card: &str, real: bool) {
        let dir = Path::new("/sys/class/net").join(card);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for f in ["ifindex", "carrier_changes"] {
            symlink(format!("/run/sys/class/net/{card}/{f}"), dir.join(f)).unwrap();
        }
        if real {
            fs::create_dir(dir.join("device")).unwrap();
        }
    }

    /// What this computer gets when it joins.
    fn address(&self) {
        run(&format!("ip addr replace {ME_4}/24 dev eth0"));
        run("ip route replace default via 192.168.7.1 dev eth0 metric 100");
        self.talk();
    }

    fn dns(&self, servers: &str) {
        let text: String = servers.split(' ').map(|s| format!("nameserver {s}\n")).collect();
        fs::write("/run/systemd/resolve/resolv.conf", text).unwrap();
    }

    /// Sends something through the router, so that the kernel has to know where it is.
    fn talk(&self) {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let _ = socket.send_to(b"x", "9.9.9.9:9");
    }

    /// Unplugs the cable for a moment.
    fn replug(&self) {
        at("switch", || run("ip link set me down"));
        sleep(Duration::from_millis(300));
        at("switch", || run("ip link set me up"));
        self.address();
    }

    fn start(&mut self) {
        self.stop.store(false, Ordering::Relaxed);
        let home = self.dir.join("home");
        let roots = Roots {
            root: self.dir.join("root"), cache: home.join(".cache"), home, kernel: self.dir.join("kernel"),
            vet: self.dir.join("vet"), docker: Vec::new(), notify: false, online: false,
        };
        self.guard = Some(guard::start(&self.dir, roots, self.stop).unwrap());
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(guard) = self.guard.take() {
            guard.join().unwrap();
        }
    }

    /// Lets the guard get to know the network, and then makes that long ago.
    fn known(&mut self) {
        self.start();
        let file = self.dir.join("guard/known");
        let end = Instant::now() + Duration::from_secs(20);
        while !fs::read_to_string(&file).is_ok_and(|t| t.contains("\nnetwork\t")) {
            assert!(Instant::now() < end, "the guard never saw the network");
            sleep(Duration::from_millis(100));
        }
        sleep(Duration::from_millis(1500));
        self.stop();
        let text = fs::read_to_string(&file).unwrap();
        let old = text.lines().map(|l| if l.starts_with("network\t") { format!("{}\t5\n", l.rsplit_once('\t').unwrap().0) } else { format!("{l}\n") });
        fs::write(&file, old.collect::<String>()).unwrap();
        self.start();
        // Until it has settled into this connection.
        sleep(Duration::from_secs(12));
    }

    fn all(&self) -> Vec<Finding> {
        guard::findings(&self.dir).unwrap()
    }

    /// An attack that must be told of. `act` is repeated, as attackers do.
    fn attack(&self, name: &str, text: &str, act: impl Fn()) {
        let start = Instant::now();
        let mut told = None;
        while told.is_none() && start.elapsed() < TOLD_WITHIN {
            act();
            sleep(Duration::from_millis(500));
            told = self.all().into_iter().find(|f| f.text.contains(text));
        }
        let (result, seconds) = (if told.is_some() { "caught" } else { "missed" }, start.elapsed().as_secs_f32());
        println!("attack\t{name}\t{result}\t{seconds:.1}\t{}", told.as_ref().map(|f| f.text.as_str()).unwrap_or_default());
        assert!(told.is_some(), "{name}: never told {text:?}, only {:?}", self.all());
    }

    /// Something ordinary that must stay without an alert.
    fn ordinary(&self, name: &str, act: impl FnOnce()) {
        let before = self.all().len();
        act();
        self.talk();
        sleep(QUIET_FOR);
        let new: Vec<String> = self.all().into_iter().skip(before).map(|f| f.text).collect();
        println!("ordinary\t{name}\t{}\t\t{}", if new.is_empty() { "silent" } else { "wrong" }, new.join(" | "));
        assert!(new.is_empty(), "{name}: {new:?}");
    }

    fn end(mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[test]
fn another_computer_takes_the_routers_address() {
    simulate("another_computer_takes_the_routers_address", |net| {
        net.known();
        net.attack("ARP spoofing of the router", " moved from ", || arp("other", ROUTER_4, OTHER));
    });
}

#[test]
fn takeover_while_the_router_was_forgotten() {
    simulate("takeover_while_the_router_was_forgotten", |net| {
        net.known();
        run("ip neigh flush dev eth0");
        sleep(Duration::from_secs(6));
        run(&format!("ip neigh replace {ROUTER_4} lladdr {OTHER} dev eth0 nud reachable"));
        net.attack("ARP spoofing after the router was forgotten", " moved from ", || arp("other", ROUTER_4, OTHER));
    });
}

#[test]
fn another_computer_says_it_is_an_ipv6_router() {
    simulate("another_computer_says_it_is_an_ipv6_router", |net| {
        router_message("router", ROUTER, "2001:db8:1::");
        net.known();
        net.attack("Rogue IPv6 router", OTHER, || router_message("other", OTHER, "2001:db8:66::"));
    });
}

#[test]
fn another_computer_takes_the_ipv6_routers_address() {
    simulate("another_computer_takes_the_ipv6_routers_address", |net| {
        router_message("router", ROUTER, "2001:db8:1::");
        net.known();
        net.attack("IPv6 neighbor spoofing of the router", " moved from ", || neighbor_message("other", link_local(ROUTER), OTHER));
    });
}

#[test]
fn a_rogue_dhcp_server_answers() {
    simulate("a_rogue_dhcp_server_answers", |net| {
        net.known();
        // What the computer does with such an answer.
        run(&format!("ip route replace default via {OTHER_4} dev eth0 metric 100"));
        net.attack("Rogue DHCP server names itself as router", OTHER, || net.talk());
    });
}

#[test]
fn a_rogue_dhcp_server_changes_only_the_dns_server() {
    simulate("a_rogue_dhcp_server_changes_only_the_dns_server", |net| {
        net.known();
        net.dns("192.168.7.66");
        net.attack("Rogue DHCP server names its own DNS server", "DNS server 192.168.7.66", || {});
    });
}

#[test]
fn a_dhcp_server_goes_around_the_vpn() {
    simulate("a_dhcp_server_goes_around_the_vpn", |net| {
        net.known();
        run(&format!("ip route add 0.0.0.0/1 via {OTHER_4} dev eth0"));
        net.attack("DHCP routes that go around a VPN (TunnelVision)", OTHER, || net.talk());
    });
}

#[test]
fn a_known_network_is_joined_during_an_attack() {
    simulate("a_known_network_is_joined_during_an_attack", |net| {
        net.known();
        at("switch", || run("ip link set me down"));
        sleep(Duration::from_secs(6));
        at("switch", || run("ip link set me up"));
        router_message("other", OTHER, "2001:db8:66::");
        net.address();
        net.attack("Rogue IPv6 router that was there before joining", OTHER, || router_message("other", OTHER, "2001:db8:66::"));
    });
}

#[test]
fn the_router_is_impersonated_while_joining() {
    simulate("the_router_is_impersonated_while_joining", |net| {
        net.known();
        at("switch", || run("ip link set me down"));
        sleep(Duration::from_secs(6));
        at("switch", || run("ip link set me up"));
        net.address();
        // Longer than the guard needs to settle into a connection.
        for _ in 0..36 {
            arp("other", ROUTER_4, OTHER);
            sleep(Duration::from_millis(500));
        }
        // The real router is heard again.
        net.attack("Router impersonated from the moment of joining", " moved from ", || arp("router", ROUTER_4, ROUTER));
    });
}

/// Tries to connect to many ports at once.
fn scan(ports: std::ops::Range<u16>) {
    for port in ports {
        let _ = std::net::TcpStream::connect_timeout(&(ME_4, port).into(), Duration::from_millis(50));
    }
}

#[test]
fn another_computer_scans_this_one() {
    simulate("another_computer_scans_this_one", |net| {
        net.known();
        net.attack("Port scan of 1000 ports", "tries many ports", || at("other", || scan(1..1000)));
    });
}

#[test]
fn a_program_here_scans_the_network() {
    simulate("a_program_here_scans_the_network", |net| {
        net.known();
        net.attack("A program here searches the network", "searches the network", || {
            let threads = (100..200).map(|last| std::thread::spawn(move || {
                let _ = std::net::TcpStream::connect_timeout(&(Ipv4Addr::new(192, 168, 7, last), 22).into(), Duration::from_secs(2));
            }));
            threads.collect::<Vec<_>>().into_iter().for_each(|t| t.join().unwrap());
        });
    });
}

#[test]
fn someone_logs_in_from_outside() {
    simulate("someone_logs_in_from_outside", |net| {
        net.known();
        fs::write("/run/systemd/sessions/9", "USER=me\nREMOTE=1\nREMOTE_HOST=192.168.7.66\nSERVICE=sshd\n").unwrap();
        net.attack("First login from another computer", "me logged in from 192.168.7.66", || {});
    });
}

#[test]
fn ordinary_days_stay_silent() {
    simulate("ordinary_days_stay_silent", |net| {
        router_message("router", ROUTER, "2001:db8:1::");
        net.known();
        net.ordinary("Cable out and in, or sleep and wake", || net.replug());
        net.ordinary("Router restarts", || {
            at("router", || run("ip link set eth0 down"));
            sleep(Duration::from_secs(6));
            at("router", || run("ip link set eth0 up"));
            router_message("router", ROUTER, "2001:db8:1::");
        });
        net.ordinary("New IPv6 addresses from the provider", || router_message("router", ROUTER, "2001:db8:2::"));
        net.ordinary("Docker starts", || {
            run("ip link add docker0 type bridge");
            run("ip addr add 172.17.0.1/16 dev docker0");
            run("ip link set docker0 up");
            net.show_card("docker0", false);
        });
        net.ordinary("VPN on, with its own DNS server", || {
            run("ip link add tun0 type dummy");
            run("ip addr add 10.8.0.2/24 dev tun0");
            run("ip link set tun0 up");
            net.show_card("tun0", false);
            run("ip route add 203.0.113.9 via 192.168.7.1 dev eth0");
            run("ip route add 0.0.0.0/1 dev tun0");
            run("ip route add 128.0.0.0/1 dev tun0");
            net.dns("10.8.0.1 192.168.7.1");
        });
        net.ordinary("VPN off", || {
            run("ip link del tun0");
            net.dns("192.168.7.1");
        });
        net.ordinary("Programs here try closed ports of this computer", || {
            (1..2000).for_each(|port| drop(std::net::TcpStream::connect(("127.0.0.1", port))));
        });
        net.ordinary("A server here drops many connections", || {
            let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            for _ in 0..1000 {
                let mut to = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
                std::io::Write::write_all(&mut to, b"never read").unwrap();
                drop(server.accept().unwrap());
            }
        });
        net.ordinary("Another router with the same address", || {
            at("router", || {
                run("ip link set eth0 down");
                run("ip link set eth0 address 02:00:00:00:00:11");
                run("ip link set eth0 up");
            });
            net.replug();
        });
        net.ordinary("Another network", || {
            at("router", || run("ip link set eth0 down"));
            at("other", || {
                run("ip link set eth0 down");
                run("ip link set eth0 address 02:00:00:00:00:77");
                run("ip addr add 192.168.7.1/24 dev eth0");
                run("ip link set eth0 up");
            });
            net.dns("1.1.1.1");
            net.replug();
        });
        net.ordinary("DNS server of a captive portal gives way", || net.dns("8.8.8.8"));
    });
}
