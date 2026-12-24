//! Real traffic, compared with what the kernel counted. It takes root and its own network, so
//! it does nothing without `RASD_TEST_NET=1`:
//!
//! `sudo RASD_TEST_NET=1 cargo test --test net -- --nocapture`

use rasd::net::counters::{Counters, Peer};
use rasd::net::kernel;
use rasd::row::{App, NET_RX, NET_SECS, NET_TX};
use rasd::sample::Sampler;
use rasd::time;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::*;
use std::path::PathBuf;
use std::process::Command;
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

const NOBODY: u32 = 65534;

fn sh(script: &str) {
    assert!(Command::new("sh").args(["-ec", script]).status().unwrap().success(), "{script}");
}

/// Runs something as if on another computer, reached through a virtual cable.
fn elsewhere<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> std::thread::JoinHandle<T> {
    spawn(|| {
        let ns = std::fs::File::open("/run/netns/rasd-far").unwrap();
        // SAFETY: the descriptor is open, and only this thread moves.
        assert_eq!(unsafe { libc::setns(std::os::fd::AsRawFd::as_raw_fd(&ns), libc::CLONE_NEWNET) }, 0);
        f()
    })
}

struct Setup(PathBuf);

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = kernel::stop(&self.0);
        let _ = std::fs::remove_dir(&self.0);
        let _ = Command::new("ip").args(["netns", "del", "rasd-far"]).status();
    }
}

fn read(c: &mut Counters) -> HashMap<(String, Peer), [u64; 2]> {
    let me = std::process::id() as i32;
    let ok = c.apps(|o, _, origin| if o.pid == me { "me".into() } else { origin.comm.into() }, |_, _| {});
    assert!(ok, "not counting");
    c.talks().into_iter().map(|t| ((t.app.to_string(), t.peer), t.bytes)).collect()
}

#[test]
fn counts_real_traffic() {
    if std::env::var_os("RASD_TEST_NET").is_none() {
        eprintln!("skipped, because RASD_TEST_NET isn't set");
        return;
    }
    let _ = Command::new("ip").args(["netns", "del", "rasd-far"]).status();
    sh("ip netns add rasd-far
        ip link add rasd0 type veth peer name rasd1 netns rasd-far
        ip addr add 10.99.0.1/24 dev rasd0; ip addr add fd99::1/64 dev rasd0 nodad; ip link set rasd0 up
        ip -n rasd-far addr add 10.99.0.2/24 dev rasd1; ip -n rasd-far addr add fd99::2/64 dev rasd1 nodad
        ip -n rasd-far link set rasd1 up; ip link set lo up; ip -n rasd-far link set lo up");
    let setup = Setup(std::env::temp_dir().join(format!("rasd-net-{}", std::process::id())));
    kernel::start(&setup.0, NOBODY).unwrap();
    // Starting over replaces what is there.
    kernel::start(&setup.0, NOBODY).unwrap();
    // A call that is waiting while programs are swapped isn't counted, so let that finish.
    sleep(Duration::from_secs(1));

    let mut sampler = Sampler::with_net(&setup.0).unwrap();
    let mut c = Counters::new(&setup.0);
    let name = |_: _, _: Option<&App>, _: _| -> App { "x".into() };
    assert!(!c.apps(name, |_, _| {}), "the first look has nothing to compare with");
    let far4: IpAddr = "10.99.0.2".parse().unwrap();
    let far6: IpAddr = "fd99::2".parse().unwrap();
    let peer = |addr, port, udp, incoming| ("me".to_string(), Peer { addr, port, udp, incoming });

    // Outgoing TCP: 3 MB out, 1 MB back, over both kinds of address.
    let server = elsewhere(|| {
        let l = TcpListener::bind("[::]:7001").unwrap();
        for _ in 0..3 {
            let mut s = l.accept().unwrap().0;
            let mut got = vec![0; 3_000_000];
            s.read_exact(&mut got).unwrap();
            s.write_all(&got[..1_000_000]).unwrap();
        }
    });
    sleep(Duration::from_millis(500));
    for to in ["10.99.0.2:7001", "[fd99::2]:7001", "[::ffff:10.99.0.2]:7001"] {
        let mut s = TcpStream::connect(to).unwrap();
        s.write_all(&vec![1; 3_000_000]).unwrap();
        // Looking first must not count.
        s.peek(&mut [0; 1000]).unwrap();
        s.read_exact(&mut vec![0; 1_000_000]).unwrap();
    }
    server.join().unwrap();

    // Incoming TCP, and a connection over which nothing is sent.
    let l = TcpListener::bind("[::]:7002").unwrap();
    let client = elsewhere(|| {
        TcpStream::connect("10.99.0.1:7002").unwrap().write_all(&[1; 5000]).unwrap();
        TcpStream::connect("[fd99::1]:7002").unwrap();
    });
    let mut got = Vec::new();
    l.accept().unwrap().0.read_to_end(&mut got).unwrap();
    drop(l.accept().unwrap());
    client.join().unwrap();

    // Read after both sides closed, when the socket no longer knows its port.
    let l = TcpListener::bind("10.99.0.1:7005").unwrap();
    let client = elsewhere(|| TcpStream::connect("10.99.0.1:7005").unwrap().write_all(&[1; 4000]).unwrap());
    let mut s = l.accept().unwrap().0;
    client.join().unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    sleep(Duration::from_millis(300));
    s.read_to_end(&mut Vec::new()).unwrap();

    // A file sent without passing through the program.
    let sink = elsewhere(|| {
        let mut s = TcpListener::bind("10.99.0.2:7006").unwrap().accept().unwrap().0;
        s.read_to_end(&mut Vec::new()).unwrap()
    });
    sleep(Duration::from_millis(500));
    let mut file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true)
        .open(std::env::temp_dir().join("rasd-net-file")).unwrap();
    file.write_all(&[1; 300_000]).unwrap();
    let s = TcpStream::connect("10.99.0.2:7006").unwrap();
    let mut at = 0;
    while at < 300_000 {
        use std::os::fd::AsRawFd;
        // SAFETY: both descriptors are open, and `at` is valid.
        assert!(unsafe { libc::sendfile(s.as_raw_fd(), file.as_raw_fd(), &mut at, 300_000) } > 0);
    }
    drop(s);
    assert_eq!(sink.join().unwrap(), 300_000);

    // UDP, with and without a fixed other end.
    let echo = elsewhere(|| {
        let s = UdpSocket::bind("[::]:7003").unwrap();
        for _ in 0..4 {
            let mut b = [0; 2000];
            let (n, from) = s.recv_from(&mut b).unwrap();
            s.send_to(&b[..n / 2], from).unwrap();
        }
    });
    sleep(Duration::from_millis(500));
    let mut b = [0; 2000];
    for (from, to) in [("0.0.0.0:0", "10.99.0.2:7003"), ("[::]:0", "[fd99::2]:7003"), ("[::]:0", "[::ffff:10.99.0.2]:7003")] {
        let s = UdpSocket::bind(from).unwrap();
        s.send_to(&[0; 1000], to).unwrap();
        s.peek_from(&mut b).unwrap();
        s.recv_from(&mut b).unwrap();
    }
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect("10.99.0.2:7003").unwrap();
    s.send(&[0; 1000]).unwrap();
    s.recv(&mut b).unwrap();
    echo.join().unwrap();

    // This computer talking to itself is not network use.
    for at in ["127.0.0.1:0", "[::1]:0", "10.99.0.1:0", "[fd99::1]:0"] {
        let l = TcpListener::bind(at).unwrap();
        let mut s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        s.write_all(&[0; 900]).unwrap();
        l.accept().unwrap().0.read_exact(&mut [0; 900]).unwrap();
        let (a, b) = (UdpSocket::bind(at.replace(":0", ":7100")), UdpSocket::bind(at));
        let _ = b.unwrap().send_to(&[0; 900], a.as_ref().unwrap().local_addr().unwrap());
        if !at.starts_with("10") && !at.contains("99") {
            a.unwrap().recv_from(&mut [0; 900]).unwrap();
        }
    }

    // Nor is it when the receiver doesn't ask for the sender.
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.send_to(&[0; 700], s.local_addr().unwrap()).unwrap();
    assert_eq!(s.recv(&mut b).unwrap(), 700);
    let s = UdpSocket::bind("10.99.0.1:7007").unwrap();
    elsewhere(|| UdpSocket::bind("10.99.0.2:0").unwrap().send_to(&[0; 800], "10.99.0.1:7007").unwrap());
    assert_eq!(s.recv(&mut b).unwrap(), 800);

    // A program that is gone before anyone looks, started by a shell that is gone too.
    let sink = elsewhere(|| {
        let mut got = Vec::new();
        TcpListener::bind("10.99.0.2:7004").unwrap().accept().unwrap().0.read_to_end(&mut got).unwrap();
        got.len()
    });
    sleep(Duration::from_millis(500));
    sh("(head -c 70000 /dev/zero | nc -w 1 10.99.0.2 7004)");
    assert_eq!(sink.join().unwrap(), 70_000);

    let got = read(&mut c);
    for ((app, p), b) in &got {
        println!("{app:<10} {p:?} {b:?}");
    }
    let find = |k: &(String, Peer)| *got.get(k).unwrap_or_else(|| panic!("{k:?} is missing"));
    assert_eq!(find(&peer(far4, 7001, false, false)), [2_000_000, 6_000_000]);
    assert_eq!(find(&peer(far6, 7001, false, false)), [1_000_000, 3_000_000]);
    assert_eq!(find(&peer(far4, 7002, false, true)), [5000, 0]);
    assert_eq!(find(&peer(far6, 7002, false, true)), [0, 0]);
    assert_eq!(find(&peer(far4, 7005, false, true)), [4000, 0]);
    assert_eq!(find(&peer(far4, 7006, false, false)), [0, 300_000]);
    assert_eq!(find(&peer("0.0.0.0".parse().unwrap(), 0, true, false)), [800, 0]);
    assert!(got.keys().all(|(_, p)| p.udp || p.port != 0));
    assert_eq!(find(&peer(far4, 7003, true, false)), [1500, 3000]);
    assert_eq!(find(&peer(far6, 7003, true, false)), [500, 1000]);
    let nc = got.iter().find(|((_, p), _)| p.port == 7004 && !p.incoming).unwrap();
    assert_eq!((nc.0.0.contains("nc") || nc.0.0.contains("busybox"), nc.1[1]), (true, 70_000));
    // The other side, which runs in this same process, sees the matching half.
    let (near4, near6) = ("10.99.0.1".parse().unwrap(), "fd99::1".parse().unwrap());
    assert_eq!(find(&peer(near4, 7001, false, true)), [6_000_000, 2_000_000]);
    assert_eq!(find(&peer(near6, 7001, false, true)), [3_000_000, 1_000_000]);
    assert!(got.keys().all(|(_, p)| !p.addr.is_loopback()));
    let tcp = got.keys().filter(|(app, p)| app == "me" && !p.udp && p.port < 7000 || p.port > 7100 && !p.udp);
    assert_eq!(tcp.count(), 0, "traffic with this computer itself was counted");

    // The sampler gives all of it to apps, including that of the program that ended.
    let row = sampler.sample(time::now()).unwrap();
    assert!(row.sys[NET_SECS] > 0);
    let me = std::process::id() as i32;
    let app = sampler.processes().find(|p| p.pid == me).unwrap().app.to_string();
    let used = row.apps.iter().find(|a| *a.0 == *app).unwrap().1;
    let sum = |way: usize| got.values().map(|b| b[way]).sum::<u64>();
    assert_eq!([used[NET_RX], used[NET_TX]], [sum(0), sum(1)]);

    // The chosen user can read the counts but not change them, and no one else can read them.
    let as_user = |uid: u32| {
        let dir = setup.0.clone();
        spawn(move || {
            // SAFETY: the raw call changes only this thread, which ends right after.
            assert_eq!(unsafe { libc::syscall(libc::SYS_setresuid, uid, uid, uid) }, 0);
            let mut c = Counters::new(dir);
            c.apps(|_, _, _| "x".into(), |_, _| {});
            c.apps(|_, _, _| "x".into(), |_, _| {})
        })
        .join()
        .unwrap()
    };
    assert!(as_user(NOBODY));
    assert!(!as_user(12345));

    // Even when the kernel forgets a process but not its peers, nothing counts twice.
    let far = elsewhere(|| {
        let mut s = TcpListener::bind("10.99.0.2:7008").unwrap().accept().unwrap().0;
        s.read_to_end(&mut Vec::new()).unwrap()
    });
    sleep(Duration::from_millis(500));
    let mut s = TcpStream::connect("10.99.0.2:7008").unwrap();
    s.write_all(&[0; 90_000]).unwrap();
    let k = peer(far4, 7008, false, false);
    assert_eq!(read(&mut c)[&k], [0, 90_000]);
    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    udp.connect("10.99.0.2:9").unwrap();
    for i in 0..3000 {
        // SAFETY: the child only makes system calls, and exits.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                libc::send(std::os::fd::AsRawFd::as_raw_fd(&udp), [0u8; 10].as_ptr().cast(), 10, 0);
                libc::_exit(0);
            }
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        if i % 1000 == 999 {
            assert!(!read(&mut c).contains_key(&k));
        }
    }
    s.write_all(&[0; 2000]).unwrap();
    assert_eq!(read(&mut c)[&k], [0, 2000]);
    drop(s);
    far.join().unwrap();

    // What it costs.
    let from = Instant::now();
    for _ in 0..200 {
        c.apps(|_, _, _| "x".into(), |_, _| {});
    }
    println!("reading apps takes {:?}", from.elapsed() / 200);
    let from = Instant::now();
    c.talks();
    println!("reading peers takes {:?}", from.elapsed());

    // It says so when counting stops, and picks it up when it starts again.
    kernel::stop(&setup.0).unwrap();
    assert!(!c.apps(name, |_, _| {}));
    kernel::start(&setup.0, NOBODY).unwrap();
    assert!(!c.apps(name, |_, _| {}));
    assert!(c.apps(name, |_, _| {}));
}
