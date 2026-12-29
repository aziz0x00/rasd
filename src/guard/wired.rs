use super::Guard;
use super::cause::Suspect;
use super::connect::{self, CHECK};
use super::programs;
use super::starts::Start;
use crate::time;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::FileTypeExt;

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "ksh", "nu"];
const LOGINS: &[&str] = &["sshd", "sshd-session", "dropbear"];
const LOOKS: u8 = 6;
const WAITING: usize = 64;
const RELAY_FILES: usize = 16;
const MAX_FILES: usize = 256;
const MAX_NEAR: usize = 32;

#[derive(Default)]
pub struct Wired {
    shells: VecDeque<(Suspect, u8)>,
    piped: VecDeque<Piped>,
    fed: VecDeque<Fed>,
}

struct Piped {
    process: (i32, u64),
    path: String,
    pipes: [Option<u64>; 2],
}

struct Fed {
    since: f64,
    shell: Suspect,
    pipe: u64,
}

fn far_end(pid: i32, file: &str, other: fn(IpAddr) -> bool) -> Option<SocketAddr> {
    let inode = file.strip_prefix("socket:[")?.strip_suffix(']')?;
    ["tcp", "tcp6", "udp", "udp6"].iter().find_map(|table| {
        let text = fs::read_to_string(format!("/proc/{pid}/net/{table}")).ok()?;
        text.lines().skip(1).find_map(|line| {
            let f: Vec<&str> = line.split_ascii_whitespace().collect();
            (f.get(9) == Some(&inode)).then(|| remote(f[2]).filter(|a| a.port() != 0 && other(a.ip())))?
        })
    })
}

fn remote(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::new();
    for at in (0..address.len()).step_by(8) {
        bytes.extend(u32::from_str_radix(address.get(at..at + 8)?, 16).ok()?.to_ne_bytes());
    }
    let ip = match bytes.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
        16 => Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).to_canonical(),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn open(pid: i32, fd: u32) -> String {
    fs::read_link(format!("/proc/{pid}/fd/{fd}")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
}

pub fn talks_to(pid: i32) -> Option<SocketAddr> {
    connected(pid, &files(pid), connect::is_other)
}

pub(super) fn peers(pid: i32) -> Vec<SocketAddr> {
    let mut all: Vec<SocketAddr> = files(pid).iter().filter_map(|f| far_end(pid, &f.1, |_| true)).collect();
    all.sort_unstable();
    all.dedup();
    all
}

pub(super) fn files(pid: i32) -> Vec<(u32, String)> {
    let all = fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
    let all = all.filter_map(|f| f.file_name().to_str()?.parse().ok()).take(MAX_FILES);
    all.map(|fd| (fd, open(pid, fd))).collect()
}

fn connected(pid: i32, files: &[(u32, String)], other: fn(IpAddr) -> bool) -> Option<SocketAddr> {
    files.iter().find_map(|f| far_end(pid, &f.1, other))
}

fn holds(pid: i32, files: &[(u32, String)], pipe: &str, write: bool) -> bool {
    files.iter().filter(|f| f.1 == pipe).any(|f| {
        let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", f.0)).unwrap_or_default();
        let flags = info.lines().find_map(|l| i32::from_str_radix(l.strip_prefix("flags:")?.trim(), 8).ok());
        flags.is_some_and(|f| (f & libc::O_ACCMODE != libc::O_RDONLY) == write)
    })
}

struct Source {
    to: SocketAddr,
    through: i32,
    direct: bool,
}

fn source(pid: i32, other: fn(IpAddr) -> bool) -> Option<Source> {
    let input = open(pid, 0);
    let parent = programs::parent(pid)?;
    if let Some(to) = far_end(pid, &input, other) {
        return Some(Source { to, through: parent, direct: true });
    }
    if parent <= 1 {
        return None;
    }
    let relay = |through, all: &[(u32, String)]| connected(through, all, other).map(|to| Source { to, through, direct: false });
    if let Some(terminal) = input.strip_prefix("/dev/pts/") {
        let all = files(parent);
        let master = all.iter().any(|(fd, file)| {
            let info = || fs::read_to_string(format!("/proc/{parent}/fdinfo/{fd}")).unwrap_or_default();
            file.ends_with("/ptmx") && info().lines().any(|l| l.strip_prefix("tty-index:").is_some_and(|i| i.trim() == terminal))
        });
        return (master && all.len() < RELAY_FILES).then(|| relay(parent, &all))?;
    }
    if input.starts_with("socket:") {
        let all = files(parent);
        let few = all.len() < RELAY_FILES || connect::is_interpreter(&programs::exe(parent).unwrap_or_default());
        return few.then(|| relay(parent, &all))?;
    }
    let output = open(pid, 1);
    if !input.starts_with("pipe:") && !input.starts_with('/') || !output.starts_with("pipe:") {
        return None;
    }
    if input.starts_with('/') && !fs::metadata(format!("/proc/{pid}/fd/0")).is_ok_and(|m| m.file_type().is_fifo()) {
        return None;
    }
    let children = fs::read_to_string(format!("/proc/{parent}/task/{parent}/children")).unwrap_or_default();
    let near = children.split_ascii_whitespace().filter_map(|c| c.parse().ok()).chain([parent]);
    let near: Vec<(i32, Vec<(u32, String)>)> = near.filter(|p| *p != pid).take(MAX_NEAR).map(|p| (p, files(p))).collect();
    if input.starts_with("pipe:") && !near.iter().any(|(p, all)| holds(*p, all, &input, true)) {
        return None;
    }
    near.iter().find_map(|(p, all)| holds(*p, all, &output, false).then(|| relay(*p, all))?)
}

fn takes_commands(pid: i32) -> bool {
    let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let args = line.split(|b| *b == 0).skip(1).filter(|a| !a.is_empty());
    SHELLS.contains(&programs::name(pid).as_str()) && reads_input(args)
}

fn reads_input<'a>(mut args: impl Iterator<Item = &'a [u8]>) -> bool {
    while let Some(a) = args.next() {
        match a {
            b"--rcfile" | b"--init-file" | b"-o" | b"-O" => drop(args.next()),
            b"/dev/stdin" | b"/proc/self/fd/0" => {}
            _ if a.starts_with(b"--") => {}
            _ if a.starts_with(b"-") && !a.contains(&b'c') => {}
            _ => return false,
        }
    }
    true
}

fn is_login(pid: i32) -> bool {
    let exe = programs::exe(pid).unwrap_or_default();
    LOGINS.contains(&programs::name(pid).as_str()) && (exe.is_empty() || exe.starts_with("/usr/"))
}

impl Wired {
    pub fn saw(&mut self, suspect: &Suspect) {
        if takes_commands(suspect.pid) {
            self.shells.push_back((suspect.clone(), LOOKS));
            self.shells.drain(..self.shells.len().saturating_sub(WAITING));
        }
    }

    pub fn saw_pipes(&mut self, s: &Start, suspect: &Suspect) {
        const KEPT: usize = 2048;
        if s.pipes == [None, None] {
            return;
        }
        let path = suspect.path.clone().unwrap_or_else(|| s.path.clone());
        let shell = SHELLS.contains(&s.path.rsplit('/').next().unwrap_or_default());
        if let Some(pipe) = s.pipes[0].filter(|_| shell && reads_input(s.args.iter().filter(|a| !a.is_empty()).map(String::as_bytes))) {
            self.fed.push_back(Fed { since: time::awake(), shell: suspect.clone(), pipe });
            self.fed.drain(..self.fed.len().saturating_sub(WAITING));
        }
        self.piped.push_back(Piped { process: (s.pid, s.start), path, pipes: s.pipes });
        self.piped.drain(..self.piped.len().saturating_sub(KEPT));
    }

    fn feeder(&self, pipe: u64, talking: &HashMap<(i32, u64), (IpAddr, u16)>) -> Option<(&Piped, SocketAddr)> {
        const FAR_UP: usize = 6;
        let (mut pipes, mut seen) = (vec![pipe], HashSet::new());
        for _ in 0..FAR_UP {
            let before: Vec<&Piped> = self.piped.iter().filter(|p| p.pipes[1].is_some_and(|out| pipes.contains(&out))).collect();
            if let Some(found) = before.iter().find_map(|p| Some((*p, SocketAddr::from(*talking.get(&p.process)?)))) {
                return Some(found);
            }
            pipes = before.iter().filter_map(|p| p.pipes[0]).filter(|p| seen.insert(*p)).collect();
        }
        None
    }

    pub fn match_fed(&mut self, g: &mut Guard, talking: &HashMap<(i32, u64), (IpAddr, u16)>) {
        const PATIENCE: f64 = 30.0;
        for f in std::mem::take(&mut self.fed) {
            let Some((by, to)) = self.feeder(f.pipe, talking).map(|(p, to)| (p.path.clone(), to)) else {
                if time::awake() - f.since < PATIENCE {
                    self.fed.push_back(f);
                }
                continue;
            };
            if g.allowed(&by) {
                continue;
            }
            let shell = f.shell.path.clone().unwrap_or_default();
            let key = format!("wired {by} {to}");
            g.blaming(f.shell, |g| match connect::is_unusual((to.ip(), to.port())) {
                true => {
                    let text = format!("{shell} takes its commands from {to}, through {by}: another computer may be in control of this one");
                    g.pause_thief(CHECK, &text);
                    g.report(CHECK, &key, text)
                }
                false => g.note(CHECK, &format!("fed {key}"), format!("{shell} ran what {by} took from {to}")),
            });
        }
    }

    pub fn look(&mut self, g: &mut Guard) {
        self.shells.retain_mut(|(suspect, left)| {
            *left -= 1;
            let pid = suspect.pid;
            if !takes_commands(pid) {
                return false;
            }
            let Some(Source { to, through, direct }) = source(pid, connect::is_other) else { return *left > 0 };
            let shell = suspect.path.clone().unwrap_or_default();
            let by = programs::exe(through).unwrap_or_else(|| programs::name(through));
            if direct || !is_login(through) && !g.allowed(&by) {
                let how = if direct { "its input is that connection, started by" } else { "through" };
                let text = format!("{shell} takes its commands from {to}, {how} {by}: another computer may be in control of this one");
                let key = format!("wired {by} {to}");
                g.blaming(suspect.clone(), |g| {
                    g.pause_thief(CHECK, &text);
                    g.report(CHECK, &key, text)
                });
            }
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};

    #[test]
    fn a_shell_on_a_socket() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        let socket = TcpStream::connect(at).unwrap();
        let (mut far, _) = server.accept().unwrap();
        let mut shell = Command::new("sh").stdin(Stdio::from(OwnedFd::from(socket))).stdout(Stdio::null()).spawn().unwrap();
        let found = source(shell.id() as i32, |_| true);
        let real = source(shell.id() as i32, connect::is_other);
        let bare = takes_commands(shell.id() as i32);
        far.write_all(b"exit\n").unwrap();
        shell.wait().unwrap();
        assert_eq!(found.map(|f| (f.to, f.direct)), Some((at, true)));
        assert!(bare && real.is_none(), "this computer is no other one");
    }

    #[test]
    fn a_shell_behind_pipes_or_a_terminal() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        let _held = TcpStream::connect(at).unwrap();
        let mut shell = Command::new("sh").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let found = source(shell.id() as i32, |_| true);
        drop(shell.stdin.take());
        shell.wait().unwrap();
        assert_eq!(found.map(|f| f.through), Some(std::process::id() as i32));

        let code = format!("import pty, socket; s = socket.create_connection(('127.0.0.1', {})); pty.spawn('/bin/sh')", at.port());
        let Ok(mut python) = Command::new("python3").args(["-c", &code]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn() else { return };
        let mut found = None;
        for _ in 0..100 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let children = fs::read_to_string(format!("/proc/{0}/task/{0}/children", python.id())).unwrap_or_default();
            found = children.split_ascii_whitespace().filter_map(|c| c.parse().ok()).find_map(|c| source(c, |_| true));
            if found.is_some() {
                break;
            }
        }
        python.kill().unwrap();
        python.wait().unwrap();
        assert_eq!(found.map(|f| (f.to, f.through)), Some((at, python.id() as i32)));
    }

    #[test]
    fn finds_what_feeds_a_shell() {
        let piped = |pid, pipes| Piped { process: (pid, 1), path: format!("/usr/bin/{pid}"), pipes };
        let all = [piped(1, [None, Some(10)]), piped(2, [Some(10), Some(11)]), piped(3, [Some(12), Some(12)])];
        let wired = Wired { piped: all.into(), ..Default::default() };
        let talking = HashMap::from([((1, 1), ("93.184.216.34".parse().unwrap(), 4444))]);
        let found = |pipe| wired.feeder(pipe, &talking).map(|f| f.0.process.0);
        assert_eq!([found(11), found(10), found(12), found(13)], [Some(1), Some(1), None, None]);
    }

    #[test]
    fn what_reads_its_input() {
        let reads = |line: &str| reads_input(line.split_whitespace().map(str::as_bytes));
        assert!(reads("") && reads("-i") && reads("--rcfile x -i") && reads("/dev/stdin") && reads("--norc"));
        assert!(!reads("-c id") && !reads("-lc id") && !reads("script.sh"));
    }

    #[test]
    fn addresses_of_the_kernel() {
        let low = |a: [u8; 4]| format!("{:08X}:115C", u32::from_ne_bytes(a));
        assert_eq!(remote(&low([93, 184, 216, 34])), Some("93.184.216.34:4444".parse().unwrap()));
    }
}
