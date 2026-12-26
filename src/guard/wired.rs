//! Tells of a shell that takes its commands from another computer, whatever put it there: `nc -e`,
//! `socat`, or a few lines of Python. A shell that connects by itself is for `connect` to tell.

use super::Guard;
use super::cause::Suspect;
use super::connect::{self, CHECK};
use super::programs;
use std::collections::VecDeque;
use std::fs;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::FileTypeExt;

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "ksh", "nu"];
/// These are there to let another computer give commands, and run by the owner's wish.
const LOGINS: &[&str] = &["sshd", "sshd-session", "dropbear"];
/// Looks at a new shell, as what feeds it may connect a moment later.
const LOOKS: u8 = 6;
const WAITING: usize = 64;
/// A program that only passes bytes on holds few files open. A terminal or an editor, which may
/// well talk to the internet while somebody types into it, holds many.
const RELAY_FILES: usize = 16;
/// As many open files and processes nearby are looked at, so that neither can hold the guard up.
const MAX_FILES: usize = 256;
const MAX_NEAR: usize = 32;

#[derive(Default)]
pub struct Wired {
    shells: VecDeque<(Suspect, u8)>,
}

/// The other computer at the far end of an open file, if it is a connection to one.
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

/// An address as `/proc/net` writes it: words of four bytes, each as this computer reads them.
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

/// The other computers that a process is connected to.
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

/// Whether one of the open files is this end of a pipe: the one to write to, or the one to read.
fn holds(pid: i32, files: &[(u32, String)], pipe: &str, write: bool) -> bool {
    files.iter().filter(|f| f.1 == pipe).any(|f| {
        let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", f.0)).unwrap_or_default();
        let flags = info.lines().find_map(|l| i32::from_str_radix(l.strip_prefix("flags:")?.trim(), 8).ok());
        flags.is_some_and(|f| (f & libc::O_ACCMODE != libc::O_RDONLY) == write)
    })
}

struct Source {
    /// The other computer.
    to: SocketAddr,
    /// The program that passes the commands on, or that started the shell on the connection.
    through: i32,
    /// Whether the shell's input is the connection itself.
    direct: bool,
}

/// Where a shell takes its commands from, if that is another computer.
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
        // The one who made it has the other end.
        let all = files(parent);
        let master = all.iter().any(|(fd, file)| {
            let info = || fs::read_to_string(format!("/proc/{parent}/fdinfo/{fd}")).unwrap_or_default();
            file.ends_with("/ptmx") && info().lines().any(|l| l.strip_prefix("tty-index:").is_some_and(|i| i.trim() == terminal))
        });
        return (master && all.len() < RELAY_FILES).then(|| relay(parent, &all))?;
    }
    // A pair of sockets, as Node and `socat` give their children.
    if input.starts_with("socket:") {
        let all = files(parent);
        let few = all.len() < RELAY_FILES || connect::is_interpreter(&programs::exe(parent).unwrap_or_default());
        return few.then(|| relay(parent, &all))?;
    }
    // Pipes both ways: one passes the answers on, and the input stays open, as with `nc` and a
    // named pipe. A program that runs a script of its own closes the input once that is written.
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

/// Whether it reads what to do from its input, and was not told on its command line.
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

/// Whether the one that passes commands on is there for people to log in. Only itself counts, so
/// that what was started in such a session is told like anything else.
fn is_login(pid: i32) -> bool {
    let exe = programs::exe(pid).unwrap_or_default();
    LOGINS.contains(&programs::name(pid).as_str()) && (exe.is_empty() || exe.starts_with("/usr/"))
}

impl Wired {
    pub fn saw(&mut self, suspect: &Suspect) {
        // At once, or many short commands could push a waiting shell out.
        if takes_commands(suspect.pid) {
            self.shells.push_back((suspect.clone(), LOOKS));
            self.shells.drain(..self.shells.len().saturating_sub(WAITING));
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
            // Allowing what started a shell on a connection says nothing about the connection.
            if direct || !is_login(through) && !g.allowed(&by) {
                let how = if direct { "its input is that connection, started by" } else { "through" };
                let text = format!("{shell} takes its commands from {to}, {how} {by}: another computer may be in control of this one");
                let key = format!("wired {by} {}", to.ip());
                g.blaming(suspect.clone(), |g| {
                    g.would_pause(CHECK, &text);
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
        // This test is the one that passes the bytes on here.
        let mut shell = Command::new("sh").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let found = source(shell.id() as i32, |_| true);
        drop(shell.stdin.take());
        shell.wait().unwrap();
        assert_eq!(found.map(|f| f.through), Some(std::process::id() as i32));

        // As the one-liners of Python do.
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
