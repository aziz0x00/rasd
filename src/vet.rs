//! Reads what a download feeds to a shell, before the shell runs it.
//!
//! `curl … | bash` runs a script while it still arrives, so nobody can read it first. Here the
//! kernel holds the start of every shell until this program answers (fanotify's permission
//! events). Nearly all are let go at once. If the script comes from a download, the shell waits
//! until all of it is in the pipe, where it is copied without taking it out. Then the shell
//! starts and finds its script as if nothing had happened, or isn't allowed to start.
//!
//! It works for whoever starts the shell, also through `sudo` and in other programs' scripts. It
//! takes root, and is the only part of Rasd that stops anything, so it is off unless installed.
//! If it ends or hangs, the kernel lets every start through.

use crate::guard::code::{PACKED, SPELLS, UNPACKS, script_signs};
use crate::guard::{plain, short};
use crate::{say, time};
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt, chown};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Holds one file per user with what was stopped, and `on`, which is locked while this runs.
pub const DIR: &str = "/run/rasd-vet";
const SHELLS: &[&str] = &["bash", "sh", "dash", "zsh", "fish", "ksh", "mksh"];
const OTHERS: &[&str] = &["python3", "python", "perl", "node", "ruby", "php"];
const DOWNLOADERS: &[&str] = &["curl", "wget", "wget2", "aria2c", "xh"];
const FOLDERS: &[&str] = &["/usr/bin", "/bin", "/usr/local/bin"];
/// A larger script isn't read, and so isn't run. The largest of 55 well-known ones has 0.6 MB.
const MAX_SCRIPT: usize = 4 << 20;
/// Seconds between looks whether an update has replaced one of the programs.
const MARK_EVERY: f64 = 5.0;
/// Seconds that a download counts as the possible source of a script given as text.
const RECENT: f64 = 300.0;
/// The same for a script given as text, which could be from anywhere.
const RECENT_TEXT: f64 = 120.0;
/// Downloads remembered. Many can end while a busy computer gets to the shell that reads one.
const MAX_DOWNLOADS: usize = 2048;
/// Seconds to wait for a pipe to close when nobody seems to fill it.
const PATIENCE: f64 = 0.1;
/// Seconds that a shell waits for someone who has written something to its pipe, and may be about
/// to start a download.
const GRACE: f64 = 1.0;
/// Starts held at a time, for each user and in total.
const MAX_HELD: usize = 32;
const MAX_HELD_ALL: usize = 256;
/// Scripts read at a time, and the seconds and memory that reading one may take.
const MAX_CHECKS: usize = 2;
const LONGEST_CHECK: f64 = 3.0;
const MAX_MEMORY: libc::rlim_t = 256 << 20;
/// Seconds without a sign of life after which the kernel ends this program, and with it all waits.
const WATCHDOG: libc::c_uint = 10;

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// Where an interpreter gets its program from, going by its arguments.
#[derive(Debug, PartialEq, Eq)]
enum Source {
    /// From an open file, usually standard input.
    Open(RawFd),
    /// The text itself, after `-c`.
    Text(String),
    /// From an ordinary file, or it isn't known.
    Elsewhere,
}

fn source(shell: bool, args: &[String]) -> Source {
    let mut args = args.iter().skip(1);
    while let Some(a) = args.next() {
        let short = a.starts_with(['-', '+']) && !a.starts_with("--");
        match a.as_str() {
            "-" => return Source::Open(0),
            "--rcfile" | "--init-file" if shell => drop(args.next()),
            "--" if shell => {}
            _ if shell && short => {
                // Each `o` takes the next word, as in `-euo pipefail`.
                let values = a.matches(['o', 'O']).count();
                if a.contains('c') && a.starts_with('-') {
                    // Other options may come between.
                    let text = args.skip(values).find(|t| !t.starts_with(['-', '+']));
                    return text.map_or(Source::Elsewhere, |t| Source::Text(t.clone()));
                }
                if a.contains('s') {
                    return Source::Open(0);
                }
                if values > 0 {
                    args.nth(values - 1);
                }
            }
            _ if shell && a.starts_with("--") => {}
            "-u" | "-B" | "-E" | "-I" | "-s" | "-w" | "--input-type=module" => {}
            "-c" | "-e" => return args.next().map_or(Source::Elsewhere, |t| Source::Text(t.clone())),
            // `curl … | python3 x.py` reads data, not a program.
            _ => {
                let rest = ["/dev/fd/", "/proc/self/fd/"].iter().find_map(|d| a.strip_prefix(d));
                let fd = if a == "/dev/stdin" { Some(0) } else { rest.and_then(|n| n.parse().ok()) };
                return fd.map_or(Source::Elsewhere, Source::Open);
            }
        }
    }
    Source::Open(0)
}

/// Where the path and the arguments of a program that is about to start are, in the memory of the
/// process that starts it. An error means that this can't be seen yet.
fn call(pid: i32) -> Result<Option<(u64, u64)>, ()> {
    let mut early = false;
    for task in fs::read_dir(format!("/proc/{pid}/task")).into_iter().flatten().flatten() {
        let call = fs::read_to_string(task.path().join("syscall")).unwrap_or_default();
        early |= call.starts_with("running");
        let call: Vec<&str> = call.split(' ').collect();
        let at = match call[0].parse::<libc::c_long>() {
            Ok(libc::SYS_execve) => 1,
            Ok(libc::SYS_execveat) => 2,
            _ => continue,
        };
        let number = |i: usize| u64::from_str_radix(call.get(i)?.strip_prefix("0x")?, 16).ok();
        return Ok(number(at).zip(number(at + 1)));
    }
    if early { Err(()) } else { Ok(None) }
}

/// The path and the arguments of a program that is about to start. The process that starts it
/// waits inside its system call.
fn arguments(pid: i32) -> Option<(String, Vec<String>)> {
    // The kernel tells us a moment before the process rests, and only then can it be looked into.
    let mut tries = 0;
    let (path, list) = loop {
        match call(pid) {
            Ok(found) => break found?,
            Err(()) if tries < 50 => std::thread::yield_now(),
            Err(()) if tries < 1000 => std::thread::sleep(Duration::from_micros(500)),
            Err(()) => return None,
        }
        tries += 1;
    };
    let memory = File::open(format!("/proc/{pid}/mem")).ok()?;
    let mut out = Vec::new();
    let mut size = 0;
    for i in 0..256 {
        let mut p = [0; 8];
        memory.read_exact_at(&mut p, list.checked_add(i * 8)?).ok()?;
        let p = u64::from_ne_bytes(p);
        if p == 0 || size >= MAX_SCRIPT {
            break;
        }
        let text = text_at(&memory, p)?;
        size += text.len();
        out.push(text);
    }
    Some((text_at(&memory, path)?, out))
}

/// The address of a download, without what may be secret in it.
fn address(args: &[String]) -> String {
    let url = args.iter().find(|a| a.contains("://") && !a.contains(char::is_whitespace));
    let url = url.map(|u| u.split(['?', '#']).next().unwrap_or(u));
    let Some((scheme, rest)) = url.and_then(|u| u.split_once("://")) else { return "a download".into() };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    format!("{scheme}://{}/{path}", host.rsplit('@').next().unwrap_or(host))
}

fn text_at(memory: &File, at: u64) -> Option<String> {
    let mut text = Vec::new();
    // No further than a page at a time, since the next one may not be there.
    while text.len() < MAX_SCRIPT {
        let from = at.checked_add(text.len() as u64)?;
        let mut part = [0; 4096];
        let n = memory.read_at(&mut part[..4096 - (from % 4096) as usize], from).ok().filter(|n| *n > 0)?;
        if let Some(end) = part[..n].iter().position(|b| *b == 0) {
            text.extend_from_slice(&part[..end]);
            break;
        }
        text.extend_from_slice(&part[..n]);
    }
    Some(String::from_utf8_lossy(&text).into_owned())
}

fn link(path: String) -> String {
    fs::read_link(path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
}

fn exe(pid: i32) -> String {
    link(format!("/proc/{pid}/exe"))
}

/// The pipe behind an open file of a process, by its unique name.
fn pipe_of(pid: i32, fd: RawFd) -> Option<String> {
    Some(link(format!("/proc/{pid}/fd/{fd}"))).filter(|l| l.starts_with("pipe:"))
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The state and the parent of a process.
fn stat(pid: i32) -> Option<(char, i32)> {
    let s = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let s = String::from_utf8_lossy(&s);
    let mut rest = s[s.rfind(')')? + 1..].split_whitespace();
    Some((rest.next()?.chars().next()?, rest.next()?.parse().ok()?))
}

fn parent(pid: i32) -> i32 {
    stat(pid).map_or(0, |s| s.1)
}

fn children(pid: i32) -> Vec<i32> {
    let mut out = Vec::new();
    for t in fs::read_dir(format!("/proc/{pid}/task")).into_iter().flatten().flatten() {
        let list = fs::read_to_string(t.path().join("children")).unwrap_or_default();
        out.extend(list.split_whitespace().filter_map(|p| p.parse::<i32>().ok()));
    }
    out
}

fn forked_from(pid: i32) -> Vec<i32> {
    let mut out = vec![parent(pid)];
    while let Some(p) = out.last().copied().filter(|_| out.len() < 5) {
        let above = parent(p);
        if above <= 1 || exe(above) != exe(p) {
            break;
        }
        out.push(above);
    }
    out
}

struct Download {
    pid: i32,
    /// The shell that started it, and the ones that this one was forked from.
    shells: Vec<i32>,
    from: String,
    /// Whether that shell reads what is downloaded into a text of its own, as `$(curl …)` does.
    captured: bool,
    at: f64,
}

/// What is known about who fills a pipe.
enum Writer {
    Download(String),
    /// A copy of a shell, which may be about to become `curl` or to start it.
    Unclear,
    Gone,
    Other,
}

/// A process that waits for our answer. It is held by a descriptor, so that nothing meant for it
/// can reach another one that gets the same id later.
struct Waiting {
    event: OwnedFd,
    process: OwnedFd,
    pid: i32,
    user: u32,
    program: String,
}

impl Waiting {
    /// A copy of one of its open files. Opening it again through `/proc` would use our rights and
    /// not those that the process has.
    fn file(&self, fd: RawFd) -> io::Result<File> {
        // SAFETY: only numbers go in, and the new descriptor is owned right away.
        unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_getfd, self.process.as_raw_fd(), fd, 0);
            Ok(File::from_raw_fd(check(fd as libc::c_int)?))
        }
    }

    fn has_ended(&self) -> bool {
        let mut p = libc::pollfd { fd: self.process.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: `p` is one valid entry.
        unsafe { libc::poll(&mut p, 1, 0) != 0 }
    }

    /// Shows why it is stopped, if it could write there itself.
    fn tell(&self, text: &str) -> io::Result<()> {
        let screen = self.file(2)?;
        // SAFETY: only numbers go in.
        let mode = check(unsafe { libc::fcntl(screen.as_raw_fd(), libc::F_GETFL) })? & libc::O_ACCMODE;
        if mode == libc::O_RDONLY {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // One of our own, so that a full pipe can't make us wait. A copy shares its settings with
        // the process.
        let flags = libc::O_NONBLOCK | libc::O_NOCTTY;
        let own = format!("/proc/self/fd/{}", screen.as_raw_fd());
        OpenOptions::new().append(true).custom_flags(flags).open(own)?.write_all(text.as_bytes())
    }
}

/// What a shell is about to run.
enum Script {
    Pipe(File, String),
    Text(String),
}

/// The start of a program that the kernel holds until it is answered.
struct Held {
    who: Waiting,
    script: Script,
    /// Where the script comes from, once that is clear.
    from: Option<String>,
    since: f64,
    check: Option<Check>,
}

/// A process of our own that reads one script. It has no rights and little time, so a script made
/// to confuse it can't do harm or let others through.
struct Check {
    pid: i32,
    out: File,
    since: f64,
}

impl Check {
    fn start(script: &Script) -> io::Result<Self> {
        let mut ends = [0; 2];
        // SAFETY: this program has one thread, so the copy of it can go on like the original. The
        // descriptors are owned right away.
        unsafe {
            check(libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK))?;
            let (out, mut into) = (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1]));
            let pid = check(libc::fork())?;
            if pid > 0 {
                return Ok(Check { pid, out, since: time::awake() });
            }
            libc::alarm(LONGEST_CHECK as libc::c_uint);
            let text = match script {
                Script::Pipe(pipe, _) => copy(pipe, state(pipe).0).map(|t| String::from_utf8_lossy(&t).into_owned()),
                Script::Text(text) => Ok(text.clone()),
            };
            let done = text.is_ok() && give_up_rights().is_ok();
            let signs = signs(text.as_deref().unwrap_or(""), matches!(script, Script::Pipe(..)));
            let sent = into.write_all(signs.join("\n").as_bytes()).is_ok();
            libc::_exit(if done && sent { 0 } else { 1 });
        }
    }

    /// What is wrong with the script, once that is known.
    fn result(&mut self) -> Option<Vec<String>> {
        let mut status = 0;
        // SAFETY: it only writes to `status`.
        let r = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
        if r == 0 && time::awake() - self.since < LONGEST_CHECK + 1.0 {
            return None;
        }
        if r == 0 {
            // SAFETY: it is our own and hasn't been collected, so the id is still its own.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, &mut status, 0);
            }
        }
        let mut text = String::new();
        // All that it wrote fits into the pipe, and it has ended.
        let _ = (&self.out).take(1 << 16).read_to_string(&mut text);
        Some(match libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            true => text.lines().map(String::from).collect(),
            false => vec!["it couldn't be read".into()],
        })
    }
}

/// What is wrong with a script that came through a pipe, or as a text that may be from a download.
fn signs(text: &str, piped: bool) -> Vec<String> {
    let mut signs = script_signs(text);
    // Installers also bring keys and pictures along. If they unpack and run them, that is seen.
    signs.retain(|s| !s.starts_with(PACKED));
    if !piped && !text.starts_with("#!") {
        // Rather a command that somebody has typed or a script contains, and those name servers,
        // files and ports for good reasons.
        signs.retain(|s| s.starts_with(UNPACKS) || s.starts_with(SPELLS));
    }
    signs
}

/// Leaves a process with nothing but its memory and the files it has open.
fn give_up_rights() -> io::Result<()> {
    let limit = |what, to| {
        let l = libc::rlimit { rlim_cur: to, rlim_max: to };
        // SAFETY: `l` is valid.
        check(unsafe { libc::setrlimit(what, &l) })
    };
    limit(libc::RLIMIT_NOFILE, 0)?;
    limit(libc::RLIMIT_FSIZE, 0)?;
    limit(libc::RLIMIT_CORE, 0)?;
    limit(libc::RLIMIT_DATA, MAX_MEMORY)?;
    // The third version of the call takes each set of rights in two halves.
    let (head, none) = ([0x2008_0522u32, 0], [0u32; 6]);
    // SAFETY: both have the size that this version asks for.
    check(unsafe { libc::syscall(libc::SYS_capset, head.as_ptr(), none.as_ptr()) } as libc::c_int)?;
    Ok(())
}

pub struct Vet {
    fan: File,
    dir: PathBuf,
    held: Vec<Held>,
    downloads: VecDeque<Download>,
    marked: f64,
}

impl Vet {
    fn new(dir: &Path) -> io::Result<Self> {
        // Each start that is held takes a few.
        // SAFETY: `l` is valid for both calls.
        unsafe {
            let mut l: libc::rlimit = std::mem::zeroed();
            check(libc::getrlimit(libc::RLIMIT_NOFILE, &mut l))?;
            l.rlim_cur = l.rlim_max.min(1 << 16);
            check(libc::setrlimit(libc::RLIMIT_NOFILE, &l))?;
        }
        let flags = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        // SAFETY: only numbers go in, and the new descriptor is owned right away.
        let fan = unsafe {
            let fd = check(libc::fanotify_init(flags, (libc::O_RDONLY | libc::O_CLOEXEC) as u32))?;
            File::from_raw_fd(fd)
        };
        let mut v = Vet { fan, dir: dir.into(), held: Vec::new(), downloads: VecDeque::new(), marked: 0.0 };
        v.mark()?;
        Ok(v)
    }

    /// Asks the kernel to hold the programs that matter. A program that is marked already stays so.
    fn mark(&mut self) -> io::Result<()> {
        self.marked = time::awake();
        let mut last = Err(io::ErrorKind::NotFound.into());
        for folder in FOLDERS {
            for name in SHELLS.iter().chain(OTHERS).chain(DOWNLOADERS) {
                let path = CString::new(format!("{folder}/{name}"))?;
                // SAFETY: the path is NUL-terminated.
                let r = check(unsafe {
                    let fd = self.fan.as_raw_fd();
                    libc::fanotify_mark(fd, libc::FAN_MARK_ADD, libc::FAN_OPEN_EXEC_PERM, libc::AT_FDCWD, path.as_ptr())
                });
                match r {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    r if last.is_err() => last = r.map(|_| ()),
                    _ => {}
                }
            }
        }
        last
    }

    fn run(mut self) -> io::Result<()> {
        loop {
            let wait = if self.held.is_empty() { MARK_EVERY * 1000.0 } else { 10.0 };
            let mut fd = libc::pollfd { fd: self.fan.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: `fd` is one valid entry. Waiting for something to do isn't a hang.
            unsafe {
                libc::alarm(0);
                libc::poll(&mut fd, 1, wait as libc::c_int);
                libc::alarm(WATCHDOG);
            }
            self.events()?;
            self.look_again();
            if time::awake() - self.marked >= MARK_EVERY {
                let _ = self.mark();
            }
        }
    }

    fn events(&mut self) -> io::Result<()> {
        const HEAD: usize = size_of::<libc::fanotify_event_metadata>();
        let mut data = [0u8; 4096];
        let n = match self.fan.read(&mut data) {
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return Ok(()),
            n => n?,
        };
        let mut at = 0;
        while at + HEAD <= n {
            // SAFETY: the bytes are there, and any bytes make a valid value of this plain type.
            let e: libc::fanotify_event_metadata = unsafe { data[at..].as_ptr().cast::<libc::fanotify_event_metadata>().read_unaligned() };
            at += (e.event_len as usize).max(HEAD);
            if e.fd < 0 {
                continue;
            }
            // SAFETY: the kernel made this descriptor for us.
            let event = unsafe { OwnedFd::from_raw_fd(e.fd) };
            self.starts(event, e.pid);
        }
        Ok(())
    }

    fn answer(&mut self, event: &OwnedFd, allow: bool) {
        let r = libc::fanotify_response { fd: event.as_raw_fd(), response: if allow { libc::FAN_ALLOW } else { libc::FAN_DENY } };
        // SAFETY: a plain struct of two numbers without padding.
        let bytes = unsafe { std::slice::from_raw_parts((&raw const r).cast::<u8>(), size_of_val(&r)) };
        // It fails when the process was ended while it waited.
        let _ = self.fan.write(bytes);
    }

    /// Decides about one start, right away if at all possible.
    fn starts(&mut self, event: OwnedFd, pid: i32) {
        let program = base(&link(format!("/proc/self/fd/{}", event.as_raw_fd()))).to_string();
        let call = arguments(pid);
        if DOWNLOADERS.contains(&program.as_str()) {
            let from = call.map_or_else(|| "a download".into(), |c| address(&c.1));
            let shells = forked_from(pid);
            let captured = pipe_of(pid, 1).is_some_and(|p| shells.iter().any(|s| holds(*s, &p)));
            self.downloads.push_back(Download { pid, shells, from, captured, at: time::awake() });
            self.downloads.drain(..self.downloads.len().saturating_sub(MAX_DOWNLOADS));
            return self.answer(&event, true);
        }
        let shell = SHELLS.contains(&program.as_str());
        let source = match call {
            // For a script that names its interpreter, these are the arguments of the script.
            Some((path, args)) if is_interpreter(base(&path)) => source(shell, &args),
            _ => Source::Elsewhere,
        };
        let held = match source {
            Source::Open(fd) if fd != 1 && fd != 2 => pipe_of(pid, fd).and_then(|name| match self.writer(pid, &name) {
                Writer::Download(from) => Some((Some(from), Err((fd, name)))),
                Writer::Unclear | Writer::Gone => Some((None, Err((fd, name)))),
                Writer::Other => None,
            }),
            Source::Text(text) => {
                // `bash -c "$(curl …)"`: the shell that starts this one ran the download itself. Or
                // this is that shell, which is about to become the other one.
                let by = [parent(pid), pid];
                let now = time::awake();
                let found = self.recent().find(|d| d.captured && now - d.at < RECENT_TEXT && d.shells.iter().any(|p| by.contains(p)));
                // Nobody can tell whether the text is what was downloaded.
                found.map(|d| (Some(format!("this shell, which used {}", d.from)), Ok(text)))
            }
            _ => None,
        };
        let Some((from, script)) = held else { return self.answer(&event, true) };
        // SAFETY: only numbers go in, and the new descriptor is owned right away.
        let process = unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int;
            if fd < 0 {
                // It has ended.
                return self.answer(&event, true);
            }
            OwnedFd::from_raw_fd(fd)
        };
        let who = Waiting { event, process, pid, user: user(pid), program };
        let script = match script {
            Ok(text) => Script::Text(text),
            Err((fd, name)) => match who.file(fd) {
                Ok(pipe) if link(format!("/proc/self/fd/{}", pipe.as_raw_fd())) == name => Script::Pipe(pipe, name),
                _ => return self.answer(&who.event, true),
            },
        };
        let own = self.held.iter().filter(|h| h.who.user == who.user).count();
        if own >= MAX_HELD || self.held.len() >= MAX_HELD_ALL {
            return self.stop(&who, from.as_deref(), &["too many downloads feed a shell at once".into()]);
        }
        self.held.push(Held { who, script, from, since: time::awake(), check: None });
        self.look_again();
    }

    fn recent(&self) -> impl Iterator<Item = &Download> {
        let now = time::awake();
        self.downloads.iter().rev().filter(move |d| now - d.at < RECENT)
    }

    /// Who fills a pipe that `reader` is about to read. The two have a parent in common, unless
    /// something like `sudo` is in between.
    fn writer(&self, reader: i32, pipe: &str) -> Writer {
        let mut above = reader;
        let mut found = None;
        for _ in 0..5 {
            let below = above;
            above = parent(above);
            if above <= 1 {
                break;
            }
            let fills = |p: &i32| *p != reader && pipe_of(*p, 1).as_deref() == Some(pipe);
            let near = children(above);
            found = near.iter().copied().find(fills);
            if found.is_some() {
                break;
            }
            // Just forked, with the pipe not in its final place yet. The shell that started the reader
            // also has the pipe open, as with `<(…)`, but doesn't fill it.
            let own = exe(above);
            let copy = |p: &i32| *p != reader && *p != below && exe(*p) == own && holds(*p, pipe);
            if SHELLS.contains(&base(&own)) && near.iter().any(copy) {
                return Writer::Unclear;
            }
        }
        let Some(writer) = found else {
            // Someone who started the reader to talk to it keeps the pipe elsewhere.
            return Writer::Gone;
        };
        self.upstream(writer, 4)
    }

    /// Whether a process downloads something, or gets what it writes from one that does.
    fn upstream(&self, pid: i32, depth: u32) -> Writer {
        if let Some(d) = self.recent().find(|d| d.pid == pid || d.shells.first() == Some(&pid)) {
            return Writer::Download(d.from.clone());
        }
        let (own, above) = (exe(pid), parent(pid));
        let by = exe(above);
        // One of them ended just now.
        if own.is_empty() || by.is_empty() {
            return Writer::Gone;
        }
        if DOWNLOADERS.contains(&base(&own)) {
            return Writer::Download("a download".into());
        }
        let mut unclear = own == by && SHELLS.contains(&base(&own));
        if depth == 0 {
            return if unclear { Writer::Unclear } else { Writer::Other };
        }
        for c in children(pid) {
            match self.upstream(c, depth - 1) {
                Writer::Download(from) => return Writer::Download(from),
                Writer::Unclear => unclear = true,
                _ => {}
            }
        }
        // `curl … | gunzip | sh`
        if let Some(before) = pipe_of(pid, 0) {
            let near = children(above);
            let fills = |p: &&i32| **p != pid && pipe_of(**p, 1).as_deref() == Some(&before);
            match near.iter().find(fills) {
                Some(writer) => match self.upstream(*writer, depth - 1) {
                    Writer::Download(from) => return Writer::Download(from),
                    Writer::Unclear | Writer::Gone => unclear = true,
                    Writer::Other => {}
                },
                // Already done, or not that far yet.
                None => match self.recent().find(|d| d.shells.contains(&above)) {
                    Some(d) => return Writer::Download(d.from.clone()),
                    None => unclear |= near.iter().any(|p| *p != pid && exe(*p) == by && holds(*p, &before)),
                },
            }
        }
        if unclear { Writer::Unclear } else { Writer::Other }
    }

    /// Goes on with each start that is held.
    fn look_again(&mut self) {
        let mut checks = self.held.iter().filter(|h| h.check.is_some()).count();
        for mut h in std::mem::take(&mut self.held) {
            // Ended while it waited, as with Ctrl-C. Our end of the pipe must not outlive it.
            if h.who.has_ended() {
                if let Some(c) = h.check {
                    // SAFETY: it is our own and hasn't been collected.
                    unsafe {
                        libc::kill(c.pid, libc::SIGKILL);
                        libc::waitpid(c.pid, std::ptr::null_mut(), 0);
                    }
                }
                continue;
            }
            if let Some(c) = &mut h.check {
                match c.result() {
                    None => self.held.push(h),
                    Some(signs) if signs.is_empty() => self.answer(&h.who.event, true),
                    Some(signs) => self.stop(&h.who, h.from.as_deref(), &signs),
                }
                continue;
            }
            if let Script::Pipe(pipe, name) = &h.script {
                let (mut filled, mut ended) = state(pipe);
                let waited = time::awake() - h.since;
                if h.from.is_none() {
                    match self.writer(h.who.pid, name) {
                        Writer::Download(from) => h.from = Some(from),
                        // Without anything in its pipe it would wait anyway, so nothing is lost.
                        Writer::Unclear if filled == 0 && !ended || waited < GRACE => {}
                        Writer::Gone => {
                            // It may have ended since the pipe was looked at.
                            (filled, ended) = state(pipe);
                            let above = std::iter::successors(Some(h.who.pid), |p| Some(parent(*p)).filter(|p| *p > 1));
                            let above: Vec<i32> = above.take(6).collect();
                            let from = self.recent().find(|d| d.shells.iter().any(|p| above.contains(p))).map(|d| d.from.clone());
                            if from.is_none() || !ended && waited > PATIENCE {
                                self.answer(&h.who.event, true);
                                continue;
                            }
                            // While a process ends, its files are gone from the list before they
                            // are closed. So this isn't believed until it stays that way.
                            if ended {
                                h.from = from;
                            }
                        }
                        _ => {
                            self.answer(&h.who.event, true);
                            continue;
                        }
                    }
                }
                if filled > MAX_SCRIPT || !ended && !make_room(pipe, filled) {
                    self.stop(&h.who, h.from.as_deref(), &["it is too long to read".into()]);
                    continue;
                }
                if !ended || h.from.is_none() {
                    self.held.push(h);
                    continue;
                }
            }
            if checks < MAX_CHECKS {
                checks += 1;
                match Check::start(&h.script) {
                    Ok(c) => h.check = Some(c),
                    Err(e) => {
                        self.stop(&h.who, h.from.as_deref(), &[format!("it couldn't be read ({e})")]);
                        continue;
                    }
                }
            }
            self.held.push(h);
        }
    }

    fn stop(&mut self, who: &Waiting, from: Option<&str>, why: &[String]) {
        let (from, program) = (short(&plain(from.unwrap_or("a download")), 200), &who.program);
        let mut shown = format!("rasd: stopped {program} before it ran the script from {from}\n");
        why.iter().for_each(|w| shown += &format!("  - {w}\n"));
        shown += "  To run it anyway, save it to a file, read it, and run the file.\n";
        let _ = who.tell(&shown);
        // A shell that isn't let start one copy of a program tries the next one in its path. So the
        // process that asked is ended, which it is by the kernel, before it can go on.
        // SAFETY: only numbers go in.
        unsafe {
            let none = std::ptr::null::<libc::siginfo_t>();
            libc::syscall(libc::SYS_pidfd_send_signal, who.process.as_raw_fd(), libc::SIGKILL, none, 0);
        }
        self.answer(&who.event, false);
        let line = format!("stopped {program} before it ran the script from {from}: {}", why.join("; "));
        say(&format!("<4>{line}"));
        if let Err(e) = note(&self.dir, who.user, &line) {
            say(&format!("can't write down what was stopped: {e}"));
        }
    }
}

/// Whether a process has a pipe open at all.
fn holds(pid: i32, pipe: &str) -> bool {
    let list = fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
    list.into_iter().any(|e| fs::read_link(e.path()).is_ok_and(|l| l.as_os_str() == pipe))
}

fn is_interpreter(name: &str) -> bool {
    SHELLS.contains(&name) || OTHERS.contains(&name) || name.starts_with("python")
}

/// The user who logged in, also when this process runs as root through `sudo`.
fn user(pid: i32) -> u32 {
    let user = fs::read_to_string(format!("/proc/{pid}/loginuid")).ok();
    let user = user.and_then(|u| u.trim().parse::<u32>().ok()).filter(|u| *u != u32::MAX);
    user.unwrap_or_else(|| owner(pid))
}

fn owner(pid: i32) -> u32 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(format!("/proc/{pid}")).map_or(0, |m| m.uid())
}

/// Writes down for a user what was stopped. The recorder picks it up.
fn note(dir: &Path, user: u32, line: &str) -> io::Result<()> {
    let path = dir.join(user.to_string());
    if fs::metadata(&path).is_ok_and(|m| m.len() > 1 << 20) {
        fs::remove_file(&path)?;
    }
    let mut f = OpenOptions::new().append(true).create(true).mode(0o600).open(&path)?;
    chown(&path, Some(user), None)?;
    f.write_all(format!("{}\t{line}\n", time::now()).as_bytes())
}

/// How many bytes wait in a pipe, and whether nobody can add to them any more.
fn state(pipe: &File) -> (usize, bool) {
    let mut n: libc::c_int = 0;
    let mut p = libc::pollfd { fd: pipe.as_raw_fd(), events: 0, revents: 0 };
    // SAFETY: both only write to the variables given. The end is asked about first, so that
    // what is counted afterwards is all there will be.
    unsafe {
        libc::poll(&mut p, 1, 0);
        libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut n);
    }
    (n.max(0) as usize, p.revents & libc::POLLHUP != 0)
}

/// Enlarges a pipe before it is full, so that the download can go on. Returns whether it can.
fn make_room(pipe: &File, filled: usize) -> bool {
    // SAFETY: only numbers go in.
    unsafe {
        let size = libc::fcntl(pipe.as_raw_fd(), libc::F_GETPIPE_SZ);
        if size > 0 && filled * 4 > size as usize && (size as usize) < MAX_SCRIPT * 4 {
            return libc::fcntl(pipe.as_raw_fd(), libc::F_SETPIPE_SZ, size * 4) > 0 || filled < size as usize;
        }
        size > 0
    }
}

/// Copies what waits in a pipe and leaves it there.
fn copy(pipe: &File, filled: usize) -> io::Result<Vec<u8>> {
    if filled == 0 {
        return Ok(Vec::new());
    }
    let mut ends = [0; 2];
    // SAFETY: `ends` has room for two descriptors, which are owned right away.
    let (mut out, into) = unsafe {
        check(libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK))?;
        (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1]))
    };
    // SAFETY: only numbers go in. Both pipes get the same number of places for pieces.
    let n = unsafe {
        let size = check(libc::fcntl(pipe.as_raw_fd(), libc::F_GETPIPE_SZ))?;
        check(libc::fcntl(into.as_raw_fd(), libc::F_SETPIPE_SZ, size))?;
        libc::tee(pipe.as_raw_fd(), into.as_raw_fd(), filled, libc::SPLICE_F_NONBLOCK)
    };
    drop(into);
    let mut text = Vec::with_capacity(filled);
    out.read_to_end(&mut text)?;
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    // Reading half a script would be worse than not reading it.
    if text.len() != filled { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(text) }
}

/// Runs until it is ended.
pub fn run(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    // Others can't open it, so nobody else can hold the lock.
    let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(dir.join("lock"))?;
    let locked = |_| {
        // SAFETY: only numbers go in.
        let r = check(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) });
        // An older one may still be ending.
        r.inspect_err(|_| std::thread::sleep(Duration::from_millis(20))).is_ok()
    };
    if !(0..50).any(locked) {
        return Err(io::Error::other("it is running already"));
    }
    let vet = Vet::new(dir)?;
    fs::write(dir.join("on"), std::process::id().to_string())?;
    vet.run()
}

/// Whether it runs now.
pub fn is_on(dir: &Path) -> bool {
    let pid = fs::read_to_string(dir.join("on")).ok().and_then(|p| p.parse().ok());
    let name = |p: i32| fs::read_to_string(format!("/proc/{p}/comm")).unwrap_or_default();
    pid.is_some_and(|p| owner(p) == 0 && name(p).trim_end() == "rasd-vet")
}

/// What was stopped for this user since `after`, oldest first.
pub fn stopped(dir: &Path, after: i64) -> Vec<(i64, String)> {
    // SAFETY: always succeeds.
    let user = unsafe { libc::getuid() };
    let text = fs::read(dir.join(user.to_string())).unwrap_or_default();
    let line = |l: &str| l.split_once('\t').and_then(|(ts, t)| Some((ts.parse().ok()?, t.to_string())));
    String::from_utf8_lossy(&text).lines().filter_map(line).filter(|(ts, _)| *ts > after).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_where_the_script_is() {
        let of = |shell, line: &str| source(shell, &line.split(' ').map(String::from).collect::<Vec<_>>());
        for line in ["bash", "sh -s -- --yes", "bash -", "bash -e", "bash -euo pipefail", "bash -o pipefail -s x", "bash --login", "zsh /dev/stdin", "bash -x -s a"] {
            assert_eq!(of(true, line), Source::Open(0), "{line}");
        }
        assert_eq!(of(true, "bash /dev/fd/63 a"), Source::Open(63));
        assert_eq!(of(true, "bash -lc x"), Source::Text("x".into()));
        assert_eq!(of(true, "bash -c -e x"), Source::Text("x".into()));
        assert_eq!(of(true, "bash x.sh"), Source::Elsewhere);
        for line in ["python3", "python3 -u -", "node"] {
            assert_eq!(of(false, line), Source::Open(0), "{line}");
        }
        assert_eq!(of(true, "bash -ceuo pipefail x"), Source::Text("x".into()));
        assert_eq!(of(true, "bash -euo pipefail -c x"), Source::Text("x".into()));
        assert_eq!(of(false, "python3 -c x"), Source::Text("x".into()));
        for line in ["python3 -m json.tool", "perl -ne x", "python3 x.py"] {
            assert_eq!(of(false, line), Source::Elsewhere, "{line}");
        }
    }

    #[test]
    fn lets_ordinary_commands_run() {
        let key = format!("KEY={}\n", "aB3dE5".repeat(100));
        for (text, piped, stops) in [
            ("ssh -i ~/.ssh/id_x 93.184.216.34; curl http://93.184.216.34/", false, false),
            ("</dev/tcp/localhost/80", false, false),
            ("echo aGk= | base64 -d | sh", false, true),
            ("#!/bin/sh\ncurl http://93.184.216.34/", false, true),
            ("curl http://93.184.216.34/", true, true),
            (&key, true, false),
            (&format!("{key}echo $KEY | base64 -d | sh"), true, true),
        ] {
            assert_eq!(!signs(text, piped).is_empty(), stops, "{text}");
        }
    }

    #[test]
    fn keeps_secrets_out_of_addresses() {
        let of = |a: &[&str]| address(&a.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(of(&["curl", "-H", "Authorization: Bearer x.y", "https://me:pw@a.example/x?token=1"]), "https://a.example/x");
        assert_eq!(of(&["curl", "-u", "me:pw", "a.example"]), "a download");
    }

    #[test]
    fn copies_a_pipe_without_emptying_it() {
        let (reader, mut writer) = io::pipe().unwrap();
        let reader = File::from(OwnedFd::from(reader));
        let script = "echo hello\n".repeat(50_000);
        let sent = script.clone();
        let feed = std::thread::spawn(move || writer.write_all(sent.as_bytes()));
        loop {
            let (filled, ended) = state(&reader);
            if ended {
                assert_eq!(copy(&reader, filled).unwrap(), script.as_bytes());
                break;
            }
            make_room(&reader, filled);
            std::thread::sleep(Duration::from_millis(1));
        }
        feed.join().unwrap().unwrap();
        let mut left = String::new();
        (&reader).read_to_string(&mut left).unwrap();
        assert_eq!(left, script);
    }
}
