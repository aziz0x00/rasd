use crate::guard::code::{PACKED, SPELLS, UNPACKS, script_signs};
use crate::guard::{connect, plain, programs, short, wired};
use crate::{say, time};
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt, chown};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DIR: &str = "/run/rasd-vet";
const SHELLS: &[&str] = &["bash", "sh", "dash", "zsh", "fish", "ksh", "mksh"];
const OTHERS: &[&str] = &["python3", "python", "perl", "node", "ruby", "php"];
const DOWNLOADERS: &[&str] = &["curl", "wget", "wget2", "aria2c", "xh"];
const FOLDERS: &[&str] = &["/usr/bin", "/bin", "/usr/local/bin"];
const MAX_SCRIPT: usize = 4 << 20;
const MARK_EVERY: f64 = 5.0;
const RECENT: f64 = 300.0;
const RECENT_TEXT: f64 = 120.0;
const MAX_DOWNLOADS: usize = 2048;
const PATIENCE: f64 = 0.1;
const GRACE: f64 = 1.0;
const MAX_HELD: usize = 32;
const MAX_HELD_ALL: usize = 256;
const MAX_FEEDERS: usize = 32;
const LONG: f64 = 5.0;
const NEW: f64 = 0.05;
const MAX_CHECKS: usize = 2;
const LONGEST_CHECK: f64 = 3.0;
const MAX_MEMORY: libc::rlim_t = 256 << 20;
const WATCHDOG: libc::c_uint = 10;

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

#[derive(Debug, PartialEq, Eq)]
enum Source {
    Open(RawFd),
    Text(String),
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
                let values = a.matches(['o', 'O']).count();
                if a.contains('c') && a.starts_with('-') {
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
            _ => {
                let rest = ["/dev/fd/", "/proc/self/fd/"].iter().find_map(|d| a.strip_prefix(d));
                let fd = if a == "/dev/stdin" { Some(0) } else { rest.and_then(|n| n.parse().ok()) };
                return fd.map_or(Source::Elsewhere, Source::Open);
            }
        }
    }
    Source::Open(0)
}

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

fn address(args: &[String]) -> String {
    let url = args.iter().find(|a| a.contains("://") && !a.contains(char::is_whitespace));
    let url = url.map(|u| u.split(['?', '#']).next().unwrap_or(u));
    let Some((scheme, rest)) = url.and_then(|u| u.split_once("://")) else { return "a download".into() };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    format!("{scheme}://{}/{path}", host.rsplit('@').next().unwrap_or(host))
}

fn text_at(memory: &File, at: u64) -> Option<String> {
    let mut text = Vec::new();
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

fn pipe_of(pid: i32, fd: RawFd) -> Option<String> {
    Some(link(format!("/proc/{pid}/fd/{fd}"))).filter(|l| l.starts_with("pipe:"))
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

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
    shells: Vec<i32>,
    from: String,
    captured: bool,
    at: f64,
}

enum Writer {
    Download(String),
    Unclear,
    Gone,
    Other,
}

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
        unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_getfd, self.process.as_raw_fd(), fd, 0);
            Ok(File::from_raw_fd(check(fd as libc::c_int)?))
        }
    }

    fn has_ended(&self) -> bool {
        let mut p = libc::pollfd { fd: self.process.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut p, 1, 0) != 0 }
    }

    fn tell(&self, text: &str) -> io::Result<()> {
        let screen = self.file(2)?;
        let mode = check(unsafe { libc::fcntl(screen.as_raw_fd(), libc::F_GETFL) })? & libc::O_ACCMODE;
        if mode == libc::O_RDONLY {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let flags = libc::O_NONBLOCK | libc::O_NOCTTY;
        let own = format!("/proc/self/fd/{}", screen.as_raw_fd());
        OpenOptions::new().append(true).custom_flags(flags).open(own)?.write_all(text.as_bytes())
    }
}

enum Script {
    Pipe(File, String),
    Text(String),
}

struct Held {
    who: Waiting,
    script: Script,
    from: Option<String>,
    feeders: Vec<(i32, u64)>,
    idle: bool,
    told: bool,
    since: f64,
    check: Option<Check>,
}

fn feeders(reader: i32, pipe: &str) -> Vec<(i32, u64)> {
    let fills = |pipe: &str, above: i32, not: i32| children(above).into_iter().find(|p| *p != not && pipe_of(*p, 1).as_deref() == Some(pipe));
    let above = std::iter::successors(Some(parent(reader)), |p| Some(parent(*p))).take_while(|p| *p > 1).take(5);
    let mut next: Vec<i32> = above.filter_map(|a| fills(pipe, a, reader)).take(1).collect();
    let mut all: Vec<(i32, u64)> = Vec::new();
    while let Some(pid) = next.pop() {
        if all.len() >= MAX_FEEDERS || all.iter().any(|f| f.0 == pid) {
            continue;
        }
        let Some(start) = programs::started(pid) else { continue };
        all.push((pid, start));
        next.extend(children(pid));
        next.extend(pipe_of(pid, 0).and_then(|before| fills(&before, parent(pid), pid)));
    }
    all
}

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

    fn result(&mut self) -> Option<Vec<String>> {
        let mut status = 0;
        let r = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
        if r == 0 && time::awake() - self.since < LONGEST_CHECK + 1.0 {
            return None;
        }
        if r == 0 {
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, &mut status, 0);
            }
        }
        let mut text = String::new();
        let _ = (&self.out).take(1 << 16).read_to_string(&mut text);
        Some(match libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            true => text.lines().map(String::from).collect(),
            false => vec!["it couldn't be read".into()],
        })
    }
}

fn signs(text: &str, piped: bool) -> Vec<String> {
    let mut signs = script_signs(text);
    signs.retain(|s| !s.starts_with(PACKED));
    if !piped && !text.starts_with("#!") {
        signs.retain(|s| s.starts_with(UNPACKS) || s.starts_with(SPELLS));
    }
    signs
}

fn give_up_rights() -> io::Result<()> {
    let limit = |what, to| {
        let l = libc::rlimit { rlim_cur: to, rlim_max: to };
        check(unsafe { libc::setrlimit(what, &l) })
    };
    limit(libc::RLIMIT_NOFILE, 0)?;
    limit(libc::RLIMIT_FSIZE, 0)?;
    limit(libc::RLIMIT_CORE, 0)?;
    limit(libc::RLIMIT_DATA, MAX_MEMORY)?;
    let (head, none) = ([0x2008_0522u32, 0], [0u32; 6]);
    check(unsafe { libc::syscall(libc::SYS_capset, head.as_ptr(), none.as_ptr()) } as libc::c_int)?;
    Ok(())
}

pub struct Vet {
    fan: File,
    dir: PathBuf,
    kernel: PathBuf,
    held: Vec<Held>,
    downloads: VecDeque<Download>,
    marked: f64,
}

impl Vet {
    fn new(dir: &Path) -> io::Result<Self> {
        unsafe {
            let mut l: libc::rlimit = std::mem::zeroed();
            check(libc::getrlimit(libc::RLIMIT_NOFILE, &mut l))?;
            l.rlim_cur = l.rlim_max.min(1 << 16);
            check(libc::setrlimit(libc::RLIMIT_NOFILE, &l))?;
        }
        let flags = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        let fan = unsafe {
            let fd = check(libc::fanotify_init(flags, (libc::O_RDONLY | libc::O_CLOEXEC) as u32))?;
            File::from_raw_fd(fd)
        };
        let mut v = Vet { fan, dir: dir.into(), kernel: crate::kernel::DIR.into(), held: Vec::new(), downloads: VecDeque::new(), marked: 0.0 };
        v.mark()?;
        Ok(v)
    }

    fn mark(&mut self) -> io::Result<()> {
        self.marked = time::awake();
        let mut last = Err(io::ErrorKind::NotFound.into());
        for folder in FOLDERS {
            for name in SHELLS.iter().chain(OTHERS).chain(DOWNLOADERS) {
                let path = CString::new(format!("{folder}/{name}"))?;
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
            let busy = |h: &Held| !h.idle;
            let new = |h: &Held| busy(h) && time::awake() - h.since < NEW;
            let long = |h: &Held| h.check.is_none() && time::awake() - h.since > LONG;
            let wait = match self.held.iter().filter(|h| busy(h)).all(long) {
                _ if !self.held.iter().any(busy) => MARK_EVERY * 1000.0,
                true => 100.0,
                false if self.held.iter().any(new) => 1.0,
                false => 10.0,
            };
            let on = |fd: RawFd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let mut fds = vec![on(self.fan.as_raw_fd())];
            for h in self.held.iter().filter(|h| !busy(h)) {
                fds.push(on(h.who.process.as_raw_fd()));
                if let Script::Pipe(pipe, _) = &h.script {
                    fds.push(on(pipe.as_raw_fd()));
                }
            }
            unsafe {
                libc::alarm(0);
                libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait as libc::c_int);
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
            let e: libc::fanotify_event_metadata = unsafe { data[at..].as_ptr().cast::<libc::fanotify_event_metadata>().read_unaligned() };
            at += (e.event_len as usize).max(HEAD);
            if e.fd < 0 {
                continue;
            }
            let event = unsafe { OwnedFd::from_raw_fd(e.fd) };
            self.starts(event, e.pid);
        }
        Ok(())
    }

    fn answer(&mut self, event: &OwnedFd, allow: bool) {
        let r = libc::fanotify_response { fd: event.as_raw_fd(), response: if allow { libc::FAN_ALLOW } else { libc::FAN_DENY } };
        let bytes = unsafe { std::slice::from_raw_parts((&raw const r).cast::<u8>(), size_of_val(&r)) };
        let _ = self.fan.write(bytes);
    }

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
            Some((path, args)) if is_interpreter(base(&path)) => source(shell, &args),
            _ => Source::Elsewhere,
        };
        let mut idle = false;
        let held = match source {
            Source::Open(fd) if fd != 1 && fd != 2 => pipe_of(pid, fd).and_then(|name| match self.writer(pid, &name) {
                Writer::Download(from) => Some((Some(from), Err((fd, name)))),
                Writer::Unclear | Writer::Gone => Some((None, Err((fd, name)))),
                Writer::Other => {
                    idle = true;
                    Some((None, Err((fd, name))))
                }
            }),
            Source::Text(text) => {
                let by = [parent(pid), pid];
                let now = time::awake();
                let found = self.recent().find(|d| d.captured && now - d.at < RECENT_TEXT && d.shells.iter().any(|p| by.contains(p)));
                found.map(|d| (Some(format!("this shell, which used {}", d.from)), Ok(text)))
            }
            _ => None,
        };
        let Some((from, script)) = held else { return self.answer(&event, true) };
        let process = unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int;
            if fd < 0 {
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
        if idle && self.held.len() >= MAX_HELD_ALL {
            return self.answer(&who.event, true);
        }
        let own = self.held.iter().filter(|h| h.who.user == who.user && !h.idle).count();
        if !idle && (own >= MAX_HELD || self.held.len() >= MAX_HELD_ALL) {
            return self.stop(&who, from.as_deref(), &["too many downloads feed a shell at once".into()]);
        }
        self.held.push(Held { who, script, from, feeders: Vec::new(), idle, told: false, since: time::awake(), check: None });
        self.look_again();
    }

    fn recent(&self) -> impl Iterator<Item = &Download> {
        let now = time::awake();
        self.downloads.iter().rev().filter(move |d| now - d.at < RECENT)
    }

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
            let own = exe(above);
            let copy = |p: &i32| *p != reader && *p != below && exe(*p) == own && holds(*p, pipe);
            if SHELLS.contains(&base(&own)) && near.iter().any(copy) {
                return Writer::Unclear;
            }
        }
        let Some(writer) = found else {
            return Writer::Gone;
        };
        self.upstream(writer, 4)
    }

    fn upstream(&self, pid: i32, depth: u32) -> Writer {
        if let Some(d) = self.recent().find(|d| d.pid == pid || d.shells.first() == Some(&pid)) {
            return Writer::Download(d.from.clone());
        }
        let (own, above) = (exe(pid), parent(pid));
        let by = exe(above);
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
        if let Some(before) = pipe_of(pid, 0) {
            let near = children(above);
            let fills = |p: &&i32| **p != pid && pipe_of(**p, 1).as_deref() == Some(&before);
            match near.iter().find(fills) {
                Some(writer) => match self.upstream(*writer, depth - 1) {
                    Writer::Download(from) => return Writer::Download(from),
                    Writer::Unclear | Writer::Gone => unclear = true,
                    Writer::Other => {}
                },
                None => match self.recent().find(|d| d.shells.contains(&above)) {
                    Some(d) => return Writer::Download(d.from.clone()),
                    None => unclear |= near.iter().any(|p| *p != pid && exe(*p) == by && holds(*p, &before)),
                },
            }
        }
        if unclear { Writer::Unclear } else { Writer::Other }
    }

    fn look_again(&mut self) {
        let mut checks = self.held.iter().filter(|h| h.check.is_some()).count();
        for mut h in std::mem::take(&mut self.held) {
            if h.who.has_ended() {
                if let Some(c) = h.check {
                    unsafe {
                        libc::kill(c.pid, libc::SIGKILL);
                        libc::waitpid(c.pid, std::ptr::null_mut(), 0);
                    }
                }
                // The kernel keeps the question of a killed process until it is answered. Left there,
                // it takes the answer meant for a later program, and that one waits forever.
                self.answer(&h.who.event, false);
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
                    for f in feeders(h.who.pid, name) {
                        if h.feeders.len() < MAX_FEEDERS && !h.feeders.contains(&f) {
                            h.feeders.push(f);
                        }
                    }
                    let writer = if h.idle { Writer::Other } else { self.writer(h.who.pid, name) };
                    match writer {
                        Writer::Download(from) => h.from = Some(from),
                        Writer::Unclear if filled == 0 && !ended || waited < GRACE => {}
                        Writer::Gone => {
                            (filled, ended) = state(pipe);
                            let above = std::iter::successors(Some(h.who.pid), |p| Some(parent(*p)).filter(|p| *p > 1));
                            let above: Vec<i32> = above.take(6).collect();
                            let from = self.recent().find(|d| d.shells.iter().any(|p| above.contains(p))).map(|d| d.from.clone());
                            let from = from.or_else(|| self.far_end(&h.feeders));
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
                            h.idle = true;
                            if filled == 0 && !ended {
                                self.held.push(h);
                                continue;
                            }
                            h.from = self.far_end(&h.feeders);
                            if h.from.is_none() {
                                self.answer(&h.who.event, true);
                                continue;
                            }
                            h.idle = false;
                        }
                    }
                }
                if let Some(from) = h.from.as_ref().filter(|_| !h.told && !ended && waited > LONG) {
                    h.told = true;
                    let from = short(&plain(from), 200);
                    let _ = h.who.tell(&format!("rasd: {} starts once all of the script from {from} is here and was checked\n", h.who.program));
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

    fn far_end(&self, feeders: &[(i32, u64)]) -> Option<String> {
        let live = feeders.iter().find_map(|f| wired::talks_to(f.0));
        live.or_else(|| connect::talked_to(&self.kernel, feeders)).map(|to| to.to_string())
    }

    fn stop(&mut self, who: &Waiting, from: Option<&str>, why: &[String]) {
        let (from, program) = (short(&plain(from.unwrap_or("a download")), 200), &who.program);
        let mut shown = format!("rasd: stopped {program} before it ran the script from {from}\n");
        why.iter().for_each(|w| shown += &format!("  - {w}\n"));
        shown += "  To run it anyway, save it to a file, read it, and run the file.\n";
        let _ = who.tell(&shown);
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

fn holds(pid: i32, pipe: &str) -> bool {
    let list = fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
    list.into_iter().any(|e| fs::read_link(e.path()).is_ok_and(|l| l.as_os_str() == pipe))
}

fn is_interpreter(name: &str) -> bool {
    SHELLS.contains(&name) || OTHERS.contains(&name) || name.starts_with("python")
}

fn user(pid: i32) -> u32 {
    let user = fs::read_to_string(format!("/proc/{pid}/loginuid")).ok();
    let user = user.and_then(|u| u.trim().parse::<u32>().ok()).filter(|u| *u != u32::MAX);
    user.unwrap_or_else(|| owner(pid))
}

fn owner(pid: i32) -> u32 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(format!("/proc/{pid}")).map_or(0, |m| m.uid())
}

fn note(dir: &Path, user: u32, line: &str) -> io::Result<()> {
    let path = dir.join(user.to_string());
    if fs::metadata(&path).is_ok_and(|m| m.len() > 1 << 20) {
        fs::remove_file(&path)?;
    }
    let mut f = OpenOptions::new().append(true).create(true).mode(0o600).open(&path)?;
    chown(&path, Some(user), None)?;
    f.write_all(format!("{}\t{line}\n", time::now()).as_bytes())
}

fn state(pipe: &File) -> (usize, bool) {
    let mut n: libc::c_int = 0;
    let mut p = libc::pollfd { fd: pipe.as_raw_fd(), events: 0, revents: 0 };
    unsafe {
        libc::poll(&mut p, 1, 0);
        libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut n);
    }
    (n.max(0) as usize, p.revents & libc::POLLHUP != 0)
}

fn make_room(pipe: &File, filled: usize) -> bool {
    unsafe {
        let size = libc::fcntl(pipe.as_raw_fd(), libc::F_GETPIPE_SZ);
        if size > 0 && filled * 4 > size as usize && (size as usize) < MAX_SCRIPT * 4 {
            return libc::fcntl(pipe.as_raw_fd(), libc::F_SETPIPE_SZ, size * 4) > 0 || filled < size as usize;
        }
        size > 0
    }
}

fn copy(pipe: &File, filled: usize) -> io::Result<Vec<u8>> {
    if filled == 0 {
        return Ok(Vec::new());
    }
    let mut ends = [0; 2];
    let (mut out, into) = unsafe {
        check(libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK))?;
        (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1]))
    };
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
    if text.len() != filled { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(text) }
}

pub fn run(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(dir.join("lock"))?;
    let locked = |_| {
        let r = check(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) });
        r.inspect_err(|_| std::thread::sleep(Duration::from_millis(20))).is_ok()
    };
    if !(0..50).any(locked) {
        return Err(io::Error::other("it is running already"));
    }
    let vet = Vet::new(dir)?;
    fs::write(dir.join("on"), std::process::id().to_string())?;
    vet.run()
}

pub fn is_on(dir: &Path) -> bool {
    let pid = fs::read_to_string(dir.join("on")).ok().and_then(|p| p.parse().ok());
    let name = |p: i32| fs::read_to_string(format!("/proc/{p}/comm")).unwrap_or_default();
    pid.is_some_and(|p| owner(p) == 0 && name(p).trim_end() == "rasd-vet")
}

pub fn stopped(dir: &Path, after: i64) -> Vec<(i64, String)> {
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
