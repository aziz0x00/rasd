//! What a process has open, and the environment that it was started with.

use crate::procfs::Proc;
use std::collections::HashSet;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::PathBuf;

/// How many open files are looked at.
const MOST: usize = 5000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// Nothing for the folder that the process is in.
    pub fd: Option<i32>,
    pub kind: &'static str,
    /// Whether it is read, written or both.
    pub mode: &'static str,
    pub path: String,
    /// Where it can be opened, if it is a file or a folder.
    pub open: Option<PathBuf>,
}

pub struct Inside {
    pid: i32,
    start: u64,
    /// When the files were read, and whether more than their number is known.
    taken: f64,
    whole: bool,
    /// Either what there is, or why that can't be known.
    pub files: Result<Vec<Held>, &'static str>,
    pub count: Option<usize>,
    /// Its own, shared and swapped memory in KiB, if that may be known.
    pub split: Option<[u64; 3]>,
    /// What its app had in memory when the last hour began, or since it started, in KiB, and the
    /// minute in which that was last looked up.
    pub before: Option<(i64, u64)>,
    pub asked: i64,
    /// Only the names, as values can be secrets.
    pub names: Result<Vec<String>, &'static str>,
    /// The one value that was asked for. It is never written anywhere.
    pub shown: Option<(usize, String)>,
}

impl Inside {
    pub fn new(pid: i32, start: u64) -> Self {
        let names = environment(pid, start).map(|all| all.into_iter().map(|v| v.0).collect());
        Inside { pid, start, taken: f64::MIN, whole: false, files: Ok(Vec::new()), count: None, split: None, before: None, asked: 0, names, shown: None }
    }

    pub fn is_of(&self, pid: i32, start: u64) -> bool {
        (self.pid, self.start) == (pid, start)
    }

    /// Brings the files up to date. Only their number is cheap.
    pub fn look(&mut self, taken: f64, whole: bool) {
        if self.taken == taken && (self.whole || !whole) {
            return;
        }
        (self.taken, self.whole) = (taken, whole);
        self.split = Proc::open().ok().and_then(|mut p| p.memory_split(self.pid));
        if whole {
            self.files = files(self.pid).map_err(why);
            self.count = self.files.as_ref().ok().map(|f| f.iter().filter(|f| f.fd.is_some()).count());
        } else {
            self.count = fs::read_dir(format!("/proc/{}/fd", self.pid)).ok().map(|d| d.count());
        }
        if !is_same(self.pid, self.start) {
            (self.files, self.count, self.split) = (Err("Ended"), None, None);
        }
    }

    /// Shows the value of a variable, or hides it again.
    pub fn turn(&mut self, i: usize) {
        let again = self.shown.take().is_some_and(|s| s.0 == i);
        let name = self.names.as_ref().ok().and_then(|n| n.get(i));
        if let (false, Some(name), Ok(all)) = (again, name, environment(self.pid, self.start)) {
            self.shown = all.into_iter().nth(i).filter(|v| v.0 == *name).map(|v| (i, v.1));
        }
    }
}

fn why(e: io::Error) -> &'static str {
    if e.kind() == ErrorKind::PermissionDenied { "Needs root" } else { "Not known" }
}

/// Whether the number still belongs to the process that started then.
fn is_same(pid: i32, start: u64) -> bool {
    let stat = Proc::open().ok().and_then(|mut p| p.stat(pid, &mut None, &mut Vec::new()));
    stat.is_some_and(|s| s.0.start == start)
}

fn environment(pid: i32, start: u64) -> Result<Vec<(String, String)>, &'static str> {
    let data = fs::read(format!("/proc/{pid}/environ")).map_err(why)?;
    if !is_same(pid, start) {
        return Err("Ended");
    }
    // Some programs write other things there.
    let all = data.split(|b| *b == 0).filter_map(|v| String::from_utf8_lossy(v).split_once('=').map(|(n, v)| (n.into(), v.into())));
    Ok(all.collect())
}

fn files(pid: i32) -> io::Result<Vec<Held>> {
    let dir = format!("/proc/{pid}");
    let space = |of: &str| fs::read_link(format!("{of}/ns/mnt")).ok();
    // In a container, a path leads somewhere else.
    let root = match (space("/proc/self"), space(&dir)) {
        (Some(mine), Some(its)) if mine != its => format!("{dir}/root"),
        _ => String::new(),
    };
    let mut fds: Vec<i32> = Vec::new();
    for entry in fs::read_dir(format!("{dir}/fd"))?.take(MOST) {
        fds.extend(entry?.file_name().to_str().and_then(|n| n.parse::<i32>().ok()));
    }
    fds.sort_unstable();
    let folder = fs::read_link(format!("{dir}/cwd")).ok().map(|path| {
        let path = path.to_string_lossy().into_owned();
        Held { fd: None, kind: "cwd", mode: "", open: Some(format!("{root}{path}").into()), path }
    });
    let mut all: Vec<Held> = folder.into_iter().collect();
    for fd in fds {
        // It can be closed in between.
        let Ok(path) = fs::read_link(format!("{dir}/fd/{fd}")) else { continue };
        let about = fs::read_to_string(format!("{dir}/fdinfo/{fd}")).unwrap_or_default();
        all.push(held(fd, &path.to_string_lossy(), flags(&about), &dir, &root));
    }
    // What has a path comes first, and the rest by kind.
    let order = ["cwd", "file", "folder", "deleted", "device", "socket", "pipe"];
    all.sort_by_key(|h| (order.iter().position(|k| *k == h.kind).unwrap_or(order.len()), h.fd));
    Ok(all)
}

fn flags(about: &str) -> i32 {
    let line = about.lines().find_map(|l| l.strip_prefix("flags:"));
    line.and_then(|l| i32::from_str_radix(l.trim(), 8).ok()).unwrap_or(0)
}

/// Tells what it is without touching the file, because a disk may not answer.
fn held(fd: i32, path: &str, flags: i32, dir: &str, root: &str) -> Held {
    let mode = match flags & libc::O_ACCMODE {
        libc::O_WRONLY => "w",
        libc::O_RDWR => "rw",
        _ => "r",
    };
    let (kind, open) = match path {
        _ if path.starts_with("socket:") => ("socket", None),
        _ if path.starts_with("pipe:") => ("pipe", None),
        _ if !path.starts_with('/') || path.starts_with("/memfd:") || path.starts_with("/dmabuf:") => ("other", None),
        // What it holds can still be read here.
        _ if path.ends_with(" (deleted)") => ("deleted", Some(format!("{dir}/fd/{fd}"))),
        _ if path.starts_with("/dev/") && !path.starts_with("/dev/shm/") => ("device", None),
        _ if flags & libc::O_DIRECTORY != 0 => ("folder", Some(format!("{root}{path}"))),
        _ => ("file", Some(format!("{root}{path}"))),
    };
    let path = path.strip_suffix(" (deleted)").unwrap_or(path).into();
    Held { fd: Some(fd), kind, mode, path, open: open.map(PathBuf::from) }
}

/// The nice values that this user may give to a process that has `now`.
pub fn may_nice(now: i32) -> impl Fn(i32) -> bool {
    // SAFETY: the calls take no pointers but one to a value that is valid for them.
    let least = unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        match libc::getrlimit(libc::RLIMIT_NICE, &mut limit) {
            _ if libc::geteuid() == 0 => -20,
            0 => 20 - limit.rlim_cur.min(40) as i32,
            _ => 20,
        }
    };
    move |to| to >= now.min(least)
}

/// Those that are still the same processes.
pub fn alive(all: impl Iterator<Item = (i32, u64)>) -> HashSet<(i32, u64)> {
    let Ok(mut proc) = Proc::open() else { return HashSet::new() };
    let mut same = |pid, start| proc.stat(pid, &mut None, &mut Vec::new()).is_some_and(|s| s.0.start == start);
    all.filter(|(pid, start)| same(*pid, *start)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(pid: i32) -> u64 {
        Proc::open().unwrap().stat(pid, &mut None, &mut Vec::new()).unwrap().0.start
    }

    #[test]
    fn lists_what_is_open() {
        let path = std::env::temp_dir().join(format!("rasd-open-{}", std::process::id()));
        let file = fs::File::create(&path).unwrap();
        let me = std::process::id() as i32;
        let mut inside = Inside::new(me, start(me));
        inside.look(1.0, false);
        assert!(inside.count.unwrap() > 0 && inside.files.as_ref().unwrap().is_empty());
        inside.look(1.0, true);
        let find = |inside: &Inside| {
            let files = inside.files.as_ref().unwrap();
            files.iter().find(|f| f.path == path.to_string_lossy()).cloned().unwrap()
        };
        let found = find(&inside);
        assert_eq!((found.kind, found.mode, found.open.as_ref()), ("file", "w", Some(&path)));
        assert_eq!(inside.files.as_ref().unwrap()[0].kind, "cwd");
        // One that was deleted can still be read through the process.
        fs::remove_file(&path).unwrap();
        inside.look(2.0, true);
        let found = find(&inside);
        assert!(found.kind == "deleted" && found.open.unwrap().starts_with("/proc"));
        drop(file);
        // Another process with the same number.
        let mut other = Inside::new(me, start(me) + 1);
        other.look(1.0, true);
        assert_eq!((other.names, other.files), (Err("Ended"), Err("Ended")));
    }

    #[test]
    fn shows_one_value_when_asked() {
        let mut child = std::process::Command::new("sleep").arg("60").env_clear().env("A", "1").env("B", "x=y").spawn().unwrap();
        let pid = child.id() as i32;
        // Linux fills these in a moment after the program has started.
        while fs::read(format!("/proc/{pid}/environ")).unwrap().is_empty() {
            std::thread::yield_now();
        }
        let mut inside = Inside::new(pid, start(pid));
        assert_eq!((inside.names.clone().unwrap(), &inside.shown), (vec!["A".to_string(), "B".into()], &None));
        inside.turn(1);
        assert_eq!(inside.shown, Some((1, "x=y".into())));
        inside.turn(0);
        assert_eq!(inside.shown, Some((0, "1".into())));
        inside.turn(0);
        assert_eq!(inside.shown, None);
        inside.turn(9);
        assert_eq!(inside.shown, None);
        child.kill().unwrap();
        child.wait().unwrap();
        inside.turn(1);
        assert_eq!(inside.shown, None);
    }

    #[test]
    fn tells_kinds_apart() {
        let of = |path: &str, flags| {
            let h = held(7, path, flags, "/proc/5", "/proc/5/root");
            (h.kind, h.mode, h.open.map(|p| p.display().to_string()))
        };
        assert_eq!(of("/a", libc::O_DIRECTORY), ("folder", "r", Some("/proc/5/root/a".into())));
        assert_eq!(of("/a (deleted)", 2), ("deleted", "rw", Some("/proc/5/fd/7".into())));
        assert_eq!((of("/dev/null", 2).0, of("/dev/shm/x", 2).0, of("socket:[5]", 2).0), ("device", "file", "socket"));
        assert_eq!((of("/memfd:x (deleted)", 2).0, of("anon_inode:[eventfd]", 2).0), ("other", "other"));
        assert_eq!((flags("pos:\t0\nflags:\t0100001\n") & 3, flags("")), (1, 0));
    }

    #[test]
    fn knows_which_priorities_need_root() {
        let may = may_nice(5);
        assert!(may(5) && may(19));
    }
}
