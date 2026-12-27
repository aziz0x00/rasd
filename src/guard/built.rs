use super::Guard;
use super::cause::Suspect;
use super::managers::{self, Runs};
use super::opens::{Lent, Open};
use super::programs;
use super::starts::Start;
use crate::time;
use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::path::{Path, PathBuf};

const LINK: i64 = 30;
const BUILDS: usize = 200;
pub const LINKERS: &[&str] = &[
    "ld", "ld.bfd", "ld.gold", "ld.lld", "ld.mold", "ld64.lld", "ld.wild", "lld", "rust-lld", "mold", "wild",
];
pub const COPIERS: &[&str] = &["go", "cargo", "strip", "objcopy", "rust-objcopy", "llvm-strip", "llvm-objcopy", "patchelf"];
const OUTPUTS: usize = 2000;
const WAITING: usize = 256;
const MAKERS: usize = 512;
const ABOVE: usize = 8;
const DRIVERS: &[&str] = &["collect2", "rustc", "cc", "c++", "gcc", "g++", "clang", "clang++", "go"];
const GO_LINKER: &str = "/pkg/tool/linux_";
const FAR: usize = 32;
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "python", "perl", "ruby", "node"];
const OWN: &[&str] = &["npm run", "npm test", "npm start"];

#[derive(Default)]
pub struct Family {
    names: Vec<String>,
    whole: bool,
}

impl Family {
    pub fn of(parent: Option<(i32, String)>, recent: &VecDeque<(u64, Suspect)>) -> Self {
        let mut f = Family::default();
        let mut next = parent;
        while let Some((pid, name)) = next {
            if pid <= 1 || f.names.len() == FAR {
                f.whole = pid <= 1;
                break;
            }
            f.names.push(called(pid, name));
            let noted = recent.iter().rev().find(|r| r.1.pid == pid).and_then(|r| r.1.parent.clone());
            next = noted.or_else(|| programs::parent(pid).map(|p| (p, programs::name(p))));
        }
        f
    }

    fn any(&self, of: &[&str]) -> Option<&str> {
        self.names.iter().map(String::as_str).find(|n| is_one(n, of))
    }

    fn manager(&self, runs: Runs) -> Option<&str> {
        let own = |n: &&str| !OWN.iter().any(|o| n.starts_with(o));
        let all: Vec<&str> = managers::names(runs).collect();
        self.names.iter().map(String::as_str).filter(own).find(|n| is_one(n, &all))
    }

    pub fn installer(&self) -> Option<&str> {
        self.manager(Runs::Scripts)
    }

    pub fn stranger(&self) -> Option<&str> {
        self.installer().or_else(|| self.any(&["makepkg", "pip", "rustc"]))
    }

    fn is_ordinary(&self) -> bool {
        self.whole
            && self.names.first().is_some_and(|n| n != "systemd")
            && !matches!(self.names.as_slice(), [.., s, top] if top == "systemd" && (s.contains('.') || SHELLS.iter().any(|i| s.starts_with(i))))
            && self.installer().is_none()
            && self.any(&managers::names(Runs::Builds).filter(|n| *n != "cargo").collect::<Vec<_>>()).is_none()
    }
}

fn is_one(name: &str, of: &[&str]) -> bool {
    let is = |one: &str| name.strip_prefix(one).is_some_and(|r| one.starts_with("build") || !r.starts_with(|c: char| c.is_alphabetic()));
    of.iter().any(|o| is(o))
}

fn called(pid: i32, name: String) -> String {
    if !["node", "bun", "python"].iter().any(|i| name.starts_with(i)) {
        return name;
    }
    let text = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let args: Vec<String> = text.split(|b| *b == 0).skip(1).take(3).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    runs(&name, &args).map_or(name, String::from)
}

fn runs(name: &str, args: &[String]) -> Option<&'static str> {
    if name == "bun" {
        return args.first().filter(|a| matches!(a.as_str(), "install" | "i" | "add")).map(|_| "bun install");
    }
    if args.windows(2).any(|w| w[0] == "-m" && w[1] == "pip") {
        return Some("pip");
    }
    let script = |a: &String| a.rsplit('/').next().and_then(|f| f.split('.').next()).map(String::from);
    let at = args.iter().position(|a| matches!(script(a).as_deref(), Some("pnpm" | "yarn" | "npm-cli")))?;
    let next = args.get(at + 1).map_or("", String::as_str);
    matches!(next, "" | "install" | "i" | "add" | "update" | "up" | "rebuild" | "ci" | "dlx").then_some("npm")
}

struct Output {
    inode: u64,
    path: Option<PathBuf>,
}

impl Output {
    fn of(lent: &Lent) -> Self {
        let inode = lent.by.inode;
        let renamed = |at: &PathBuf| fs::read_dir(at.parent()?).ok()?.flatten().find(|e| e.ino() == inode).map(|e| e.path());
        Output { inode, path: lent.path().or_else(|| lent.places().iter().find_map(renamed)) }
    }

    fn is_copied_to(&self, copy: &fs::Metadata, path: &str) -> bool {
        let Some(own) = &self.path else { return false };
        fs::metadata(own).is_ok_and(|m| m.ino() == self.inode && m.is_file() && m.len() == copy.len()) && same(own, Path::new(path)).unwrap_or(false)
    }
}

fn same(a: &Path, b: &Path) -> std::io::Result<bool> {
    let (mut a, mut b) = (fs::File::open(a)?, fs::File::open(b)?);
    let (mut one, mut other) = (vec![0; 1 << 16], vec![0; 1 << 16]);
    loop {
        let n = a.read(&mut one)?;
        if n == 0 {
            return Ok(b.read(&mut other)? == 0);
        }
        b.read_exact(&mut other[..n])?;
        if one[..n] != other[..n] {
            return Ok(false);
        }
    }
}

pub struct Builds {
    times: VecDeque<(i64, i64)>,
    linkers: VecDeque<(i32, u64)>,
    makers: VecDeque<i32>,
    waiting: VecDeque<Lent>,
    outputs: VecDeque<Output>,
    since: Option<i64>,
    saved: bool,
    user: u32,
}

impl Builds {
    pub fn new(g: &Guard) -> Self {
        let text = g.log.memory.get("state", "builds").unwrap_or_default();
        let times = text.split(' ').filter_map(|b| b.split_once('-')).filter_map(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
        let numbers = g.log.memory.get("state", "outputs").unwrap_or_default();
        let outputs = numbers.split(' ').filter_map(|n| Some(Output { inode: n.parse().ok()?, path: None })).collect();
        let since = g.log.memory.get("state", "outputs since").and_then(|t| t.parse().ok());
        let (linkers, makers, waiting) = Default::default();
        Builds { times: times.collect(), linkers, makers, waiting, outputs, since, saved: true, user: unsafe { libc::getuid() } }
    }

    pub fn saw(&mut self, s: &Start, recent: &VecDeque<(u64, Suspect)>) {
        let name = s.path.rsplit('/').next().unwrap_or_default();
        let links = LINKERS.contains(&name) || name == "link" && s.path.contains(GO_LINKER);
        if s.uid != self.user || !links || !is_one(&s.parent_name, DRIVERS) || programs::oddity(&s.path).is_some() {
            return;
        }
        self.add(time::now() - (time::since_start() - s.start as f64 / 1e9) as i64);
        self.linkers.push_back((s.pid, s.start));
        let mut next = Some((s.parent, s.parent_name.clone()));
        for _ in 0..ABOVE {
            let Some((pid, name)) = next.filter(|n| n.0 > 1 && !SHELLS.iter().any(|s| n.1.starts_with(s))) else { break };
            if !self.makers.contains(&pid) {
                self.makers.push_back(pid);
            }
            let noted = recent.iter().rev().find(|r| r.1.pid == pid).and_then(|r| r.1.parent.clone());
            next = noted.or_else(|| programs::parent(pid).map(|p| (p, programs::name(p)))).filter(|_| !name.is_empty());
        }
        self.linkers.drain(..self.linkers.len().saturating_sub(MAKERS));
        self.makers.drain(..self.makers.len().saturating_sub(MAKERS));
        self.settle();
    }

    pub fn wrote(&mut self, files: Option<Vec<Lent>>) {
        let Some(files) = files else {
            self.since = None;
            return;
        };
        if self.since.is_none() {
            self.since = Some(time::now());
            self.saved = false;
        }
        if !files.is_empty() {
            self.waiting.extend(files.into_iter().filter(|f| f.by.uid == self.user));
            self.settle();
        }
    }

    fn settle(&mut self) {
        let (linkers, makers) = (&self.linkers, &self.makers);
        let is_ours = |o: &Open| {
            let links = linkers.iter().any(|l| *l == (o.pid, o.start) || l.0 == o.parents[0]);
            links || makers.contains(&o.pid) || makers.contains(&o.parents[0])
        };
        let (ours, rest): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.waiting).into_iter().partition(|f| is_ours(&f.by));
        self.waiting = rest;
        self.waiting.drain(..self.waiting.len().saturating_sub(WAITING));
        for f in &ours {
            self.outputs.retain(|o| o.inode != f.by.inode);
            self.outputs.push_back(Output::of(f));
            self.saved = false;
        }
        self.outputs.drain(..self.outputs.len().saturating_sub(OUTPUTS));
    }

    fn add(&mut self, at: i64) {
        self.saved = false;
        match self.times.iter_mut().find(|(first, last)| at >= first - LINK && at <= last + LINK) {
            Some((first, last)) => (*first, *last) = (at.min(*first), at.max(*last)),
            None => self.times.push_back((at, at)),
        }
        while self.times.len() > BUILDS {
            self.times.pop_front();
        }
    }

    pub fn save(&mut self, g: &mut Guard) {
        if !self.saved && self.times.iter().all(|t| time::now() - t.1 > LINK) {
            let all: Vec<String> = self.times.iter().map(|(a, b)| format!("{a}-{b}")).collect();
            g.log.memory.set("state", "builds", &all.join(" "));
            let outputs: Vec<String> = self.outputs.iter().map(|o| o.inode.to_string()).collect();
            g.log.memory.set("state", "outputs", &outputs.join(" "));
            g.log.memory.set("state", "outputs since", &self.since.map(|t| t.to_string()).unwrap_or_default());
            self.saved = true;
        }
    }

    pub fn made(&self, path: &str) -> bool {
        let Some(meta) = fs::metadata(path).ok().filter(|m| m.is_file() && is_program(path)) else { return false };
        let in_time = |t: &&(i64, i64)| meta.ctime() >= t.0 - 1 && meta.ctime() <= t.1 + LINK;
        let Some(since) = self.since else { return self.times.iter().any(|t| in_time(&t)) };
        self.times.iter().filter(in_time).any(|t| t.1 < since || self.outputs.iter().any(|o| o.inode == meta.ino()))
            || self.outputs.iter().any(|o| o.is_copied_to(&meta, path))
    }

    pub fn is_own(&self, path: &str, family: impl FnOnce() -> Family) -> bool {
        self.made(path) && family().is_ordinary()
    }
}

fn is_program(path: &str) -> bool {
    let mut start = [0; 4];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut start)).is_ok() && start == *b"\x7fELF"
}

pub fn changed(path: &str) -> Option<i64> {
    fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| m.ctime())
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Family {
        pub fn by(names: &[&str]) -> Self {
            family(names, true)
        }
    }

    fn family(names: &[&str], whole: bool) -> Family {
        Family { names: names.iter().map(|n| n.to_string()).collect(), whole }
    }

    #[test]
    fn tells_a_developer_from_an_installer() {
        for names in [&["cargo", "zsh", "claude", "systemd"][..], &["e2e.sh", "timeout", "zsh"], &["make", "fish"], &["uvicorn", "bash"], &["bun", "zsh"]] {
            assert!(family(names, true).is_ordinary(), "{names:?}");
        }
        for names in [&["sh", "npm install x", "zsh"][..], &["build-script-bu", "cargo"], &["rustc", "cargo"], &["pip3", "zsh"], &["systemd"], &[]] {
            assert!(!family(names, true).is_ordinary(), "{names:?}");
        }
        assert!(!family(&["sh", "systemd"], true).is_ordinary());
        assert!(family(&["cargo", "zsh", "kitty", "systemd"], true).is_ordinary());
        assert_eq!(family(&["npm run tauri d", "zsh"], true).installer(), None);
        assert_eq!(family(&["sh", "npm run x", "sh", "npm install"], true).installer(), Some("npm install"));
        assert!(!family(&["d.sh", "systemd"], true).is_ordinary());
        let args = |a: &[&str]| a.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        for (name, a, want) in [
            ("node-MainThread", &["/usr/lib/node_modules/pnpm/bin/pnpm.cjs", "install"][..], Some("npm")),
            ("node", &["/usr/bin/yarn", "run"][..], None),
            ("node", &["/usr/bin/pnpm", "tauri", "dev"][..], None),
            ("node", &["/usr/bin/yarn"][..], Some("npm")),
            ("node", &["server.js"][..], None),
            ("bun", &["add", "x"][..], Some("bun install")),
            ("bun", &["run", "x"][..], None),
            ("python", &["-m", "pip", "install"][..], Some("pip")),
        ] {
            assert_eq!(runs(name, &args(a)), want, "{name} {a:?}");
        }
        assert!(!family(&["cargo"], false).is_ordinary());
        assert_eq!(family(&["sh", "npm install x"], false).installer(), Some("npm install x"));
        assert_eq!(family(&["pip", "ninja", "npmish"], true).installer(), None);
        assert_eq!(family(&["sh", "makepkg", "yay"], true).stranger(), Some("makepkg"));
        assert_eq!(family(&["python3", "uv", "zsh"], true).stranger(), None);
    }

    #[test]
    fn a_linker_counts_only_when_a_compiler_runs_it() {
        let g = Guard::for_test("linkers");
        let mut b = Builds::new(&g);
        let mut saw = |parent: &str, path: &str| {
            let start = Start {
                pid: 2, uid: b.user, start: 0, parent: 1, parent_name: parent.into(), path: path.into(),
                deleted: false, parent_deleted: false, file_system: 0, folder: 0, space: 0, file: Default::default(), users: 0, root: Default::default(), interpreted: false, args: Default::default(), pipes: [None, None],
            };
            b.times.clear();
            b.saw(&start, &VecDeque::new());
            !b.times.is_empty()
        };
        assert!(saw("collect2", "/usr/bin/ld") && saw("rustc", "/usr/bin/ld.mold") && saw("clang-19", "/usr/bin/ld.lld"));
        assert!(!saw("bash", "/usr/bin/ld") && !saw("sh", "/usr/bin/mold"));
        let _ = fs::remove_dir_all(g.log.dir().parent().unwrap());
    }

    #[test]
    fn goes_by_when_a_linker_ran() {
        let mut g = Guard::for_test("builds");
        let file = g.log.dir().join("program");
        fs::write(&file, "\x7fELF").unwrap();
        let path = file.to_str().unwrap();
        let now = time::now();
        let mut b = Builds::new(&g);
        assert!(!b.made(path));
        b.add(now - 1000);
        b.add(now + 100);
        assert!(!b.made(path));
        b.add(now - 5);
        assert!(b.made(path) && !b.is_own(path, Family::default));
        fs::write(&file, "#!/bin/sh").unwrap();
        assert!(!b.made(path));
        fs::write(&file, "\x7fELF").unwrap();
        b.times = [(now - 1000, now - 990)].into();
        fs::File::open(&file).unwrap().set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(995)).unwrap();
        assert!(!b.made(path));
        b.times = [(now - 5, now)].into();
        b.wrote(Some(Vec::new()));
        b.since = Some(now - 100);
        assert!(!b.made(path));
        b.outputs.push_back(Output { inode: fs::metadata(&file).unwrap().ino(), path: Some(file.clone()) });
        assert!(b.made(path));
        b.times.clear();
        let copy = g.log.dir().join("copy");
        fs::copy(&file, &copy).unwrap();
        assert!(b.made(copy.to_str().unwrap()));
        fs::write(&copy, "\x7fELG").unwrap();
        assert!(!b.made(copy.to_str().unwrap()));
        b.times = [(now - 1000, now - 990)].into();
        b.saved = false;
        b.save(&mut g);
        assert_eq!(Builds::new(&g).times, b.times);
        let _ = fs::remove_dir_all(g.log.dir().parent().unwrap());
    }

    #[test]
    #[ignore = "needs rasd-setup"]
    fn recognizes_what_is_compiled_here() {
        use std::process::Command;
        let g = Guard::for_test("compiled");
        let kernel = Path::new(crate::kernel::DIR);
        let (mut starts, mut linked) = (crate::guard::starts::Starts::new(kernel), crate::guard::opens::Rights::linked(kernel));
        let mut builds = Builds::new(&g);
        builds.wrote(linked.read_all());
        starts.read().expect("rasd-setup isn't running");
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/compiled-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (own, other) = (dir.join("own"), dir.join("other"));
        fs::copy("/usr/bin/sleep", &other).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(3));
        fs::write(dir.join("own.rs"), "fn main() { std::thread::sleep(std::time::Duration::from_secs(2)) }").unwrap();
        assert!(Command::new("rustc").current_dir(&dir).arg("own.rs").status().unwrap().success());
        let run = |file: &std::path::Path| Command::new("sh").arg("-c").arg(format!("{} 2; true", file.display())).spawn().unwrap();
        let children = [run(&own), run(&other)];
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut seen = Vec::new();
        let started = starts.read().unwrap();
        builds.wrote(linked.read_all());
        for s in started {
            builds.saw(&s, &VecDeque::new());
            if s.path.starts_with(dir.to_str().unwrap()) {
                let family = || Family::of(Some((s.parent, s.parent_name.clone())), &VecDeque::new());
                seen.push((s.path.rsplit('/').next().unwrap().to_string(), builds.is_own(&s.path, family)));
            }
        }
        children.into_iter().for_each(|mut c| drop(c.wait()));
        fs::remove_dir_all(&dir).unwrap();
        seen.sort();
        assert_eq!(seen, [("other".to_string(), false), ("own".to_string(), true)]);
        let _ = fs::remove_dir_all(g.log.dir().parent().unwrap());
    }
}
