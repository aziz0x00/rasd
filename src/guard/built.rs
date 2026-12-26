//! Knows which programs were compiled on this computer, so that a developer's own work isn't taken
//! for something that arrived.
//!
//! The name of a folder proves nothing, as anyone can make one called `target`. What counts is that
//! the kernel saw a linker run just before the file was written, and that somebody other than an
//! installer started the program. The time is the one that the kernel sets, which `touch` can't
//! change.

use super::Guard;
use super::cause::Suspect;
use super::managers::{self, Runs};
use super::programs;
use super::starts::Start;
use crate::time;
use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

/// Seconds that a linker may take to write its file, and between two links of one build.
const LINK: i64 = 30;
/// Builds remembered. The oldest go first.
const BUILDS: usize = 200;
const LINKERS: &[&str] = &[
    "ld", "ld.bfd", "ld.gold", "ld.lld", "ld.mold", "ld64.lld", "ld.wild", "lld", "rust-lld", "mold", "wild",
];
/// What runs a linker to make a program. One that a shell runs, as in `ld --version`, makes none.
const DRIVERS: &[&str] = &["collect2", "rustc", "cc", "c++", "gcc", "g++", "clang", "clang++", "go"];
/// Go's has a name that a tool for files has as well.
const GO_LINKER: &str = "/pkg/tool/linux_";
/// Parents looked at.
const FAR: usize = 32;
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "python", "perl", "ruby", "node"];
/// Scripts of `npm` that run a project's own commands, unlike installing.
const OWN: &[&str] = &["npm run", "npm test", "npm start"];

/// The names of a process's parents, the closest first.
#[derive(Default)]
pub struct Family {
    names: Vec<String>,
    /// Whether they lead up to the first process.
    whole: bool,
}

impl Family {
    /// `recent` are programs that started lately, to know those that have ended.
    pub fn of(parent: Option<(i32, String)>, recent: &VecDeque<(u64, Suspect)>) -> Self {
        let mut f = Family::default();
        let mut next = parent;
        while let Some((pid, name)) = next {
            if pid <= 1 || f.names.len() == FAR {
                f.whole = pid <= 1;
                break;
            }
            f.names.push(called(pid, name));
            // As noted when it started, because a parent that has ended leaves its children to another.
            let noted = recent.iter().rev().find(|r| r.1.pid == pid).and_then(|r| r.1.parent.clone());
            next = noted.or_else(|| programs::parent(pid).map(|p| (p, programs::name(p))));
        }
        f
    }

    fn any(&self, of: &[&str]) -> Option<&str> {
        self.names.iter().map(String::as_str).find(|n| is_one(n, of))
    }

    /// The first of them that runs what a manager of this kind does.
    fn manager(&self, runs: Runs) -> Option<&str> {
        // `npm install` may run `npm run`, so those are skipped and not taken as the answer.
        let own = |n: &&str| !OWN.iter().any(|o| n.starts_with(o));
        let all: Vec<&str> = managers::names(runs).collect();
        self.names.iter().map(String::as_str).filter(own).find(|n| is_one(n, &all))
    }

    /// The program among them that installs or builds what strangers wrote.
    pub fn installer(&self) -> Option<&str> {
        self.manager(Runs::Scripts)
    }

    /// The same, or one that builds what strangers wrote. Those also run a person's own tools, so
    /// this is only for what a build never has a reason to do, such as reading keys. `uv` isn't
    /// among them, as `uv run` is how people run their own programs.
    pub fn stranger(&self) -> Option<&str> {
        // `cargo` and `uv` run a person's own programs for them, so they don't count here.
        self.installer().or_else(|| self.any(&["makepkg", "pip", "rustc"]))
    }

    /// Whether a person or their tools started this. Something that left its parents behind may
    /// have come from anywhere.
    fn is_ordinary(&self) -> bool {
        self.whole
            && self.names.first().is_some_and(|n| n != "systemd")
            // A shell that was left behind, and picked up by systemd.
            // Or a script, which is called by its name.
            && !matches!(self.names.as_slice(), [.., s, top] if top == "systemd" && (s.contains('.') || SHELLS.iter().any(|i| s.starts_with(i))))
            && self.installer().is_none()
            // `cargo` alone runs a person's own builds.
            && self.any(&managers::names(Runs::Builds).filter(|n| *n != "cargo").collect::<Vec<_>>()).is_none()
    }
}

fn is_one(name: &str, of: &[&str]) -> bool {
    // `npm` calls itself `npm install x`.
    let is = |one: &str| name.strip_prefix(one).is_some_and(|r| one.starts_with("build") || !r.starts_with(|c: char| c.is_alphabetic()));
    of.iter().any(|o| is(o))
}

/// The name of a program that runs another, such as `node` running `pnpm`, is that of what it runs.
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
    // Anything else runs the project's own commands.
    matches!(next, "" | "install" | "i" | "add" | "update" | "up" | "rebuild" | "ci" | "dlx").then_some("npm")
}

/// When linkers ran, as the first and last start of each build.
pub struct Builds {
    times: VecDeque<(i64, i64)>,
    saved: bool,
    user: u32,
}

impl Builds {
    pub fn new(g: &Guard) -> Self {
        let text = g.log.memory.get("state", "builds").unwrap_or_default();
        let times = text.split(' ').filter_map(|b| b.split_once('-')).filter_map(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
        // SAFETY: this can't fail.
        Builds { times: times.collect(), saved: true, user: unsafe { libc::getuid() } }
    }

    /// Notes a program if it is a linker of the user's.
    pub fn saw(&mut self, s: &Start) {
        let name = s.path.rsplit('/').next().unwrap_or_default();
        let links = LINKERS.contains(&name) || name == "link" && s.path.contains(GO_LINKER);
        if s.uid != self.user || !links || !is_one(&s.parent_name, DRIVERS) || programs::oddity(&s.path).is_some() {
            return;
        }
        self.add(time::now() - (time::since_start() - s.start as f64 / 1e9) as i64);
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

    /// Writes them down once a build is over, and not each second of it.
    pub fn save(&mut self, g: &mut Guard) {
        if !self.saved && self.times.iter().all(|t| time::now() - t.1 > LINK) {
            let all: Vec<String> = self.times.iter().map(|(a, b)| format!("{a}-{b}")).collect();
            g.log.memory.set("state", "builds", &all.join(" "));
            self.saved = true;
        }
    }

    /// Whether a linker ran when this file got its content.
    pub fn made(&self, path: &str) -> bool {
        let Some(at) = changed(path).filter(|_| is_program(path)) else { return false };
        // A linker is often done within the second it started in, and both times are cut to seconds.
        self.times.iter().any(|(first, last)| at >= first - 1 && at <= last + LINK)
    }

    pub fn is_own(&self, path: &str, family: impl FnOnce() -> Family) -> bool {
        self.made(path) && family().is_ordinary()
    }
}

/// A linker writes no scripts.
fn is_program(path: &str) -> bool {
    let mut start = [0; 4];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut start)).is_ok() && start == *b"\x7fELF"
}

/// When the kernel last saw a file change in any way.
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
        // Whoever started it is gone.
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
                deleted: false, parent_deleted: false, file_system: 0, folder: 0, space: 0, file: Default::default(), users: 0, root: Default::default(), interpreted: false, args: Default::default(),
            };
            b.times.clear();
            b.saw(&start);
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
        // Long before, and only afterwards.
        b.add(now - 1000);
        b.add(now + 100);
        assert!(!b.made(path));
        b.add(now - 5);
        assert!(b.made(path) && !b.is_own(path, Family::default));
        fs::write(&file, "#!/bin/sh").unwrap();
        assert!(!b.made(path));
        fs::write(&file, "\x7fELF").unwrap();
        // An old date doesn't move it into an old build.
        b.times = [(now - 1000, now - 990)].into();
        fs::File::open(&file).unwrap().set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(995)).unwrap();
        assert!(!b.made(path));
        b.saved = false;
        b.save(&mut g);
        assert_eq!(Builds::new(&g).times, b.times);
        let _ = fs::remove_dir_all(g.log.dir().parent().unwrap());
    }

    /// Needs `rasd-setup` to run. Compiles a program and starts it, then puts a copy of another one
    /// next to it.
    #[test]
    #[ignore = "needs rasd-setup"]
    fn recognizes_what_is_compiled_here() {
        use std::process::Command;
        let g = Guard::for_test("compiled");
        let (mut starts, mut builds) = (crate::guard::starts::Starts::new(crate::kernel::DIR.as_ref()), Builds::new(&g));
        starts.read().expect("rasd-setup isn't running");
        // Not in /tmp, so that a running recorder has nothing to tell.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/compiled-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (own, other) = (dir.join("own"), dir.join("other"));
        fs::copy("/usr/bin/sleep", &other).unwrap();
        // The copy is older than the build by more than the clock's steps.
        std::thread::sleep(std::time::Duration::from_secs(3));
        fs::write(dir.join("own.rs"), "fn main() { std::thread::sleep(std::time::Duration::from_secs(2)) }").unwrap();
        assert!(Command::new("rustc").current_dir(&dir).arg("own.rs").status().unwrap().success());
        let run = |file: &std::path::Path| Command::new("sh").arg("-c").arg(format!("{} 2; true", file.display())).spawn().unwrap();
        let children = [run(&own), run(&other)];
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut seen = Vec::new();
        for s in starts.read().unwrap() {
            builds.saw(&s);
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
