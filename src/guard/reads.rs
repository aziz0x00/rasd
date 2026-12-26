//! Judges who read a file with keys or passwords, and follows what a program does after that.

use crate::kernel::ring::Ring;
use super::Guard;
use super::built::{Builds, Family};
use super::cause::Suspect;
use super::connect;
use super::identity::{Id, is_container, is_elsewhere, is_packaged};
use super::opens::{Open, Opens};
use super::programs::{self, oddity, without_numbers};
use super::secrets::{self, Kind, classify, file_name};
use super::story::{self, Stories, Tale};
use super::{bait, ways};
use crate::time;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const CHECK: &str = "Secrets";

/// Seconds of watching during which the programs that read keys are only remembered.
const LEARNING: i64 = 8 * 3600;
const NOTE_EVERY: i64 = 600;
/// Seconds until the bait files are looked for again.
const BAITS_EVERY: f64 = 60.0;
/// Terminals, shells' parents and the like. What is started from them is a program of its own.
const APART: &[&str] = &[
    "systemd", "init", "login", "ghostty", ".ghostty-wrappe", "kitty", "alacritty", "foot", "wezterm-gui", "konsole",
    "gnome-terminal-", "xterm", "ptyxis", "tmux: server", "screen", "zellij", "sshd", "sshd-session", "Hyprland",
    "gnome-shell", "plasmashell", "sway", "i3", "niri", "rofi", "wofi", "fuzzel", "walker", "uwsm",
];
pub(super) const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "ksh", "nu"];
/// They look around as a part of their work.
const BUSY: &[&str] = &["pacman", "apt", "apt-get", "dpkg", "dnf", "zypper", "makepkg"];

/// How many programs with somebody's own code in them are remembered.
const LOADED: usize = 1024;

/// Programs that started lately, as the kernel noted them.
pub type Recent = VecDeque<(u64, Suspect)>;

pub(super) fn noted(recent: &Recent, pid: i32) -> Option<&Suspect> {
    recent.iter().rev().find(|r| r.1.pid == pid).map(|r| &r.1)
}

/// A process and those above it, the closest first. `known` are parents that were noted while it
/// ran, which is all there is once it has ended.
pub(super) fn chain(pid: i32, known: &[i32], recent: &Recent) -> Vec<i32> {
    let mut all = vec![pid];
    all.extend(known.iter().copied().take_while(|p| *p > 1));
    while all.len() < 32 {
        let Some(last) = all.last().copied() else { break };
        let next = programs::parent(last).or_else(|| noted(recent, last)?.parent.as_ref().map(|p| p.0));
        match next {
            Some(p) if p > 1 && !all.contains(&p) => all.push(p),
            _ => break,
        }
    }
    all
}

fn terminal(pid: i32) -> bool {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(')').and_then(|s| s.1.split_whitespace().nth(4)).is_some_and(|tty| tty != "0")
}

/// Whether this is a shell that somebody types into.
pub(super) fn typed_into(pid: i32, name: &str) -> bool {
    let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut args = line.split(|b| *b == 0).skip(1).filter(|a| !a.is_empty());
    // What it does before anybody types, as editors have it for their terminals.
    const FIRST: [&[u8]; 4] = [b"--rcfile", b"--init-file", b"--init-command", b"-C"];
    let mut only_options = true;
    while let Some(a) = args.next() {
        only_options &= a.starts_with(b"-") && a != b"-c";
        if FIRST.contains(&a) {
            args.next();
        }
    }
    SHELLS.contains(&name) && only_options && terminal(pid)
}

fn over_ssh(chain: &[i32]) -> bool {
    chain.iter().any(|p| programs::name(*p).starts_with("sshd"))
}

/// The process that stands for the program that a chain belongs to.
pub(super) fn root_of(chain: &[i32], whole_login: bool) -> i32 {
    let apart = |(i, pid): (usize, &i32)| {
        let name = programs::name(*pid);
        // Who comes in over SSH and looks around is one, with all that they type.
        APART.contains(&name.as_str()) || typed_into(*pid, &name) && !(whole_login && over_ssh(&chain[i + 1..]))
    };
    let at = chain.iter().enumerate().position(apart);
    match at {
        Some(at) => chain[at.saturating_sub(1)],
        None => chain.last().copied().unwrap_or(0),
    }
}

/// Whether a package manager is among these.
fn is_packaging(chain: &[i32]) -> bool {
    chain.iter().any(|p| BUSY.contains(&programs::name(*p).as_str()))
}

/// The program that opened a file. A process can start another one right after, to pass as that,
/// so only the file that the kernel saw it run counts.
pub(super) fn opener(o: &Open, recent: &Recent) -> Option<String> {
    let is_it = |s: &Suspect| s.file == Some(o.exe);
    let exact = recent.iter().rev().find(|r| (r.1.pid, r.0) == (o.pid, o.start) && is_it(&r.1));
    if let Some(path) = exact.and_then(|r| r.1.path.clone()) {
        return Some(script_or(path, o, recent));
    }
    let runs_it = |pid: i32| Id::of_process(pid) == Some(o.exe);
    if programs::is_same(o.pid, o.start) && runs_it(o.pid) {
        return programs::exe(o.pid).map(|path| script_or(path, o, recent));
    }
    // A copy that a program made of itself, and that has ended, is that program.
    let above = || o.parents.iter().copied().take_while(|p| *p > 1);
    let copied = above().find(|p| runs_it(*p)).and_then(programs::exe);
    let copied = copied.or_else(|| above().find_map(|p| noted(recent, p).filter(|s| is_it(s))?.path.clone()));
    // Or the same program was started by somebody else lately.
    let other = || recent.iter().rev().filter(|r| is_it(&r.1)).find_map(|r| r.1.path.clone().filter(|p| Id::of(Path::new(p)) == Some(o.exe)));
    copied.or_else(other).or_else(|| (!o.comm.is_empty()).then(|| format!("…/{}", o.comm)))
}

/// The script that a program runs, if it is one that runs scripts. Unless it is certain, it is not
/// believed to be one that comes from a package. But a script of a package that went on as another
/// of the same is.
fn script_or(path: String, o: &Open, recent: &Recent) -> String {
    if !connect::runs_scripts(&path) {
        return path;
    }
    // As the kernel noted it, which the process can't change.
    let given = recent.iter().rev().find(|r| (r.1.pid, r.0) == (o.pid, o.start)).and_then(|r| r.1.script.clone());
    let Some((script, sure)) = given.or_else(|| Some((connect::script_of(o.pid)?, false))) else { return path };
    let same = |r: &(u64, Suspect)| {
        let before = r.1.path.as_deref().filter(|p| (r.1.pid, r.0) == (o.pid, o.start) && is_packaged(p));
        let folder = before.and_then(|p| Path::new(p).parent()?.parent());
        folder.is_some_and(|f| f.components().count() > 2 && Path::new(&script).starts_with(f))
    };
    if sure || !is_packaged(&script) || recent.iter().any(same) { script } else { path }
}

/// What a process is: its program, or the script that it runs.
fn identity(pid: i32, recent: &Recent) -> Option<String> {
    let path = noted(recent, pid).and_then(|s| s.path.clone()).or_else(|| programs::exe(pid))?;
    let runs_others = connect::runs_scripts(&path);
    Some(runs_others.then(|| connect::script_of(pid)).flatten().unwrap_or(path))
}

pub struct Reads {
    opens: Opens,
    stories: Stories,
    kernel: PathBuf,
    home: PathBuf,
    baits: HashSet<u64>,
    baits_due: f64,
    /// What was opened, and is to be judged.
    new: Option<Vec<Open>>,
    /// Programs of root's that loaded somebody's own code.
    loaded: VecDeque<Open>,
    /// Seconds watched since that was last written down.
    watched: i64,
}

impl Reads {
    pub fn new(kernel: &Path, home: &Path) -> Self {
        Reads {
            opens: Opens::new(kernel),
            stories: Stories::default(),
            kernel: kernel.into(),
            home: home.into(),
            baits: HashSet::new(),
            baits_due: 0.0,
            new: None,
            loaded: VecDeque::new(),
            watched: 0,
        }
    }

    /// Reads what was opened. Meant to be called before what started is read, so that whoever opened
    /// something is known when it is judged.
    pub fn take(&mut self) {
        self.new = self.opens.read();
    }

    /// Judges what was opened before the last `take`. `space` is the group of processes that the guard
    /// sees, and `passed` the seconds since the last call.
    pub fn look(&mut self, g: &mut Guard, space: Option<u64>, recent: &Recent, builds: &Builds, passed: i64) {
        if time::awake() >= self.baits_due {
            self.baits = bait::inodes(&self.home);
            self.baits_due = time::awake() + BAITS_EVERY;
        }
        let Some(all) = self.new.take() else {
            return g.log.status(CHECK, "off: needs rasd-setup".into());
        };
        let before = g.log.memory.get("state", "reading").and_then(|t| t.parse::<i64>().ok()).unwrap_or(0);
        self.watched += passed;
        let learning = before + self.watched < LEARNING;
        if before < LEARNING && (!learning || self.watched >= NOTE_EVERY) {
            g.log.memory.set("state", "reading", &(before + self.watched).to_string());
            self.watched = 0;
        }
        // SAFETY: this can't fail.
        let user = unsafe { libc::getuid() };
        for o in all {
            if o.load {
                self.loaded.push_back(o);
                self.loaded.drain(..self.loaded.len().saturating_sub(LOADED));
                continue;
            }
            // A container's files are its own. But one can be made without root that sees the
            // real ones.
            let here = space.is_none_or(|own| own == o.space) || !is_container(o.root);
            if here || o.uid == user && self.is_at_home(&o) {
                self.judge(g, &o, recent, builds, learning);
            }
        }
        let mut text = "keys and passwords read by programs that don't usually".to_string();
        if !self.baits.is_empty() {
            text += "; bait files in place";
        }
        if learning {
            text += &format!("; learning, {} h left", (LEARNING - before - self.watched + 3599) / 3600);
        }
        if self.opens.missed() > 0 {
            text += &format!("; {} missed", self.opens.missed());
        }
        g.log.status(CHECK, text);
    }

    /// Whether what was opened is the file of that name in the home folder.
    fn is_at_home(&self, o: &Open) -> bool {
        let mut at = PathBuf::from(&o.names[0]);
        o.names[1..].iter().any(|folder| {
            at = Path::new(folder).join(&at);
            fs::metadata(self.home.join(&at)).is_ok_and(|m| m.ino() == o.inode)
        })
    }

    /// The code of somebody's own that is in the program that opened a file, if there is any.
    fn foreign(&self, o: &Open, kind: Option<Kind>) -> Option<String> {
        // A copy of a process has what was loaded before. Browsers make theirs from one that loads
        // what plays protected films, which lies in the user's profile.
        let above = |l: &Open| kind != Some(Kind::Browser) && o.parents.contains(&l.pid);
        let is_in = |l: &&Open| l.exe == o.exe && ((l.pid, l.start) == (o.pid, o.start) || above(l));
        self.loaded.iter().rev().find(is_in).map(|l| format!("{}/{}", l.names[1], l.names[0]))
    }

    fn judge(&mut self, g: &mut Guard, o: &Open, recent: &Recent, builds: &Builds, learning: bool) {
        let baited = self.baits.contains(&o.inode) && bait::is_place(&o.names[1], &o.names[0]);
        let kind = classify(&o.names);
        if kind.is_none() && !baited {
            return;
        }
        let parents = chain(o.pid, &o.parents, recent);
        let Some(path) = opener(o, recent) else {
            return;
        };
        let path = path.trim_end_matches(" (deleted)").to_string();
        let foreign = self.foreign(o, kind);
        if (secrets::is_own(&path) || g.allowed(&path)) && foreign.is_none() {
            return;
        }
        let file = format!("{}/{}", o.names[1], o.names[0]);
        let suspect = noted(recent, o.pid).cloned().unwrap_or_else(|| Suspect::of(o.pid));
        // As noted when it started, as a script that ends at once leaves nobody to ask.
        let above = noted(recent, o.pid).and_then(|s| s.parent.clone()).or_else(|| parents.get(1).map(|p| (*p, programs::name(*p))));
        let family = Family::of(above, recent);
        let installer = family.stranger().map(String::from);
        let key = ways::steady(&path);
        let started = installer.as_ref().map(|i| format!(", started by {i},")).unwrap_or_default();

        if baited {
            // An agent that loads keys reads them all, and so does what copies or searches everything.
            let usual = secrets::reads_all(&path) || matches!(file_name(&path), "ssh-add" | "gnome-keyring-daemon");
            if !usual || foreign.is_some() {
                let text = format!("{path}{started} read {file}, a fake key. If that wasn't you searching your files, stop it");
                // Somebody's backup or search reads it too, so for those it takes a second sign.
                if secrets::is_copier(&path) && installer.is_none() {
                    g.note(CHECK, &format!("bait {key}"), text);
                    self.join(g, &parents, &path, Kind::Ssh, &file, recent);
                } else {
                    g.blaming(suspect, |g| {
                        g.would_pause(CHECK, &text);
                        g.report(CHECK, &format!("bait {key}"), text)
                    });
                }
            }
            return;
        }
        let Some(kind) = kind else { return };
        // Package managers, and what they run to build the boot image, read the password hashes.
        let packaging = || is_packaging(&parents);
        if secrets::is_usual(kind, &path, &o.comm) || kind == Kind::Hashes && packaging() {
            let Some(code) = foreign else { return };
            let text = format!("{path}, into which {code} was loaded, read {} ({file})", kind.what());
            g.blaming(suspect, |g| {
                g.would_pause(CHECK, &text);
                g.report(CHECK, &format!("loaded {key} {code} {}", kind.what()), text)
            });
            return;
        }
        let disguised = is_elsewhere(&path) && !is_container(o.root);
        let odd = disguised || oddity(&path).is_some() && !suspect.built && !builds.is_own(&path, || Family::of(None, recent));
        // Scripts of packages load `.env` files as anything else does.
        if odd || installer.is_some() && kind != Kind::Env {
            let why = if disguised { Some("only passes itself off as that") } else { oddity(&path) };
            let why = why.filter(|_| odd).map(|w| format!(", which {w},")).unwrap_or_default();
            let text = format!("{path}{why}{started} read {} ({file})", kind.what());
            g.blaming(suspect, |g| {
                if installer.is_some() {
                    g.would_pause(CHECK, &text);
                }
                g.report(CHECK, &format!("read {key} {}", kind.what()), text)
            });
            return;
        }
        if kind == Kind::Env {
            return;
        }
        let known = format!("{} {}", without_numbers(&path), kind.what());
        if g.log.memory.get("reads", &known).is_some() {
            return;
        }
        // What runs any script says nothing by its own name.
        if learning && !secrets::GENERIC.contains(&file_name(&path)) && !connect::is_interpreter(&path) {
            g.log.memory.set("reads", &known, "before");
            return;
        }
        g.note(CHECK, &known, format!("{path} read {} ({file})", kind.what()));
        self.join(g, &parents, &path, kind, &file, recent);
    }

    /// Adds a read to the story of the program that the reader belongs to.
    fn join(&mut self, g: &mut Guard, parents: &[i32], path: &str, kind: Kind, file: &str, recent: &Recent) {
        // What is typed one command at a time isn't one program, over SSH neither.
        let root = root_of(parents, false);
        let name = identity(root, recent).unwrap_or_else(|| path.into());
        let tale = self.stories.read(root, &name, over_ssh(parents), kind, file, secrets::is_copier(path), time::awake());
        tell(g, root, tale);
    }

    /// Notes that a program looked around, if it did.
    pub fn saw_start(&mut self, g: &mut Guard, pid: i32, parent: i32, path: &str, recent: &Recent) {
        if !story::is_looker(path) {
            return;
        }
        let chain = chain(pid, &[parent], recent);
        if chain.iter().any(|p| BUSY.contains(&programs::name(*p).as_str())) {
            return;
        }
        let root = root_of(&chain, true);
        let Some(name) = identity(root, recent) else { return };
        if g.allowed(&name) || secrets::is_own(&name) {
            return;
        }
        let installed = Family::of(chain.get(1).map(|p| (*p, programs::name(*p))), recent).installer().is_some();
        let odd = installed || oddity(&name).is_some() || over_ssh(&chain);
        let tale = self.stories.looked(root, &name, odd, file_name(path), time::awake());
        tell(g, root, tale);
    }

    pub fn ring(&mut self) -> &mut Ring {
        self.opens.ring()
    }

    /// How many reads were overwritten before they could be looked at.
    pub fn missed(&self) -> u64 {
        self.opens.missed()
    }

    /// Adds to the stories that logs or history were just emptied.
    pub fn saw_wiped(&mut self) {
        self.stories.wiped = Some(time::awake());
    }

    /// Adds who talks to the internet to the stories.
    pub fn look_at_talkers(&mut self, g: &mut Guard, recent: &Recent) {
        let quiet = self.stories.quiet_ones();
        if quiet.is_empty() {
            return;
        }
        for (pid, to, parents) in connect::talkers(&self.kernel) {
            let all = chain(pid, &parents, recent);
            if let Some(root) = all.iter().find(|p| quiet.contains(p)) {
                let tale = self.stories.talks(*root, to, time::awake());
                tell(g, *root, tale);
            }
        }
    }
}

fn tell(g: &mut Guard, root: i32, tale: Option<Tale>) {
    let Some(tale) = tale else { return };
    let key = format!("story {}", ways::steady(&tale.key));
    match tale.alert {
        true => g.blaming(Suspect::of(root), |g| {
            if tale.pause {
                g.would_pause(CHECK, &tale.text);
            }
            g.report(CHECK, &key, tale.text)
        }),
        false => g.note(CHECK, &key, tale.text),
    };
}
