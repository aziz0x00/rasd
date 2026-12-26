//! Judges who read a file with keys or passwords, and follows what a program does after that.

use super::Guard;
use super::built::{Builds, Family};
use super::cause::Suspect;
use super::connect;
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
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "ksh", "nu"];
/// They look around as a part of their work.
const BUSY: &[&str] = &["pacman", "apt", "apt-get", "dpkg", "dnf", "zypper", "makepkg"];

/// Programs that started lately, as the kernel noted them.
pub type Recent = VecDeque<(u64, Suspect)>;

fn noted(recent: &Recent, pid: i32) -> Option<&Suspect> {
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
    SHELLS.contains(&name) && args.all(|a| a.starts_with(b"-") && a != b"-c") && terminal(pid)
}

fn over_ssh(chain: &[i32]) -> bool {
    chain.iter().any(|p| programs::name(*p).starts_with("sshd"))
}

/// The process that stands for the program that a chain belongs to.
fn root_of(chain: &[i32], whole_login: bool) -> i32 {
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

/// What a process is: its program, or the script that it runs.
fn identity(pid: i32, recent: &Recent) -> Option<String> {
    let path = noted(recent, pid).and_then(|s| s.path.clone()).or_else(|| programs::exe(pid))?;
    let runs_others = connect::is_interpreter(&path) || SHELLS.contains(&file_name(&path));
    Some(runs_others.then(|| connect::script_of(pid)).flatten().unwrap_or(path))
}

pub struct Reads {
    opens: Opens,
    stories: Stories,
    kernel: PathBuf,
    home: PathBuf,
    baits: HashSet<u64>,
    baits_due: f64,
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
            watched: 0,
        }
    }

    /// Judges what was opened since the last call. `space` is the group of processes that the guard
    /// sees, and `passed` the seconds since the last call.
    pub fn look(&mut self, g: &mut Guard, space: Option<u64>, recent: &Recent, builds: &Builds, passed: i64) {
        if time::awake() >= self.baits_due {
            self.baits = bait::inodes(&self.home);
            self.baits_due = time::awake() + BAITS_EVERY;
        }
        let Some(all) = self.opens.read() else {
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
            // A container's files are its own. But one can be made without root that sees the
            // real ones.
            let here = space.is_none_or(|own| own == o.space) || programs::contained(o.pid) == Some(false);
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

    fn judge(&mut self, g: &mut Guard, o: &Open, recent: &Recent, builds: &Builds, learning: bool) {
        let baited = self.baits.contains(&o.inode) && bait::is_place(&o.names[1], &o.names[0]);
        let kind = classify(&o.names);
        if kind.is_none() && !baited {
            return;
        }
        let parents = chain(o.pid, &o.parents, recent);
        // A copy that a program made of itself, and that has ended, is that program.
        let Some(path) = identity(o.pid, recent).or_else(|| parents.iter().skip(1).find_map(|p| identity(*p, recent))) else {
            return;
        };
        let path = path.trim_end_matches(" (deleted)").to_string();
        if secrets::is_own(&path) || g.allowed(&path) {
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
            if !secrets::reads_all(&path) && !matches!(file_name(&path), "ssh-add" | "gnome-keyring-daemon") {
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
        let packaging = || parents.iter().any(|p| BUSY.contains(&programs::name(*p).as_str()));
        if secrets::is_usual(kind, &path, &o.comm) || kind == Kind::Hashes && packaging() {
            return;
        }
        let odd = oddity(&path).is_some() && !suspect.built && !builds.is_own(&path, || Family::of(None, recent));
        // Scripts of packages load `.env` files as anything else does.
        if odd || installer.is_some() && kind != Kind::Env {
            let why = oddity(&path).filter(|_| odd).map(|w| format!(", which {w},")).unwrap_or_default();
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
        if learning && !secrets::GENERIC.contains(&file_name(&path)) {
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
