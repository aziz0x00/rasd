//! Tells when a weak spot is added to those that were there: a program that gives root's rights, a
//! user who can become root, or a file of root's that others can change. `rasd audit` shows what
//! was there before.

use super::Guard;
use super::startup::packages_busy;
use crate::audit::packages::Packages;
use crate::audit::special::{Round, Skip, Special};
use crate::audit::system::{self, System};
use crate::audit::{self, Baseline, Weak};
use crate::time;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const SPOTS: &str = "Weak spots";
pub const RIGHTS: &str = "Root programs";

/// Seconds between looks at accounts, settings, keys and what root runs.
const EVERY: f64 = 300.0;
/// Seconds between rounds through all folders. Each takes a while, as it works in small steps.
const ROUND_EVERY: i64 = 24 * 3600;
/// Time that a round takes of each second.
const STEP: Duration = Duration::from_millis(4);
/// The same for the first one, as anything added before it ends counts as known.
const FIRST_STEP: Duration = Duration::from_millis(20);

pub struct Spots {
    system: System,
    /// The directory of the history.
    dir: PathBuf,
    next: f64,
    round: Option<Round>,
    /// When the last scan was written down, as far as it was heard of.
    scanned: Option<SystemTime>,
    /// Files to judge once the package manager is done.
    waiting: Vec<PathBuf>,
    /// What counts as known, in words.
    since: String,
}

impl Spots {
    pub fn new(root: &Path, home: &Path, dir: &Path) -> Self {
        // SAFETY: reads who runs this.
        let uid = unsafe { libc::geteuid() };
        let system = System { root: root.into(), home: home.into(), uid };
        Spots { system, dir: dir.into(), next: 0.0, round: None, scanned: None, waiting: Vec::new(), since: String::new() }
    }

    /// Called each second. Returns whether this was one of the longer looks.
    pub fn look(&mut self, g: &mut Guard) -> bool {
        self.hear_of_scan(g);
        self.go_on(g);
        if !self.waiting.is_empty() && !packages_busy() {
            for path in std::mem::take(&mut self.waiting) {
                self.check(g, &path);
            }
        }
        if time::awake() < self.next {
            return false;
        }
        self.next = time::awake() + EVERY;
        // Where programs get dropped by hand doesn't wait for the daily round.
        for dir in ["usr/local/bin", "usr/local/sbin"] {
            for e in fs::read_dir(self.system.root.join(dir)).into_iter().flatten().flatten().take(2000) {
                self.check(g, &e.path());
            }
        }
        compare(g, system::quick(&self.system));
        accounts(g, &self.system.root);
        administrators(g, &self.system.root);
        true
    }

    /// Looks again right away if one of the files with accounts changed.
    pub fn heard(&mut self, dir: &Path, name: &str) {
        if matches!(name, "passwd" | "group") && dir == self.system.root.join("etc") {
            // Not at once, because more than one of them changes at a time.
            self.next = self.next.min(time::awake() + 1.0);
        }
    }

    /// Takes over what a scan saw, so that what comes after it is new.
    fn hear_of_scan(&mut self, g: &mut Guard) {
        let changed = fs::metadata(self.dir.join("guard").join(audit::FILE)).and_then(|m| m.modified()).ok();
        if changed == self.scanned && self.next > 0.0 {
            return;
        }
        self.scanned = changed;
        let scan = Baseline::read(&self.dir).unwrap_or_default();
        if let Some(ts) = scan.ts {
            let ts = ts.to_string();
            // It is written again when something is accepted, which is no new scan.
            if g.log.memory.get("state", "scanned") != Some(&ts) {
                for (path, print) in &scan.special {
                    g.log.memory.set("special", path, print);
                }
                g.log.memory.set("watched", "special", "yes");
                g.log.memory.set("state", "scanned", &ts);
            }
        }
        let since = match scan.ts {
            Some(ts) => format!("since the scan of {}", time::format(ts)),
            None => "never scanned, so what was there counts as known: rasd audit".into(),
        };
        g.log.status(SPOTS, format!("accounts, groups, what root runs, SSH server, private keys; {since}"));
        self.since = since;
        self.rights_status(g);
    }

    fn rights_status(&self, g: &mut Guard) {
        let learned = g.log.memory.get("watched", "special").is_some();
        let state = if learned { &*self.since } else { "still learning what is there, which rasd audit does at once" };
        g.log.status(RIGHTS, format!("SUID, SGID, capabilities; daily, in home folders only the upper ones; {state}"));
    }

    /// Goes through the folders a little further, if a round is due.
    fn go_on(&mut self, g: &mut Guard) {
        if self.round.is_none() {
            let last = g.log.memory.get("state", "round").and_then(|t| t.parse::<i64>().ok());
            // A clock that was set back must not put it off for long.
            if last.is_some_and(|t| (0..ROUND_EVERY).contains(&(time::now() - t))) {
                return;
            }
            self.round = Some(Round::new(&self.system.root, &self.system.home));
        }
        let Some(round) = &mut self.round else { return };
        let mut found = Vec::new();
        let step = if g.log.memory.get("watched", "special").is_some() { STEP } else { FIRST_STEP };
        let done = round.step(step, &mut found);
        found.iter().for_each(|s| self.compare_special(g, s));
        if done {
            self.round = None;
            // Forget what is gone or lost its rights, so that it counts as new if it comes back.
            for name in g.log.memory.names("special") {
                let gone = match fs::symlink_metadata(&name) {
                    Ok(m) => Special::read(Path::new(&name), &m).is_none(),
                    Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                };
                if gone {
                    g.log.memory.remove("special", &name);
                }
            }
            g.log.memory.set("watched", "special", "yes");
            g.log.memory.set("state", "round", &time::now().to_string());
            self.rights_status(g);
        }
    }

    /// Looks at one program, such as one that was just started.
    pub fn check(&mut self, g: &mut Guard, path: &Path) {
        // A program can be reached over a link, such as `/usr/sbin` where it is `/usr/bin`.
        let path = &fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Some(s) = fs::symlink_metadata(path).ok().and_then(|m| Special::read(path, &m))
            // This is only read for the few programs with extra rights.
            && !Skip::new(&self.system.home).covers(path)
        {
            self.compare_special(g, &s);
        }
    }

    fn compare_special(&mut self, g: &mut Guard, s: &Special) {
        let name = s.path.to_string_lossy().into_owned();
        let print = s.print();
        if g.log.memory.get("special", &name) == Some(&print) {
            return;
        }
        // Until the first round is over, all of it was there before.
        if g.log.memory.get("watched", "special").is_some() {
            if packages_busy() {
                if !self.waiting.contains(&s.path) {
                    self.waiting.push(s.path.clone());
                }
                return;
            }
            if let Some(w) = s.judge(&Packages::of_file(&s.path))
                && !g.report_again(RIGHTS, w.what)
            {
                return;
            }
        }
        g.log.memory.set("special", &name, &print);
    }
}

/// Tells of a new account that someone can log in to. Services get accounts without a shell.
fn accounts(g: &mut Guard, root: &Path) {
    let first = g.first_look("accounts");
    let Ok(passwd) = fs::read_to_string(root.join("etc/passwd")) else { return };
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, .., shell] = fields[..] else { continue };
        if !shell.ends_with("sh") || shell.ends_with("nologin") || g.log.memory.get("account", name).is_some() {
            continue;
        }
        if first || g.report_again(SPOTS, format!("a new account that can log in: {name}")) {
            g.log.memory.set("account", name, "known");
        }
    }
}

/// Tells of a user who is new among those that may become root.
fn administrators(g: &mut Guard, root: &Path) {
    let first = g.first_look("administrators");
    let Ok(groups) = fs::read_to_string(root.join("etc/group")) else { return };
    let mut now = HashSet::new();
    for line in groups.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let [group @ ("sudo" | "wheel"), _, _, members] = fields[..] else { continue };
        for member in members.split(',').filter(|m| !m.is_empty()) {
            let key = format!("{group} {member}");
            let told = first || g.log.memory.get("admin", &key).is_some() || g.report_again(SPOTS, format!("{member} was added to the group {group}, which can become root"));
            if told {
                g.log.memory.set("admin", &key, "known");
            }
            now.insert(key);
        }
    }
    for gone in g.log.memory.names("admin").iter().filter(|k| !now.contains(*k)) {
        g.log.memory.remove("admin", gone);
    }
}

fn compare(g: &mut Guard, now: Vec<Weak>) {
    let first = g.first_look("weak spots");
    let keys: HashSet<String> = now.iter().map(|w| super::plain(&w.key)).collect();
    for gone in g.log.memory.names("weak").iter().filter(|k| !keys.contains(*k)) {
        g.log.memory.remove("weak", gone);
    }
    for w in now {
        if g.log.memory.get("weak", &w.key).is_none() && (first || g.report_again(SPOTS, w.what)) {
            g.log.memory.set("weak", &w.key, if first { "before" } else { "told" });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Level;

    #[test]
    fn tells_of_new_weak_spots_only() {
        let mut g = Guard::for_test("weak");
        let weak = |key: &str| Weak { key: key.into(), level: Level::Weak, what: format!("{key} is odd"), why: String::new(), fix: String::new() };
        compare(&mut g, vec![weak("a")]);
        compare(&mut g, vec![weak("a"), weak("b")]);
        compare(&mut g, vec![weak("b")]);
        assert_eq!(g.found(), ["b is odd"]);
        // One that went away and came back is news.
        compare(&mut g, vec![weak("a"), weak("b")]);
        assert_eq!(g.found(), ["b is odd", "a is odd"]);
        let _ = fs::remove_dir_all(g.log.dir().parent().unwrap());
    }
}
