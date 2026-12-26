//! What an intruder does about the computer's own guard: empties the logs and the shell's history,
//! and switches off protection.

use super::{Guard, built};
use crate::time;
use crate::ways::firewall::{self, Access, Firewall};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

pub const CHECK: &str = "Tampering";
/// A log or history that held less than this can be empty for no reason worth a word.
const HELD: u64 = 200;
/// Seconds within which a rotated copy next to an emptied log explains it.
const ROTATED: i64 = 3600;
/// Seconds that a firewall must let everything in before it counts as off, so that one that is
/// being loaded anew doesn't.
const OFF_FOR: f64 = 90.0;

const LOGS: &[&str] = &[
    "var/log/auth.log", "var/log/secure", "var/log/syslog", "var/log/messages", "var/log/wtmp", "var/log/pacman.log",
    "var/log/dpkg.log", "var/log/apt/history.log", "var/log/dnf.log",
];
const HISTORIES: &[&str] = &[".bash_history", ".zsh_history", ".histfile", ".local/share/fish/fish_history"];
/// Settings of the kernel that protect, where less is weaker.
const PROTECTIONS: &[(&str, &str)] = &[
    ("kernel/randomize_va_space", "programs are no longer loaded at random addresses as before"),
    ("kernel/yama/ptrace_scope", "programs may look into each other's memory more freely"),
    ("kernel/kptr_restrict", "the kernel hides its addresses less"),
    ("kernel/dmesg_restrict", "everyone may read the kernel's messages"),
    ("fs/protected_symlinks", "links in shared folders are followed again"),
    ("fs/protected_hardlinks", "anyone may link to files of others again"),
];

pub struct Tampering {
    root: PathBuf,
    home: PathBuf,
    /// Since when the firewall has let everything in.
    open_since: Option<f64>,
    /// How long each log and history was at the last look. A new one can take its place at once.
    sizes: HashMap<PathBuf, u64>,
    /// The numbers of the journal's files that were being written then.
    journals: HashSet<u64>,
}

impl Tampering {
    pub fn new(root: &Path, home: &Path) -> Self {
        Tampering { root: root.into(), home: home.into(), open_since: None, sizes: HashMap::new(), journals: HashSet::new() }
    }

    /// Returns whether a log or a history was found emptied.
    pub fn look(&mut self, g: &mut Guard) -> bool {
        self.look_at_protections(g);
        let rules = Firewall::read();
        let firewall = if rules.is_some() { "the firewall, " } else { "" };
        g.log.status(CHECK, format!("{firewall}kernel protections, emptied logs and shell history"));
        self.look_at_firewall(g, rules, &wired_links(), time::awake());
        self.look_at_journal(g);
        let keys = self.home.join(".ssh/authorized_keys");
        if fs::symlink_metadata(&keys).is_ok_and(|m| m.is_file() && m.nlink() > 1) {
            let text = format!("{} has a second name, through which it can be changed unnoticed", keys.display());
            g.report(CHECK, "linked keys", text);
        }
        self.look_at_traces(g)
    }

    fn look_at_journal(&mut self, g: &mut Guard) {
        let base = self.root.join("etc/systemd");
        let more = fs::read_dir(base.join("journald.conf.d")).into_iter().flatten().flatten().map(|e| e.path());
        let off = std::iter::once(base.join("journald.conf")).chain(more).find(|f| {
            fs::read_to_string(f).is_ok_and(|t| t.lines().any(|l| l.replace(' ', "") == "Storage=none"))
        });
        let was_off = g.log.memory.get("state", "journal").is_some();
        match off {
            Some(file) if !was_off => {
                let text = format!("Protection lowered: the journal keeps nothing anymore ({} sets Storage=none)", file.display());
                if g.learning || g.report_again(CHECK, text) {
                    g.log.memory.set("state", "journal", "off");
                }
            }
            None if was_off => g.log.memory.remove("state", "journal"),
            _ => {}
        }
    }

    fn look_at_traces(&mut self, g: &mut Guard) -> bool {
        let logs = LOGS.iter().map(|p| (self.root.join(p), "log"));
        let histories = HISTORIES.iter().map(|p| (self.home.join(p), "shell history"));
        let mut traces: Vec<(PathBuf, &str, u64)> = logs
            .chain(histories)
            .map(|(path, what)| {
                // One that leads nowhere keeps nothing.
                let nowhere = fs::read_link(&path).is_ok_and(|to| to == Path::new("/dev/null"));
                let size = if nowhere { 0 } else { fs::metadata(&path).map_or(0, |m| m.len()) };
                (path, what, size)
            })
            .collect();
        let journal = self.root.join("var/log/journal");
        traces.push((journal.clone(), "journal", journal_size(&journal)));
        let journal_lost = self.lost_journal(&journal);
        let mut emptied = false;
        for (path, what, size) in traces {
            let key = format!("held {}", path.display());
            let held = g.log.memory.get("state", &key).is_some();
            // An empty line is all that `echo >` leaves, and whoever writes it may have gone on.
            let before = self.sizes.insert(path.clone(), size).filter(|b| *b >= HELD);
            let gone = size <= 1 && held || before.is_some_and(|b| size < b / 4) || what == "journal" && journal_lost;
            if size >= HELD && !held {
                g.log.memory.set("state", &key, "yes");
            } else if gone {
                g.log.memory.remove("state", &key);
                if !g.learning && !rotated(&path) {
                    let text = format!("The {what} {} was emptied or removed", path.display());
                    g.note(CHECK, &format!("{key} {}", time::now()), text);
                    emptied = true;
                }
            }
        }
        emptied
    }

    /// Whether a file that the journal was writing is gone. When it begins another one, it keeps the
    /// last under a new name, and only ever deletes those.
    fn lost_journal(&mut self, journal: &Path) -> bool {
        let files = || journal_files(journal).filter_map(|f| Some((f.metadata().ok()?.ino(), f.file_name())));
        let there: HashSet<u64> = files().map(|f| f.0).collect();
        let written = files().filter(|f| f.1.to_str().is_some_and(|n| n.ends_with(".journal") && !n.contains('@'))).map(|f| f.0).collect();
        !std::mem::replace(&mut self.journals, written).is_subset(&there)
    }

    fn look_at_protections(&mut self, g: &mut Guard) {
        for (name, means) in PROTECTIONS {
            let path = self.root.join("proc/sys").join(name);
            let Some(now) = fs::read_to_string(path).ok().and_then(|t| t.trim().parse::<i64>().ok()) else { continue };
            let key = format!("protection {name}");
            let before = g.log.memory.get("state", &key).and_then(|t| t.parse::<i64>().ok());
            if let Some(before) = before.filter(|b| now < *b && !g.learning) {
                let setting = name.replace('/', ".");
                let text = format!("Protection lowered: {means} ({setting} went from {before} to {now})");
                g.report_again(CHECK, text);
            }
            if before != Some(now) {
                g.log.memory.set("state", &key, &now.to_string());
            }
        }
    }

    fn look_at_firewall(&mut self, g: &mut Guard, rules: Option<Firewall>, links: &[String], now: f64) {
        // Without the rules or a network, nothing can be told.
        let Some(rules) = rules.filter(|_| !links.is_empty()) else { return };
        // A port that nobody would open on purpose stands for all that isn't let in by name.
        let access = rules.access(true, 1, IpAddr::V4(Ipv4Addr::UNSPECIFIED), links);
        let was_on = g.log.memory.get("state", "firewall").is_some();
        match access {
            Access::Blocked => {
                self.open_since = None;
                if !was_on {
                    g.log.memory.set("state", "firewall", "on");
                }
            }
            Access::Open if was_on => {
                if now - *self.open_since.get_or_insert(now) >= OFF_FOR {
                    g.log.memory.remove("state", "firewall");
                    g.report_again(CHECK, "The firewall no longer keeps new connections out".into());
                }
            }
            _ => self.open_since = None,
        }
    }
}

/// Network cards that are up. A tunnel is often let through as a whole, which says nothing about
/// whether the firewall is on.
fn wired_links() -> Vec<String> {
    let mut links = firewall::links();
    links.retain(|l| Path::new("/sys/class/net").join(l).join("device").exists());
    links
}

/// What the journal holds, in all its folders.
fn journal_files(journal: &Path) -> impl Iterator<Item = fs::DirEntry> {
    let folders = fs::read_dir(journal).into_iter().flatten().flatten();
    folders.flat_map(|f| fs::read_dir(f.path()).into_iter().flatten().flatten())
}

fn journal_size(journal: &Path) -> u64 {
    let journals = journal_files(journal).filter(|f| f.path().extension().is_some_and(|e| e == "journal"));
    journals.filter_map(|f| f.metadata().ok()).map(|m| m.len()).sum()
}

/// Whether a log was moved aside and begun anew, as logs are now and then.
fn rotated(path: &Path) -> bool {
    let Some((folder, name)) = path.parent().zip(path.file_name().and_then(|n| n.to_str())) else { return false };
    let copy = |other: &str| other.strip_prefix(name).is_some_and(|rest| rest.starts_with(['.', '-']));
    let mut near = fs::read_dir(folder).into_iter().flatten().flatten();
    // The time that the kernel gives for a change moves when a file is renamed.
    near.any(|e| {
        e.file_name().to_str().is_some_and(copy)
            && e.path().to_str().and_then(built::changed).is_some_and(|at| time::now() - at < ROTATED)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_of_emptied_traces_and_lowered_protection() {
        let mut g = Guard::for_test("tampering");
        let top = std::env::temp_dir().join(format!("rasd-tampering-files-{}", std::process::id()));
        let (root, home) = (top.join("root"), top.join("home"));
        let [log, other] = ["var/log/auth.log", "var/log/syslog"].map(|p| root.join(p));
        // Not the one for random addresses: writing to a file of that name is noted wherever it lies.
        let scope = root.join("proc/sys/kernel/yama/ptrace_scope");
        let history = home.join(".bash_history");
        for f in [&log, &other, &scope, &history] {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
        }
        for f in [&log, &other, &history] {
            fs::write(f, "x".repeat(500)).unwrap();
        }
        fs::write(&scope, "2\n").unwrap();
        let mut t = Tampering::new(&root, &home);
        assert!(!t.look_at_traces(&mut g));
        t.look_at_protections(&mut g);

        fs::write(&history, "\n").unwrap();
        // Rotated, so no news.
        fs::rename(&other, root.join("var/log/syslog.1")).unwrap();
        fs::write(&other, "").unwrap();
        fs::remove_file(&log).unwrap();
        fs::write(&scope, "0\n").unwrap();
        assert!(t.look_at_traces(&mut g));
        t.look_at_protections(&mut g);
        t.look_at_protections(&mut g);
        let noted = g.noted();
        assert_eq!(noted.len(), 2, "{noted:?}");
        assert!(noted[0].contains("auth.log") && noted[1].contains(".bash_history"), "{noted:?}");
        let found = g.found();
        assert!(found.len() == 1 && found[0].contains("ptrace_scope went from 2 to 0"), "{found:?}");

        // Emptied, and written to again before the next look.
        fs::write(&history, "x".repeat(900)).unwrap();
        assert!(!t.look_at_traces(&mut g));
        fs::write(&history, "x".repeat(60)).unwrap();
        assert!(t.look_at_traces(&mut g) && !t.look_at_traces(&mut g));

        // The journal keeps what it wrote under another name, unless somebody deletes it.
        let folder = root.join("var/log/journal/0");
        fs::create_dir_all(&folder).unwrap();
        let [active, kept] = ["system.journal", "system@1.journal"].map(|n| folder.join(n));
        fs::write(&active, "x".repeat(500)).unwrap();
        assert!(!t.look_at_traces(&mut g));
        fs::rename(&active, &kept).unwrap();
        fs::write(&active, "x".repeat(500)).unwrap();
        assert!(!t.look_at_traces(&mut g));
        fs::rename(&active, top.join("deleted")).unwrap();
        fs::write(&active, "x".repeat(500)).unwrap();
        assert!(t.look_at_traces(&mut g) && !t.look_at_traces(&mut g));

        let conf = root.join("etc/systemd/journald.conf");
        fs::create_dir_all(conf.parent().unwrap()).unwrap();
        fs::write(&conf, "[Journal]\n#Storage=none\n").unwrap();
        t.look_at_journal(&mut g);
        assert_eq!(g.found().len(), 1);
        fs::write(&conf, "[Journal]\nStorage=none\n").unwrap();
        t.look_at_journal(&mut g);
        t.look_at_journal(&mut g);
        assert_eq!(g.found().len(), 2);
        g.log.memory.remove("state", "journal");
        fs::remove_file(&conf).unwrap();

        let rules = |policy: &str| {
            let text = format!("#rasd nft\ntable inet f {{\n chain input {{\n  type filter hook input priority filter; policy {policy};\n }}\n}}\n");
            Some(Firewall::parse(&text))
        };
        let links = ["eth0".to_string()];
        t.look_at_firewall(&mut g, rules("drop"), &links, 0.0);
        t.look_at_firewall(&mut g, rules("accept"), &links, 10.0);
        assert_eq!(g.found().len(), 2);
        t.look_at_firewall(&mut g, rules("accept"), &links, 200.0);
        t.look_at_firewall(&mut g, rules("accept"), &links, 400.0);
        let found = g.found();
        assert!(found.len() == 3 && found[2].starts_with("The firewall"), "{found:?}");
        fs::remove_dir_all(top).unwrap();
    }
}
