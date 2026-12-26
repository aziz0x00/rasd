//! What an intruder does about the computer's own guard: empties the logs and the shell's history,
//! and switches off protection.

use super::{Guard, built};
use crate::time;
use crate::ways::firewall::{self, Access, Firewall};
use std::fs;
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
}

impl Tampering {
    pub fn new(root: &Path, home: &Path) -> Self {
        Tampering { root: root.into(), home: home.into(), open_since: None }
    }

    /// Returns whether a log or a history was found emptied.
    pub fn look(&mut self, g: &mut Guard) -> bool {
        self.look_at_protections(g);
        let rules = Firewall::read();
        let firewall = if rules.is_some() { "the firewall, " } else { "" };
        g.log.status(CHECK, format!("{firewall}kernel protections, emptied logs and shell history"));
        self.look_at_firewall(g, rules, &wired_links(), time::awake());
        self.look_at_traces(g)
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
        let mut emptied = false;
        for (path, what, size) in traces {
            let key = format!("held {}", path.display());
            let held = g.log.memory.get("state", &key).is_some();
            if size >= HELD && !held {
                g.log.memory.set("state", &key, "yes");
            } else if size == 0 && held {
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
fn journal_size(journal: &Path) -> u64 {
    let folders = fs::read_dir(journal).into_iter().flatten().flatten();
    let files = folders.flat_map(|f| fs::read_dir(f.path()).into_iter().flatten().flatten());
    let journals = files.filter(|f| f.path().extension().is_some_and(|e| e == "journal"));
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
        let aslr = root.join("proc/sys/kernel/randomize_va_space");
        let history = home.join(".bash_history");
        for f in [&log, &other, &aslr, &history] {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
        }
        for f in [&log, &other, &history] {
            fs::write(f, "x".repeat(500)).unwrap();
        }
        fs::write(&aslr, "2\n").unwrap();
        let mut t = Tampering::new(&root, &home);
        assert!(!t.look_at_traces(&mut g));
        t.look_at_protections(&mut g);

        fs::write(&history, "").unwrap();
        // Rotated, so no news.
        fs::rename(&other, root.join("var/log/syslog.1")).unwrap();
        fs::write(&other, "").unwrap();
        fs::remove_file(&log).unwrap();
        fs::write(&aslr, "0\n").unwrap();
        assert!(t.look_at_traces(&mut g));
        t.look_at_protections(&mut g);
        t.look_at_protections(&mut g);
        let noted = g.noted();
        assert_eq!(noted.len(), 2, "{noted:?}");
        assert!(noted[0].contains("auth.log") && noted[1].contains(".bash_history"), "{noted:?}");
        let found = g.found();
        assert!(found.len() == 1 && found[0].contains("randomize_va_space went from 2 to 0"), "{found:?}");

        let rules = |policy: &str| {
            let text = format!("#rasd nft\ntable inet f {{\n chain input {{\n  type filter hook input priority filter; policy {policy};\n }}\n}}\n");
            Some(Firewall::parse(&text))
        };
        let links = ["eth0".to_string()];
        t.look_at_firewall(&mut g, rules("drop"), &links, 0.0);
        t.look_at_firewall(&mut g, rules("accept"), &links, 10.0);
        assert_eq!(g.found().len(), 1);
        t.look_at_firewall(&mut g, rules("accept"), &links, 200.0);
        t.look_at_firewall(&mut g, rules("accept"), &links, 400.0);
        let found = g.found();
        assert!(found.len() == 2 && found[1].starts_with("The firewall"), "{found:?}");
        fs::remove_dir_all(top).unwrap();
    }
}
