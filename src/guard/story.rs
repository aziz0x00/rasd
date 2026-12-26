//! Joins small signs from one program, and from those that it starts, over a few minutes: that it
//! looked around, that it read keys, and that it talks to the internet. None of them says much,
//! and together they are what an intruder or a thief of passwords does.

use super::secrets::{Kind, file_name};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;

/// Seconds after the last sign at which a program's story is forgotten.
const FORGET: f64 = 600.0;
/// Seconds within which looking around counts together.
const AT_ONCE: f64 = 120.0;
/// Different tools for looking around that are worth a word, and that no ordinary script uses.
const MANY: usize = 8;

/// Tools that tell about the computer, its users and what runs on it.
const LOOKERS: &[&str] = &[
    "whoami", "id", "groups", "uname", "hostname", "hostnamectl", "ss", "netstat", "ip", "ifconfig", "arp", "route", "ps",
    "pgrep", "lsof", "getcap", "getfacl", "lsmod", "crontab", "last", "lastlog", "w", "who", "sudo", "findmnt", "lsblk",
    "mount", "lscpu", "getent", "find", "systemctl", "journalctl", "dmesg", "env", "printenv", "nmap",
];

pub fn is_looker(path: &str) -> bool {
    (path.starts_with("/usr/") || path.starts_with("/bin/")) && LOOKERS.contains(&file_name(path))
}

/// What is known about one program and those that it started.
#[derive(Default)]
struct Actor {
    /// What it is called.
    name: String,
    /// Whether it has no good reason to be here: it runs from an odd place, an installer started
    /// it, or it came in over SSH.
    odd: bool,
    /// What it read, and one of the files.
    read: BTreeMap<Kind, String>,
    /// Whether one was read by something else than a tool that copies and searches files. A backup
    /// reads keys too, and whoever runs one often fetches something soon after.
    used: bool,
    /// When it last used each tool.
    looked: HashMap<String, f64>,
    talks: Option<SocketAddr>,
    last: f64,
}

/// A story that is worth telling.
#[derive(Debug, PartialEq, Eq)]
pub struct Tale {
    /// The same for the same program doing the same.
    pub key: String,
    pub text: String,
    /// Whether it is told, or only noted.
    pub alert: bool,
    /// Whether it is bad enough to pause the program: it used keys and talks to the internet.
    pub pause: bool,
}

/// A program, by the id of the process that the others come from.
pub type Root = i32;

#[derive(Default)]
pub struct Stories {
    actors: HashMap<Root, Actor>,
    /// When logs or the shell's history were last found emptied. Nobody can tell by whom, so it
    /// weighs on whatever else is going on.
    pub wiped: Option<f64>,
}

impl Stories {
    fn actor(&mut self, root: Root, name: &str, odd: bool, now: f64) -> &mut Actor {
        self.actors.retain(|_, a| now - a.last < FORGET);
        let actor = self.actors.entry(root).or_default();
        // The id may have gone to another program.
        if actor.name != name && !actor.name.is_empty() {
            *actor = Actor::default();
        }
        actor.name = name.to_string();
        actor.odd |= odd;
        actor.last = now;
        actor
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read(&mut self, root: Root, name: &str, odd: bool, kind: Kind, file: &str, copied: bool, now: f64) -> Option<Tale> {
        let actor = self.actor(root, name, odd, now);
        actor.used |= !copied;
        actor.read.entry(kind).or_insert_with(|| file.to_string());
        self.tell(root, now)
    }

    pub fn looked(&mut self, root: Root, name: &str, odd: bool, tool: &str, now: f64) -> Option<Tale> {
        let actor = self.actor(root, name, odd, now);
        actor.looked.retain(|_, at| now - *at < AT_ONCE);
        actor.looked.insert(tool.to_string(), now);
        // Only when the count gets there, or with what else is known.
        (actor.looked.len() >= MANY).then(|| self.tell(root, now)).flatten()
    }

    /// Those that have a story and aren't known to talk to anyone.
    pub fn quiet_ones(&self) -> BTreeSet<Root> {
        self.actors.iter().filter(|(_, a)| a.talks.is_none() && (!a.read.is_empty() || a.looked.len() >= MANY)).map(|(r, _)| *r).collect()
    }

    pub fn talks(&mut self, root: Root, to: SocketAddr, now: f64) -> Option<Tale> {
        self.actors.get_mut(&root)?.talks = Some(to);
        self.tell(root, now)
    }

    fn tell(&self, root: Root, now: f64) -> Option<Tale> {
        let a = self.actors.get(&root)?;
        let mut tools: Vec<&str> = a.looked.iter().filter(|t| now - *t.1 < AT_ONCE).map(|t| t.0.as_str()).collect();
        tools.sort_unstable();
        let looked = tools.len() >= MANY;
        // Looking around alone is what people and their tools do when something doesn't work.
        let alert = a.used && a.talks.is_some() || a.read.len() >= 2 || looked && (!a.read.is_empty() || a.odd);
        // Weighs only where the rest isn't enough, and what comes after it is still news.
        let wiped = !alert && a.used && !a.read.is_empty() && self.wiped.is_some_and(|at| now - at < FORGET);
        let alert = alert || wiped;
        if !alert && !looked {
            return None;
        }
        let mut did = Vec::new();
        if !a.read.is_empty() {
            let all: Vec<String> = a.read.iter().map(|(k, file)| format!("{} ({file})", k.what())).collect();
            did.push(format!("read {}", all.join(" and ")));
        }
        if looked {
            did.push(format!("ran {} commands that inspect this computer ({}…)", tools.len(), tools[..3].join(", ")));
        }
        if let Some(to) = a.talks {
            did.push(format!("talks to {to}"));
        }
        if wiped {
            did.push("logs or shell history were emptied meanwhile".into());
        }
        let kinds: Vec<&str> = a.read.keys().map(|k| k.what()).collect();
        let marks = [(looked, " looked"), (wiped, " wiped")].iter().filter(|m| m.0).map(|m| m.1).collect::<String>();
        let key = format!("{} {}{marks}", a.name, kinds.join(","));
        let advice = if alert { ". If you didn't expect that, stop it and change what it read" } else { "" };
        let last = did.pop().unwrap_or_default();
        let did = if did.is_empty() { last } else { format!("{} and {last}", did.join(", ")) };
        let pause = a.used && a.talks.is_some();
        Some(Tale { key, text: format!("{} {did}{advice}", a.name), alert, pause })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TO: &str = "9.9.9.9:443";

    #[test]
    fn emptied_traces_weigh_and_do_not_hide_what_follows() {
        let mut s = Stories { wiped: Some(0.0), ..Default::default() };
        let read = s.read(1, "x.py", false, Kind::Ssh, "id", false, 1.0).unwrap();
        let talked = s.talks(1, "203.0.113.1:80".parse().unwrap(), 2.0).unwrap();
        assert!(read.alert && read.text.contains("emptied meanwhile"), "{}", read.text);
        assert!(talked.alert && talked.key != read.key && talked.text.contains("talks to"), "{}", talked.text);
    }

    #[test]
    fn joins_signs() {
        let mut s = Stories::default();
        // One secret read, by itself.
        assert_eq!(s.read(5, "/home/a/x", false, Kind::Ssh, ".ssh/id_rsa", false, 0.0), None);
        assert_eq!(s.quiet_ones(), BTreeSet::from([5]));
        assert_eq!(s.talks(9, TO.parse().unwrap(), 1.0), None);
        let tale = s.talks(5, TO.parse().unwrap(), 2.0).unwrap();
        assert!(tale.alert);
        assert_eq!(tale.text, "/home/a/x read SSH keys (.ssh/id_rsa) and talks to 9.9.9.9:443. If you didn't expect that, stop it and change what it read");
        assert!(s.quiet_ones().is_empty());
        // Two kinds at once need no more.
        assert_eq!(s.read(6, "/usr/bin/cp", false, Kind::Ssh, "a", false, 3.0), None);
        assert!(s.read(6, "/usr/bin/cp", false, Kind::Browser, "b", false, 3.0).unwrap().alert);
        // Another program with the same id starts anew.
        assert_eq!(s.read(6, "/usr/bin/tar", false, Kind::Cloud, "c", false, 4.0), None);
        // What a backup copies, it may then send somewhere.
        assert_eq!(s.read(8, "/home/a/backup", false, Kind::Ssh, "a", true, 4.0), None);
        assert!(!s.talks(8, TO.parse().unwrap(), 4.0).is_some_and(|t| t.alert));
        // Long ago is forgotten.
        assert_eq!(s.read(7, "x", false, Kind::Ssh, "a", false, 5.0), None);
        assert_eq!(s.read(7, "x", false, Kind::Cloud, "b", false, 5.0 + FORGET), None);
    }

    #[test]
    fn looking_around_needs_company() {
        let tools = ["id", "whoami", "uname", "ss", "ps", "getcap", "crontab", "last", "lsmod"];
        let mut s = Stories::default();
        for (i, tool) in tools.iter().enumerate() {
            let tale = s.looked(5, "claude", false, tool, i as f64);
            assert!(tale.is_none_or(|t| !t.alert));
        }
        // An installer's script that does the same is told of, at the eighth tool.
        let told: Vec<bool> = tools.iter().map(|t| s.looked(6, "x.sh", true, t, 20.0).is_some_and(|t| t.alert)).collect();
        assert_eq!(told, [false, false, false, false, false, false, false, true, true]);
        // So is one that also read a key.
        assert!(s.read(5, "claude", false, Kind::Ssh, "a", false, 30.0).unwrap().alert);
        // Spread over an hour it is nothing.
        let slow = tools.iter().enumerate().any(|(i, t)| s.looked(8, "y", true, t, 1000.0 + 60.0 * i as f64).is_some());
        assert!(!slow);
    }
}
