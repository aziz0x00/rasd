//! What the guard found, as short lines, and which of it was seen or cleared.

use super::data::midnight;
use crate::disks;
use crate::guard::{self, Finding};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use std::time::SystemTime;

/// One line of the list.
#[derive(Clone, Debug)]
pub struct Alert {
    pub ts: i64,
    pub name: String,
    pub reason: String,
    /// What else is known, by name.
    pub facts: Vec<(&'static str, String)>,
    /// Something that ordinary use never does.
    pub serious: bool,
    pub cleared: bool,
    /// The findings behind it.
    keys: Vec<String>,
}

#[derive(Default)]
pub struct Alerts {
    /// The newest first, with the cleared ones at the end.
    pub all: Vec<Alert>,
    /// Each check, and how far it reaches. This is from when the recorder last ran.
    pub checks: Vec<(String, String)>,
    /// Alerts up to this time were on the screen before.
    pub seen: i64,
    cleared: HashSet<String>,
    /// When the files behind these were last changed.
    changed: Option<[Option<SystemTime>; 3]>,
}

/// Holds what was seen and cleared, next to the findings.
const STATE: &str = "seen";

impl Alerts {
    /// Reads the files again if they changed.
    pub fn refresh(&mut self, dir: &Path, now: i64) {
        let time = |name| fs::metadata(dir.join("guard").join(name)).and_then(|m| m.modified()).ok();
        let changed = Some(["findings", "status", STATE].map(time));
        if self.changed == changed {
            return;
        }
        self.changed = changed;
        self.checks = guard::status(dir).unwrap_or_default();
        // What was found before anyone could see it here isn't news for long.
        (self.seen, self.cleared) = (now - 24 * 3600, HashSet::new());
        for line in fs::read_to_string(dir.join("guard").join(STATE)).unwrap_or_default().lines() {
            match line.split_once('\t') {
                Some(("seen", ts)) => self.seen = ts.parse().unwrap_or(self.seen),
                Some(("cleared", key)) => drop(self.cleared.insert(key.into())),
                _ => {}
            }
        }
        self.all.clear();
        for f in guard::findings(dir).unwrap_or_default() {
            self.add(&f);
        }
        self.sort();
    }

    fn add(&mut self, f: &Finding) {
        let mut alert = read(f);
        alert.cleared = self.cleared.contains(&alert.keys[0]);
        // A disk that hangs again and again is one alert each day.
        if f.check == disks::CHECK {
            let day = midnight(f.ts, 0);
            let same = |a: &Alert| a.name == alert.name && a.reason == alert.reason && a.ts >= day;
            if let Some(i) = self.all.iter().position(same) {
                let mut old = self.all.remove(i);
                old.keys.append(&mut alert.keys);
                alert.cleared &= old.cleared;
                alert.keys = old.keys;
                alert.facts.push(("Times", format!("{} that day", alert.keys.len())));
            }
        }
        self.all.push(alert);
    }

    fn sort(&mut self) {
        self.all.sort_by_key(|a| (a.cleared, std::cmp::Reverse(a.ts)));
    }

    /// How many are neither cleared nor seen, and whether one of them is serious.
    pub fn news(&self) -> (usize, bool) {
        let new = self.all.iter().filter(|a| self.is_new(a));
        new.fold((0, false), |(n, serious), a| (n + 1, serious || a.serious))
    }

    pub fn is_new(&self, a: &Alert) -> bool {
        !a.cleared && a.ts > self.seen
    }

    /// How many aren't cleared. They come first.
    pub fn open(&self) -> usize {
        self.all.iter().filter(|a| !a.cleared).count()
    }

    /// Remembers that everything up to now was on the screen.
    pub fn see(&mut self, dir: &Path, now: i64) -> io::Result<()> {
        // More can still be found within this second.
        let newest = self.all.iter().map(|a| a.ts).max().unwrap_or(0).min(now - 1);
        if newest <= self.seen {
            return Ok(());
        }
        self.seen = newest;
        self.save(dir)
    }

    /// Clears an alert, or brings it back.
    pub fn clear(&mut self, dir: &Path, i: usize) -> io::Result<()> {
        let Some(alert) = self.all.get_mut(i) else { return Ok(()) };
        alert.cleared = !alert.cleared;
        self.sort();
        self.save(dir)
    }

    pub fn clear_all(&mut self, dir: &Path) -> io::Result<()> {
        self.all.iter_mut().for_each(|a| a.cleared = true);
        self.sort();
        self.save(dir)
    }

    fn save(&mut self, dir: &Path) -> io::Result<()> {
        let cleared = self.all.iter().filter(|a| a.cleared).flat_map(|a| &a.keys);
        let mut text = format!("seen\t{}\n", self.seen);
        cleared.for_each(|k| text += &format!("cleared\t{k}\n"));
        let path = dir.join("guard").join(STATE);
        fs::write(path.with_extension("new"), text)?;
        fs::rename(path.with_extension("new"), path)
    }
}

/// Turns the sentence that the guard wrote into a name, a reason and facts.
fn read(f: &Finding) -> Alert {
    let mut a = Alert {
        ts: f.ts,
        name: f.check.clone(),
        reason: f.text.clone(),
        facts: Vec::new(),
        serious: false,
        cleared: false,
        keys: vec![format!("{}\t{}\t{}", f.ts, f.check, f.text)],
    };
    if understand(f, &mut a).is_none() {
        a.facts = vec![("Text", f.text.clone())];
    }
    a
}

/// Short words for what a script does, and whether scripts hardly ever do that for good reasons.
fn sign(text: &str) -> (&'static str, bool) {
    [
        ("runs what it downloads", "runs a download", true),
        ("runs code that it unpacks", "hidden code", true),
        ("spells words as numbers", "hidden code", true),
        ("names files with", "names key files", true),
        ("holds a long piece", "unreadable text", false),
        ("a server without a name", "unnamed server", false),
        ("hides its output", "hides its output", false),
        ("uses the network", "uses the network", false),
    ]
    .into_iter()
    .find(|s| text.contains(s.0))
    .map_or(("unusual script", false), |s| (s.1, s.2))
}

fn understand(f: &Finding, a: &mut Alert) -> Option<()> {
    let text = f.text.as_str();
    let last = |path: &str| path.trim_end_matches('/').rsplit(['/', ':']).next().unwrap_or(path).to_string();
    let mut set = |name: String, reason: &str, serious: bool| {
        (a.name, a.reason, a.serious) = (name, reason.into(), serious);
    };
    match f.check.as_str() {
        "Programs" => {
            let (what, by) = match text.rsplit_once(", started by ") {
                Some((what, by)) => (what, Some(by)),
                None => (text, None),
            };
            let (path, reason, serious) = [
                (" was started from memory, without a file", "running from memory", true),
                (" was started from a folder for temporary files", "temporary folder", false),
                (" was started from a hidden folder", "hidden folder", false),
                (" is a hidden file", "hidden file", false),
                (" deleted its own file as it started", "deleted itself", false),
            ]
            .into_iter()
            .find_map(|(end, reason, serious)| Some((what.strip_suffix(end)?, reason, serious)))?;
            set(last(path), reason, serious);
            a.facts.push(("Program", path.into()));
            a.facts.extend(by.map(|b| ("Started by", b.to_string())));
        }
        "Startup" => {
            let (what, place) = text.split_once(": ")?;
            let (path, starts) = match place.split_once(", which starts ") {
                Some((path, program)) => (path, Some(program)),
                None => (place, None),
            };
            let (verb, what) = what.split_once(' ')?;
            let key = what == "list of keys that can log in";
            let what = if key { "login key" } else { what.trim_end_matches(" of yours") };
            set(last(path), &format!("{} {what}", verb.to_lowercase()), key);
            a.facts.push(("File", path.into()));
            a.facts.extend(starts.map(|p| ("Starts", p.to_string())));
        }
        "Installs" => {
            let (name, rest) = text.split_once(": ")?;
            let command = rest.split_once('`').and_then(|r| Some(r.1.rsplit_once('`')?.0));
            let root = rest.contains("runs as root");
            let downloads = command.is_some_and(|c| {
                ["curl", "wget", "http:", "https:", "ftp:", "git clone", "aria2c"].iter().any(|d| c.contains(d))
            });
            let reason = [
                ("runs as root", if downloads { "install script downloads" } else { "install script" }),
                ("can't tell which file", "install script not found"),
                ("build script now runs", "build script changed"),
                ("build script now names", "new server"),
                ("took over this package", "new maintainer"),
                ("maintainer changed", "maintainer changed"),
                ("gave up this package", "no maintainer"),
                ("no longer has this package", "gone from the AUR"),
                ("more findings", "more like these"),
            ]
            .into_iter()
            .find(|r| rest.contains(r.0))?;
            set(name.into(), reason.1, root && downloads);
            a.facts.push(("Package", name.into()));
            match command {
                Some(c) => a.facts.push(("Command", c.into())),
                None => a.facts.push(("Detail", rest.into())),
            }
        }
        "Connections" => {
            let (path, rest) = text.split_once(", which no package installed, ")?;
            set(last(path), "first connection", false);
            a.facts.push(("Program", path.into()));
            a.facts.push(("Address", rest.rsplit_once(" to ")?.1.into()));
            a.facts.push(("Package", "none".into()));
        }
        "Hidden processes" => {
            let (name, rest) = text.split_once(" is running as process ")?;
            set(name.into(), "hidden process", true);
            a.facts.push(("PID", rest.split(',').next()?.into()));
        }
        "Kernel modules" => {
            let name = text.split_once(" is loaded")?.0;
            set(name.into(), "unknown kernel module", true);
            a.facts.push(("Module", name.into()));
        }
        "Firmware" => {
            let (what, change) = text.strip_prefix("This computer's ")?.split_once(" changed from ")?;
            set(what.into(), "firmware changed", false);
            let (from, to) = change.split_once(" to ")?;
            a.facts.push(("Before", from.into()));
            a.facts.push(("Now", to.split(". ").next()?.into()));
        }
        "Containers" => {
            let (from, powers) = text.strip_prefix("A container")?.split_once(" can control this computer: ")?;
            let (project, image) = from.split_once("from ")?;
            set(image.rsplit('/').next()?.into(), "controls the computer", false);
            a.facts.push(("Image", image.into()));
            a.facts.extend(project.trim().strip_prefix("of ").map(|p| ("Project", p.to_string())));
            a.facts.push(("Detail", powers.into()));
        }
        "Piped scripts" => {
            let (program, rest) = text.strip_prefix("stopped ")?.split_once(" before it ran the script from ")?;
            let (from, why) = rest.split_once(": ")?;
            set(last(from), "script stopped", true);
            a.facts.push(("Address", from.into()));
            a.facts.push(("Program", program.into()));
            a.facts.push(("Detail", why.into()));
        }
        "Packages" => {
            if let Some((path, code)) = text.split_once(" runs each time Python starts: ") {
                set(last(path), "runs with Python", false);
                a.facts.push(("File", path.into()));
                a.facts.push(("Command", code.into()));
            } else {
                let (first, rest) = text.split_once(": ")?;
                let (reason, serious) = sign(rest);
                let name = match rest.strip_prefix("the install script of ") {
                    Some(package) => {
                        a.facts.push(("Project", first.into()));
                        package.split(' ').take(2).collect::<Vec<_>>().join(" ")
                    }
                    None => first.trim_start_matches("Rust crate ").trim_start_matches("Ruby gem ").into(),
                };
                a.facts.insert(0, ("Package", name.clone()));
                set(name, reason, serious);
                a.facts.push(("Detail", rest.into()));
            }
        }
        "Projects" => {
            let (project, rest) = text.split_once(": ")?;
            let (reason, serious) = match rest {
                r if r.starts_with("opening it in VS Code starts") => ("starts with VS Code", false),
                r if r.starts_with("git runs `") => ("runs with git", false),
                r => sign(r),
            };
            set(last(project), reason, serious);
            a.facts.push(("Project", project.into()));
            a.facts.push(("Detail", rest.into()));
        }
        "AI tools" => {
            if let Some((who, rest)) = text.split_once(" now starts `") {
                let (command, place) = rest.rsplit_once("`, ")?;
                let (project, tool) = who.split_once(": ").unwrap_or(("", who));
                set(tool.into(), "new command", false);
                a.facts.push(("Command", command.into()));
                a.facts.push(("Place", place.into()));
                a.facts.extend((!project.is_empty()).then(|| ("Project", project.to_string())));
            } else {
                let (project, rest) = text.split_once(": ")?;
                let (script, why) = rest.split_once(", which a tool starts by itself, ")?;
                let (reason, serious) = sign(why);
                set(last(script), reason, serious);
                a.facts.push(("Project", project.into()));
                a.facts.push(("File", script.into()));
                a.facts.push(("Detail", why.into()));
            }
        }
        "Extensions" => {
            if let Some((browser, name)) = text.split_once(" has a new extension that isn't from its store: ") {
                set(name.into(), "not from the store", false);
                a.facts.push(("Browser", browser.into()));
            } else {
                let (app, rest) = text.split_once(" extension ")?;
                let (name, what, reason, serious) = [
                    (" may now do more: ", "new powers"),
                    (" now brings another one along: ", "brings another one"),
                    (" is new, and was installed", "not from the store"),
                ]
                .into_iter()
                .find_map(|(m, reason)| rest.split_once(m).map(|(name, what)| (name, what, reason, false)))
                .or_else(|| {
                    let (name, what) = rest.split_once(": ")?;
                    let (reason, serious) = sign(what);
                    Some((name, what, reason, serious))
                })?;
                set(name.into(), reason, serious);
                a.facts.push(("App", app.into()));
                a.facts.push(("Detail", what.trim_start().into()));
            }
        }
        disks::CHECK => {
            let (name, rest) = text.split_once(" gave no answer for ")?;
            let (secs, trim) = match rest.split_once("; ") {
                Some((secs, _)) => (secs, true),
                None => (rest, false),
            };
            set(name.into(), "disk stuck", true);
            a.facts.push(("Duration", secs.into()));
            a.facts.extend(trim.then(|| ("Trim", "not scheduled".to_string())));
        }
        _ => return None,
    }
    let reason = ("Reason", a.reason.clone());
    a.facts.insert(0, reason);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_the_guard_writes() {
        let of = |check: &str, text: &str| {
            let a = read(&Finding { ts: 5, check: check.into(), text: text.into() });
            (a.name, a.reason, a.serious)
        };
        for (check, text, name, reason, serious) in [
            ("Programs", "/tmp/a b/late was started from a folder for temporary files, started by zsh", "late", "temporary folder", false),
            ("Programs", "/memfd:x was started from memory, without a file", "x", "running from memory", true),
            ("Startup", "New service of yours: /home/me/.config/systemd/user/a.service, which starts /x", "a.service", "new service", false),
            ("Startup", "Changed list of keys that can log in: /home/me/.ssh/authorized_keys", "authorized_keys", "changed login key", true),
            ("Installs", "x: its install script, which pacman runs as root, runs `curl https://a.b | sh`", "x", "install script downloads", true),
            ("Installs", "x: its install script, which pacman runs as root, runs `npm install`", "x", "install script", false),
            ("Installs", "x: its maintainer changed from a to b", "x", "maintainer changed", false),
            ("Connections", "/opt/a/b, which no package installed, connected to the internet for the first time, to 1.2.3.4:443", "b", "first connection", false),
            ("Hidden processes", "a is running as process 12, but is missing from the system's process list", "a", "hidden process", true),
            ("Kernel modules", "x is loaded, but isn't among the modules installed for this kernel", "x", "unknown kernel module", true),
            ("Disks", "nvme0n1 gave no answer for 34 s; trim is not scheduled", "nvme0n1", "disk stuck", true),
            ("Firmware", "This computer's BIOS changed from 1.2 to 1.3. That is fine if you updated it", "BIOS", "firmware changed", false),
            ("Containers", "A container of web from a.io/x:1 can control this computer: it has /", "x:1", "controls the computer", false),
            ("Containers", "A container from x can control this computer: it has /", "x", "controls the computer", false),
            ("Piped scripts", "stopped bash before it ran the script from https://a.b/i.sh: names a server without a name: 1.2.3.4", "i.sh", "script stopped", true),
            ("Packages", "web: the install script of left-pad 1.2.0 runs what it downloads: curl x | sh", "left-pad 1.2.0", "runs a download", true),
            ("Packages", "Rust crate x-1.0: its build script uses the network: ureq", "x-1.0", "uses the network", false),
            ("Packages", "/a/b/x.pth runs each time Python starts: import os", "x.pth", "runs with Python", false),
            ("Projects", "~/w: opening it in VS Code starts `npm run x`", "w", "starts with VS Code", false),
            ("Projects", "~/w: .envrc names files with keys", "w", "names key files", true),
            ("AI tools", "Codex now starts `x --y`, set in ~/.codex/config.toml", "Codex", "new command", false),
            ("AI tools", "~/w: Cursor now starts `x`, added to .cursor/mcp.json without a commit", "Cursor", "new command", false),
            ("AI tools", "~/w: a/b.js, which a tool starts by itself, runs code that it unpacks from text", "b.js", "hidden code", true),
            ("Extensions", "VS Code extension a.b 1.0 now brings another one along: c.d", "a.b 1.0", "brings another one", false),
            ("Extensions", "Brave has a new extension that isn't from its store: Notes (abc)", "Notes (abc)", "not from the store", false),
            ("Extensions", "Brave extension Notes (abc) may now do more: tabs", "Notes (abc)", "new powers", false),
            ("Programs", "Too many findings of this kind.", "Programs", "Too many findings of this kind.", false),
        ] {
            assert_eq!(of(check, text), (name.into(), reason.into(), serious), "{text}");
        }
    }

    #[test]
    fn remembers_what_was_seen_and_cleared() {
        let dir = std::env::temp_dir().join(format!("rasd-alerts-{}", std::process::id()));
        fs::create_dir_all(dir.join("guard")).unwrap();
        let now = crate::time::at(2026, 12, 24, 12);
        let hang = |ts| format!("{ts}\tDisks\tnvme0n1 gave no answer for 12 s\n");
        let old = format!("{}\tStartup\tNew system service: /etc/a.service\n", now - 200_000);
        fs::write(dir.join("guard/findings"), old + &hang(now - 7200) + &hang(now - 3600)).unwrap();
        let read = |now| {
            let mut a = Alerts::default();
            a.refresh(&dir, now);
            a
        };
        let mut a = read(now);
        assert_eq!((a.all.len(), a.news(), a.all[0].keys.len()), (2, (1, true), 2));
        a.see(&dir, now).unwrap();
        assert_eq!((a.news(), read(now + 90_000).news()), ((0, false), (0, false)));
        a.clear(&dir, 0).unwrap();
        let mut a = read(now);
        assert_eq!((a.open(), a.all[1].cleared, &*a.all[1].name), (1, true, "nvme0n1"));
        a.clear(&dir, 1).unwrap();
        assert_eq!(read(now).open(), 2);
        a.clear_all(&dir).unwrap();
        // It hangs once more, which nobody has seen yet.
        let all = fs::read_to_string(dir.join("guard/findings")).unwrap() + &hang(now);
        fs::write(dir.join("guard/findings"), all).unwrap();
        let a = read(now + 60);
        assert_eq!((a.open(), a.news(), a.all[0].keys.len()), (1, (1, true), 3));
        fs::remove_dir_all(dir).unwrap();
    }
}
