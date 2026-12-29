use super::data::midnight;
use crate::agent::{self, Choice};
use crate::decide::{self, Can, Step};
use crate::disks;
use crate::guard::{self, Cause, Finding};
use crate::verdict::{self, Looked, Verdict};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone, Debug)]
pub struct Alert {
    pub ts: i64,
    pub name: String,
    pub reason: String,
    pub facts: Vec<(&'static str, String)>,
    pub serious: bool,
    pub cleared: bool,
    pub cause: Option<Cause>,
    pub looked: Option<(u64, Looked)>,
    pub held: Option<String>,
    keys: Vec<String>,
}

#[derive(Default)]
pub struct Alerts {
    pub all: Vec<Alert>,
    pub checks: Vec<(String, String)>,
    pub seen: i64,
    pub agent: String,
    cleared: HashSet<String>,
    changed: Option<[Option<SystemTime>; 7]>,
}

const STATE: &str = "seen";

impl Alert {
    pub fn fact(&self, name: &str) -> Option<&str> {
        self.facts.iter().find(|f| f.0 == name).map(|f| &*f.1)
    }

    fn waits(&mut self, h: &guard::pause::Held, held: &[guard::pause::Held]) {
        (self.held, self.serious) = (Some(h.id.clone()), true);
        let (n, by) = (h.all.len(), h.asked());
        let (reason, paused) = match h.still_running(held) {
            Some(still) => ("only partly paused", format!("{n} of its processes{by}. {still}")),
            None => ("paused, waits for you", format!("all {n} of its processes{by}")),
        };
        self.reason = reason.into();
        self.facts.insert(0, ("Paused", paused));
    }

    pub fn key(&self) -> &str {
        &self.keys[0]
    }

    pub fn cause_text(&self) -> Option<String> {
        if let Some(c) = &self.cause {
            return Some(format!("{} {}, {}", c.name, c.pid, if c.runs() { "running" } else { "ended" }));
        }
        let missing = match self.key().split('\t').nth(1)? {
            "Programs" | "Connections" | "Open ports" | "Hidden processes" | "Piped scripts" => "not saved",
            "Startup" | "Installs" | "Packages" | "Projects" | "AI tools" | "Extensions" | "Kernel modules" | "Containers" => "not known",
            _ => return None,
        };
        Some(missing.into())
    }

    fn places(&self) -> Vec<PathBuf> {
        let full = |text: &str| match text.strip_prefix("~/") {
            Some(rest) => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(rest),
            None => PathBuf::from(text),
        };
        let folder = self.fact("Directory").map(full);
        let file = self.fact("File").map(full).map(|f| folder.as_ref().map_or(f.clone(), |d| d.join(f)));
        let installed = self.fact("Package").filter(|_| folder.is_none()).and_then(installed);
        let module = self.fact("Module").map(|m| Path::new("/sys/module").join(m.replace('-', "_")));
        let all = [file, self.fact("Program").map(full), folder, installed, module];
        all.into_iter().flatten().filter(|p| p.is_absolute()).collect()
    }

    pub fn place(&self) -> Option<Result<PathBuf, PathBuf>> {
        let places = self.places();
        let there = places.iter().find(|p| p.symlink_metadata().is_ok());
        there.map(|p| Ok(p.clone())).or(places.first().map(|p| Err(p.clone())))
    }
}

fn installed(package: &str) -> Option<PathBuf> {
    let same = |name: &str| name.rsplitn(3, '-').nth(2) == Some(package);
    let mut all = fs::read_dir("/var/lib/pacman/local").ok()?.flatten();
    let dir = all.find(|e| same(&e.file_name().to_string_lossy()))?.path();
    Some(dir.join("install")).filter(|f| f.exists()).or(Some(dir))
}

const STOPPED: [&str; 4] = ["restart needed", "not checked", "max_user_watches reached", "needs rasd-setup"];

impl Alerts {
    pub fn stopped(&self) -> impl Iterator<Item = &(String, String)> {
        self.checks.iter().filter(|c| STOPPED.iter().any(|s| c.1.contains(s)))
    }

    #[cfg(test)]
    pub fn changed_for_test(&mut self) {
        self.changed = None;
    }

    pub fn refresh(&mut self, dir: &Path, now: i64) {
        let time = |path: PathBuf| fs::metadata(path).and_then(|m| m.modified()).ok();
        let of = |name| dir.join("guard").join(name);
        let changed = Some([of("findings"), of("status"), of(guard::CAUSES), of(STATE), of(verdict::FILE), of(guard::pause::HELD), agent::SETTINGS.into()].map(time));
        if self.changed == changed {
            return;
        }
        self.changed = changed;
        self.checks = guard::status(dir).unwrap_or_default();
        self.agent = Choice::current().name();
        (self.seen, self.cleared) = (now - 24 * 3600, HashSet::new());
        for line in fs::read_to_string(dir.join("guard").join(STATE)).unwrap_or_default().lines() {
            match line.split_once('\t') {
                Some(("seen", ts)) => self.seen = ts.parse().unwrap_or(self.seen),
                Some(("cleared", key)) => drop(self.cleared.insert(key.into())),
                _ => {}
            }
        }
        self.all.clear();
        let mut causes = guard::causes(dir);
        let mut looked = verdict::all(dir);
        let mut held = guard::pause::held(dir);
        let paused = held.clone();
        for (n, f) in guard::numbered(dir).unwrap_or_default() {
            let cause = causes.remove(&line(&f));
            self.add(&f, cause);
            let decided = looked.remove(&(n, f.ts)).map(|l| (n, l));
            if let Some(a) = self.all.last_mut() {
                a.facts.push(("Number", n.to_string()));
                a.cleared |= decided.as_ref().is_some_and(|d| d.1.verdict == Some(Verdict::FalseAlarm));
                a.looked = decided;
                if let Some(at) = held.iter().position(|h| h.is_about(&f)) {
                    a.waits(&held.remove(at), &paused);
                } else if let Some(h) = paused.iter().find(|h| a.cause.as_ref().is_some_and(|c| h.has(c))) {
                    a.waits(h, &paused);
                }
            }
        }
        for h in held {
            let mut a = read(&Finding { ts: h.ts, check: h.check.clone(), text: h.text.clone() });
            a.waits(&h, &paused);
            self.all.push(a);
        }
        self.sort();
    }

    fn add(&mut self, f: &Finding, cause: Option<Cause>) {
        let mut alert = Alert { cause, ..read(f) };
        alert.cleared = self.cleared.contains(&alert.keys[0]);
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
        self.all.sort_by_key(|a| (a.held.is_none(), a.cleared, std::cmp::Reverse(a.ts)));
    }

    pub fn news(&self) -> (usize, bool) {
        let new = self.all.iter().filter(|a| self.is_new(a));
        new.fold((0, false), |(n, serious), a| (n + 1, serious || a.serious))
    }

    pub fn is_new(&self, a: &Alert) -> bool {
        !a.cleared && a.ts > self.seen
    }

    pub fn open(&self) -> usize {
        self.all.iter().filter(|a| !a.cleared).count()
    }

    pub fn see(&mut self, dir: &Path, now: i64) -> io::Result<()> {
        let newest = self.all.iter().map(|a| a.ts).max().unwrap_or(0).min(now - 1);
        if newest <= self.seen {
            return Ok(());
        }
        self.seen = newest;
        self.save(dir)
    }

    pub fn clear(&mut self, dir: &Path, i: usize) -> io::Result<()> {
        let Some(alert) = self.all.get_mut(i) else { return Ok(()) };
        alert.cleared = !alert.cleared && alert.held.is_none();
        self.sort();
        self.save(dir)
    }

    pub fn clear_these(&mut self, dir: &Path, these: &[usize]) -> io::Result<()> {
        for i in these {
            self.all[*i].cleared = self.all[*i].held.is_none();
        }
        self.sort();
        self.save(dir)
    }

    pub fn steps(&self, i: usize, watched: bool) -> Vec<Step> {
        let Some(a) = self.all.get(i) else { return Vec::new() };
        let user = unsafe { libc::getuid() };
        decide::steps(Can {
            held: a.held.is_some(),
            grave: a.serious,
            runs: a.cause.as_ref().is_some_and(|c| c.uid == Some(user) && c.doers().runs()),
            agent: watched && !self.agent.is_empty() && a.fact("Number").is_some(),
            cleared: a.cleared,
        })
    }

    pub fn told(&self, i: usize, step: Step) -> String {
        let cause = self.all.get(i).and_then(|a| a.cause.as_ref());
        let others = cause.map_or(0, |c| (c.with.all.len() + c.with.more).saturating_sub(1));
        let cause = cause.map_or("it".into(), |c| format!("{} {}", c.name, c.pid));
        match step {
            Step::End => "end it and all it started".into(),
            Step::GoOn => "let it go on".into(),
            Step::Pause if others > 0 => format!("pause {cause}, {} and all they started", if others == 1 { "one more program".into() } else { format!("{others} more programs") }),
            Step::Pause => format!("pause {cause} and all it started"),
            Step::Agent => format!("pass it to {}", self.agent),
            Step::Clear => "clear it".into(),
        }
    }

    pub fn take(&mut self, dir: &Path, i: usize, step: Step) -> Result<String, String> {
        let gone = || "it is gone".to_string();
        let a = self.all.get(i).ok_or_else(gone)?;
        self.changed = None;
        match step {
            Step::End | Step::GoOn => {
                let go_on = step == Step::GoOn;
                guard::pause::answer(dir, a.held.as_deref().ok_or_else(gone)?, go_on).map_err(|e| e.to_string())?;
                Ok(if go_on { "It goes on" } else { "It was ended" }.into())
            }
            Step::Pause => {
                let (check, text) = a.key().split_once('\t').and_then(|k| k.1.split_once('\t')).ok_or_else(gone)?;
                let f = Finding { ts: a.ts, check: check.into(), text: text.into() };
                guard::pause::by_hand(dir, &f, a.cause.as_ref().ok_or_else(gone)?)
            }
            Step::Agent => {
                let number = a.fact("Number").and_then(|n| n.parse().ok()).ok_or_else(gone)?;
                guard::notice::ask(dir, number, a.ts).map_err(|e| e.to_string())?;
                Ok(format!("Passed to {}", self.agent))
            }
            Step::Clear => self.clear(dir, i).map(|_| "Cleared".into()).map_err(|e| e.to_string()),
        }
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

fn line(f: &Finding) -> String {
    format!("{}\t{}\t{}", f.ts, f.check, f.text)
}

fn read(f: &Finding) -> Alert {
    let mut a = Alert {
        ts: f.ts,
        name: f.check.clone(),
        reason: f.text.clone(),
        facts: Vec::new(),
        serious: false,
        cleared: false,
        cause: None,
        looked: None,
        held: None,
        keys: vec![line(f)],
    };
    if understand(f, &mut a).is_none() {
        a.facts = vec![("Text", f.text.clone())];
    }
    a
}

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
    let (text, by) = match f.check.as_str() {
        "Startup" | "Commands" => f.text.split_once(", written by ").map_or((f.text.as_str(), None), |(t, by)| (t, Some(by))),
        _ => (f.text.as_str(), None),
    };
    a.facts.extend(by.map(|b| ("Written by", b.to_string())));
    let check = f.check.as_str();
    match check {
        "Lost files" | "Programs" | "Hidden processes" | "Kernel modules" | "Firmware" | "Containers" => about_programs(check, text, a)?,
        "Installs" | "Piped scripts" | "Packages" | "Projects" | "AI tools" | "Extensions" => about_supply(check, text, a)?,
        "Connections" | "Open ports" | "Bluetooth" | "Network" | "USB devices" => about_ways(check, text, a)?,
        _ => about_system(check, text, a)?,
    }
    let reason = ("Reason", a.reason.clone());
    a.facts.insert(0, reason);
    Some(())
}

fn set(a: &mut Alert, name: String, reason: &str, serious: bool) {
    (a.name, a.reason, a.serious) = (name, reason.into(), serious);
}

fn last(path: &str) -> String {
    path.trim_end_matches('/').rsplit(['/', ':']).next().unwrap_or(path).to_string()
}

fn about_programs(check: &str, text: &str, a: &mut Alert) -> Option<()> {
    match check {
        "Lost files" => {
            let text = text.strip_prefix("Something let a paused program go on without your answer, and it was paused again: ").unwrap_or(text);
            let (at, reason, serious) = [(" overwrote ", "encrypts your files", true), (" deleted ", "deletes your files", true), (" changed ", "changes your files", false)]
                .into_iter()
                .find_map(|(verb, reason, serious)| Some((text.find(verb)?, reason, serious)))?;
            set(a, last(&text[..at]), reason, serious);
            a.facts.push(("Program", text[..at].into()));
            a.facts.push(("Detail", text[at + 1..].into()));
        }
        "Programs" if text.contains(" passed itself off as ") => {
            let (path, claimed) = text.split_once(" passed itself off as ")?;
            set(a, last(path), "borrowed name", true);
            a.facts.push(("Program", path.into()));
            a.facts.push(("Passed as", claimed.into()));
        }
        "Programs" if text.ends_with(" has the name of a program of the system, and isn't it") => {
            let path = text.strip_suffix(" has the name of a program of the system, and isn't it")?;
            set(a, last(path), "borrowed name", true);
            a.facts.push(("Program", path.into()));
        }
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
            set(a, last(path), reason, serious);
            a.facts.push(("Program", path.into()));
            a.facts.extend(by.map(|b| ("Started by", b.to_string())));
        }
        "Hidden processes" => {
            let (name, rest) = text.split_once(" is running as process ")?;
            set(a, name.into(), "hidden process", true);
            a.facts.push(("PID", rest.split(',').next()?.into()));
        }
        "Kernel modules" if text.contains(" was given to the kernel to load") => {
            let (name, rest) = text.split_once(" was given to the kernel to load, from ")?;
            set(a, name.into(), "unknown kernel module", true);
            a.facts.push(("Module", name.into()));
            a.facts.push(("File", rest.split_once(", which no package installed")?.0.into()));
        }
        "Kernel modules" => {
            let name = text.split_once(" is loaded")?.0;
            set(a, name.into(), "unknown kernel module", true);
            a.facts.push(("Module", name.into()));
        }
        "Firmware" => {
            let (what, change) = text.strip_prefix("This computer's ")?.split_once(" changed from ")?;
            set(a, what.into(), "firmware changed", false);
            let (from, to) = change.split_once(" to ")?;
            a.facts.push(("Before", from.into()));
            a.facts.push(("Now", to.split(". ").next()?.into()));
        }
        "Containers" => {
            let (from, powers) = text.strip_prefix("A container")?.split_once(" can control this computer: ")?;
            let (project, image) = from.split_once("from ")?;
            set(a, image.rsplit('/').next()?.into(), "controls the computer", false);
            a.facts.push(("Image", image.into()));
            a.facts.extend(project.trim().strip_prefix("of ").map(|p| ("Compose", p.to_string())));
            a.facts.push(("Detail", powers.into()));
        }
        _ => return None,
    }
    Some(())
}

fn about_system(check: &str, text: &str, a: &mut Alert) -> Option<()> {
    match check {
        "Startup" if text.contains(" was written to and holds what it held before") => {
            let (what, path) = text.strip_suffix(" was written to and holds what it held before")?.split_once(" /")?;
            set(a, last(path), "changed and put back", true);
            a.facts.push(("File", format!("/{path}")));
            a.facts.push(("Kind", what.trim_start_matches("The ").into()));
        }
        "Startup" if text.contains(" came and went within a moment: ") => {
            let (what, path) = text.split_once(" came and went within a moment: ")?;
            set(a, last(path), "came and went", true);
            a.facts.push(("File", path.into()));
            a.facts.push(("Kind", what.trim_start_matches("A ").into()));
        }
        "Commands" if text.contains(" was changed") => {
            let (path, rest) = text.split_once(" was changed")?;
            set(a, last(path), if rest.starts_with(" and put back") { "changed and put back" } else { "changed system program" }, true);
            a.facts.push(("Program", path.into()));
            a.facts.extend(rest.split_once("the package ").map(|r| ("Package", r.1.to_string())));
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
            set(a, last(path), &format!("{} {what}", verb.to_lowercase()), key);
            a.facts.push(("File", path.into()));
            a.facts.extend(starts.map(|p| ("Starts", p.to_string())));
        }
        "Weak spots" | "Root programs" => {
            let path = text.split([' ', ',']).find(|w| w.starts_with('/') && w.len() > 1);
            let reason = [
                (" can change /", "others can change it"),
                (" is in the group ", "in a risky group"),
                ("has user ID 0", "is root by another name"),
                ("has no password", "no password"),
                ("SSH ", "SSH server opened up"),
                ("other users can read ", "others can read it"),
                (" can run in place of ", "stands in for a system program"),
                ("control Docker", "gets root's rights"),
                ("runs as root for", "runs as root for anyone"),
                ("runs with the rights of", "gives a group's rights"),
                (" may ", "gives extra rights"),
            ]
            .into_iter()
            .find(|r| text.contains(r.0))?;
            let name = path.map(last).or_else(|| text.strip_prefix("account ").unwrap_or(text).split(' ').next().map(String::from))?;
            set(a, name, reason.1, true);
            a.facts.extend(path.map(|p| ("File", p.to_string())));
            a.facts.push(("Detail", text.into()));
        }
        "Tampering" => {
            if let Some(rest) = text.strip_prefix("Protection lowered: ") {
                let (_, setting) = rest.rsplit_once(" (")?;
                set(a, setting.split(' ').next()?.into(), "protection lowered", true);
                a.facts.push(("Detail", rest.into()));
            } else if text.starts_with("The firewall ") {
                set(a, "firewall".into(), "switched off", true);
            } else {
                let path = text.strip_suffix(" was emptied or removed")?.split(' ').find(|w| w.starts_with('/'))?;
                set(a, last(path), "emptied", false);
                a.facts.push(("File", path.into()));
            }
        }
        disks::CHECK => {
            let (name, rest) = text.split_once(" gave no answer for ")?;
            let (secs, trim) = match rest.split_once("; ") {
                Some((secs, _)) => (secs, true),
                None => (rest, false),
            };
            set(a, name.into(), "disk stuck", true);
            a.facts.push(("Duration", secs.into()));
            a.facts.extend(trim.then(|| ("Trim", "not scheduled".to_string())));
        }
        _ => return None,
    }
    Some(())
}

fn about_supply(check: &str, text: &str, a: &mut Alert) -> Option<()> {
    match check {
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
            set(a, name.into(), reason.1, root && downloads);
            a.facts.push(("Package", name.into()));
            match command {
                Some(c) => a.facts.push(("Command", c.into())),
                None => a.facts.push(("Detail", rest.into())),
            }
        }
        "Piped scripts" => {
            let (program, rest) = text.strip_prefix("stopped ")?.split_once(" before it ran the script from ")?;
            let (from, why) = rest.split_once(": ")?;
            set(a, last(from), "script stopped", true);
            a.facts.push(("Address", from.into()));
            a.facts.push(("Program", program.into()));
            a.facts.push(("Detail", why.into()));
        }
        "Packages" => {
            if let Some((path, code)) = text.split_once(" runs each time Python starts: ") {
                set(a, last(path), "runs with Python", false);
                a.facts.push(("File", path.into()));
                a.facts.push(("Command", code.into()));
            } else {
                let (first, rest) = text.split_once(": ")?;
                let (reason, serious) = sign(rest);
                let name = match rest.strip_prefix("the install script of ") {
                    Some(package) => {
                        a.facts.push(("Directory", first.into()));
                        package.split(' ').take(2).collect::<Vec<_>>().join(" ")
                    }
                    None => first.trim_start_matches("Rust crate ").trim_start_matches("Ruby gem ").into(),
                };
                a.facts.insert(0, ("Package", name.clone()));
                set(a, name, reason, serious);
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
            set(a, last(project), reason, serious);
            a.facts.push(("Directory", project.into()));
            let command = rest.split_once('`').and_then(|r| Some(r.1.rsplit_once('`')?.0));
            let hook = rest.strip_prefix("git hook ").and_then(|r| r.split(' ').next());
            let (file, trigger) = match rest {
                r if r.starts_with("opening it in VS Code") => (".vscode/tasks.json".into(), "opened in VS Code"),
                r if r.starts_with("git runs `") => (".git/config".into(), "any git command"),
                r if r.starts_with("git setting ") => (".git/config".into(), ""),
                _ => (hook.map_or(".envrc".into(), |h| format!(".git/hooks/{h}")), ""),
            };
            a.facts.push(("File", file));
            match command.filter(|_| !trigger.is_empty()) {
                Some(command) => a.facts.extend([("Command", command.into()), ("Trigger", trigger.into())]),
                None => a.facts.push(("Detail", rest.into())),
            }
        }
        "AI tools" => {
            if let Some((who, rest)) = text.split_once(" now starts `") {
                let (command, place) = rest.rsplit_once("`, ")?;
                let (project, tool) = who.split_once(": ").unwrap_or(("", who));
                set(a, tool.into(), "new command", false);
                a.facts.extend((!project.is_empty()).then(|| ("Directory", project.to_string())));
                let file = place.trim_start_matches("set in ").trim_start_matches("added to ");
                a.facts.push(("File", file.trim_end_matches(" without a commit").into()));
                a.facts.push(("Command", command.into()));
                a.facts.extend(place.ends_with(" without a commit").then(|| ("Commit", "none".to_string())));
            } else {
                let (project, rest) = text.split_once(": ")?;
                let (script, why) = rest.split_once(", which a tool starts by itself, ")?;
                let (reason, serious) = sign(why);
                set(a, last(script), reason, serious);
                a.facts.push(("Directory", project.into()));
                a.facts.push(("File", script.into()));
                a.facts.push(("Detail", why.into()));
            }
        }
        "Extensions" => {
            if let Some((browser, name)) = text.split_once(" has a new extension that isn't from its store: ") {
                set(a, name.into(), "not from the store", false);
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
                set(a, name.into(), reason, serious);
                a.facts.push(("App", app.into()));
                a.facts.push(("Detail", what.trim_start().into()));
            }
        }
        _ => return None,
    }
    Some(())
}

fn about_ways(check: &str, text: &str, a: &mut Alert) -> Option<()> {
    match check {
        "Connections" if text.contains(", which has no business on the internet, ") => {
            let (path, rest) = text.split_once(", which has no business on the internet, ")?;
            set(a, last(path), "should never be online", true);
            a.facts.push(("Program", path.into()));
            a.facts.push(("Address", rest.rsplit_once(" to ")?.1.into()));
        }
        "Connections" if text.ends_with(", on an unusual port") => {
            let (script, rest) = text.strip_suffix(", on an unusual port")?.split_once(", which ")?;
            let (program, rest) = rest.split_once(" runs, ")?;
            set(a, last(script), "script on an unusual port", true);
            a.facts.push(("Script", script.into()));
            a.facts.push(("Program", program.into()));
            a.facts.push(("Address", rest.rsplit_once(" to ")?.1.into()));
        }
        "Connections" => {
            let (path, rest) = text.split_once(", which no package installed, ")?;
            let odd = !rest.starts_with("connected");
            set(a, last(path), if odd { "online from an odd place" } else { "first connection" }, odd);
            a.facts.push(("Program", path.into()));
            a.facts.push(("Address", rest.rsplit_once(" to ")?.1.into()));
            a.facts.push(("Package", "none".into()));
        }
        "Open ports" => {
            if let Some((name, rest)) = text.split_once(" opened a tunnel from ") {
                let (from, to) = rest.split_once(" to ")?;
                set(a, name.into(), "tunnel opened", false);
                a.facts.push(("From", from.into()));
                a.facts.push(("Target", to.into()));
            } else {
                let (name, rest) = text.split_once(" opened ")?;
                let (port, rest) = rest.split_once(" to the network")?;
                let (at, path) = match rest.split_once(": /") {
                    Some((at, path)) => (at, Some(format!("/{path}"))),
                    None => (rest, None),
                };
                set(a, name.into(), "port opened", false);
                a.facts.push(("Port", port.replace(" port", "")));
                a.facts.extend(at.strip_prefix(" at ").map(|l| ("Listens", l.to_string())));
                a.facts.extend(path.map(|p| ("Program", p)));
            }
        }
        "Bluetooth" => match text.strip_prefix("New paired ") {
            Some(rest) => {
                let (what, rest) = rest.split_once(": ")?;
                let (name, mac) = rest.strip_suffix(')')?.rsplit_once(" (")?;
                set(a, name.into(), if what == "keyboard" { "keyboard paired" } else { "device paired" }, false);
                a.facts.push(("MAC", mac.into()));
            }
            None => set(a, "Bluetooth".into(), "discoverable", false),
        },
        "Network" => {
            let (name, rest) = text.rsplit_once(": ")?;
            let (reason, serious) = [
                ("Wi-Fi with no", "no encryption", false),
                ("Wi-Fi with WEP", "WEP", false),
                ("new DNS server", "new DNS server", false),
                ("new gateway", "new gateway", false),
                ("gateway ", "gateway replaced", true),
            ]
            .into_iter()
            .find_map(|r| rest.starts_with(r.0).then_some((r.1, r.2)))?;
            set(a, name.into(), reason, serious);
            match rest.strip_prefix("new DNS server ") {
                Some(server) => a.facts.push(("Server", server.into())),
                None => a.facts.push(("Detail", rest.into())),
            }
        }
        "USB devices" => {
            let (what, rest) = text.strip_prefix("New device")?.split_once(": ")?;
            let (name, id) = rest.strip_suffix(')')?.rsplit_once(" (")?;
            let powers = what.strip_prefix(" as ").unwrap_or("");
            set(a, name.into(), if powers.contains("keyboard") { "new keyboard" } else { "new device" }, false);
            a.facts.push(("ID", id.into()));
            a.facts.extend((!powers.is_empty()).then(|| ("Acts as", powers.to_string())));
        }
        _ => return None,
    }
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
            ("Tampering", "The shell history /home/a/.zsh_history was emptied or removed", ".zsh_history", "emptied", false),
            ("Tampering", "The firewall no longer keeps new connections out", "firewall", "switched off", true),
            ("Tampering", "Protection lowered: x (kernel.kptr_restrict went from 2 to 0)", "kernel.kptr_restrict", "protection lowered", true),
            ("Lost files", "/home/a/x.py deleted 150 of your files within a minute in /home/a/b", "x.py", "deletes your files", true),
            ("Programs", "/home/a/x passed itself off as /usr/bin/ssh", "x", "borrowed name", true),
            ("Programs", "/memfd:x was started from memory, without a file", "x", "running from memory", true),
            ("Startup", "New service of yours: /home/me/.config/systemd/user/a.service, which starts /x", "a.service", "new service", false),
            ("Startup", "Changed list of keys that can log in: /home/me/.ssh/authorized_keys", "authorized_keys", "changed login key", true),
            ("Startup", "Changed sudo rule: /etc/sudoers.d/a, written by /usr/bin/sh, under sudo ← x, in /home/me/b", "a", "changed sudo rule", false),
            ("Startup", "A system service came and went within a moment: /etc/systemd/system/a.service, written by /usr/bin/sh", "a.service", "came and went", true),
            ("Startup", "The login rule (PAM) /etc/pam.d/su was written to and holds what it held before, written by /usr/bin/sh", "su", "changed and put back", true),
            ("Commands", "/usr/bin/tac was changed, though it belongs to the package coreutils, written by /usr/bin/mv", "tac", "changed system program", true),
            ("Commands", "/usr/bin/nl was changed and put back, written by /usr/bin/mv", "nl", "changed and put back", true),
            ("Programs", "/tmp/systemd-logind has the name of a program of the system, and isn't it", "systemd-logind", "borrowed name", true),
            ("Kernel modules", "x was given to the kernel to load, from /home/a/x.ko, which no package installed, under sudo", "x", "unknown kernel module", true),
            ("Installs", "x: its install script, which pacman runs as root, runs `curl https://a.b | sh`", "x", "install script downloads", true),
            ("Installs", "x: its install script, which pacman runs as root, runs `npm install`", "x", "install script", false),
            ("Installs", "x: its maintainer changed from a to b", "x", "maintainer changed", false),
            ("Connections", "/opt/a/b, which no package installed, connected to the internet for the first time, to 1.2.3.4:443", "b", "first connection", false),
            ("Connections", "/tmp/b, which no package installed, was started from a folder for temporary files and connected to the internet for the first time, to 1.2.3.4:443", "b", "online from an odd place", true),
            ("Connections", "/usr/bin/bash, which has no business on the internet, connected to the internet for the first time, to 1.2.3.4:443", "bash", "should never be online", true),
            ("Connections", "/home/a/x.py, which /usr/bin/python3 runs, connected to the internet for the first time, to 1.2.3.4:4444, on an unusual port", "x.py", "script on an unusual port", true),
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
            ("Open ports", "a.py opened TCP port 8000 to the network at 10.0.0.2: /usr/bin/python3", "a.py", "port opened", false),
            ("Open ports", "cloudflared opened a tunnel from the internet to localhost:80", "cloudflared", "tunnel opened", false),
            ("Bluetooth", "New paired keyboard: K (380) (AA:BB)", "K (380)", "keyboard paired", false),
            ("Bluetooth", "This computer has been visible to every device nearby for 5 minutes", "Bluetooth", "discoverable", false),
            ("Network", "a: b: gateway 10.0.0.1 moved from aa:1 to bb:2 while connected", "a: b", "gateway replaced", true),
            ("Network", "cafe: Wi-Fi with no encryption", "cafe", "no encryption", false),
            ("USB devices", "New device as keyboard, storage: Stick (1:2)", "Stick", "new keyboard", false),
            ("Weak spots", "you can change /opt/a, and so /opt/a/b, which x.service runs as root", "a", "others can change it", true),
            ("Weak spots", "account toor has user ID 0, so it is root under another name", "toor", "is root by another name", true),
            ("Weak spots", "me is in the group docker, which is as good as being root", "me", "in a risky group", true),
            ("Root programs", "/opt/a/x runs as root for whoever starts it, and no package installed it", "x", "runs as root for anyone", true),
            ("Programs", "Too many findings of this kind.", "Programs", "Too many findings of this kind.", false),
        ] {
            assert_eq!(of(check, text), (name.into(), reason.into(), serious), "{text}");
        }
    }

    #[test]
    fn answers_for_what_is_paused() {
        let dir = std::env::temp_dir().join(format!("rasd-paused-{}", std::process::id()));
        let guard = dir.join("guard");
        fs::create_dir_all(guard.join("held")).unwrap();
        let text = "/home/a/x.py deleted 150 of your files within a minute";
        fs::write(guard.join("findings"), format!("5\tLost files\t{text}\t1\n9\tDisks\tsda gave no answer for 12 s\t2\n")).unwrap();
        fs::write(guard.join("held/a"), format!("{}\n5\nLost files\n{text}\n99999999 1\nby Claude Code\n", guard::boot())).unwrap();
        let mut alerts = Alerts::default();
        alerts.refresh(&dir, 10);
        assert_eq!((alerts.all[0].name.as_str(), alerts.all[0].held.as_deref()), ("x.py", Some("a")));
        assert_eq!(alerts.all[0].fact("Paused"), Some("all 1 of its processes, as Claude Code asked"));
        let me = guard::cause_of(std::process::id() as i32).unwrap();
        let whole = fs::read_to_string(guard.join("held/a")).unwrap();
        fs::write(guard.join("held/a"), format!("{whole}rest {} {}\n", me.pid, me.start)).unwrap();
        alerts.changed_for_test();
        alerts.refresh(&dir, 10);
        let paused = alerts.all[0].fact("Paused").unwrap();
        assert!(alerts.all[0].reason == "only partly paused" && paused.starts_with("1 of its processes, as Claude Code asked. Still running: "), "{paused}");
        alerts.clear(&dir, 0).unwrap();
        assert!(!alerts.all[0].cleared && alerts.all[1].held.is_none());
        assert_eq!(alerts.steps(0, false), [Step::End, Step::GoOn]);
        alerts.take(&dir, 0, Step::GoOn).unwrap();
        alerts.refresh(&dir, 10);
        assert!(alerts.all.iter().all(|a| a.held.is_none()) && alerts.all[1].reason == "deletes your files");
        fs::remove_dir_all(dir).unwrap();
    }

    struct Ends(std::process::Child);

    impl Drop for Ends {
        fn drop(&mut self) {
            let _ = (self.0.kill(), self.0.wait());
        }
    }

    #[test]
    fn takes_the_steps_that_fit() {
        let dir = std::env::temp_dir().join(format!("rasd-steps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("guard")).unwrap();
        let mut child = Ends(std::process::Command::new("sleep").arg("60").spawn().unwrap());
        let pid = child.0.id() as i32;
        let now = crate::time::now();
        let of = |ago: i64, check: &str, text: &str| line(&Finding { ts: now - ago, check: check.into(), text: text.into() });
        let (old, new, usb) = (of(3600, "Programs", "a"), of(60, "Programs", "b"), of(30, "USB devices", "New device: x (1:2)"));
        fs::write(dir.join("guard/findings"), format!("{old}\t1\n{new}\t2\n{usb}\t3\n")).unwrap();
        let cause = guard::cause_of(pid).unwrap();
        fs::write(dir.join("guard/causes"), cause.line(&old) + &cause.line(&new)).unwrap();
        let mut alerts = Alerts::default();
        let look = |alerts: &mut Alerts| {
            alerts.changed = None;
            alerts.refresh(&dir, now);
            alerts.agent = "Claude Code".into();
            let at = |n: &str| alerts.all.iter().position(|a| a.fact("Number") == Some(n)).unwrap();
            (at("1"), at("2"), at("3"))
        };
        let (a, b, c) = look(&mut alerts);
        assert_eq!(alerts.steps(a, true), [Step::Agent, Step::Pause, Step::Clear]);
        assert_eq!(alerts.steps(a, false), [Step::Pause, Step::Clear], "nobody would pass it on");
        assert_eq!(alerts.steps(c, true), [Step::Agent, Step::Clear], "you may ask an agent about anything");
        assert_eq!(alerts.told(b, Step::Pause), format!("pause sleep {pid} and all it started"));
        alerts.take(&dir, a, Step::Agent).unwrap();
        assert_eq!(guard::notice::take_asked(&dir), [(1, now - 3600)]);
        let stopped = || fs::read_to_string(format!("/proc/{pid}/stat")).unwrap().contains(") T ");
        let paused = alerts.take(&dir, a, Step::Pause);
        if !paused.as_ref().is_err_and(|e| e.contains("system service")) {
            paused.unwrap();
            assert!((0..100).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                stopped()
            }));
            let (a, b, c) = look(&mut alerts);
            assert_eq!([a, b].map(|i| alerts.steps(i, false)), [[Step::End, Step::GoOn]; 2], "both alerts are about it");
            assert_eq!((alerts.all.len(), alerts.steps(c, false)), (3, vec![Step::Clear]));
            alerts.take(&dir, b, Step::GoOn).unwrap();
            let (_, b, _) = look(&mut alerts);
            alerts.take(&dir, b, Step::Pause).unwrap();
            let (a, _, _) = look(&mut alerts);
            alerts.take(&dir, a, Step::End).unwrap();
            assert!(!child.0.wait().unwrap().success());
            let (a, _, _) = look(&mut alerts);
            assert_eq!(alerts.steps(a, false), [Step::Clear]);
        }
        let (a, _, _) = look(&mut alerts);
        alerts.take(&dir, a, Step::Clear).unwrap();
        let (a, _, _) = look(&mut alerts);
        assert!(alerts.all[a].cleared && alerts.steps(a, false) != [Step::Clear]);

        let mut both = [(); 2].map(|_| std::process::Command::new("sleep").arg("60").spawn().unwrap());
        let [one, two] = [0, 1].map(|i: usize| guard::cause_of(both[i].id() as i32).unwrap());
        let with = guard::pause::Doers { all: vec![(one.pid, one.start), (two.pid, two.start)], more: 0 };
        fs::write(dir.join("guard/causes"), guard::Cause { with, ..one.clone() }.line(&new)).unwrap();
        let (_, b, _) = look(&mut alerts);
        assert_eq!(alerts.told(b, Step::Pause), format!("pause sleep {}, one more program and all they started", one.pid));
        both[0].kill().unwrap();
        both[0].wait().unwrap();
        let (_, b, _) = look(&mut alerts);
        assert!(alerts.steps(b, false).contains(&Step::Pause), "the other one still runs");
        let paused = alerts.take(&dir, b, Step::Pause);
        if !paused.as_ref().is_err_and(|e| e.contains("system service")) {
            assert_eq!(paused.unwrap(), "Paused until you answer");
            assert_eq!(guard::pause::held(&dir)[0].all, [(two.pid, two.start)]);
        }
        both[1].kill().unwrap();
        both[1].wait().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn leads_to_files() {
        let dir = std::env::temp_dir().join(format!("rasd-place-{}", std::process::id()));
        let of = |check: &str, text: String| read(&Finding { ts: 5, check: check.into(), text });
        let task = of("Projects", format!("{}: opening it in VS Code starts `node a.js`", dir.display()));
        assert_eq!((task.fact("Command"), task.fact("Detail")), (Some("node a.js"), None));
        let file = dir.join(".vscode/tasks.json");
        assert_eq!(task.place(), Some(Err(file.clone())));
        fs::create_dir_all(dir.join(".vscode")).unwrap();
        assert_eq!(task.place(), Some(Ok(dir.clone())));
        fs::write(&file, "{}").unwrap();
        assert_eq!(task.place(), Some(Ok(file)));
        let tool = of("AI tools", format!("{}: Cursor now starts `x`, added to .cursor/mcp.json without a commit", dir.display()));
        assert_eq!(tool.place(), Some(Ok(dir.clone())));
        assert_eq!(tool.fact("File"), Some(".cursor/mcp.json"));
        let hook = of("Projects", format!("{}: git hook pre-commit runs what it downloads: curl", dir.display()));
        assert_eq!(hook.fact("File"), Some(".git/hooks/pre-commit"));
        assert_eq!(of("Disks", "sda gave no answer for 12 s".into()).place(), None);
        fs::remove_dir_all(dir).unwrap();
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
        a.clear_these(&dir, &(0..a.all.len()).collect::<Vec<_>>()).unwrap();
        let all = fs::read_to_string(dir.join("guard/findings")).unwrap() + &hang(now);
        fs::write(dir.join("guard/findings"), all).unwrap();
        let a = read(now + 60);
        assert_eq!((a.open(), a.news(), a.all[0].keys.len()), (1, (1, true), 3));
        fs::remove_dir_all(dir).unwrap();
    }
}
