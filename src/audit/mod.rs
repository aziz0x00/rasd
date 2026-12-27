pub mod packages;
pub mod present;
pub mod progress;
pub mod special;
pub mod system;

use crate::guard::{plain, startup, write_private};
use crate::{store, time};
use packages::Packages;
use progress::{Progress, Times};
use special::{Skip, Special};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fs::{self, DirBuilder};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use system::System;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Serious,
    Weak,
    Look,
}

impl Level {
    const ALL: [(Level, &str); 3] = [(Level::Serious, "serious"), (Level::Weak, "weak"), (Level::Look, "look")];

    fn name(self) -> &'static str {
        Self::ALL.iter().find(|l| l.0 == self).map_or("", |l| l.1)
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().find(|l| l.1 == text).map(|l| l.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weak {
    pub key: String,
    pub level: Level,
    pub what: String,
    pub why: String,
    pub fix: String,
}

impl Weak {
    fn id(&self) -> String {
        id(&self.key)
    }

    fn cause(&self) -> Option<(String, String)> {
        let kind = self.key.split(' ').next()?;
        match kind {
            "port" => {
                let (first, rest) = self.what.split_once(" is ")?;
                let mut words = first.split(' ');
                let port = format!("{} {}", words.next()?, words.nth(1)?);
                let (state, by) = rest.split_once(", opened by ").or_else(|| rest.split_once(", by "))?;
                let program = by.split(", ").next()?;
                Some((format!("ports of {program}, {state}"), port))
            }
            "starts" => {
                let (what, rest) = self.what.split_once(" /")?;
                let path = Path::new(rest.split(", ").next()?);
                let name = path.file_name()?.to_string_lossy();
                Some((what.to_string(), name.strip_suffix(".service").unwrap_or(&name).to_string()))
            }
            "key" => {
                let (who, _) = self.what.split_once(" (")?;
                Some(("keys that can log in as you over SSH".into(), who.trim_start_matches("the key named ").to_string()))
            }
            "readable" => {
                let path = self.what.strip_prefix("other users can read ")?.split(", which").next()?;
                Some(("files with keys or passwords that other users can read".into(), path.to_string()))
            }
            "changed" => {
                let (path, but) = self.what.split_once(' ')?;
                Some((format!("files that {but}"), path.to_string()))
            }
            _ => None,
        }
    }

    fn line(&self) -> String {
        [&self.key, self.level.name(), &self.what, &self.why, &self.fix].map(plain).join("\t")
    }

    fn parse(line: &str) -> Option<Self> {
        let f: Vec<&str> = line.split('\t').collect();
        let [key, level, what, why, fix] = f[..] else { return None };
        let [key, what, why, fix] = [key, what, why, fix].map(plain);
        Some(Weak { key, level: Level::parse(level)?, what, why, fix })
    }
}

fn id(key: &str) -> String {
    startup::hash(plain(key).as_bytes())[..5].to_string()
}

pub fn quote(text: &str) -> String {
    let usual = |c: char| c.is_ascii_alphanumeric() || "/._-+:@%,=".contains(c);
    if !text.is_empty() && !text.starts_with('-') && text.chars().all(usual) { text.to_string() } else { format!("'{}'", text.replace('\'', "'\\''")) }
}

#[derive(Default)]
struct Scan {
    found: Vec<Weak>,
    special: Vec<Special>,
    checked: Vec<String>,
    missed: Vec<String>,
    closed: Vec<PathBuf>,
    unread: Vec<PathBuf>,
}

const SSH: &str = "settings of the SSH server";
const NEEDS_SUDO: &str = " (needs sudo)";

fn said(found: &[Weak], fine: impl Into<String>) -> (String, bool) {
    let worth = found.iter().filter(|w| w.level != Level::Look).count();
    let fine = fine.into();
    let and = |rest: String| if fine.is_empty() { rest } else { format!("{fine}, {rest}") };
    match (found.len() - worth, worth) {
        (0, 0) => (and("all fine".into()), false),
        (look, 0) => (and(format!("{look} to look over")), false),
        (_, worth) => (and(format!("{worth} to fix")), true),
    }
}

fn check(shown: &Progress, key: &str, out: &mut Vec<Weak>, fine: &str, run: impl FnOnce() -> Vec<Weak>) {
    shown.begin(key);
    let found = run();
    let (said, odd) = said(&found, fine);
    shown.end(key, said, odd);
    out.extend(found);
}

fn scan(s: &System, shown: &Progress) -> Scan {
    let mut out = Scan::default();
    let ((special, closed), (packages, (changed, compared, unread)), (running, missed)) = std::thread::scope(|t| {
        let special = t.spawn(|| {
            shown.begin("rights");
            let found = special::find(vec![s.root.clone()], &Skip::new(&s.home));
            shown.end("rights", format!("{} found", found.0.len()), false);
            found
        });
        let running = t.spawn(|| {
            shown.begin("running");
            let found = present::running(crate::guard::allowed());
            let (said, odd) = said(&found.0, "");
            shown.end("running", said, odd);
            found
        });
        shown.begin("packages");
        let packages = Packages::load();
        shown.end("packages", if packages.known() { "read" } else { "none to ask" }, false);
        shown.begin("files");
        let changed = present::changed(&packages, None);
        let (said, odd) = said(&changed.0, format!("{} compared", changed.1 - changed.2.len()));
        shown.end("files", if changed.1 == 0 { "not compared here".into() } else { said }, odd);
        (special.join().unwrap_or_default(), (packages, changed), running.join().unwrap_or_default())
    });
    let judged: Vec<Weak> = special.iter().filter_map(|p| p.judge(&packages)).collect();
    let (rights, odd) = said(&judged, format!("{} found", special.len()));
    shown.end("rights", rights, odd);
    out.found.extend(judged);
    let ssh = if system::has_ssh(&s.root) { "" } else { "SSH server off" };
    check(shown, "accounts", &mut out.found, ssh, || system::quick(s));
    check(shown, "logins", &mut out.found, "", || present::pam(s, &packages));
    check(shown, "starts", &mut out.found, "", || present::startup(s, &packages));
    out.found.extend(running);
    out.missed.extend(missed);
    out.checked.push(format!("{} programs that give extra rights (SUID, SGID, capabilities)", special.len()));
    out.found.extend(changed);
    if compared > 0 {
        out.checked.push(format!("{} system programs and libraries against their packages", compared - unread.len()));
    } else if let Some(changed) = present::changed_debian(&packages) {
        let (said, odd) = said(&changed, "compared by dpkg");
        shown.end("files", said, odd);
        out.found.extend(changed);
        out.checked.push("system files against their packages".into());
    } else {
        out.missed.push("system files against their packages: this works with pacman and dpkg only".into());
    }
    out.checked.push("accounts, groups, files that root runs, login rules (PAM), private keys".into());
    match system::closed_ssh(&s.root) {
        _ if !system::has_ssh(&s.root) => out.checked.push("SSH server: off".into()),
        None => out.checked.push(SSH.into()),
        Some(file) => out.missed.push(format!("{SSH}: {} is closed", file.display())),
    }
    out.checked.push("what starts by itself, what runs now, kernel modules, open ports".into());
    shown.begin("ports");
    let ports = present::ports();
    let n = ports.len();
    shown.end("ports", if n == 0 { "none open to the network".into() } else { format!("{n} to look over") }, false);
    out.found.extend(ports);
    (out.special, out.closed, out.unread) = (special, closed, unread);
    out
}

fn scan_as_root(s: &System, closed: Vec<PathBuf>, unread: &[PathBuf], shown: &Progress) -> (Vec<Weak>, Option<bool>) {
    shown.begin("root.packages");
    let packages = Packages::load();
    shown.end("root.packages", "read", false);
    let mut found = Vec::new();
    check(shown, "root.sudo", &mut found, "", || system::sudo(&s.root));
    check(shown, "root.accounts", &mut found, "", || {
        let mut all = system::quick(s);
        all.extend(system::shadow(&s.root));
        all.retain(|w| w.level != Level::Look);
        all
    });
    check(shown, "root.starts", &mut found, "", || {
        let mut all: Vec<Weak> = system::changeable(s, system::run_by(system::root_cron_programs(&s.root)));
        let own = System { home: "/root".into(), uid: 0, ..s.clone() };
        all.extend(present::startup(&own, &packages));
        all.extend(present::pam(s, &packages));
        all
    });
    check(shown, "root.closed", &mut found, "", || {
        let mut all: Vec<Weak> = special::find(closed, &Skip::new(&s.home)).0.iter().filter_map(|p| p.judge(&packages)).collect();
        if !unread.is_empty() {
            all.extend(present::changed(&packages, Some(unread)).0);
        }
        all
    });
    (found, system::filters(&s.root))
}

fn firewall(found: &[Weak], filters: Option<bool>) -> Option<Weak> {
    let ports = found.iter().filter(|w| w.key.starts_with("port ")).count();
    (ports > 0 && filters == Some(false)).then(|| Weak {
        key: "firewall".into(),
        level: Level::Weak,
        what: format!("no firewall is on, and {ports} {} open to the network", if ports == 1 { "port is" } else { "ports are" }),
        why: "In a café or at work, everyone in the same network can reach these programs. At home, the router keeps the internet out, but not other devices.".into(),
        fix: "turn one on, such as ufw. If you log in over SSH, let that in first, with the port of your server: sudo ufw limit 22/tcp. Then: sudo ufw default deny incoming && sudo ufw enable".into(),
    })
}

#[derive(Default)]
pub struct Baseline {
    pub ts: Option<i64>,
    root_ts: Option<i64>,
    seen: Vec<(bool, Weak)>,
    known: BTreeMap<String, String>,
    pub special: Vec<(String, String)>,
}

pub const FILE: &str = "audit";

impl Baseline {
    pub fn read(dir: &Path) -> io::Result<Self> {
        let mut b = Baseline::default();
        let text = match fs::read(dir.join("guard").join(FILE)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(b),
            text => text?,
        };
        for line in String::from_utf8_lossy(&text).lines() {
            let Some((kind, rest)) = line.split_once('\t') else { continue };
            let two = || rest.split_once('\t').map(|(a, b)| (plain(a), plain(b)));
            match kind {
                "scan" => b.ts = rest.parse().ok(),
                "root" => b.root_ts = rest.parse().ok(),
                "seen" | "seen as root" => b.seen.extend(Weak::parse(rest).map(|w| (kind != "seen", w))),
                "known" => b.known.extend(two()),
                "special" => b.special.extend(two()),
                _ => {}
            }
        }
        Ok(b)
    }

    fn write(&self, dir: &Path) -> io::Result<()> {
        let mut text = String::new();
        for (name, ts) in [("scan", self.ts), ("root", self.root_ts)] {
            text += &ts.map_or(String::new(), |t| format!("{name}\t{t}\n"));
        }
        for (root, w) in &self.seen {
            text += &format!("{}\t{}\n", if *root { "seen as root" } else { "seen" }, w.line());
        }
        for (kind, list) in [("known", &self.known.clone().into_iter().collect()), ("special", &self.special)] {
            list.iter().for_each(|(a, b)| text += &format!("{kind}\t{}\t{}\n", plain(a), plain(b)));
        }
        let dir = dir.join("guard");
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        write_private(&dir.join(FILE), &text)
    }

    fn accept(&mut self, ids: &[&str]) -> Vec<String> {
        let all = ids.contains(&"all");
        let group: HashMap<String, String> = entries(&self.seen)
            .into_iter()
            .filter(|e| e.members.len() > 1)
            .flat_map(|e| e.members.iter().map(|m| (m.1.key.clone(), e.id.clone())).collect::<Vec<_>>())
            .collect();
        let named = |w: &Weak| [Some(w.id()), group.get(&w.key).cloned()];
        let (known, seen): (Vec<_>, Vec<_>) = std::mem::take(&mut self.seen)
            .into_iter()
            .partition(|(_, w)| named(w).iter().flatten().any(|id| ids.contains(&&**id)) || all && w.level == Level::Look);
        let missing = ids.iter().filter(|i| **i != "all" && !known.iter().any(|(_, w)| named(w).iter().flatten().any(|id| id == **i)));
        let missing = missing.map(|i| i.to_string()).collect();
        self.seen = seen;
        self.known.extend(known.into_iter().map(|(_, w)| (plain(&w.key), w.what)));
        missing
    }
}

struct Entry<'a> {
    id: String,
    heading: Option<String>,
    members: Vec<&'a (bool, Weak)>,
}

fn entries(seen: &[(bool, Weak)]) -> Vec<Entry<'_>> {
    let mut out: Vec<Entry> = Vec::new();
    for s in seen {
        let heading = s.1.cause().map(|c| c.0);
        let same = |e: &&mut Entry| heading.is_some() && e.heading == heading && e.members[0].1.level == s.1.level && e.members[0].1.why == s.1.why;
        match out.iter_mut().find(same) {
            Some(e) => {
                e.id = id(&format!("group {} {}", s.1.level.name(), heading.as_deref().unwrap_or("")));
                e.members.push(s);
            }
            None => out.push(Entry { id: s.1.id(), heading, members: vec![s] }),
        }
    }
    out
}

type Done = Result<(), Box<dyn Error>>;

pub fn command(args: &[&str]) -> Done {
    let dir = || store::default_dir().ok_or("no home directory; set RASD_DIR");
    match args {
        [] => run(&dir()?, false),
        ["--brief"] => run(&dir()?, true),
        ["last", all @ ..] if all.is_empty() || all == ["--all"] => {
            let b = Baseline::read(&dir()?)?;
            let ts = b.ts.ok_or("there was no scan yet: rasd audit")?;
            let color = io::stdout().is_terminal();
            let head = heading(&b, b.known.len(), None, color);
            print(&format!("Scan of {}\n{head}{}", time::format(ts), show(&b, None, width(color), color, !all.is_empty())));
            Ok(())
        }
        ["--as-root"] => as_root(),
        ["show", ids @ ..] if !ids.is_empty() => {
            let b = Baseline::read(&dir()?)?;
            let color = io::stdout().is_terminal();
            let found: Vec<String> = ids.iter().filter_map(|i| details(&b, i, width(color), color)).collect();
            if found.len() < ids.len() {
                return Err("not among what the last scan found; rasd audit last lists the ids".into());
            }
            print(&found.join("\n"));
            Ok(())
        }
        ["accept", ids @ ..] if !ids.is_empty() => {
            let mut b = Baseline::read(&dir()?)?;
            let missing = b.accept(ids);
            b.write(&dir()?)?;
            if missing.is_empty() { Ok(()) } else { Err(format!("not among what the last scan found: {}", missing.join(", ")).into()) }
        }
        ["known"] => {
            let b = Baseline::read(&dir()?)?;
            let mut out = String::new();
            b.known.iter().for_each(|(key, what)| out += &format!("{}  {what}\n", id(key)));
            print(if out.is_empty() { "Nothing was accepted as known.\n" } else { &out });
            Ok(())
        }
        ["forget", ids @ ..] if !ids.is_empty() => {
            let mut b = Baseline::read(&dir()?)?;
            let before = b.known.len();
            b.known.retain(|key, _| !ids.contains(&&*id(key)));
            if b.known.len() == before {
                return Err("nothing by that name is known; see rasd audit known".into());
            }
            b.write(&dir()?)?;
            print("The next scan shows it again.\n");
            Ok(())
        }
        _ => Err("use rasd audit, or rasd audit show <id>, last [--all], accept <code>, known, or forget <code>".into()),
    }
}

fn print(text: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

pub const PROGRESS: &str = "audit-progress";

fn size(fd: i32) -> (usize, usize) {
    unsafe {
        let mut s: libc::winsize = std::mem::zeroed();
        libc::ioctl(fd, libc::TIOCGWINSZ, &mut s);
        (s.ws_col.into(), s.ws_row.into())
    }
}

fn width(person: bool) -> usize {
    if person { size(1).0.clamp(60, 110) } else { 110 }
}

pub fn last(dir: &Path) -> Option<(i64, String)> {
    let b = Baseline::read(dir).ok()?;
    Some((b.ts?, summary(&b)))
}

fn summary(b: &Baseline) -> String {
    let all = entries(&b.seen);
    let n = |level| all.iter().filter(|e| e.members[0].1.level == level).count();
    let weak = n(Level::Weak);
    format!("{} serious, {weak} weak {}, {} to look over", n(Level::Serious), if weak == 1 { "spot" } else { "spots" }, n(Level::Look))
}

fn be_nice() {
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) };
}

fn of_user() -> Result<System, Box<dyn Error>> {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty()).ok_or("HOME isn't set")?;
    Ok(System { root: "/".into(), home: home.into(), uid: unsafe { libc::geteuid() } })
}

fn run(dir: &Path, brief: bool) -> Done {
    let s = of_user()?;
    if s.uid == 0 && std::env::var_os("SUDO_UID").is_some_and(|u| u != "0") {
        return Err("run rasd audit as yourself; it asks for sudo where it needs it".into());
    }
    let person = !brief && io::stdin().is_terminal() && io::stdout().is_terminal();
    let mut before = Baseline::read(dir)?;
    be_nice();
    if person {
        print("rasd audit · only reads\n\n");
    }
    let _ = fs::create_dir_all(dir);
    let last = Times::read(dir);
    let sink = match brief {
        true => progress::Sink::File(dir.join(PROGRESS)),
        false => progress::terminal(person, size(2)),
    };
    let start = Instant::now();
    let shown = Progress::start(progress::SCAN, last.clone(), sink);
    let mut scan = scan(&s, &shown);
    let mut took = start.elapsed().as_secs_f64();
    shown.finish().keep(dir);
    let mut root = None;
    if s.uid == 0 {
        let shown = Progress::start(progress::AS_ROOT, last, progress::terminal(person, size(2)));
        root = Some(scan_as_root(&s, Vec::new(), &[], &shown));
    } else if person {
        let adds = last.get("root").map_or("time not known yet".into(), |secs| format!("adds {}", progress::about(secs)));
        if !crate::guard::programs::only_root_writes(&std::env::current_exe()?) {
            print("\nWarning: sudo would run a file that your programs can change.");
        }
        print(&format!("\nRoot checks: sudo rules, passwords, firewall, root's jobs, {} closed folders · {adds}\n", scan.closed.len()));
        if ask("Run them with sudo?", false)? {
            let again = Instant::now();
            match with_sudo(&scan, &last) {
                Ok((found, filters, times)) => {
                    times.keep(dir);
                    root = Some((found, filters));
                    took += again.elapsed().as_secs_f64();
                }
                Err(e) => print(&format!("That didn't work: {e}\n")),
            }
        }
    }
    if person {
        print("\n");
    }
    let as_root = root.is_some();
    let filters = root.as_ref().and_then(|r| r.1).or_else(|| crate::ways::firewall::Firewall::read()?.on(&crate::ways::firewall::links()));
    if as_root {
        if scan.missed.iter().any(|m| m.starts_with(SSH)) {
            scan.missed.retain(|m| !m.starts_with(SSH));
            scan.checked.push(SSH.into());
        }
        scan.checked.push("sudo rules, empty passwords, root's scheduled jobs and SSH keys, closed folders".into());
        scan.checked.extend(filters.map(|_| "the firewall's rules".to_string()));
    } else {
        scan.missed.push(format!("sudo rules, passwords, firewall, root's jobs and keys, {} closed folders{NEEDS_SUDO}", scan.closed.len()));
    }
    scan.found.extend(firewall(&scan.found, filters));
    let mut found: Vec<(bool, Weak)> = scan.found.drain(..).map(|w| (false, w)).collect();
    match root {
        Some((more, _)) => found.extend(more.into_iter().map(|w| (true, w))),
        None => found.extend(before.seen.iter().filter(|s| s.0).cloned()),
    }
    let mut keys = HashSet::new();
    found.retain(|(_, w)| keys.insert(plain(&w.key)));
    let hidden = found.iter().filter(|(_, w)| before.known.contains_key(&plain(&w.key))).count();
    found.retain(|(_, w)| !before.known.contains_key(&plain(&w.key)));
    found.sort_by(|(_, a), (_, b)| (a.level, &a.why, &a.what).cmp(&(b.level, &b.why, &b.what)));
    let old: Option<HashSet<String>> = before.ts.map(|_| before.seen.iter().map(|(_, w)| plain(&w.key)).collect());
    let mut now = Baseline {
        ts: Some(time::now()),
        root_ts: if as_root { Some(time::now()) } else { before.root_ts },
        seen: found,
        known: std::mem::take(&mut before.known),
        special: scan.special.iter().map(|p| (p.path.to_string_lossy().into_owned(), p.print())).collect(),
    };
    now.write(dir)?;
    if brief {
        print(&format!("{}\n", summary(&now)));
        return Ok(());
    }
    let head = heading(&now, hidden, Some(took), person);
    print(&(head + &show(&now, old.as_ref(), width(person), person, false) + &reach(&now, &scan, width(person), person)));
    if !now.seen.is_empty() && person {
        print("\nHide what is fine: type ids, or all for every LOOK. Enter for none.\n> ");
        let (answer, _) = answer()?;
        let ids: Vec<&str> = answer.split([' ', ',', '\n']).filter(|w| !w.is_empty()).collect();
        if !ids.is_empty() {
            let missing = now.accept(&ids);
            now.write(dir)?;
            print("Noted. rasd audit known lists them, and rasd audit forget <code> brings one back.\n");
            if !missing.is_empty() {
                print(&format!("Not in the list above: {}\n", missing.join(", ")));
            }
        }
    }
    Ok(())
}

fn answer() -> io::Result<(String, bool)> {
    unsafe { libc::tcflush(0, libc::TCIFLUSH) };
    let mut answer = String::new();
    let any = io::stdin().read_line(&mut answer)? > 0;
    Ok((answer, any))
}

fn ask(question: &str, usual: bool) -> io::Result<bool> {
    print(&format!("{question} {} ", if usual { "[Y/n]" } else { "[y/N]" }));
    let (answer, any) = answer()?;
    Ok(match answer.trim() {
        "" => usual && any,
        a => a.eq_ignore_ascii_case("y") || a.eq_ignore_ascii_case("yes"),
    })
}

type AsRoot = (Vec<Weak>, Option<bool>, Times);

fn with_sudo(scan: &Scan, last: &Times) -> Result<AsRoot, Box<dyn Error>> {
    let exe = std::env::current_exe()?;
    print(&format!("$ sudo {} audit --as-root\n\n", quote(&exe.to_string_lossy())));
    let mut child = Command::new("/usr/bin/sudo").arg("--").arg(exe).args(["audit", "--as-root"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let list = |kind: &str, all: &[PathBuf]| all.iter().map(|p| format!("{kind}\t{}\n", p.display())).collect::<String>();
    let times: String = last.text().lines().map(|l| format!("time\t{l}\n")).collect();
    let text = list("closed", &scan.closed) + &list("unread", &scan.unread) + &times;
    let mut to = child.stdin.take().ok_or("no way to talk to it")?;
    let sent = to.write_all(text.as_bytes());
    drop(to);
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err("sudo didn't run it".into());
    }
    sent?;
    let (mut found, mut filters, mut complete, mut times) = (Vec::new(), None, false, String::new());
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        match line.split_once('\t') {
            Some(("found", w)) => found.extend(Weak::parse(w)),
            Some(("filters", f)) => filters = Some(f == "yes"),
            Some(("time", t)) => times += &format!("{t}\n"),
            Some(("end", _)) => complete = true,
            _ => {}
        }
    }
    if complete { Ok((found, filters, Times::parse(&times))) } else { Err("it ended early".into()) }
}

fn as_root() -> Done {
    let mut s = of_user()?;
    if s.uid != 0 {
        return Err("this part needs root; use rasd audit".into());
    }
    s.uid = std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok()).unwrap_or(0);
    be_nice();
    let (mut closed, mut unread, mut last) = (Vec::new(), Vec::new(), String::new());
    for line in io::read_to_string(io::stdin())?.lines() {
        match line.split_once('\t') {
            Some(("closed", p)) => closed.push(PathBuf::from(p)),
            Some(("unread", p)) => unread.push(PathBuf::from(p)),
            Some(("time", t)) => last += &format!("{t}\n"),
            _ => {}
        }
    }
    let shown = Progress::start(progress::AS_ROOT, Times::parse(&last), progress::terminal(true, size(2)));
    let (found, filters) = scan_as_root(&s, closed, &unread, &shown);
    let times = shown.finish();
    let mut out: String = found.iter().map(|w| format!("found\t{}\n", w.line())).collect();
    out += filters.map_or("", |f| if f { "filters\tyes\n" } else { "filters\tno\n" });
    out += &times.text().lines().map(|l| format!("time\t{l}\n")).collect::<String>();
    print(&(out + "end\t\n"));
    Ok(())
}

fn wrap(first: &str, text: &str, width: usize) -> String {
    let indent = first.chars().count();
    let (mut out, mut at) = (first.to_string(), indent);
    for word in text.split(' ') {
        let n = word.chars().count();
        if at > indent && at + 1 + n > width {
            out += &format!("\n{}", " ".repeat(indent));
            at = indent;
        } else if at > indent {
            out.push(' ');
            at += 1;
        }
        out += word;
        at += n;
    }
    out + "\n"
}

fn paint(color: bool, code: &str, text: &str) -> String {
    if color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() }
}

pub struct Row {
    pub level: Level,
    pub id: String,
    pub new: bool,
    pub what: String,
    pub said: String,
    pub why: String,
    pub fix: String,
    pub full: Vec<String>,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Serious => "SERIOUS",
            Level::Weak => "WEAK",
            Level::Look => "LOOK",
        }
    }
}

fn tilde(text: &str) -> String {
    match std::env::var("HOME") {
        Ok(home) if home.len() > 1 => text.replace(&format!("{home}/"), "~/").replace("%h/", "~/"),
        _ => text.to_string(),
    }
}

fn brief(w: &Weak) -> (String, String) {
    let what = w.what.as_str();
    let kind = w.key.split(' ').next().unwrap_or("");
    let parts = || -> Option<(String, String)> {
        Some(match kind {
            "change" => {
                let (who, rest) = what.split_once(" can change ")?;
                let (at, rest) = rest.split_once(", ")?;
                let (file, role) = match rest.strip_prefix("and so ") {
                    Some(rest) => rest.split_once(", ")?,
                    None => (at, rest),
                };
                let role = role.trim_start_matches("which ").trim_start_matches("from which ");
                let role = match role.split_once(" would run as root") {
                    Some((unit, _)) => format!("{unit} is off"),
                    None => role.strip_suffix(" runs as root").map_or(role.into(), |unit| format!("{unit} runs it")),
                };
                (file.into(), format!("{who} can change it; {role}"))
            }
            "starts" => {
                let (label, rest) = what.split_once(" /")?;
                let (path, rest) = rest.split_once(", ").unwrap_or((rest, ""));
                let rest = rest.trim_start_matches("which starts ");
                (Path::new(path).file_name()?.to_string_lossy().into_owned(), format!("{label}: {}", if rest.is_empty() { format!("/{path}") } else { rest.into() }))
            }
            "port" => {
                let (port, by) = w.cause()?.0.strip_prefix("ports of ")?.split_once(", ").map(|(p, s)| (w.cause().map(|c| c.1).unwrap_or_default(), format!("{p}: {s}")))?;
                (port, by)
            }
            "key" => (w.cause()?.1, "SSH key that can log in as you".into()),
            "readable" => (w.cause()?.1, "other users can read its keys or passwords".into()),
            "changed" => {
                let (path, but) = what.split_once(' ')?;
                (path.into(), but.into())
            }
            "group" => {
                let (user, rest) = what.split_once(" is in the group ")?;
                (user.into(), format!("in group {}", rest.split(", ").next()?))
            }
            "special" | "pam" | "runs" => {
                let (path, rest) = what.split_once(' ')?;
                (path.into(), rest.into())
            }
            "module" => {
                let (name, but) = what.strip_prefix("the kernel module ")?.split_once(" is loaded, but ")?;
                (format!("module {name}"), but.into())
            }
            "sudo" => ("sudo rules".into(), what.trim_start_matches("sudo ").into()),
            "ssh" => ("SSH server".into(), what.trim_start_matches("SSH ").into()),
            "firewall" => ("firewall".into(), what.into()),
            _ => return None,
        })
    };
    let (what, said) = parts().unwrap_or_else(|| (what.into(), String::new()));
    (tilde(&what), tilde(&said))
}

fn brief_all(heading: &str, members: &[&(bool, Weak)]) -> (String, String) {
    let n = members.len();
    let items: Vec<String> = members.iter().filter_map(|(_, w)| Some(tilde(&w.cause()?.1))).collect();
    let items = items.join(", ");
    if let Some((program, state)) = heading.strip_prefix("ports of ").and_then(|h| h.split_once(", ")) {
        return (format!("{n} {program} ports"), format!("{}: {items}", state.trim_end_matches(" to the network")));
    }
    let title = match heading {
        "service of yours" => "services of yours",
        "system service" => "system services",
        "login module (PAM)" => "login modules",
        "keys that can log in as you over SSH" => "SSH keys",
        "files with keys or passwords that other users can read" => "key files others can read",
        h if h.starts_with("files that ") => "changed system files",
        h => h,
    };
    (format!("{n} {title}"), items)
}

fn rows(b: &Baseline, old: Option<&HashSet<String>>, each: bool) -> Vec<Row> {
    let is_new = |w: &Weak| old.is_some_and(|o| !o.contains(&plain(&w.key)));
    let mut all = entries(&b.seen);
    if each {
        all = b.seen.iter().map(|s| Entry { id: s.1.id(), heading: None, members: vec![s] }).collect();
    }
    let mut rows: Vec<Row> = all
        .iter()
        .map(|e| {
            let first = &e.members[0].1;
            let (what, said) = match &e.heading {
                Some(h) if e.members.len() > 1 => brief_all(h, &e.members),
                _ => brief(first),
            };
            let same = e.members.iter().all(|m| m.1.fix == first.fix);
            Row {
                level: first.level,
                id: e.id.clone(),
                new: e.members.iter().any(|m| is_new(&m.1)),
                what: plain(&what),
                said: plain(&said),
                why: plain(&first.why),
                fix: if same { plain(&first.fix) } else { format!("differs for each: rasd audit show {}", e.id) },
                full: e.members.iter().map(|(_, w)| if same { plain(&w.what) } else { format!("{} → {}", plain(&w.what), plain(&w.fix)) }).collect(),
            }
        })
        .collect();
    rows.sort_by_key(|r| r.level);
    rows
}

pub fn open(dir: &Path) -> Option<(i64, Vec<Row>)> {
    let b = Baseline::read(dir).ok()?;
    Some((b.ts?, rows(&b, None, false)))
}

pub fn fit(text: &str, width: usize) -> String {
    let n = text.chars().count();
    if n <= width {
        return text.into();
    }
    let head = if text.starts_with(['/', '~']) { width / 3 } else { width.saturating_sub(1) };
    let tail = width.saturating_sub(head + 1);
    text.chars().take(head).chain(['…']).chain(text.chars().skip(n - tail)).collect()
}

fn level_paint(color: bool, level: Level) -> String {
    let code = match level {
        Level::Serious => "1;31",
        Level::Weak => "1;33",
        Level::Look => "2",
    };
    paint(color, code, &format!("{:7}", level.label()))
}

fn heading(now: &Baseline, hidden: usize, took: Option<f64>, color: bool) -> String {
    let all = entries(&now.seen);
    let n = |level| all.iter().filter(|e| e.members[0].1.level == level).count();
    let mut parts = Vec::new();
    for (level, one, many) in [(Level::Serious, "serious", "serious"), (Level::Weak, "weak spot", "weak spots"), (Level::Look, "to look over", "to look over")] {
        let count = n(level);
        if count > 0 {
            parts.push(format!("{count} {}", if count == 1 { one } else { many }));
        }
    }
    if parts.is_empty() {
        parts.push("Nothing found".into());
    }
    let mut out = paint(color, "1", &parts.join(" · "));
    let mut after = Vec::new();
    after.extend((hidden > 0).then(|| format!("{hidden} hidden as known")));
    after.extend(took.map(|t| format!("{t:.0} s")));
    if !after.is_empty() {
        out += &paint(color, "2", &format!("    {}", after.join(" · ")));
    }
    out + "\n\n"
}

fn show(now: &Baseline, old: Option<&HashSet<String>>, width: usize, color: bool, each: bool) -> String {
    let rows = rows(now, old, each);
    if rows.is_empty() {
        return String::new();
    }
    let name = |r: &Row| format!("{}{}", if r.new { "NEW " } else { "" }, r.what);
    let widest = rows.iter().map(|r| name(r).chars().count()).max().unwrap_or(0);
    let wide = widest.min((width * 2 / 5).max(20));
    let room = width.saturating_sub(wide + 19);
    let mut out = String::new();
    for r in &rows {
        let said = if color { fit(&r.said, room) } else { r.said.clone() };
        let what = fit(&name(r), wide);
        out += format!("{} {}  {what:wide$}  {said}", level_paint(color, r.level), paint(color, "2", &r.id)).trim_end();
        out.push('\n');
        if r.level == Level::Serious {
            out += &wrap("               fix  ", &r.fix, width.max(100));
        }
    }
    out + &paint(color, "2", "\nrasd audit show <id>   why, and how to fix") + "\n"
}

fn details(now: &Baseline, id: &str, width: usize, color: bool) -> Option<String> {
    let all = rows(now, None, false).into_iter().chain(rows(now, None, true));
    let r = all.into_iter().find(|r| r.id == id)?;
    let mut out = format!("{} {}\n", level_paint(color, r.level), r.id);
    for (i, full) in r.full.iter().enumerate() {
        out += &wrap(if i == 0 { "  what  " } else { "        " }, full, width);
    }
    out += &wrap("  why   ", &r.why, width);
    if !r.fix.ends_with(&format!("rasd audit show {id}")) {
        out += &wrap("  fix   ", &r.fix, width.max(100));
    }
    Some(out)
}

fn reach(now: &Baseline, scan: &Scan, width: usize, color: bool) -> String {
    let mut out = String::new();
    if !color {
        out += "\nCHECKED\n";
        scan.checked.iter().for_each(|c| out += &wrap("  ", c, width));
    }
    for (i, missed) in scan.missed.iter().enumerate() {
        out += &wrap(if i == 0 { "\nNot checked  " } else { "             " }, missed, width);
    }
    if let Some(ts) = now.root_ts.filter(|_| scan.missed.iter().any(|m| m.ends_with(NEEDS_SUDO))) {
        out += &format!("             Root checks were last run {}; what they found is still listed.\n", time::format(ts));
    }
    out + &paint(color, "2", "Malware with root can hide from any of this.") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weak(key: &str, level: Level) -> Weak {
        Weak { key: key.into(), level, what: format!("{key} is\todd"), why: "because".into(), fix: "true".into() }
    }

    #[test]
    fn keeps_what_it_saw_and_what_is_known() {
        let dir = std::env::temp_dir().join(format!("rasd-baseline-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(Baseline::read(&dir).unwrap().ts.is_none());
        let b = Baseline {
            ts: Some(5),
            seen: vec![(false, weak("a", Level::Serious)), (true, weak("b", Level::Look)), (false, weak("c", Level::Weak))],
            special: vec![("/x y".into(), "4755 0".into())],
            ..Default::default()
        };
        b.write(&dir).unwrap();
        let mut b = Baseline::read(&dir).unwrap();
        assert_eq!((b.ts, b.seen.len(), b.seen[1].0), (Some(5), 3, true));
        assert_eq!(b.seen[0].1.what, "a is?odd");
        assert_eq!(b.accept(&["all", &id("c"), "nope"]), ["nope"]);
        b.write(&dir).unwrap();
        let b = Baseline::read(&dir).unwrap();
        assert_eq!(b.known.keys().collect::<Vec<_>>(), ["b", "c"]);
        assert_eq!(b.seen.iter().map(|s| &*s.1.key).collect::<Vec<_>>(), ["a"]);
        assert_eq!(b.special, [("/x y".to_string(), "4755 0".to_string())]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn quotes_paths() {
        assert_eq!(quote("/usr/bin/a-b"), "/usr/bin/a-b");
        assert_eq!(quote("/a b/$(x)'"), "'/a b/$(x)'\\'''");
        assert_eq!(quote("-x"), "'-x'");
    }

    #[test]
    fn puts_one_cause_in_one_line() {
        let port = |kind: &str, n: u16| Weak {
            key: format!("port {kind} {n} syncthing"),
            what: format!("{kind} port {n} is open to the network, by syncthing, /home/a/syncthing"),
            ..weak("", Level::Look)
        };
        let mut b = Baseline { seen: [port("TCP", 22000), port("UDP", 21027)].map(|w| (false, w)).into(), ..Default::default() };
        let text = show(&b, None, 100, false, false);
        assert!(text.contains("2 syncthing ports  open: TCP 22000, UDP 21027"), "{text}");
        assert_eq!(show(&b, None, 100, false, true).matches("open to the network").count(), 2);
        let group = entries(&b.seen)[0].id.clone();
        assert!(b.accept(&[&group]).is_empty());
        assert!(b.seen.is_empty() && b.known.len() == 2);
        let blocked = Weak { what: "TCP port 22 is blocked by the firewall, opened by sshd, /usr/bin/sshd".into(), ..port("TCP", 22) };
        assert_eq!(blocked.cause(), Some(("ports of sshd, blocked by the firewall".into(), "TCP 22".into())));
    }

    #[test]
    fn lists_the_worst_first_and_keeps_the_rest_a_step_away() {
        let adb = Weak {
            key: "change /opt/x sam".into(),
            what: "you can change /opt/x, and so /opt/x/adb, which adb.service runs as root".into(),
            ..weak("", Level::Serious)
        };
        let now = Baseline { seen: vec![(false, weak("a", Level::Look)), (false, adb)], ..Default::default() };
        let text = show(&now, Some(&HashSet::from(["a".to_string()])), 100, false, false);
        assert!(text.starts_with("SERIOUS"), "{text}");
        assert!(text.contains("NEW /opt/x/adb  you can change it; adb.service runs it"), "{text}");
        assert!(text.contains("fix  true") && !text.contains("because"));
        let rule = Weak { key: "starts /etc/sudoers x".into(), what: "sudo rule /etc/sudoers".into(), ..weak("", Level::Look) };
        assert_eq!(brief(&rule), ("sudoers".into(), "sudo rule: /etc/sudoers".into()));
        assert!(details(&now, &id("a"), 80, false).unwrap().contains("why   because"));
        assert!(heading(&now, 1, Some(2.0), false).starts_with("1 serious · 1 to look over    1 hidden as known · 2 s"));
        assert_eq!(fit("/usr/lib/long/name", 10), "/us…g/name");
        assert_eq!(wrap("a: ", "bb cc dd", 8), "a: bb cc\n   dd\n");
    }
}
