//! `rasd audit`: shows the weak spots and the odd things that a system has already, and keeps what
//! it saw, so that the guard only has to tell what changes from then on.
//!
//! It only reads, runs no exploit, guesses no password, and sends nothing anywhere. It can't prove
//! that a system is clean: malware with root can hide from it.

pub mod packages;
pub mod present;
pub mod special;
pub mod system;

use crate::guard::{plain, startup, write_private};
use crate::{store, time};
use packages::Packages;
use special::{Skip, Special};
use std::collections::{BTreeMap, HashSet};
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
    /// Worth fixing today.
    Serious,
    Weak,
    /// Fine if the user knows it. Only they can tell.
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

/// One thing that was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weak {
    /// What to remember it by. It stays the same until the thing itself changes.
    pub key: String,
    pub level: Level,
    pub what: String,
    pub why: String,
    /// A command, or what to do. Rasd never does it itself.
    pub fix: String,
}

impl Weak {
    /// A short name to type.
    fn id(&self) -> String {
        id(&self.key)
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
    startup::hash(plain(key).into_bytes())[..5].to_string()
}

/// Writes a path so that a shell takes it as one word.
pub fn quote(text: &str) -> String {
    let usual = |c: char| c.is_ascii_alphanumeric() || "/._-+:@%,=".contains(c);
    if !text.is_empty() && !text.starts_with('-') && text.chars().all(usual) { text.to_string() } else { format!("'{}'", text.replace('\'', "'\\''")) }
}

/// What a scan found, and how far it got.
#[derive(Default)]
struct Scan {
    found: Vec<Weak>,
    special: Vec<Special>,
    /// What was looked at, in a few words each.
    checked: Vec<String>,
    /// What couldn't be, and why.
    missed: Vec<String>,
    /// Folders and files that only root can look into.
    closed: Vec<PathBuf>,
    unread: Vec<PathBuf>,
}

/// The name of this check, which root can make up for.
const SSH: &str = "settings of the SSH server";

fn scan(s: &System) -> Scan {
    let mut out = Scan::default();
    let ((special, closed), (packages, (changed, compared, unread)), (running, missed)) = std::thread::scope(|t| {
        let special = t.spawn(|| special::find(vec![s.root.clone()], &Skip::new(&s.home)));
        let running = t.spawn(|| present::running(crate::guard::allowed()));
        let packages = Packages::load();
        let changed = present::changed(&packages, None);
        (special.join().unwrap_or_default(), (packages, changed), running.join().unwrap_or_default())
    });
    let judged = special.iter().filter_map(|p| p.judge(&packages));
    out.found.extend(judged);
    out.found.extend(system::quick(s));
    out.found.extend(present::pam(s, &packages));
    out.found.extend(present::startup(s, &packages));
    out.found.extend(running);
    out.missed.extend(missed);
    out.checked.push(format!("{} programs that give extra rights (SUID, SGID, capabilities)", special.len()));
    out.found.extend(changed);
    if compared > 0 {
        out.checked.push(format!("{} system programs and libraries against their packages", compared - unread.len()));
    } else if let Some(changed) = present::changed_debian(&packages) {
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
    out.found.extend(present::ports());
    (out.special, out.closed, out.unread) = (special, closed, unread);
    out
}

/// What only root can see. `closed` and `unread` are what the user couldn't look into.
fn scan_as_root(s: &System, closed: Vec<PathBuf>, unread: &[PathBuf]) -> (Vec<Weak>, Option<bool>) {
    let packages = Packages::load();
    let mut found = system::sudo(&s.root);
    // Some of what these read can be closed to the user.
    found.extend(system::quick(s));
    found.extend(system::shadow(&s.root));
    found.extend(system::changeable(s, system::run_by(system::root_cron_programs(&s.root))));
    let own = System { home: "/root".into(), uid: 0, ..s.clone() };
    found.extend(present::startup(&own, &packages));
    found.extend(present::pam(s, &packages));
    found.extend(special::find(closed, &Skip::new(&s.home)).0.iter().filter_map(|p| p.judge(&packages)));
    if !unread.is_empty() {
        found.extend(present::changed(&packages, Some(unread)).0);
    }
    (found, system::filters(&s.root))
}

/// Says that nothing keeps the network out, if there is something to get to.
fn firewall(found: &[Weak], filters: Option<bool>) -> Option<Weak> {
    let ports = found.iter().filter(|w| w.key.starts_with("port ")).count();
    // Nothing is said when the rules weren't read.
    (ports > 0 && filters == Some(false)).then(|| Weak {
        key: "firewall".into(),
        level: Level::Weak,
        what: format!("no firewall is on, and {ports} {} open to the network", if ports == 1 { "port is" } else { "ports are" }),
        why: "In a café or at work, everyone in the same network can reach these programs. At home, the router keeps the internet out, but not other devices.".into(),
        fix: "turn one on, such as ufw. If you log in over SSH, let that in first, with the port of your server: sudo ufw limit 22/tcp. Then: sudo ufw default deny incoming && sudo ufw enable".into(),
    })
}

/// What earlier scans saw, and what the user knows. Kept in a file of its own, which the guard
/// only reads.
#[derive(Default)]
pub struct Baseline {
    pub ts: Option<i64>,
    /// When a scan last had root.
    root_ts: Option<i64>,
    /// Open findings, and whether root was needed to see them.
    seen: Vec<(bool, Weak)>,
    /// What the user said is fine, by key.
    known: BTreeMap<String, String>,
    /// Programs that give extra rights, and how each looked.
    pub special: Vec<(String, String)>,
}

pub const FILE: &str = "audit";

impl Baseline {
    /// `dir` is the directory of the history.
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

    /// Marks findings as known. Returns those it knew nothing about.
    fn accept(&mut self, ids: &[&str]) -> Vec<String> {
        let all = ids.contains(&"all");
        let (known, seen): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.seen).into_iter().partition(|(_, w)| ids.contains(&&*w.id()) || all && w.level == Level::Look);
        let missing = ids.iter().filter(|i| **i != "all" && !known.iter().any(|(_, w)| w.id() == **i));
        let missing = missing.map(|i| i.to_string()).collect();
        self.seen = seen;
        self.known.extend(known.into_iter().map(|(_, w)| (plain(&w.key), w.what)));
        missing
    }
}

type Done = Result<(), Box<dyn Error>>;

/// Runs `rasd audit` with the words after it.
pub fn command(args: &[&str]) -> Done {
    let dir = || store::default_dir().ok_or("no home directory; set RASD_DIR");
    match args {
        [] => run(&dir()?, false),
        ["--brief"] => run(&dir()?, true),
        ["last"] => {
            let b = Baseline::read(&dir()?)?;
            let ts = b.ts.ok_or("there was no scan yet: rasd audit")?;
            let color = io::stdout().is_terminal();
            print(&format!("From the scan of {}\n\n{}", time::format(ts), show(&b, None, b.known.len(), width(color), color)));
            Ok(())
        }
        ["--as-root"] => as_root(),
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
        _ => Err("use rasd audit, or rasd audit last, accept <code>, known, or forget <code>".into()),
    }
}

fn print(text: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

/// How wide the terminal is.
fn columns() -> usize {
    // SAFETY: an all-zero winsize is valid, and TIOCGWINSZ fills it in.
    unsafe {
        let mut s: libc::winsize = std::mem::zeroed();
        libc::ioctl(1, libc::TIOCGWINSZ, &mut s);
        s.ws_col.into()
    }
}

fn width(person: bool) -> usize {
    if person { columns().clamp(60, 110) } else { 110 }
}

/// When the last scan was, and what of it is open. `dir` is the directory of the history.
pub fn last(dir: &Path) -> Option<(i64, String)> {
    let b = Baseline::read(dir).ok()?;
    Some((b.ts?, summary(&b)))
}

fn summary(b: &Baseline) -> String {
    let n = |level| b.seen.iter().filter(|s| s.1.level == level).count();
    let weak = n(Level::Weak);
    format!("{} serious, {weak} weak {}, {} to look over", n(Level::Serious), if weak == 1 { "spot" } else { "spots" }, n(Level::Look))
}

/// Lets everything else on the computer go first.
fn be_nice() {
    // SAFETY: only changes how much this process gets to run.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) };
}

fn of_user() -> Result<System, Box<dyn Error>> {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty()).ok_or("HOME isn't set")?;
    // SAFETY: reads who runs this.
    Ok(System { root: "/".into(), home: home.into(), uid: unsafe { libc::geteuid() } })
}

/// `brief` asks nothing and prints one line, as for a setup.
fn run(dir: &Path, brief: bool) -> Done {
    let s = of_user()?;
    if s.uid == 0 && std::env::var_os("SUDO_UID").is_some_and(|u| u != "0") {
        return Err("run rasd audit as yourself; it asks for sudo where it needs it".into());
    }
    let person = !brief && io::stdin().is_terminal() && io::stdout().is_terminal();
    let mut before = Baseline::read(dir)?;
    be_nice();
    if person {
        print("Looking at the system. This reads, and changes nothing…");
    }
    let start = Instant::now();
    let mut scan = scan(&s);
    let took = start.elapsed().as_secs_f64();
    if person {
        print("\r\x1b[K");
    }
    let mut root = None;
    if s.uid == 0 {
        root = Some(scan_as_root(&s, Vec::new(), &[]));
    } else if person {
        print(&format!("Looked in {took:.0} s. The rest needs root: sudo rules, empty passwords, the firewall's rules, root's own\nscheduled jobs and SSH keys, and {} closed folders.\nThat part also only reads, and hands what it finds back to this one.\n", scan.closed.len()));
        if ask("Look at that too, by running this Rasd with sudo?", false)? {
            root = with_sudo(&scan).map_err(|e| print(&format!("That didn't work: {e}\n"))).ok();
        }
    }
    let as_root = root.is_some();
    // Without root, what rasd setup leaves to read says it.
    let filters = root.as_ref().and_then(|r| r.1).or_else(|| crate::ways::firewall::Firewall::read()?.on(&crate::ways::firewall::links()));
    if as_root {
        if scan.missed.iter().any(|m| m.starts_with(SSH)) {
            scan.missed.retain(|m| !m.starts_with(SSH));
            scan.checked.push(SSH.into());
        }
        scan.checked.push("sudo rules, empty passwords, root's scheduled jobs and SSH keys, closed folders".into());
        scan.checked.extend(filters.map(|_| "the firewall's rules".to_string()));
    } else {
        scan.missed.push(format!("without root: sudo rules, empty passwords, the firewall's rules, root's scheduled jobs and SSH keys, {} closed folders", scan.closed.len()));
    }
    scan.found.extend(firewall(&scan.found, filters));
    let mut found: Vec<(bool, Weak)> = scan.found.drain(..).map(|w| (false, w)).collect();
    match root {
        Some((more, _)) => found.extend(more.into_iter().map(|w| (true, w))),
        // What only root can see is still there, as far as anyone knows.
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
    print(&(show(&now, old.as_ref(), hidden, width(person), person) + &reach(&now, &scan, width(person), person)));
    if !now.seen.is_empty() && person {
        print("\nIs some of this fine? Type the codes to stop showing them, or all for everything under LOOK OVER. Enter for none.\n> ");
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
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

/// Enter means no.
fn ask(question: &str, usual: bool) -> io::Result<bool> {
    print(&format!("{question} {} ", if usual { "[Y/n]" } else { "[y/N]" }));
    let mut answer = String::new();
    let any = io::stdin().read_line(&mut answer)? > 0;
    Ok(match answer.trim() {
        "" => usual && any,
        a => a.eq_ignore_ascii_case("y") || a.eq_ignore_ascii_case("yes"),
    })
}

/// Has the part that needs root done by a second Rasd, which gets a list of what to look into and
/// writes what it found.
fn with_sudo(scan: &Scan) -> Result<(Vec<Weak>, Option<bool>), Box<dyn Error>> {
    let exe = std::env::current_exe()?;
    if !crate::guard::programs::only_root_writes(&exe) {
        print("This runs Rasd itself as root, from a file that you, and so any program of yours, can change.\n");
    }
    print(&format!("$ sudo {} audit --as-root\n", quote(&exe.to_string_lossy())));
    let mut child = Command::new("/usr/bin/sudo").arg("--").arg(exe).args(["audit", "--as-root"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let list = |kind: &str, all: &[PathBuf]| all.iter().map(|p| format!("{kind}\t{}\n", p.display())).collect::<String>();
    let text = list("closed", &scan.closed) + &list("unread", &scan.unread);
    let mut to = child.stdin.take().ok_or("no way to talk to it")?;
    // It reads all of it before it writes anything.
    let sent = to.write_all(text.as_bytes());
    drop(to);
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err("sudo didn't run it".into());
    }
    sent?;
    let (mut found, mut filters, mut complete) = (Vec::new(), None, false);
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        match line.split_once('\t') {
            Some(("found", w)) => found.extend(Weak::parse(w)),
            Some(("filters", f)) => filters = Some(f == "yes"),
            Some(("end", _)) => complete = true,
            _ => {}
        }
    }
    if complete { Ok((found, filters)) } else { Err("it ended early".into()) }
}

/// The part of a scan that runs with root. It writes to nothing but its output.
fn as_root() -> Done {
    let mut s = of_user()?;
    if s.uid != 0 {
        return Err("this part needs root; use rasd audit".into());
    }
    s.uid = std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok()).unwrap_or(0);
    be_nice();
    let (mut closed, mut unread) = (Vec::new(), Vec::new());
    for line in io::read_to_string(io::stdin())?.lines() {
        match line.split_once('\t') {
            Some(("closed", p)) => closed.push(PathBuf::from(p)),
            Some(("unread", p)) => unread.push(PathBuf::from(p)),
            _ => {}
        }
    }
    let (found, filters) = scan_as_root(&s, closed, &unread);
    let mut out: String = found.iter().map(|w| format!("found\t{}\n", w.line())).collect();
    out += filters.map_or("", |f| if f { "filters\tyes\n" } else { "filters\tno\n" });
    print(&(out + "end\t\n"));
    Ok(())
}

/// Breaks text into lines that fit. The first starts after `first`, the rest are moved in as far.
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

/// `old` are the keys of what was open at the last scan, if there was one.
fn show(now: &Baseline, old: Option<&HashSet<String>>, hidden: usize, width: usize, color: bool) -> String {
    let mut out = String::new();
    for (level, title, code) in [
        (Level::Serious, "SERIOUS", "1;31"),
        (Level::Weak, "WEAK SPOTS", "1;33"),
        (Level::Look, "LOOK OVER: fine if you know it", "1"),
    ] {
        let some: Vec<&(bool, Weak)> = now.seen.iter().filter(|s| s.1.level == level).collect();
        if some.is_empty() {
            continue;
        }
        out += &format!("{}\n", paint(color, code, title));
        for (i, (_, w)) in some.iter().enumerate() {
            let new = old.is_some_and(|o| !o.contains(&plain(&w.key)));
            let what = plain(&w.what);
            out += &wrap(&format!("  {}  ", w.id()), &if new { format!("NEW: {what}") } else { what }, width);
            if level != Level::Look {
                out += &wrap("         fix  ", &plain(&w.fix), width.max(100));
            }
            // Said once for all that have the same reason.
            if some.get(i + 1).is_none_or(|n| n.1.why != w.why) {
                out += &wrap("         why  ", &plain(&w.why), width);
            }
        }
        out.push('\n');
    }
    if now.seen.is_empty() {
        out += "Nothing found.\n\n";
    }
    if hidden > 0 {
        out += &format!("{hidden} more {} accepted as known: rasd audit known\n\n", if hidden == 1 { "was" } else { "were" });
    }
    out
}

/// How far a scan got.
fn reach(now: &Baseline, scan: &Scan, width: usize, color: bool) -> String {
    let mut out = format!("{}\n", paint(color, "1", "CHECKED"));
    scan.checked.iter().for_each(|c| out += &wrap("  ", c, width));
    if !scan.missed.is_empty() {
        out += &format!("{}\n", paint(color, "1", "NOT CHECKED"));
        scan.missed.iter().for_each(|c| out += &wrap("  ", c, width));
        if let Some(ts) = now.root_ts.filter(|_| scan.missed.iter().any(|m| m.starts_with("without root"))) {
            out += &format!("  Last checked with root on {}. What that found is still listed above.\n", time::format(ts));
        }
    }
    out += "\nThis doesn't prove that the system is clean: malware with root can hide from any program on it.\n";
    out += "From now on, the guard tells when something is added to this. rasd alerts shows what it watches.\n";
    out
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
    fn says_what_is_new_and_each_reason_once() {
        let now = Baseline { seen: vec![(false, weak("a", Level::Weak)), (false, weak("b", Level::Weak))], ..Default::default() };
        let text = show(&now, Some(&HashSet::from(["a".to_string()])), 1, 80, false);
        assert_eq!(text.matches("NEW: ").count(), 1);
        assert_eq!(text.matches("because").count(), 1);
        assert!(text.contains("1 more was accepted"));
        assert_eq!(wrap("a: ", "bb cc dd", 8), "a: bb cc\n   dd\n");
    }
}
