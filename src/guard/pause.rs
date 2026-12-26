//! Holds a program still when it does great harm at that moment, and asks whether it may go on.
//! It is off until setup turns it on. Until then it is written down what would have been paused, so
//! that somebody can see how often that would happen, and whether it would have come in time.
//!
//! What is paused is kept in a file for each, so that it stays paused after the guard starts anew.
//! Whoever removes the file has the answer, and sends the signals: the guard for a button on the
//! notification, or `rasd` itself. So nothing is answered twice, and it works without the guard.

use super::log::{self, write_private};
use super::{Finding, Guard, boot, programs};
use crate::{say, time};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

/// Pausing what loses files in masses is on while this is there, with just this in it. Only root can put it there.
pub const SWITCH: &str = "/etc/rasd/pause";
pub const ON: &str = "# While this is here, Rasd pauses what deletes or encrypts files in masses, and asks.\non\n";
/// Where it is kept what is paused.
pub const HELD: &str = "held";
/// Where it is kept what was let go on, so that it isn't paused again.
const LET_GO: &str = "let-go";
/// Frozen, these would take the desktop with them, or the answer. What draws the screen or reads
/// the keyboard is known by the devices that it holds.
const DESKTOP: &[&str] = &[
    "systemd", "dbus-daemon", "dbus-broker", "dbus-broker-launch", "Xorg", "Xwayland", "gnome-shell", "plasmashell", "kwin_wayland", "kwin_x11",
    "Hyprland", "sway", "niri", "river", "labwc", "cosmic-comp", "pipewire", "wireplumber", "dunst", "mako", "swaync", "quickshell", "qs",
    "xdg-desktop-portal", "polkitd", "ssh-agent", "gpg-agent", "sddm", "gdm", "sshd", "sshd-session",
];
/// Seconds after which it is asked again, if a notification was closed without an answer.
const ASK_AGAIN: f64 = 600.0;
/// Rounds in which children that were started meanwhile are looked for.
const ROUNDS: usize = 20;

/// A program that is paused, with all that it started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The name of its file.
    pub id: String,
    pub ts: i64,
    pub check: String,
    pub text: String,
    /// The process ids and when they started, the first one being the program.
    pub all: Vec<(i32, u64)>,
}

impl Held {
    fn read(dir: &Path, id: &str) -> Option<Held> {
        let text = fs::read_to_string(dir.join("guard").join(HELD).join(id)).ok()?;
        let mut lines = text.lines();
        // Process ids mean nothing after a restart of the computer.
        if lines.next()? != boot() {
            return None;
        }
        let (ts, check, text) = (lines.next()?.parse().ok()?, lines.next()?.into(), lines.next()?.into());
        let all = lines.filter_map(|l| l.split_once(' ')).filter_map(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?))).collect();
        Some(Held { id: id.into(), ts, check, text, all })
    }

    fn save(&self, dir: &Path) -> io::Result<()> {
        let folder = dir.join("guard").join(HELD);
        fs::create_dir_all(&folder)?;
        let mut text = format!("{}\n{}\n{}\n{}\n", boot(), self.ts, log::plain(&self.check), log::plain(&self.text));
        self.all.iter().for_each(|(pid, start)| text += &format!("{pid} {start}\n"));
        write_private(&folder.join(&self.id), &text)
    }

    /// Stops all of them, and what they started. A child can be made while its parent is being
    /// stopped, so it is looked again until there is none.
    fn stop(&mut self) {
        for _ in 0..ROUNDS {
            let more: Vec<_> = self.family().into_iter().filter(|p| !self.all.contains(p)).collect();
            self.all.extend(&more);
            for (pid, start) in self.all.iter().filter(|p| !is_stopped(p.0)) {
                let _ = signal(*pid, *start, libc::SIGSTOP);
            }
            if more.is_empty() {
                break;
            }
        }
    }

    /// Those of them that still are there, and all that they started.
    fn family(&self) -> Vec<(i32, u64)> {
        let there: Vec<i32> = self.all.iter().filter(|(pid, start)| programs::started(*pid) == Some(*start)).map(|p| p.0).collect();
        family(&there).into_iter().filter_map(|p| Some((p, programs::started(p)?))).collect()
    }

    /// Whether this is the alert that it was paused for. An origin can be told at its end.
    pub fn is_about(&self, f: &Finding) -> bool {
        f.check == self.check && f.text.starts_with(&log::plain(&self.text)) && f.ts.abs_diff(self.ts) < 60
    }

    pub fn runs(&self) -> bool {
        self.all.iter().any(|(pid, start)| programs::started(*pid) == Some(*start))
    }
}

/// What is paused now, the oldest first. `dir` is the directory of the history.
pub fn held(dir: &Path) -> Vec<Held> {
    let files = fs::read_dir(dir.join("guard").join(HELD)).into_iter().flatten().flatten();
    let names = files.filter_map(|e| e.file_name().into_string().ok()).filter(|n| !n.ends_with(".new"));
    let mut all: Vec<Held> = names.filter_map(|n| Held::read(dir, &n)).collect();
    all.sort_by_key(|h| h.ts);
    all
}

/// Freezes these processes with all that they started, until somebody answers. `dir` is the
/// directory of the history, and `text` says why, for whoever has to decide. It can be called from
/// outside of the guard, which then keeps them frozen and asks about them. If it refuses, nothing
/// was frozen, and it says why. Whether it is allowed at all is for the caller to know: each kind
/// of pausing has a switch of its own that only root can turn, as `is_on` is for lost files.
pub fn hold(dir: &Path, check: &str, text: &str, these: &[i32]) -> Result<Held, String> {
    let all: Vec<(i32, u64)> = these.iter().filter_map(|p| Some((*p, programs::started(*p)?))).collect();
    let Some((pid, start)) = all.first().copied() else { return Err("Too late to pause".into()) };
    if let Some(why) = refusal(&family(these)) {
        return Err(why.into());
    }
    let known = let_go(dir);
    if all.iter().any(|p| known.contains(p)) {
        return Err("Left to run, as you let it go on before".into());
    }
    if let Some(h) = held(dir).into_iter().find(|h| all.iter().all(|p| h.all.contains(p))) {
        return Ok(h);
    }
    let mut h = Held { id: format!("{pid}-{start}"), ts: time::now(), check: check.into(), text: text.into(), all };
    // First, so that it can't be left paused with nobody who knows of it.
    h.save(dir).map_err(|e| format!("Couldn't pause, as that can't be written down: {e}"))?;
    h.stop();
    let _ = h.save(dir);
    Ok(h)
}

/// The processes that were let go on since the computer started.
fn let_go(dir: &Path) -> HashSet<(i32, u64)> {
    let text = fs::read_to_string(dir.join("guard").join(LET_GO)).unwrap_or_default();
    let mut lines = text.lines();
    if lines.next() != Some(boot()) {
        return HashSet::new();
    }
    lines.filter_map(|l| l.split_once(' ')).filter_map(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?))).collect()
}

/// Lets a paused program go on, or ends it, with all that it started. Only for the person's own
/// answer: nothing in Rasd decides that by itself.
pub fn answer(dir: &Path, id: &str, go_on: bool) -> io::Result<()> {
    let answered = || io::Error::other("it isn't paused any more");
    let held = Held::read(dir, id).ok_or_else(answered)?;
    let family = held.family();
    if go_on {
        // Before it runs again, so that it isn't paused for what it did already.
        let mut known = let_go(dir);
        known.retain(|p| programs::started(p.0) == Some(p.1));
        known.extend(&family);
        let lines: String = known.iter().map(|(pid, start)| format!("{pid} {start}\n")).collect();
        write_private(&dir.join("guard").join(LET_GO), &format!("{}\n{lines}", boot()))?;
    }
    fs::remove_file(dir.join("guard").join(HELD).join(id)).map_err(|_| answered())?;
    // Children first, so that no parent sees one of them stopped, or starts another in its place.
    for (pid, start) in family.iter().rev() {
        let _ = signal(*pid, *start, if go_on { libc::SIGCONT } else { libc::SIGKILL });
    }
    let what = if go_on { "Was let go on" } else { "Was ended" };
    log::add_pause(dir, &Finding { ts: time::now(), check: held.check, text: format!("{what}: {}", held.text) })
}

/// Sends a signal to this very process, and never to another one that got its number since.
fn signal(pid: i32, start: u64, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: the call takes no pointers, and a descriptor that it returns is owned right away.
    let process = unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd as libc::c_int)
    };
    if programs::started(pid) != Some(start) {
        return Err(io::ErrorKind::NotFound.into());
    }
    // SAFETY: the descriptor is open, and the call accepts a null pointer.
    match unsafe { libc::syscall(libc::SYS_pidfd_send_signal, process.as_raw_fd(), signal, std::ptr::null::<libc::siginfo_t>(), 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn is_stopped(pid: i32) -> bool {
    let stat = fs::read(format!("/proc/{pid}/stat")).unwrap_or_default();
    let state = stat.iter().rposition(|b| *b == b')').and_then(|at| stat.get(at + 2));
    matches!(state, Some(b'T' | b't'))
}

/// These processes and all that they started.
fn family(of: &[i32]) -> Vec<i32> {
    let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
    for p in programs::pids().unwrap_or_default() {
        if let Some(parent) = programs::parent(p) {
            children.entry(parent).or_default().push(p);
        }
    }
    let mut all = of.to_vec();
    let mut at = 0;
    while at < all.len() {
        for c in children.get(&all[at]).into_iter().flatten() {
            if !all.contains(c) {
                all.push(*c);
            }
        }
        at += 1;
    }
    all
}

/// Whether a process holds something open.
fn holds(pid: i32, what: impl Fn(&str) -> bool) -> bool {
    let open = fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
    open.filter_map(|e| fs::read_link(e.path()).ok()).any(|p| what(&p.to_string_lossy()))
}

/// Whether a process makes a mount's files, as those of an encrypted vault do.
pub(super) fn serves_files(pid: i32) -> bool {
    holds(pid, |p| p == "/dev/fuse")
}

/// Why a program must not be paused, with all that it started, if it must not.
fn refusal(all: &[i32]) -> Option<&'static str> {
    // SAFETY: this can't fail.
    let user = unsafe { libc::getuid() };
    let me = std::process::id() as i32;
    let exe = |pid: i32| programs::exe(pid).filter(|e| super::identity::is_packaged(e));
    for &pid in all {
        // One that ended meanwhile has none.
        if programs::uid(pid).is_some_and(|u| u != user) {
            return Some("Left to run, as part of it isn't yours");
        }
        if pid == me {
            return Some("Left to run, as Rasd is part of it");
        }
        // Any program can give itself a name, but not the file of a package.
        let is_desktop = || exe(pid).is_some_and(|e| DESKTOP.contains(&super::secrets::file_name(&e)));
        if holds(pid, |p| p.starts_with("/dev/input") || p.starts_with("/dev/dri/card")) || is_desktop() {
            return Some("Left to run, as the desktop needs it");
        }
        if serves_files(pid) {
            return Some("Left to run, as whoever opens the files that it serves would hang");
        }
    }
    let Ok(cgroup) = fs::read_to_string(format!("/proc/{}/cgroup", all[0])) else { return Some("Too late to pause") };
    (!cgroup.contains("/user.slice/")).then_some("Left to run, as it's a system service")
}

/// Whether a process could be paused with all that it started.
pub(super) fn can_pause(pid: i32) -> bool {
    refusal(&family(&[pid])).is_none()
}

/// Whether pausing what loses files in masses is turned on.
pub fn is_on() -> bool {
    let path = Path::new(SWITCH);
    programs::only_root_writes(path) && fs::read_to_string(path).is_ok_and(|t| t.lines().any(|l| l.trim() == "on"))
}

/// Keeps what is paused as it is.
#[derive(Default)]
pub struct Holding {
    /// Those that this guard has asked about, and when to ask again.
    asked: Arc<Mutex<HashMap<String, f64>>>,
    /// All that was seen standing still.
    still: HashSet<(i32, u64)>,
}

impl Holding {
    /// Whether something that should be paused runs.
    pub fn slipped(&self) -> bool {
        self.still.iter().any(|p| !is_stopped(p.0) && programs::started(p.0) == Some(p.1))
    }

    pub fn look(&mut self, g: &mut Guard) {
        let Some(dir) = g.log.dir().parent().map(Path::to_path_buf) else { return };
        let before = std::mem::take(&mut self.still);
        for mut h in held(&dir) {
            if !h.runs() {
                // Somebody else ended it.
                let _ = fs::remove_file(dir.join("guard").join(HELD).join(&h.id));
                continue;
            }
            let known = h.all.len();
            if h.family().iter().any(|p| !is_stopped(p.0)) {
                h.stop();
                // An answer may have come just then.
                if Held::read(&dir, &h.id).is_none() {
                    h.family().iter().rev().for_each(|(pid, start)| drop(signal(*pid, *start, libc::SIGCONT)));
                    continue;
                }
                let _ = (h.all.len() > known).then(|| h.save(&dir));
                // One in the middle of writing to a disk takes a moment to stop.
                let slipped = h.all.iter().any(|p| before.contains(p) && programs::started(p.0) == Some(p.1));
                let text = format!("Something let a paused program go on without your answer, and it was paused again: {}", h.text);
                if slipped {
                    g.report(&h.check.clone(), &format!("let go {} {}", boot(), h.id), text);
                }
            }
            self.still.extend(h.all.iter().filter(|p| is_stopped(p.0)));
            // Again after the guard started anew, as the buttons of an older one do nothing.
            let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
            if g.notify && asked.get(&h.id).is_none_or(|at| time::awake() >= *at) {
                asked.insert(h.id.clone(), f64::INFINITY);
                ask(&dir, &h, self.asked.clone());
            }
        }
    }
}

/// Asks on the desktop, and does what is answered there. Without an answer, it asks again later.
fn ask(dir: &Path, h: &Held, asked: Arc<Mutex<HashMap<String, f64>>>) {
    let (dir, h) = (dir.to_path_buf(), h.clone());
    let _ = std::thread::Builder::new().spawn(move || {
        let said = super::notifier()
            .args(["-a", "Rasd", "-u", "critical", "-A", "continue=Let it go on", "-A", "end=End it", "--"])
            .args(["Rasd paused a program", &super::markup(&h.text)])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        let answered = match &said {
            Ok(said) if said.status.success() => String::from_utf8_lossy(&said.stdout).trim().to_string(),
            // An older one knows no buttons.
            _ => {
                let text = format!("Rasd paused a program. Answer in Rasd, on the page of alerts: {}", h.text);
                super::notify(&Finding { ts: h.ts, check: h.check.clone(), text });
                String::new()
            }
        };
        if matches!(answered.as_str(), "continue" | "end") {
            if let Err(e) = answer(&dir, &h.id, answered == "continue") {
                say(&format!("can't do what was answered: {e}"));
            }
            return;
        }
        asked.lock().unwrap_or_else(|e| e.into_inner()).insert(h.id, time::awake() + ASK_AGAIN);
    });
}

impl Guard {
    /// Called while the process behind a sign that is strong enough is blamed. It only writes down.
    pub(super) fn would_pause(&mut self, check: &str, text: &str) {
        let Some(suspect) = &self.suspect else { return };
        let (pid, start) = (suspect.pid, suspect.start);
        // Another process can have the id by now.
        let now = programs::started(pid);
        let runs = now.is_some() && start.is_none_or(|s| now.is_some_and(|n| n.abs_diff(s) <= 1));
        let these = if runs { vec![pid] } else { Vec::new() };
        self.write_pause(check, text, &these, &format!("{check} {pid} {}", start.or(now).unwrap_or(0)));
    }

    /// Pauses these with all that they started, if that is turned on, or else writes it down.
    /// Returns whether it paused them.
    pub(super) fn pause(&mut self, check: &str, text: &str, these: &[i32]) -> bool {
        let first = these.iter().find_map(|p| Some((*p, programs::started(*p)?)));
        let who = first.or(self.suspect.as_ref().map(|s| (s.pid, s.start.unwrap_or(0)))).unwrap_or_default();
        let key = format!("{check} {} {}", who.0, who.1);
        let Some(dir) = self.log.dir().parent().filter(|_| self.pauses).map(Path::to_path_buf) else {
            self.write_pause(check, text, these, &key);
            return false;
        };
        let (held, what) = match hold(&dir, check, text, these) {
            Ok(h) => (true, format!("Paused {}", count(h.all.len()))),
            Err(why) => (false, why),
        };
        if let Err(e) = self.log.add_pause(&Finding { ts: time::now(), check: check.into(), text: format!("{what}: {text}") }) {
            say(&format!("can't write down what was paused: {e}"));
        }
        held
    }

    /// Writes down what pausing these would have come to, once.
    fn write_pause(&mut self, check: &str, text: &str, these: &[i32], key: &str) {
        let key = format!("{} {key}", boot());
        if self.log.memory.get("not paused", &key).is_some() {
            return;
        }
        let all = family(these);
        let refused = if these.is_empty() { Some("Too late to pause") } else { refusal(&all) };
        let what = refused.map_or_else(|| format!("Would have paused {}", count(all.len())), String::from);
        match self.log.add_pause(&Finding { ts: time::now(), check: check.into(), text: format!("{what}: {text}") }) {
            Ok(_) => self.log.memory.remember("not paused", &key, time::now()),
            Err(e) => say(&format!("can't write down what would have been paused: {e}")),
        }
    }
}

fn count(n: usize) -> String {
    format!("{n} process{}", if n == 1 { "" } else { "es" })
}

#[cfg(test)]
mod tests {
    use super::super::cause::Suspect;
    use super::super::paused;
    use super::*;
    use std::process::{Child, Command};

    #[test]
    fn writes_down_what_it_would_have_paused() {
        let mut g = Guard::for_test("pause");
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;
        g.blaming(Suspect::of(pid), |g| {
            assert!(!g.pause("x", "a", &[pid]));
            g.would_pause("x", "a");
        });
        assert!(!is_stopped(pid));
        child.kill().unwrap();
        child.wait().unwrap();
        g.blaming(Suspect::of(pid), |g| g.would_pause("x", "b"));
        let all = paused(g.log.dir().parent().unwrap()).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all[0].text.ends_with(": a") && !all[0].text.starts_with("Too late"));
        assert_eq!(all[1].text, "Too late to pause: b");
        assert!(g.found().is_empty());
    }

    /// A shell with two children, of which one has a child of its own.
    fn some() -> (Child, Vec<i32>) {
        let child = Command::new("sh").args(["-c", "sleep 60 & sh -c 'sleep 60; true' & wait"]).spawn().unwrap();
        let ready = || family(&[child.id() as i32]).len() == 4;
        assert!((0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            ready()
        }));
        let all = family(&[child.id() as i32]);
        (child, all)
    }

    fn holds(g: &Guard, all: &[i32]) -> Held {
        let mut h = Held { id: "a".into(), ts: 1, check: "x".into(), text: "t".into(), all: vec![(all[0], programs::started(all[0]).unwrap())] };
        let dir = g.log.dir().parent().unwrap();
        h.stop();
        h.save(dir).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(all.iter().all(|p| is_stopped(*p)) && h.all.len() == all.len());
        assert_eq!(held(dir), [h.clone()]);
        h
    }

    #[test]
    fn pauses_all_of_it_until_the_answer() {
        let mut g = Guard::for_test("held");
        let dir = g.log.dir().parent().unwrap().to_path_buf();
        let (mut child, all) = some();
        let h = holds(&g, &all);
        // What another program lets go on is paused again, and that is told.
        let start = programs::started(all[2]).unwrap();
        signal(all[2], start, libc::SIGCONT).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!is_stopped(all[2]) && signal(all[2], start + 1, libc::SIGCONT).is_err());
        let mut holding = Holding::default();
        holding.still.extend(h.all);
        assert!(holding.slipped());
        holding.look(&mut g);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(is_stopped(all[2]) && g.found().len() == 1 && g.found()[0].contains("paused again"));
        answer(&dir, "a", true).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(all.iter().all(|p| !is_stopped(*p)) && held(&dir).is_empty());
        assert!(answer(&dir, "a", false).is_err() && child.try_wait().unwrap().is_none());
        // It was decided already, whoever asks for it.
        let again = hold(&dir, "x", "t", &[all[1]]).unwrap_err();
        assert!(again.starts_with("Left to run"), "{again}");
        holds(&g, &all);
        answer(&dir, "a", false).unwrap();
        child.wait().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(all.iter().all(|p| programs::started(*p).is_none()));
        let said: Vec<String> = paused(&dir).unwrap().into_iter().map(|f| f.text).collect();
        assert_eq!(said, ["Was let go on: t", "Was ended: t"]);
    }

    #[test]
    fn leaves_rasd_alone() {
        assert_eq!(refusal(&[std::process::id() as i32]), Some("Left to run, as Rasd is part of it"));
    }
}
