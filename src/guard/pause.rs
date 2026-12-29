use super::log::{self, write_private};
use super::{Cause, Finding, Guard, boot, programs};
use crate::{say, time};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

pub const SWITCH: &str = "/etc/rasd/pause";
pub const ON: &str = "# While this is here, Rasd pauses what deletes or encrypts files in masses, and asks.\non\n";
pub const HELD: &str = "held";
const LET_GO: &str = "let-go";
const DESKTOP: &[&str] = &[
    "systemd", "dbus-daemon", "dbus-broker", "dbus-broker-launch", "Xorg", "Xwayland", "gnome-shell", "plasmashell", "kwin_wayland", "kwin_x11",
    "Hyprland", "sway", "niri", "river", "labwc", "cosmic-comp", "pipewire", "wireplumber", "dunst", "mako", "swaync", "quickshell", "qs",
    "xdg-desktop-portal", "polkitd", "ssh-agent", "gpg-agent", "sddm", "gdm", "sshd", "sshd-session",
];
const ASK_AGAIN: f64 = 600.0;
const ROUNDS: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub id: String,
    pub ts: i64,
    pub check: String,
    pub text: String,
    pub all: Vec<(i32, u64)>,
    pub by: String,
}

impl Held {
    fn read(dir: &Path, id: &str) -> Option<Held> {
        let text = fs::read_to_string(dir.join("guard").join(HELD).join(id)).ok()?;
        let mut lines = text.lines();
        if lines.next()? != boot() {
            return None;
        }
        let (ts, check, text) = (lines.next()?.parse().ok()?, lines.next()?.into(), lines.next()?.into());
        let (mut all, mut by) = (Vec::new(), String::new());
        for (a, b) in lines.filter_map(|l| l.split_once(' ')) {
            match (a, a.parse(), b.parse()) {
                ("by", ..) => by = b.into(),
                (_, Ok(pid), Ok(start)) => all.push((pid, start)),
                _ => {}
            }
        }
        Some(Held { id: id.into(), ts, check, text, all, by })
    }

    fn save(&self, dir: &Path) -> io::Result<()> {
        let folder = dir.join("guard").join(HELD);
        fs::create_dir_all(&folder)?;
        let mut text = format!("{}\n{}\n{}\n{}\n", boot(), self.ts, log::plain(&self.check), log::plain(&self.text));
        self.all.iter().for_each(|(pid, start)| text += &format!("{pid} {start}\n"));
        if !self.by.is_empty() {
            text += &format!("by {}\n", log::plain(&self.by));
        }
        write_private(&folder.join(&self.id), &text)
    }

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

    fn family(&self) -> Vec<(i32, u64)> {
        let there: Vec<i32> = self.all.iter().filter(|(pid, start)| programs::started(*pid) == Some(*start)).map(|p| p.0).collect();
        family(&there).into_iter().filter_map(|p| Some((p, programs::started(p)?))).collect()
    }

    pub fn is_about(&self, f: &Finding) -> bool {
        f.check == self.check && f.text.starts_with(&log::plain(&self.text)) && f.ts.abs_diff(self.ts) < 60
    }

    pub fn has(&self, cause: &Cause) -> bool {
        self.all.contains(&(cause.pid, cause.start))
    }

    pub fn asked(&self) -> String {
        if self.by.is_empty() { String::new() } else { format!(", as {} asked", self.by) }
    }

    pub fn runs(&self) -> bool {
        self.all.iter().any(|(pid, start)| programs::started(*pid) == Some(*start))
    }
}

pub fn held(dir: &Path) -> Vec<Held> {
    let files = fs::read_dir(dir.join("guard").join(HELD)).into_iter().flatten().flatten();
    let names = files.filter_map(|e| e.file_name().into_string().ok()).filter(|n| !n.ends_with(".new"));
    let mut all: Vec<Held> = names.filter_map(|n| Held::read(dir, &n)).collect();
    all.sort_by_key(|h| h.ts);
    all
}

fn hold(dir: &Path, check: &str, text: &str, these: &[i32]) -> Result<Held, String> {
    let these: Vec<(i32, u64)> = these.iter().filter_map(|p| Some((*p, programs::started(*p)?))).collect();
    if was_let_go(dir, check, &these) {
        return Err("Left to run, as you let it go on before".into());
    }
    hold_for(dir, &Finding { ts: time::now(), check: check.into(), text: text.into() }, these, "")
}

fn was_let_go(dir: &Path, check: &str, these: &[(i32, u64)]) -> bool {
    let known = let_go(dir);
    these.iter().any(|p| known.contains(&(p.0, p.1, check.into())))
}

pub fn is_held(dir: &Path, who: (i32, u64)) -> bool {
    held(dir).iter().any(|h| h.all.contains(&who) && h.runs())
}

pub fn agent_may(dir: &Path, check: &str, who: (i32, u64)) -> bool {
    programs::started(who.0) == Some(who.1) && !was_let_go(dir, check, &[who]) && can_pause(who.0)
}

pub fn by_agent(dir: &Path, f: &Finding, who: (i32, u64), agent: &str) -> Result<Held, String> {
    let why = match () {
        _ if programs::started(who.0) != Some(who.1) => "Too late to pause",
        _ if was_let_go(dir, &f.check, &[who]) => "Left to run, as you let it go on before",
        _ if is_held(dir, who) => "It was paused already",
        _ => "",
    };
    let held = if why.is_empty() { hold_for(dir, f, vec![who], agent) } else { Err(why.into()) };
    let what = held.as_ref().map_or_else(String::clone, |h| format!("Paused {}", count(h.all.len())));
    let _ = log::add_pause(dir, &Finding { ts: time::now(), check: f.check.clone(), text: format!("{what}. {agent} asked for it: {}", f.text) });
    held
}

pub fn by_hand(dir: &Path, f: &Finding, cause: &Cause) -> Result<Held, String> {
    if !cause.runs() {
        return Err("Too late to pause".into());
    }
    let held = hold_for(dir, f, vec![(cause.pid, cause.start)], "")?;
    let text = format!("You paused {}: {}", count(held.all.len()), f.text);
    let _ = log::add_pause(dir, &Finding { ts: time::now(), check: f.check.clone(), text });
    Ok(held)
}

fn hold_for(dir: &Path, f: &Finding, all: Vec<(i32, u64)>, by: &str) -> Result<Held, String> {
    let Some((pid, start)) = all.first().copied() else { return Err("Too late to pause".into()) };
    if let Some(why) = refusal(&family(&all.iter().map(|p| p.0).collect::<Vec<_>>())) {
        return Err(why.into());
    }
    if let Some(h) = held(dir).into_iter().find(|h| all.iter().all(|p| h.all.contains(p))) {
        return Ok(h);
    }
    let mut h = Held { id: format!("{pid}-{start}"), ts: f.ts, check: f.check.clone(), text: f.text.clone(), all, by: by.into() };
    // First, so that it can't be left paused with nobody who knows of it.
    h.save(dir).map_err(|e| format!("Couldn't pause, as that can't be written down: {e}"))?;
    h.stop();
    let _ = h.save(dir);
    Ok(h)
}

fn let_go(dir: &Path) -> HashSet<(i32, u64, String)> {
    let text = fs::read_to_string(dir.join("guard").join(LET_GO)).unwrap_or_default();
    let mut lines = text.lines();
    if lines.next() != Some(boot()) {
        return HashSet::new();
    }
    let read = |line: &str| {
        let mut parts = line.splitn(3, ' ');
        Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, parts.next()?.into()))
    };
    lines.filter_map(read).collect()
}

/// Lets a paused program go on, or ends it, with all that it started. Only for the person's own
/// answer: nothing in Rasd decides that by itself.
pub fn answer(dir: &Path, id: &str, go_on: bool) -> io::Result<()> {
    let answered = || io::Error::other("it isn't paused any more");
    let held = Held::read(dir, id).ok_or_else(answered)?;
    let family = held.family();
    if go_on {
        let mut known = let_go(dir);
        known.retain(|p| programs::started(p.0) == Some(p.1));
        known.extend(family.iter().map(|p| (p.0, p.1, held.check.clone())));
        let lines: String = known.iter().map(|(pid, start, check)| format!("{pid} {start} {check}\n")).collect();
        write_private(&dir.join("guard").join(LET_GO), &format!("{}\n{lines}", boot()))?;
    }
    fs::remove_file(dir.join("guard").join(HELD).join(id)).map_err(|_| answered())?;
    for inside in self::held(dir).iter().filter(|h| h.all.iter().all(|p| family.contains(p))) {
        let _ = fs::remove_file(dir.join("guard").join(HELD).join(&inside.id));
    }
    // Children first, so that no parent sees one of them stopped, or starts another in its place.
    for (pid, start) in family.iter().rev() {
        let _ = signal(*pid, *start, if go_on { libc::SIGCONT } else { libc::SIGKILL });
    }
    let what = if go_on { "Was let go on" } else { "Was ended" };
    log::add_pause(dir, &Finding { ts: time::now(), check: held.check, text: format!("{what}: {}", held.text) })
}

fn signal(pid: i32, start: u64, signal: libc::c_int) -> io::Result<()> {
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

fn holds(pid: i32, what: impl Fn(&str) -> bool) -> bool {
    let open = fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
    open.filter_map(|e| fs::read_link(e.path()).ok()).any(|p| what(&p.to_string_lossy()))
}

pub(super) fn serves_files(pid: i32) -> bool {
    holds(pid, |p| p == "/dev/fuse")
}

fn refusal(all: &[i32]) -> Option<&'static str> {
    let user = unsafe { libc::getuid() };
    let me = std::process::id() as i32;
    let exe = |pid: i32| programs::exe(pid).filter(|e| super::identity::is_packaged(e));
    for &pid in all {
        if programs::uid(pid).is_some_and(|u| u != user) {
            return Some("Left to run, as part of it isn't yours");
        }
        if pid == me {
            return Some("Left to run, as Rasd is part of it");
        }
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

pub(super) fn can_pause(pid: i32) -> bool {
    refusal(&family(&[pid])).is_none()
}

pub fn is_on() -> bool {
    let path = Path::new(SWITCH);
    programs::only_root_writes(path) && fs::read_to_string(path).is_ok_and(|t| t.lines().any(|l| l.trim() == "on"))
}

#[derive(Default)]
pub struct Holding {
    asked: Arc<Mutex<HashMap<String, f64>>>,
    still: HashSet<(i32, u64)>,
}

impl Holding {
    pub fn slipped(&self) -> bool {
        self.still.iter().any(|p| !is_stopped(p.0) && programs::started(p.0) == Some(p.1))
    }

    pub fn look(&mut self, g: &mut Guard) {
        let Some(dir) = g.log.dir().parent().map(Path::to_path_buf) else { return };
        let before = std::mem::take(&mut self.still);
        for mut h in held(&dir) {
            if !h.runs() {
                let _ = fs::remove_file(dir.join("guard").join(HELD).join(&h.id));
                continue;
            }
            let known = h.all.len();
            if h.family().iter().any(|p| !is_stopped(p.0)) {
                h.stop();
                if Held::read(&dir, &h.id).is_none() {
                    h.family().iter().rev().for_each(|(pid, start)| drop(signal(*pid, *start, libc::SIGCONT)));
                    continue;
                }
                let _ = (h.all.len() > known).then(|| h.save(&dir));
                let slipped = h.all.iter().any(|p| before.contains(p) && programs::started(p.0) == Some(p.1));
                let text = format!("Something let a paused program go on without your answer, and it was paused again: {}", h.text);
                if slipped {
                    g.urgent = true;
                    g.report(&h.check.clone(), &format!("let go {} {}", boot(), h.id), text);
                    g.urgent = false;
                }
            }
            self.still.extend(h.all.iter().filter(|p| is_stopped(p.0)));
            let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
            if g.notify && asked.get(&h.id).is_none_or(|at| time::awake() >= *at) {
                asked.insert(h.id.clone(), f64::INFINITY);
                ask(&dir, &h, self.asked.clone());
            }
        }
    }
}

fn ask(dir: &Path, h: &Held, asked: Arc<Mutex<HashMap<String, f64>>>) {
    let (dir, h) = (dir.to_path_buf(), h.clone());
    let _ = std::thread::Builder::new().spawn(move || {
        let said = super::notifier()
            .args(["-a", "Rasd", "-u", "critical", "-A", "continue=Let it go on", "-A", "end=End it", "--"])
            .args([&format!("Rasd paused a program{}", h.asked()), &super::markup(&h.text)])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        let answered = match &said {
            Ok(said) if said.status.success() => String::from_utf8_lossy(&said.stdout).trim().to_string(),
            _ => {
                let text = format!("Rasd paused a program{}. Answer in Rasd, on the page of alerts: {}", h.asked(), h.text);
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
    pub(super) fn would_pause(&mut self, check: &str, text: &str) {
        self.urgent = true;
        let Some(suspect) = &self.suspect else { return };
        let (pid, start) = (suspect.pid, suspect.start);
        let now = programs::started(pid);
        let runs = now.is_some() && start.is_none_or(|s| now.is_some_and(|n| n.abs_diff(s) <= 1));
        let these = if runs { vec![pid] } else { Vec::new() };
        self.write_pause(check, text, &these, &format!("{check} {pid} {}", start.or(now).unwrap_or(0)));
    }

    pub(super) fn pause(&mut self, check: &str, text: &str, these: &[i32]) -> bool {
        self.urgent = true;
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
    fn what_it_would_pause_is_urgent() {
        use super::super::notice::{Grade, take_grade};
        let mut g = Guard::for_test("urgent");
        let dir = g.log.dir().parent().unwrap().to_path_buf();
        let tell = |g: &mut Guard, text: &str, urgent: bool| {
            g.blaming(Suspect::of(std::process::id() as i32), |g| {
                if urgent {
                    g.would_pause("x", text);
                }
                g.report("x", text, text.into())
            });
        };
        tell(&mut g, "a", true);
        tell(&mut g, "a", true);
        tell(&mut g, "b", false);
        g.strongly(true, |g| tell(g, "c", false));
        let grades: Vec<Grade> = super::super::findings(&dir).unwrap().iter().map(|f| take_grade(&dir, f).0).collect();
        assert_eq!(grades, [Grade::Urgent, Grade::Plain, Grade::Strong]);

        let me = std::process::id() as i32;
        let start = programs::started(me).unwrap();
        for (i, (noted, doer)) in [(None, Some((me, start))), (Some(start + 1), Some((me, start))), (Some(start + 2), None)].into_iter().enumerate() {
            let suspect = Suspect { start: noted, ..Suspect::of(me) };
            let text = format!("who {i}");
            g.blaming(suspect, |g| {
                g.would_pause("x", &text);
                g.report("x", &text, text.clone())
            });
            let f = super::super::findings(&dir).unwrap().pop().unwrap();
            assert_eq!(take_grade(&dir, &f), (Grade::Urgent, doer), "{noted:?}");
        }
    }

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
        let mut h = Held { id: "a".into(), ts: 1, check: "x".into(), text: "t".into(), all: vec![(all[0], programs::started(all[0]).unwrap())], by: "Codex".into() };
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
        let again = hold(&dir, "x", "t", &[all[1]]).unwrap_err();
        assert!(again.starts_with("Left to run, as you let"), "{again}");
        let known = let_go(&dir);
        assert!(!known.is_empty() && known.iter().all(|p| p.2 == "x"), "what you let go for one reason may be paused for another");
        let h = holds(&g, &all);
        Held { id: "b".into(), all: vec![h.all[1]], ..h.clone() }.save(&dir).unwrap();
        Held { id: "c".into(), all: vec![(1, 1)], ..h }.save(&dir).unwrap();
        answer(&dir, "a", false).unwrap();
        assert_eq!(held(&dir).iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), ["c"], "an answer is for all that it covers");
        child.wait().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(all.iter().all(|p| programs::started(*p).is_none()));
        let said: Vec<String> = paused(&dir).unwrap().into_iter().map(|f| f.text).collect();
        assert_eq!(said, ["Was let go on: t", "Was ended: t"]);
    }

    #[test]
    fn an_agent_pauses_only_what_it_was_given() {
        let g = Guard::for_test("by-agent");
        let dir = g.log.dir().parent().unwrap();
        let (mut child, all) = some();
        let f = Finding { ts: time::now(), check: "x".into(), text: "t".into() };
        let who = (all[0], programs::started(all[0]).unwrap());
        assert_eq!(by_agent(dir, &f, (who.0, who.1 + 1), "Codex").unwrap_err(), "Too late to pause");
        let me = std::process::id() as i32;
        assert!(by_agent(dir, &f, (me, programs::started(me).unwrap()), "Codex").unwrap_err().starts_with("Left to run"));
        assert!(!agent_may(dir, "x", (who.0, who.1 + 1)) && held(dir).is_empty() && !is_stopped(who.0));
        if agent_may(dir, "x", who) {
            let h = by_agent(dir, &f, who, "Codex").unwrap();
            assert_eq!((h.all.len(), h.asked().as_str(), held(dir)), (4, ", as Codex asked", vec![h.clone()]));
            assert_eq!(by_agent(dir, &f, who, "Codex").unwrap_err(), "It was paused already");
            answer(dir, &h.id, true).unwrap();
            assert!(!agent_may(dir, "x", who) && agent_may(dir, "y", who));
            assert_eq!(by_agent(dir, &f, who, "Codex").unwrap_err(), "Left to run, as you let it go on before");
            assert!(paused(dir).unwrap().iter().any(|p| p.text == "Paused 4 processes. Codex asked for it: t"));
        }
        for (pid, start) in family(&all[..1]).into_iter().rev().filter_map(|p| Some((p, programs::started(p)?))) {
            let _ = signal(pid, start, libc::SIGKILL);
        }
        child.wait().unwrap();
    }

    #[test]
    fn leaves_rasd_alone() {
        assert_eq!(refusal(&[std::process::id() as i32]), Some("Left to run, as Rasd is part of it"));
    }
}
