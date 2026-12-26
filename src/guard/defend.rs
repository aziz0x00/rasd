//! What an agent may do about an attack, which is to hold it, never to end or delete anything: it
//! can freeze the process behind one of its alerts, and set aside a file that is new and starts by
//! itself, or a program in an odd place. Both can be undone, and only by the person.
//!
//! The agent may be fooled, so what it names is checked here against what the alerts say. It is done
//! only where the person said so in setup, and otherwise written down.

use super::{Finding, ask, numbered, pause, plain, programs, startup};
use crate::{agent, time};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The line in root's settings that lets the agent act, and not only say what it would do.
pub const SWITCH: &str = "may-defend";
/// Actions in one answer.
const AT_ONCE: usize = 3;
/// Where files are set aside, each with a note of where it was.
const ASIDE: &str = "aside";
/// Among what the guard keeps: the new startup files that it told of, and what they start.
const NEW: &str = "new-files";
/// And the files that were put back, which aren't moved again.
const PUT_BACK: &str = "put-back";
const LINES: usize = 300;
/// Programs that a person works in, or that are in the middle of something. Frozen, they would take
/// the work with them, also where they were only started by the process of an alert.
const APPS: &[&str] = &[
    "tmux", "tmux: server", "screen", "zellij", "kitty", "alacritty", "foot", "ghostty", "wezterm-gui", "konsole",
    "gnome-terminal-server", "xterm", "st", "nvim", "vim", "vi", "emacs", "helix", "hx", "code", "codium", "cursor", "zed",
    "claude", "codex", "opencode", "pi", "crush", "ssh", "scp", "rsync", "firefox", "firefox-bin", "chromium", "chrome",
    "brave", "zen", "zen-bin", "idea", "pycharm", "clion",
];
/// A shell is what somebody works in too, but attacks run shells, so only the alert's own process counts.
const SHELLS: &[&str] = &["sh", "bash", "zsh", "fish", "dash", "nu", "ksh", "login", "su", "sudo", "doas"];
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Freeze(u64),
    Aside(PathBuf),
}

/// The actions in an answer, on the alerts in `numbers` only.
pub fn actions(answer: &str, numbers: &[u64]) -> Vec<Action> {
    let mut all = Vec::new();
    for line in answer.lines() {
        let line = line.trim().trim_start_matches(['*', '-', '>', '`', ' ']).trim_end_matches(['*', '`']);
        let line = line.split("</").next().unwrap_or(line).trim_end();
        let action = match line.split_once(' ') {
            Some(("FREEZE", n)) => n.trim_end_matches('.').parse().ok().filter(|n| numbers.contains(n)).map(Action::Freeze),
            Some(("ASIDE", path)) if path.starts_with('/') => Some(Action::Aside(path.into())),
            _ => None,
        };
        if let Some(action) = action.filter(|a| !all.contains(a) && all.len() < AT_ONCE) {
            all.push(action);
        }
    }
    all
}

/// Whether the person lets the agent act.
pub fn may() -> bool {
    agent::read_settings().lines().any(|l| l.trim() == SWITCH)
}

/// Does one, if it is allowed, and says in a sentence what came of it.
pub fn act(dir: &Path, numbers: &[u64], action: &Action, may: bool) -> String {
    let said = done(dir, numbers, action, may);
    // Told at once, whatever becomes of the agent's run.
    if acted(&said) {
        let check = "Agent".to_string();
        let _ = super::log::add_pause(dir, &Finding { ts: time::now(), check, text: said.clone() });
        tell(&said);
    }
    said
}

/// Whether a sentence of [`act`] says that something was done.
pub fn acted(said: &str) -> bool {
    said.starts_with("Froze ") || said.starts_with("Set aside ")
}

/// Says on the desktop what was done, with how to undo it.
fn tell(said: &str) {
    if cfg!(test) {
        return;
    }
    let child = Command::new("notify-send")
        .args(["-a", "Rasd", "-u", "critical", "--", "Rasd: your agent acted", said])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Ok(mut child) = child {
        let _ = std::thread::Builder::new().spawn(move || child.wait());
    }
}

fn done(dir: &Path, numbers: &[u64], action: &Action, may: bool) -> String {
    let alerts: Vec<(u64, Finding)> = numbered(dir).unwrap_or_default().into_iter().filter(|a| numbers.contains(&a.0)).collect();
    match action {
        Action::Freeze(n) => freeze(dir, &alerts, *n, may).unwrap_or_else(|why| format!("Didn't freeze for alert {n}: {why}.")),
        Action::Aside(path) => {
            let name = plain(&path.display().to_string());
            aside(dir, &alerts, path, may).unwrap_or_else(|why| format!("Didn't set {name} aside: {why}."))
        }
    }
}

fn freeze(dir: &Path, alerts: &[(u64, Finding)], n: u64, may: bool) -> Result<String, String> {
    let (_, finding) = alerts.iter().find(|a| a.0 == n).ok_or("there is no such alert here")?;
    let cause = super::causes(dir).remove(&ask::cause_line(finding)).ok_or("Rasd doesn't know which process it was")?;
    if !cause.runs() {
        return Err("it has ended".into());
    }
    let path = cause.path.clone().unwrap_or_default();
    // An update takes the file of a running program away, which makes nothing odd of it.
    let usual = |path: &str| programs::oddity(path.strip_suffix(" (deleted)").unwrap_or(path)).is_none();
    // A name alone isn't enough, as malware may borrow it.
    let worked_in = |names: &[&str], path: &str, among: &[&str]| usual(path) && names.iter().any(|name| among.contains(name));
    let file = |path: &str| path.strip_suffix(" (deleted)").unwrap_or(path).rsplit('/').next().unwrap_or_default().to_string();
    if worked_in(&[&cause.name, &file(&path)], &path, SHELLS) {
        return Err(format!("{} is a program that you work in", cause.name));
    }
    for pid in ask::family(&cause) {
        let (name, path) = (programs::name(pid), ask::exe(pid));
        if worked_in(&[&name, &file(&path)], &path, APPS) {
            return Err(format!("it would freeze {name}, a program that you work in"));
        }
    }
    let what = format!("{} {} ({})", cause.name, cause.pid, if path.is_empty() { "?" } else { &path });
    if !may {
        return Ok(format!("Would have frozen {}, but freezing isn't turned on for your agent.", plain(&what)));
    }
    let text = format!("Your agent froze {what} after alert {n}");
    let held = pause::hold(dir, &finding.check, &text, &[cause.pid])?;
    Ok(format!("Froze (rasd alerts continue {} lets it go on) {}", held.id, plain(&what)))
}

/// The lines of a list that the guard keeps, such as `ts\tpath`.
fn lines(dir: &Path, name: &str) -> Vec<(String, String, String)> {
    let text = fs::read_to_string(dir.join(name)).unwrap_or_default();
    let split = |l: &str| l.split_once('\t').and_then(|(a, l)| l.split_once('\t').map(|(b, c)| (a.into(), b.into(), c.into())));
    text.lines().filter_map(split).collect()
}

fn add_line(dir: &Path, name: &str, kind: &str, path: &str) {
    // Such a name can't be kept, and so it is never moved.
    if path.contains(['\n', '\t']) {
        return;
    }
    let text = fs::read_to_string(dir.join(name)).unwrap_or_default();
    let skip = text.lines().count().saturating_sub(LINES);
    let mut kept: String = text.lines().skip(skip).map(|l| format!("{l}\n")).collect();
    kept += &format!("{}\t{kind}\t{path}\n", time::now());
    let _ = super::write_private(&dir.join(name), &kept);
}

/// Notes a new startup file as it is told of. `guard` is the folder of the guard's records.
pub(crate) fn note_new(guard: &Path, path: &Path, starts: Option<&str>) {
    if let Some(path) = path.to_str() {
        add_line(guard, NEW, "new", path);
    }
    if let Some(program) = starts.filter(|p| p.starts_with('/')) {
        add_line(guard, NEW, "starts", program);
    }
}

/// Whether one of the alerts is about this file: that it is new, or that it is their program or what
/// their new file starts.
fn about(dir: &Path, alerts: &[(u64, Finding)], path: &str) -> (bool, bool) {
    let causes = super::causes(dir);
    let noted = lines(&dir.join("guard"), NEW);
    let at_once = |ts: &str| {
        let ts = ts.parse::<i64>().unwrap_or(0);
        alerts.iter().any(|(_, f)| f.check == startup::CHECK && f.ts.abs_diff(ts) <= 5)
    };
    let noted = |kind: &str| noted.iter().any(|l| l.1 == kind && l.2 == path && at_once(&l.0));
    let program = alerts.iter().any(|(_, f)| causes.get(&ask::cause_line(f)).is_some_and(|c| c.path.as_deref() == Some(path)));
    (noted("new"), program || noted("starts"))
}

fn aside(dir: &Path, alerts: &[(u64, Finding)], path: &Path, may: bool) -> Result<String, String> {
    let text = path.to_str().ok_or("its name can't be read")?;
    let meta = fs::symlink_metadata(path).map_err(|_| "it isn't there")?;
    // SAFETY: this can't fail.
    if meta.uid() != unsafe { libc::getuid() } || !(meta.is_file() || meta.is_symlink()) {
        return Err("it isn't a file of yours".into());
    }
    // Or a link in a folder above could make it another file.
    let parent = path.parent().ok_or("it is no file")?;
    if fs::canonicalize(parent).ok().as_deref() != Some(parent) || path.starts_with(dir) || text.contains(['\n', '\t']) {
        return Err("Rasd can't move that".into());
    }
    if lines(&dir.join("guard"), PUT_BACK).iter().any(|l| l.2 == text) {
        return Err("you put it back before".into());
    }
    let (new, program) = about(dir, alerts, text);
    // A program in an odd place can be run, unlike settings and keys.
    let odd = program && meta.is_file() && meta.mode() & 0o111 != 0 && programs::oddity(text).is_some();
    if !(new || odd) {
        return Err("only a new file that starts by itself, or a program in an odd place, that an alert is about".into());
    }
    let name = plain(text);
    if !may {
        return Ok(format!("Would have set {name} aside, but that isn't turned on for your agent."));
    }
    let folder = dir.join("guard").join(ASIDE);
    fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let id = format!("a{}", (1..).find(|i| !folder.join(format!("a{i}.note")).exists()).unwrap_or(0));
    // The note first, so that nothing is moved that nobody knows of.
    let note = folder.join(format!("{id}.note"));
    super::write_private(&note, &format!("{text}\n{}\n", time::now())).map_err(|e| e.to_string())?;
    if let Err(e) = moving(path, &folder.join(&id)) {
        let _ = fs::remove_file(note);
        return Err(e.to_string());
    }
    Ok(format!("Set aside (rasd alerts restore {id} puts it back) {name}"))
}

/// Moves a file or a link, never onto another, and leaves it where it was if that fails. Renaming
/// doesn't reach across file systems, as from /tmp, so there it is copied first.
fn moving(from: &Path, to: &Path) -> io::Result<()> {
    match rename_new(from, to) {
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
        done => return done,
    }
    let mut part = to.as_os_str().to_owned();
    part.push(".rasd-part");
    let part = PathBuf::from(part);
    let copied = match fs::read_link(from) {
        Ok(target) => std::os::unix::fs::symlink(target, &part),
        Err(_) => fs::copy(from, &part).and_then(|_| fs::File::open(&part)?.sync_all()),
    };
    let done = copied.and_then(|()| rename_new(&part, to)).and_then(|()| fs::remove_file(from));
    if done.is_err() {
        let _ = fs::remove_file(&part);
    }
    done
}

fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let text = |p: &Path| CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::other("a name with a zero byte"));
    let (from, to) = (text(from)?, text(to)?);
    // SAFETY: both are strings that end with a zero, and live through the call.
    match unsafe { libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Puts a file back where it was. Only for the person.
pub fn restore(dir: &Path, id: &str) -> Result<String, String> {
    let folder = dir.join("guard").join(ASIDE);
    let plain_id = id.strip_prefix('a').is_some_and(|n| n.parse::<u32>().is_ok());
    let note = plain_id.then(|| fs::read_to_string(folder.join(format!("{id}.note"))).ok()).flatten().ok_or("nothing was set aside under this name")?;
    let path = PathBuf::from(note.lines().next().unwrap_or_default());
    // A temporary folder may be gone by now.
    path.parent().map_or(Ok(()), fs::create_dir_all).map_err(|e| e.to_string())?;
    moving(&folder.join(id), &path).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => format!("something else is at {} now", path.display()),
        _ => e.to_string(),
    })?;
    let _ = fs::remove_file(folder.join(format!("{id}.note")));
    add_line(&dir.join("guard"), PUT_BACK, "file", &path.to_string_lossy());
    Ok(format!("{} is back.", path.display()))
}

#[cfg(test)]
mod tests {
    use super::super::note;
    use std::os::unix::fs::PermissionsExt;
    use super::*;

    fn add(dir: &Path, check: &str, text: String) {
        note(dir, &Finding { ts: time::now(), check: check.into(), text }).unwrap();
    }

    /// Whatever a fooled agent names, only what the guard noted as new, or an odd program that such
    /// a file starts, is moved, and it comes back as it was.
    #[test]
    fn a_fooled_agent_moves_only_what_the_alerts_are_about() {
        // In a temporary folder whatever TMPDIR says, as that is what makes a program there odd.
        let dir = Path::new("/var/tmp").canonicalize().unwrap().join(format!("rasd-defend-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (state, home) = (dir.join("state"), dir.join("home"));
        fs::create_dir_all(state.join("guard")).unwrap();
        fs::create_dir_all(&home).unwrap();
        let [unit, key, tool, link, spaced] = ["new.service", "id_key", "tool", "link", "id_key .service"].map(|n| home.join(n));
        for f in [&unit, &key, &tool, &spaced] {
            fs::write(f, "x").unwrap();
        }
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("new.service", &link).unwrap();
        add(&state, startup::CHECK, format!("New service of yours: {}", unit.display()));
        note_new(&state.join("guard"), &unit, tool.to_str());
        note_new(&state.join("guard"), &link, None);
        // Names that only stand in the text of an alert count for nothing.
        add(&state, startup::CHECK, format!("New service of yours: {}", spaced.display()));
        add(&state, "Devices", format!("New device as storage: {} (1234)", key.display()));
        note_new(&state.join("guard"), &spaced, None);
        let numbers = [1, 2, 3];
        let act = |p: &Path, may| act(&state, &numbers, &Action::Aside(p.into()), may);
        assert!(act(&key, true).starts_with("Didn't") && act(&home.join("other"), true).starts_with("Didn't"));
        assert!(act(Path::new("/etc/passwd"), true).starts_with("Didn't"));
        assert!(act(&unit, false).starts_with("Would have") && unit.exists());
        assert!(act(&unit, true).contains("restore a1") && !unit.exists());
        assert!(act(&link, true).contains("restore a2") && fs::symlink_metadata(&link).is_err());
        // In a temporary folder, which is odd, and started by the new unit.
        assert!(act(&tool, true).contains("restore a3") && !tool.exists());
        // What is put back stays, and nothing is put over what is there now.
        fs::write(&unit, "another").unwrap();
        assert!(restore(&state, "a1").unwrap_err().contains("something else"));
        fs::remove_file(&unit).unwrap();
        for id in ["a1", "a2", "a3"] {
            restore(&state, id).unwrap();
        }
        assert_eq!(fs::read_to_string(&unit).unwrap(), "x");
        assert_eq!(fs::metadata(&tool).unwrap().mode() & 0o777, 0o755);
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("new.service"));
        assert!(act(&unit, true).contains("you put it back"));
        assert!(restore(&state, "a1").is_err() && restore(&state, "../x").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The process behind an alert is frozen with the switch and left without it, and a shell that
    /// somebody works in is never frozen.
    #[test]
    fn freezes_the_process_of_an_alert_only() {
        let mut g = crate::guard::Guard::for_test("freeze");
        let dir = g.log.dir().parent().unwrap().to_path_buf();
        let start = |program: &str, args: &[&str]| std::process::Command::new(program).args(args).spawn().unwrap();
        let mut children = [start("sleep", &["60"]), start("bash", &["-c", "sleep 60; true"])];
        std::thread::sleep(std::time::Duration::from_millis(300));
        for (i, child) in children.iter().enumerate() {
            let suspect = crate::guard::cause::Suspect::of(child.id() as i32);
            g.blaming(suspect, |g| g.report("Programs", &format!("k{i}"), format!("odd program {i}")));
        }
        let pid = children[0].id() as i32;
        let state = || fs::read_to_string(format!("/proc/{pid}/stat")).unwrap().split(") ").nth(1).unwrap().chars().next().unwrap();
        let freeze = |n, may| act(&dir, &[1, 2], &Action::Freeze(n), may);
        let would = freeze(1, false);
        assert!(would.starts_with("Would have frozen sleep") && state() != 'T', "{would}");
        assert!(freeze(2, true).contains("you work in"), "{}", freeze(2, true));
        let said = freeze(1, true);
        assert!(said.starts_with("Froze (rasd alerts continue") && said.contains("sleep"), "{said}");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(state(), 'T');
        for held in pause::held(&dir) {
            pause::answer(&dir, &held.id, true).unwrap();
        }
        for child in &mut children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_actions() {
        let answer = "FREEZE 3\nFREEZE 9\nFREEZE all\nASIDE /tmp/x y</arg_value>\nASIDE relative\nKILL 3\nRESTORE a1\n**FREEZE 4**\n";
        assert_eq!(actions(answer, &[3, 4]), [Action::Freeze(3), Action::Aside("/tmp/x y".into()), Action::Freeze(4)]);
    }
}
