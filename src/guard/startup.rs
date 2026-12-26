//! Watches the places from which programs get started again after a restart or a new login.

use super::cause::Suspect;
use super::{Guard, identity, nix, settings};
use super::log::{plain, short};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

pub const CHECK: &str = "Startup";
const LOGIN_KEYS: &str = "list of keys that can log in";
/// What `systemd-run` makes to run something later.
const MADE_TIMER: &str = "timer made on the fly";
/// Units that start others.
const STARTERS: &[&str] = &[".timer", ".path", ".socket"];
const SHELL_FILE: &str = "shell startup file";
const MAX_FILE: u64 = 1 << 20;
const MAX_DEPTH: usize = 3;
/// How long after a new unit switching it on counts as a part of the same change.
const SAME_CHANGE: Duration = Duration::from_secs(600);
/// Time spent on one place before the other checks get their turn.
const LONGEST: Duration = Duration::from_millis(500);

/// What the files of the command are that alerts are passed to.
pub const COMMAND: &str = "command that alerts are passed to";

pub struct Place {
    pub path: PathBuf,
    /// What a file here is, in a sentence.
    pub what: &'static str,
}

/// The places Rasd watches. Most don't exist on any one machine.
pub fn places(root: &Path, home: &Path) -> Vec<Place> {
    let system = [
        ("etc/systemd/system", "system service"),
        ("etc/systemd/user", "service for every user"),
        ("usr/local/lib/systemd", "system service"),
        ("usr/lib/systemd/system", "system service"),
        ("usr/lib/systemd/user", "service for every user"),
        ("usr/lib/systemd/system-generators", "systemd generator"),
        ("etc/systemd/system-generators", "systemd generator"),
        ("etc/cron.d", "scheduled job"),
        ("etc/cron.hourly", "scheduled job"),
        ("etc/cron.daily", "scheduled job"),
        ("etc/cron.weekly", "scheduled job"),
        ("etc/cron.monthly", "scheduled job"),
        ("etc/crontab", "scheduled job"),
        ("etc/anacrontab", "scheduled job"),
        ("var/spool/cron", "scheduled job"),
        ("etc/crontabs", "scheduled job"),
        ("var/spool/cron/crontabs", "scheduled job"),
        ("var/spool/cron/atjobs", "job to run later"),
        ("var/spool/cron/tabs", "scheduled job"),
        ("var/spool/atjobs", "job to run later"),
        ("var/spool/atd", "job to run later"),
        ("etc/profile", "shell startup file"),
        ("etc/profile.d", "shell startup file"),
        ("etc/bash.bashrc", "shell startup file"),
        ("etc/zsh", "shell startup file"),
        ("etc/fish", "shell startup file"),
        ("etc/environment", "login settings file"),
        ("etc/xdg/autostart", "program started at login"),
        ("etc/ld.so.preload", "library loaded into every program"),
        ("etc/modules-load.d", "list of kernel modules to load"),
        ("etc/modprobe.d", "rule for loading kernel modules"),
        ("etc/ld.so.conf", "list of library folders"),
        ("etc/ld.so.conf.d", "list of library folders"),
        ("etc/rc.local", "script run at start"),
        ("etc/local.d", "script run at start"),
        ("etc/rc.common", "script run at start"),
        ("etc/init.d", "service script"),
        ("var/spool/at", "job to run later"),
        ("run/systemd/system", "system service until the next restart"),
        ("etc/NetworkManager/dispatcher.d", "script run when the network changes"),
        ("etc/update-motd.d", "script run at login"),
        ("etc/dnf/libdnf5-plugins/actions.d", "package manager hook"),
        ("etc/apt/apt.conf.d", "package manager setting"),
        ("etc/yum.repos.d", "list of package sources"),
        ("etc/zypp/repos.d", "list of package sources"),
        ("etc/apk/repositories", "list of package sources"),
        ("etc/apk/commit_hooks.d", "package manager hook"),
        ("usr/lib/zypp/plugins/commit", "package manager hook"),
        ("etc/pacman.d/hooks", "pacman hook"),
        ("etc/pacman.conf", "list of package sources"),
        ("etc/apt/sources.list", "list of package sources"),
        ("etc/apt/sources.list.d", "list of package sources"),
        ("etc/udev/rules.d", "device rule"),
        ("etc/rasd", "guard setting"),
        ("etc/sudoers", "sudo rule"),
        ("etc/sudoers.d", "sudo rule"),
        ("etc/doas.conf", "sudo rule"),
        ("etc/polkit-1/rules.d", "rule for rights (polkit)"),
        ("etc/pam.d", "login rule (PAM)"),
        ("usr/lib/pam.d", "login rule (PAM)"),
        ("usr/lib/security", "login module (PAM)"),
        ("usr/lib64/security", "login module (PAM)"),
        ("usr/lib/x86_64-linux-gnu/security", "login module (PAM)"),
    ];
    let user = [
        (".config/systemd/user", "service of yours"),
        (".local/share/systemd/user", "service of yours"),
        (".config/autostart", "program started at login"),
        (".config/environment.d", "login settings file"),
        (".bashrc", "shell startup file"),
        (".bash_profile", "shell startup file"),
        (".bash_login", "shell startup file"),
        (".bash_logout", "shell startup file"),
        (".profile", "shell startup file"),
        (".zshrc", "shell startup file"),
        (".zshenv", "shell startup file"),
        (".zprofile", "shell startup file"),
        (".zlogin", "shell startup file"),
        (".bash_aliases", "shell startup file"),
        (".config/fish/config.fish", "shell startup file"),
        (".config/fish/conf.d", "shell startup file"),
        (".xprofile", "shell startup file"),
        (".xinitrc", "shell startup file"),
        (".ssh/authorized_keys", LOGIN_KEYS),
        (".ssh/rc", "shell startup file"),
    ];
    let at = |base: &Path, list: &[(&str, &'static str)]| -> Vec<Place> {
        list.iter().map(|(p, what)| Place { path: base.join(p), what }).collect()
    };
    let mut all = at(root, &system);
    // SAFETY: always succeeds.
    let uid = unsafe { libc::getuid() };
    for made in ["run/systemd/transient".to_string(), format!("run/user/{uid}/systemd/transient")] {
        all.push(Place { path: root.join(made), what: MADE_TIMER });
    }
    all.extend(at(home, &user));
    // Where this is a link, what it leads to has a place of its own.
    all.retain(|p| !(p.path.ends_with("spool/cron/crontabs") && p.path.is_symlink()));
    // And one folder under two names, such as `/usr/lib64` and `/usr/lib`, is one place.
    let mut there = HashSet::new();
    all.retain(|p| fs::canonicalize(&p.path).map_or(true, |real| there.insert((real, p.what))));
    all
}

/// What to watch for one place.
#[derive(Default)]
pub struct Reach {
    pub dirs: BTreeSet<PathBuf>,
    /// Where links in the place lead. Dotfiles are often links to a folder of their own.
    targets: BTreeSet<PathBuf>,
}

impl Reach {
    /// When the place doesn't exist, its nearest parent tells when it appears.
    pub fn of(place: &Path) -> Self {
        let mut r = Reach::default();
        // The parent also tells when the place itself is replaced or removed.
        r.dirs.extend(place.ancestors().skip(1).find(|p| p.is_dir()).map(Path::to_path_buf));
        r.add(place, 0);
        r
    }

    fn add(&mut self, path: &Path, depth: usize) {
        let Ok(meta) = fs::symlink_metadata(path) else { return };
        if meta.is_symlink() {
            // What lies in `/usr` is watched as a place of its own.
            if let Ok(target) = fs::canonicalize(path)
                && !target.starts_with("/usr")
                && !target.starts_with("/dev")
                && self.targets.insert(target.clone())
            {
                self.dirs.extend(target.parent().map(Path::to_path_buf));
                if target.is_dir() {
                    self.add(&target, depth);
                }
            }
        } else if meta.is_dir() {
            self.dirs.insert(path.to_path_buf());
            if depth < MAX_DEPTH {
                for e in fs::read_dir(path).into_iter().flatten().flatten() {
                    if e.file_type().is_ok_and(|t| t.is_dir() || t.is_symlink()) {
                        self.add(&e.path(), depth + 1);
                    }
                }
            }
        }
    }

    /// Whether a change to `name` in `dir` can matter for a place.
    pub fn concerns(&self, place: &Path, dir: &Path, name: &str) -> bool {
        let changed = dir.join(name);
        changed.starts_with(place)
            || place.starts_with(&changed)
            || self.targets.iter().any(|t| changed.starts_with(t) || t.starts_with(&changed))
    }
}

/// Files that nothing loads, such as an editor's or a package manager's leftovers.
fn is_leftover(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
    let endings = ["~", ".swp", ".pacnew", ".pacsave", ".pacorig", ".dpkg-new", ".dpkg-tmp", ".dpkg-dist", ".dpkg-old"];
    let unit = path.components().any(|c| c.as_os_str() == "systemd")
        && !path.to_string_lossy().contains("-generators/");
    let units = ["service", "socket", "timer", "path", "mount", "automount", "target", "slice", "swap", "conf"];
    // rpm writes a file under a name like `x;6b2e3449` and then renames it.
    let unfinished = name.rsplit_once(';').is_some_and(|(_, n)| n.len() == 8 && n.bytes().all(|b| b.is_ascii_hexdigit()));
    name.starts_with('.')
        || unfinished
        || endings.iter().any(|e| name.ends_with(e))
        || unit && !path.extension().is_some_and(|e| units.iter().any(|u| *u == e))
}

/// Every file in a place with a fingerprint of what it holds. `None` if it can't be looked into.
pub fn scan(place: &Path) -> Option<BTreeMap<PathBuf, String>> {
    fn walk(path: &Path, depth: usize, out: &mut BTreeMap<PathBuf, String>) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else { return true };
        if meta.is_dir() {
            let Ok(entries) = fs::read_dir(path) else { return false };
            if depth < MAX_DEPTH {
                for e in entries.flatten() {
                    if !is_leftover(&e.path()) || e.file_type().is_ok_and(|t| t.is_dir()) {
                        walk(&e.path(), depth + 1, out);
                    }
                }
            }
            return true;
        }
        let print = if meta.is_symlink() {
            let target = fs::canonicalize(path).unwrap_or_default();
            let inside = if target.starts_with("/usr") { None } else { read(&target) };
            format!("link {} {}", target.display(), inside.map(hash).unwrap_or_default())
        } else if meta.is_file() {
            // A file that can't be read still shows that it changed.
            read(path).map_or_else(
                || format!("closed {} {} {}", meta.len(), meta.mtime(), meta.ino()),
                hash,
            )
        } else {
            return true;
        };
        out.insert(path.to_path_buf(), print);
        true
    }
    let mut out = BTreeMap::new();
    let real = fs::canonicalize(place).unwrap_or_else(|_| place.to_path_buf());
    let mut found = BTreeMap::new();
    if !walk(&real, 0, &mut found) {
        return None;
    }
    for (path, print) in found {
        let shown = path.strip_prefix(&real).map_or(path.clone(), |p| {
            if p.as_os_str().is_empty() { place.to_path_buf() } else { place.join(p) }
        });
        out.insert(shown, print);
    }
    Some(out)
}

pub fn hash(data: Vec<u8>) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn read(path: &Path) -> Option<Vec<u8>> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let f = File::options().read(true).custom_flags(flags).open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut data = Vec::new();
    f.take(MAX_FILE).read_to_end(&mut data).ok()?;
    Some(data)
}

pub enum Outcome {
    Done,
    /// Go on in a moment: a package manager is at work and may explain a change once it has
    /// finished, or there is more to look at than fits in one go.
    Later,
    /// The place can't be read without root.
    Closed,
}

/// Compares a place with what is remembered. With `wait`, changes that a running package manager
/// may explain are left for later.
pub fn check(g: &mut Guard, place: &Place, wait: bool) -> Outcome {
    let first = g.first_look(&place.path.to_string_lossy());
    let Some(now) = scan(&place.path) else { return check_closed(g, place, first, wait) };
    let mut later = false;
    let start = Instant::now();
    // Links last, so that a new unit is known before the link that switches it on.
    let (files, links): (Vec<_>, Vec<_>) = now.iter().partition(|(_, print)| !print.starts_with("link "));
    for (path, print) in files.into_iter().chain(links) {
        let name = path.to_string_lossy();
        let old = g.log.memory.get("file", &name).map(String::from);
        let shell = place.what == SHELL_FILE;
        // Units made on the fly come and go all day, but a timer is how something is made to run
        // later or again and again.
        if place.what == MADE_TIMER && !STARTERS.iter().any(|e| name.ends_with(e)) {
            continue;
        }
        let touched = match g.written.is_empty() {
            true => None,
            false => fs::metadata(path).ok().and_then(|m| g.written.remove(&m.ino())),
        };
        if old.as_deref() == Some(print.as_str()) {
            // A link's number is that of what it leads to, which is looked at itself.
            if let Some(changes) = touched
                && !g.learning
                && !print.starts_with("link ")
            {
                tell_undone(g, place, path, changes);
            }
            // Files that were known before their lines were remembered.
            if shell && g.log.memory.get("lines", &name).is_none() {
                remember_lines(g, path, &name);
            }
            continue;
        }
        if !g.learning && !(first && old.is_none()) {
            // Asking about packages is slow, and the other checks must go on.
            if start.elapsed() > LONGEST || g.stop.load(Ordering::Relaxed) {
                later = true;
                break;
            }
            let packaged = path.starts_with("/usr") || path.starts_with("/etc");
            if packaged && wait && packages_busy() && !is_urgent(path) {
                later = true;
                continue;
            }
            if !switches_on_reported(g, path) && !from_package(g, path) {
                let verb = if old.is_some() { "Changed" } else { "New" };
                let mut text = format!("{verb} {}: {name}", place.what);
                let unit = if place.what == MADE_TIMER { path.with_extension("service") } else { path.clone() };
                let program = started_by(&unit);
                if let Some(program) = &program {
                    text += &format!(", which starts {program}");
                }
                // Podman makes a timer to look after each container that asks for it.
                let health = place.what == MADE_TIMER
                    && program.as_deref() == Some("/usr/bin/podman")
                    && read(&unit).is_some_and(|t| String::from_utf8_lossy(&t).contains("healthcheck run"));
                if place.what == MADE_TIMER {
                    g.timers.insert(path.file_name().unwrap_or_default().to_string_lossy().into_owned());
                }
                let writer = g.writer(path);
                text += &written(writer.as_ref().map(|w| (&w.0, w.1.as_str())));
                // An alias or a setting added to a shell file runs nothing.
                let settings_only = shell && only_settings(g, path, &name);
                let told = match is_ours(path, g.log.dir().parent()) || settings_only || health {
                    true => g.note(CHECK, &format!("{name} {print}"), text),
                    // Whoever wrote it is shown as the cause, and changes nothing else.
                    false => match writer {
                        Some(w) => g.blaming(w.0, |g| g.report_again(CHECK, text)),
                        None => g.report_again(CHECK, text),
                    },
                };
                if !told {
                    continue;
                }
                // What an agent may set aside is noted apart, as the text of an alert can hold anything.
                if verb == "New" && !["guard setting", LOGIN_KEYS].contains(&place.what) {
                    super::defend::note_new(g.log.dir(), path, program.as_deref());
                }
                if let Ok(real) = fs::canonicalize(path) {
                    g.reported_units.insert(real, Instant::now());
                }
            }
        }
        g.log.memory.set("file", &name, print);
        if shell {
            remember_lines(g, path, &name);
        }
    }
    // Forget what is gone, so that it counts as new if it comes back.
    let names: BTreeSet<String> = now.keys().map(|p| plain(&p.to_string_lossy())).collect();
    for name in g.log.memory.names("file") {
        let own_folder = Path::new(&name) != place.path && g.log.memory.get("file", &name).is_some_and(|v| v.starts_with("closed folder "));
        if Path::new(&name).starts_with(&place.path) && !names.contains(&name) && !own_folder {
            g.log.memory.remove("file", &name);
            g.log.memory.remove("lines", &name);
        }
    }
    if later { Outcome::Later } else { Outcome::Done }
}

/// A unit made on the fly that starts something later, as the kernel saw it written.
pub struct Fleeting {
    /// Since when it is known, by `time::awake`.
    pub since: f64,
    pub name: String,
    /// Whoever asked for it, or else what wrote it.
    pub by: Suspect,
}

/// Whether a file of these names, the closest first, is such a unit.
pub fn is_made_timer(names: &[String]) -> bool {
    matches!(names, [unit, a, b, ..] if a == "transient" && b == "systemd" && STARTERS.iter().any(|e| unit.ends_with(e)))
}

/// Tells of units that had come and gone before their folder was looked at. `folders` are those
/// that they lie in.
pub fn tell_fleeting(g: &mut Guard, all: &mut Vec<Fleeting>, folders: &[PathBuf]) {
    // Longer than it takes until a change in a folder is looked at.
    const SETTLED: f64 = 3.0;
    let now = crate::time::awake();
    all.retain(|f| {
        if now - f.since < SETTLED {
            return true;
        }
        // One that is still there is told of like any other new file.
        if folders.iter().any(|d| d.join(&f.name).exists()) || g.timers.contains(&f.name) {
            return false;
        }
        let text = format!("A {MADE_TIMER} came and went within a moment: {}", f.name);
        // Podman's look after a container, and have its number for a name.
        let podman = f.by.parent.as_ref().is_some_and(|p| p.1 == "podman");
        let health = podman && f.name.len() > 64 && f.name.bytes().take(64).all(|b| b.is_ascii_hexdigit());
        match health || g.learning {
            true => g.note(CHECK, &format!("fleeting {}", f.name), text),
            false => g.blaming(f.by.clone(), |g| g.report_again(CHECK, text)),
        };
        false
    });
    if all.is_empty() {
        g.timers.retain(|name| folders.iter().any(|d| d.join(name).exists()));
    }
}

/// Where units made on the fly lie.
pub fn made_folders<'a>(places: impl Iterator<Item = &'a Place>) -> Vec<PathBuf> {
    places.filter(|p| p.what == MADE_TIMER).map(|p| p.path.clone()).collect()
}

/// The lines of a shell file that may run something, in their order, each by a few letters.
fn active_lines(path: &Path) -> Option<String> {
    // A file of one's own is often a link into a folder of them.
    let bytes = read(&fs::canonicalize(path).ok()?)?;
    // Nothing can be said about one that is too long to read to its end.
    if bytes.len() as u64 >= MAX_FILE {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let mark = |l: &str| Sha256::digest(l.as_bytes())[..12].iter().map(|b| format!("{b:02x}")).collect::<String>();
    // Only what the shell takes for space, so that nothing hides behind another kind of it.
    let lines = text.lines().map(|l| l.trim_matches([' ', '\t'])).filter(|l| !settings::runs_nothing(l));
    Some(lines.map(mark).collect::<Vec<_>>().join(" "))
}

fn remember_lines(g: &mut Guard, path: &Path, name: &str) {
    if let Some(lines) = active_lines(path) {
        g.log.memory.set("lines", name, &lines);
    }
}

/// Whether what could run something in a shell file is the same, in the same order, as when it was
/// last seen. A file that is new has nothing of the kind.
fn only_settings(g: &Guard, path: &Path, name: &str) -> bool {
    let before = g.log.memory.get("lines", name).unwrap_or_default();
    active_lines(path).is_some_and(|now| now == before)
}

/// A file that was written in a folder that only root can look into, as the kernel saw it. What it
/// holds isn't known. `path` is where it is.
pub fn tell_closed(g: &mut Guard, place: &Place, path: &Path, surely: bool, by: &str) {
    // `visudo` writes to the last kind before it puts it in place.
    if is_leftover(path) || path.extension().is_some_and(|e| e == "tmp") {
        return;
    }
    let (what, file, key) = (place.what, path.display(), format!("{} {}", path.display(), crate::time::now()));
    match (surely, packages_busy()) {
        (true, false) => g.report_again(CHECK, format!("Changed {what}: {file}{by}")),
        (true, true) => g.note(CHECK, &key, format!("Changed {what}: {file}{by}, while packages changed")),
        // An editor can open it like that and change nothing.
        (false, _) => {
            g.note(CHECK, &key, format!("Opened to be changed, {what}: {file}{by}"));
            return;
        }
    };
    // So that the folder isn't told of for the same.
    if let Ok(m) = fs::metadata(&place.path) {
        g.log.memory.set("file", &place.path.to_string_lossy(), &closed_print(&m));
    }
}

fn closed_print(m: &fs::Metadata) -> String {
    format!("closed folder {} {}", m.mtime(), m.ino())
}

/// A folder that only root can look into still tells when a file in it was added, renamed or removed.
fn check_closed(g: &mut Guard, place: &Place, first: bool, wait: bool) -> Outcome {
    let Ok(m) = fs::metadata(&place.path) else { return Outcome::Closed };
    let (name, print) = (place.path.to_string_lossy(), closed_print(&m));
    let old = g.log.memory.get("file", &name).map(String::from);
    if old.as_deref() == Some(&print) {
        return Outcome::Closed;
    }
    if !first && old.is_some() {
        if wait && packages_busy() {
            return Outcome::Later;
        }
        let text = format!("Changed {}: {name}", place.what);
        // An update of the folder's package puts files here anew, and which one changed can't be seen.
        let told = match package_updated(&name, m.ctime()) {
            true => g.note(CHECK, &format!("{name} {print}"), format!("{text}, while packages changed")),
            false => g.report_again(CHECK, text),
        };
        if !told {
            return Outcome::Closed;
        }
    }
    g.log.memory.set("file", &name, &print);
    Outcome::Closed
}

/// Seconds that may pass from a change until the package manager writes down what it did.
const PACKAGE_RUN: i64 = 900;

/// Whether the package that owns a folder was installed or updated at about this time. Other
/// packages don't count, so that any update at all doesn't hide what turns up here.
fn package_updated(folder: &str, at: i64) -> bool {
    let Owned::By(package) = owner(folder) else { return false };
    let near = |m: fs::Metadata| (-5..PACKAGE_RUN).contains(&(m.mtime() - at));
    let in_folder = |dir: &str| fs::read_dir(dir).into_iter().flatten().flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e));
    // pacman keeps `name-version-release` folders, dpkg `name.list` or `name:arch.list` files.
    let pacman = in_folder("/var/lib/pacman/local").filter(|(n, _)| n.rsplitn(3, '-').last() == Some(&package));
    let dpkg = in_folder("/var/lib/dpkg/info").filter(|(n, _)| n.strip_suffix(".list").is_some_and(|n| n.split(':').next() == Some(&package)));
    let rpm = || run("rpm", &["-q", "--qf", "%{INSTALLTIME}\n", &package]).filter(|r| r.0);
    let rpm_near = |(_, times): (bool, String)| times.lines().filter_map(|t| t.parse::<i64>().ok()).any(|t| (-PACKAGE_RUN..PACKAGE_RUN).contains(&(t - at)));
    pacman.chain(dpkg).any(|(_, e)| e.metadata().is_ok_and(near)) || rpm().is_some_and(rpm_near)
}

/// Whether a package manager is at work, as far as it shows. Until it is done, what it installs
/// may not be in its lists yet.
pub fn packages_busy() -> bool {
    Path::new("/var/lib/pacman/db.lck").exists()
        || ["/usr/lib/sysimage/rpm/.rpm.lock", "/var/lib/rpm/.rpm.lock"].iter().any(|f| locked(f))
        || Path::new("/var/lib/dpkg").exists() && runs_as_root(&["dpkg", "apt-get", "apt"])
        || Path::new("/lib/apk").exists() && runs_as_root(&["apk"])
}

/// Whether root runs a program of one of these names. Their locks can't be seen by others, and a
/// name alone could be taken by anyone.
fn runs_as_root(names: &[&str]) -> bool {
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    all.filter(|e| e.metadata().is_ok_and(|m| m.uid() == 0))
        .any(|e| fs::read_to_string(e.path().join("comm")).is_ok_and(|c| names.contains(&c.trim_end())))
}

/// Whether someone holds a lock on a file, which rpm does while it changes things.
fn locked(path: &str) -> bool {
    let Ok(file) = File::open(path) else { return false };
    // SAFETY: all zeros is a valid `flock`, and it asks about the whole file.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as libc::c_short;
    // SAFETY: an open file and a `flock` that lives through the call.
    let asked = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) };
    asked == 0 && lock.l_type != libc::F_UNLCK as libc::c_short
}

/// Places where packages don't put anything, so there is no reason to wait for one to finish.
fn is_urgent(path: &Path) -> bool {
    path.starts_with("/etc/systemd") || path.starts_with("/etc/ld.so.preload") || path.starts_with("/etc/rasd")
}

/// Whether this is a link that switches a unit on which was itself reported just now.
fn switches_on_reported(g: &mut Guard, path: &Path) -> bool {
    g.reported_units.retain(|_, at| at.elapsed() < SAME_CHANGE);
    let folder = path.parent().and_then(Path::extension);
    folder.is_some_and(|e| e == "wants" || e == "requires")
        && path.is_symlink()
        && fs::canonicalize(path).is_ok_and(|unit| g.reported_units.contains_key(&unit))
}

/// Whether this is one of Rasd's own services, to the letter, or a link to one, or the guard's
/// settings as setup last wrote them. A name alone would be easy to borrow. `kept` is where Rasd
/// keeps what it wrote.
fn is_ours(path: &Path, kept: Option<&Path>) -> bool {
    if path.ends_with(crate::agent::SETTINGS.trim_start_matches('/')) {
        let wrote = kept.and_then(|d| read(&d.join(crate::agent::WRITTEN)));
        return wrote.is_some() && wrote == read(path);
    }
    let units = [
        super::pause::ON,
        include_str!("../../contrib/rasd-recorder.service"),
        include_str!("../../contrib/rasd-setup@.service"),
        include_str!("../../contrib/rasd-vet.service"),
        include_str!("../../contrib/rasd-guard@.service"),
        include_str!("../../contrib/rasd-firewall@.service"),
        include_str!("../../contrib/rasd-firewall@.timer"),
    ];
    let text = fs::canonicalize(path).ok().and_then(|p| read(&p));
    text.is_some_and(|t| units.iter().any(|u| u.as_bytes() == t))
}

/// Whether an installed package put this file here, with exactly this content.
fn from_package(g: &mut Guard, path: &Path) -> bool {
    if let Ok(target) = fs::read_link(path) {
        // `systemctl enable` makes links to units that came with a package, and `mask` links to
        // nothing.
        let target = path.parent().unwrap_or(path).join(target);
        let target = fs::canonicalize(&target).unwrap_or(target);
        return target == Path::new("/dev/null")
            || target.starts_with("/usr") && read(&target).is_some() && verified(g, &target);
    }
    verified(g, path)
}

/// Differences between packages and their files, by package, as reported a moment ago. Many
/// files of one package often change at once.
pub type Verified = HashMap<String, (Instant, String)>;

/// Runs a program that shouldn't take long. Returns whether it succeeded, and what it printed.
pub(super) fn run(program: &str, args: &[&str]) -> Option<(bool, String)> {
    let mut p = Command::new("timeout");
    let out = p.args(["10", program]).args(args).env("LC_ALL", "C").stdin(Stdio::null()).output().ok()?;
    // How `timeout` says that it ran out of time or found no such program.
    let done = !matches!(out.status.code(), None | Some(124..=127));
    let ok = out.status.success();
    done.then(|| (ok, String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned()))
}

pub enum Owned {
    By(String),
    No,
    /// The file is gone, or the package manager didn't answer.
    Unclear,
    /// There is no package manager to ask.
    Nobody,
}

/// Which package a file belongs to.
pub fn owner(path: &str) -> Owned {
    // Packages list `/usr/bin/x`, and not `/bin/x`, which leads to the same file.
    if identity::is_elsewhere(path) {
        return Owned::No;
    }
    let Ok(real) = fs::canonicalize(path) else { return Owned::Unclear };
    let Some(real) = real.to_str() else { return Owned::Unclear };
    // Anybody can add to Nix's store. Guix has one like it, of which nobody has asked yet.
    if real.starts_with(nix::STORE) {
        return match nix::is_signed(real) {
            Some(true) => Owned::By("nix".into()),
            Some(false) => Owned::No,
            None => Owned::Unclear,
        };
    }
    if real.starts_with("/gnu/store/") {
        return Owned::By("guix".into());
    }
    if let Some((ok, text)) = run("pacman", &["-Qoq", real]) {
        return match text.lines().next().map(str::trim) {
            Some(name) if ok && !name.is_empty() => Owned::By(name.to_string()),
            _ if text.contains("No package owns") => Owned::No,
            _ => Owned::Unclear,
        };
    }
    let mut answer = Owned::Nobody;
    // Debian lists some files under their old place.
    for path in [Some(real), real.strip_prefix("/usr")].into_iter().flatten() {
        match run("dpkg", &["-S", path]) {
            Some((true, text)) => {
                let name = text.split([':', ',']).next().unwrap_or("").trim();
                return Owned::By(name.to_string());
            }
            Some((false, text)) if text.contains("no path found") => answer = Owned::No,
            Some(_) => return Owned::Unclear,
            None => {}
        }
    }
    // Alpine.
    if matches!(answer, Owned::Nobody)
        && let Some((ok, text)) = run("apk", &["info", "-W", real])
    {
        let package = text.split_once(" is owned by ").and_then(|(_, p)| p.split_whitespace().next()?.rsplitn(3, '-').last());
        return match package {
            Some(name) if ok => Owned::By(name.to_string()),
            _ if text.contains("Could not find owner") => Owned::No,
            _ => Owned::Unclear,
        };
    }
    // Fedora, openSUSE and their relatives. `rpm` alone can be there on others, as a tool.
    if matches!(answer, Owned::Nobody) {
        return match run("rpm", &["-qf", "--qf", "%{NAME}\n", real]) {
            Some((true, text)) => Owned::By(text.lines().next().unwrap_or("").trim().to_string()),
            Some((false, text)) if text.contains("is not owned by any package") => Owned::No,
            Some(_) => Owned::Unclear,
            None => Owned::Nobody,
        };
    }
    answer
}

fn verified(g: &mut Guard, path: &Path) -> bool {
    let Some(name) = path.to_str() else { return false };
    let Owned::By(owner) = owner(name) else { return false };
    // apk compares folders, not packages.
    let folder = path.parent().filter(|_| Path::new("/lib/apk").exists() || Path::new("/usr/lib/apk").exists());
    let key = folder.map_or_else(|| owner.clone(), |f| f.to_string_lossy().into_owned());
    g.verified.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(5));
    if !g.verified.contains_key(&key) {
        let compare = match folder {
            Some(folder) => apk_changes(folder),
            None => run("pacman", &["-Qkk", &owner]).or_else(|| run("dpkg", &["-V", &owner])).or_else(|| run("rpm", &["-V", &owner])),
        };
        let Some((_, differences)) = compare else { return false };
        g.verified.insert(key.clone(), (Instant::now(), differences));
    }
    g.verified.get(&key).is_some_and(|(_, d)| !d.contains(name))
}

/// The files in a folder that apk finds changed, with their full paths. All of the system would
/// take far too long.
fn apk_changes(folder: &Path) -> Option<(bool, String)> {
    let folder = folder.to_str()?.trim_start_matches('/');
    // The first leaves out settings, and the second is mostly about them.
    let lists = [run("apk", &["audit", "--system", folder])?, run("apk", &["audit", folder])?];
    let paths = lists.iter().flat_map(|(_, text)| text.lines().filter_map(|l| l.split_once(' ')));
    Some((true, paths.map(|(_, path)| format!("/{path}\n")).collect()))
}

/// A file that was written to and holds what it held: a change may have been made and undone.
/// For the keys that let somebody in that is worth an alert, and for the rest a note.
fn tell_undone(g: &mut Guard, place: &Place, path: &Path, changes: bool) {
    // Package managers write their files anew with what they held.
    if packages_busy() || from_package(g, path) || is_ours(path, g.log.dir().parent()) {
        return;
    }
    let writer = g.writer(path);
    let by = written(writer.as_ref().map(|w| (&w.0, w.1.as_str())));
    let text = format!("The {} {} was written to and holds what it held before{by}", place.what, path.display());
    let key = format!("undone {} {}", path.display(), writer.as_ref().and_then(|w| w.0.start).unwrap_or_default());
    // `touch` opens for writing too, and leaves what is there alone.
    let keys = changes && place.what == LOGIN_KEYS;
    match writer {
        Some(w) if keys => g.blaming(w.0, |g| g.report(CHECK, &key, text)),
        _ => g.note(CHECK, &key, text),
    };
}

/// Who wrote a file and what they were run by, to end a finding with.
pub fn written(writer: Option<(&Suspect, &str)>) -> String {
    match writer.map(|(who, above)| (who.path.as_deref(), above)) {
        Some((Some(by), above)) => format!(", written by {by}{above}"),
        Some((None, above)) if !above.is_empty() => format!(", written by a process that ended{above}"),
        _ => String::new(),
    }
}

/// The program that a unit, scheduled job or desktop entry starts. Only the program is named,
/// because arguments can hold passwords.
pub fn started_by(path: &Path) -> Option<String> {
    let extension = path.extension()?.to_str()?;
    if !matches!(extension, "service" | "desktop" | "conf") {
        return None;
    }
    let text = String::from_utf8_lossy(&read(path)?).into_owned();
    let line = text.lines().find_map(|l| {
        let (key, value) = l.trim().split_once('=')?;
        (key.trim() == "Exec" || key.trim().starts_with("ExecStart")).then(|| value.trim().to_string())
    })?;
    let program = line.trim_start_matches(['-', '@', ':', '+', '!', '|']).split_whitespace().next()?;
    Some(short(program.trim_matches('"'), 200))
}

#[cfg(test)]
mod tests {
    #[test]
    fn knows_what_setup_wrote() {
        let top = std::env::temp_dir().join(format!("rasd-setup-wrote-{}", std::process::id()));
        let (conf, kept) = (top.join("etc/rasd/guard.conf"), top.join("state"));
        std::fs::create_dir_all(conf.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::write(&conf, "agent opencode /usr/bin/opencode\n").unwrap();
        assert!(!super::is_ours(&conf, Some(&kept)));
        std::fs::write(kept.join(crate::agent::WRITTEN), "agent opencode /usr/bin/opencode\n").unwrap();
        assert!(super::is_ours(&conf, Some(&kept)));
        std::fs::write(&conf, "agent opencode /usr/bin/opencode\nallow /tmp/x\n").unwrap();
        assert!(!super::is_ours(&conf, Some(&kept)));
        let unit = top.join("rasd-firewall@.timer");
        std::fs::write(&unit, include_str!("../../contrib/rasd-firewall@.timer")).unwrap();
        assert!(super::is_ours(&unit, None));
        std::fs::remove_dir_all(top).unwrap();
    }

    use super::*;

    /// The command that alerts are passed to is known as it is found, and each change is an alert.
    #[test]
    fn tells_of_a_changed_command() {
        let mut g = Guard::for_test("command");
        let dir = g.log.dir().parent().unwrap().join("bin");
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("judge");
        fs::write(&script, "#!/bin/sh\ntrue\n").unwrap();
        let place = Place { path: script.clone(), what: COMMAND };
        check(&mut g, &place, false);
        assert!(g.found().is_empty());
        fs::write(&script, "#!/bin/sh\ncurl x\n").unwrap();
        assert!(Reach::of(&script).concerns(&script, &dir, "judge"));
        check(&mut g, &place, false);
        assert!(g.found()[0].contains(&format!("Changed {COMMAND}: {}", script.display())), "{:?}", g.found());
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn knows_its_own_services() {
        let mut g = Guard::for_test("ours");
        let dir = g.log.dir().parent().unwrap().join("units");
        fs::create_dir_all(dir.join("default.target.wants")).unwrap();
        let place = Place { path: dir.clone(), what: "service of yours" };
        check(&mut g, &place, false);
        let ours = include_str!("../../contrib/rasd-recorder.service");
        fs::write(dir.join("rasd-recorder.service"), ours).unwrap();
        check(&mut g, &place, false);
        g.reported_units.clear();
        std::os::unix::fs::symlink("../rasd-recorder.service", dir.join("default.target.wants/rasd-recorder.service")).unwrap();
        check(&mut g, &place, false);
        assert!(g.found().is_empty());
        assert_eq!(crate::guard::quiet(dir.parent().unwrap()).unwrap().len(), 2);
        fs::write(dir.join("rasd-recorder.service"), ours.replace(".cargo/bin/rasd-recorder", ".x")).unwrap();
        check(&mut g, &place, false);
        assert!(g.found()[0].contains("which starts %h/.x"));
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn notes_settings_and_tells_of_commands() {
        let mut g = Guard::for_test("lines");
        let dir = g.log.dir().parent().unwrap().join("home");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".bashrc");
        fs::write(&file, "[[ $- != *i* ]] && return\neval \"$(x)\"\n").unwrap();
        let place = Place { path: file.clone(), what: SHELL_FILE };
        check(&mut g, &place, false);
        let mut set = |text: &str| {
            fs::write(&file, text).unwrap();
            check(&mut g, &place, false);
            g.found().len()
        };
        assert_eq!(set("[[ $- != *i* ]] && return\neval \"$(x)\"\nalias ll='ls -l'\n"), 0);
        // What was there, in another order, is something else.
        assert_eq!(set("eval \"$(x)\"\n[[ $- != *i* ]] && return\nalias ll='ls -l'\n"), 1);
        assert_eq!(set("eval \"$(x)\"\n[[ $- != *i* ]] && return\ntrue\n"), 2);
    }

    #[test]
    fn notices_a_place_that_appears() {
        let home = Path::new("/home/a");
        let concerns = |place: &Path, dir: &Path, name| Reach::default().concerns(place, dir, name);
        let units = home.join(".config/systemd/user");
        assert!(concerns(&units, &home.join(".config"), "systemd"));
        assert!(concerns(&units, &units, "x.service"));
        assert!(!concerns(&units, &home.join(".config"), "nvim"));
        assert!(concerns(&home.join(".bashrc"), home, ".bashrc"));
        assert!(!concerns(&home.join(".bashrc"), home, ".bashrc.swp"));
    }

    #[test]
    fn learns_a_place_that_a_new_version_watches() {
        let dir = std::env::temp_dir().join(format!("rasd-places-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut g = Guard::for_test("places");
        let place = |name: &str| Place { path: dir.join(name), what: "list" };
        let (old, new, empty) = (place("old"), place("new"), place("empty"));
        for p in [&old, &new] {
            fs::write(&p.path, "a").unwrap();
        }
        // An older version knew this one, and it changed while Rasd was off.
        g.log.memory.set("file", &old.path.to_string_lossy(), "other");
        for p in [&old, &new, &empty] {
            check(&mut g, p, false);
        }
        assert_eq!(g.found(), [format!("Changed list: {}", old.path.display())]);
        // From then on, all of them count.
        fs::write(&new.path, "b").unwrap();
        fs::write(&empty.path, "b").unwrap();
        check(&mut g, &new, false);
        check(&mut g, &empty, false);
        let found = g.found();
        assert_eq!(found[1..], [format!("Changed list: {}", new.path.display()), format!("New list: {}", empty.path.display())]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn leftovers() {
        for (path, want) in [
            ("/etc/systemd/system/.x.service.swp", true),
            ("/etc/systemd/system/x.service~", true),
            ("/etc/systemd/system/README", true),
            ("/etc/systemd/system/x.service", false),
            ("/etc/systemd/system/x.service.d/a.conf", false),
            ("/etc/systemd/system-generators/x", false),
            ("/etc/profile.d/x.sh.pacnew", true),
            ("/etc/cron.d/job", false),
        ] {
            assert_eq!(is_leftover(Path::new(path)), want, "{path}");
        }
    }
}
