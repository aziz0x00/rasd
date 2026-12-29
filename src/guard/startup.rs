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
const MADE_TIMER: &str = "timer made on the fly";
const STARTERS: &[&str] = &[".timer", ".path", ".socket"];
const SHELL_FILE: &str = "shell startup file";
pub const SWITCHED_ON: &str = "service switched on";
const SERVICES: &[&str] = &["init.d", "sv", "runit/sv"];
const RUNS_ALL: &[&str] = &[
    "usr/lib/systemd/system-sleep", "usr/lib/systemd/system-shutdown", "usr/lib/NetworkManager/dispatcher.d", "plasma-workspace/shutdown",
];
const XBPS: &str = "/var/db/xbps";
const MAX_FILE: u64 = 1 << 20;
const MAX_DEPTH: usize = 3;
const SAME_CHANGE: Duration = Duration::from_secs(600);
const LONGEST: Duration = Duration::from_millis(500);

pub const COMMAND: &str = "command that alerts are passed to";

pub struct Place {
    pub path: PathBuf,
    pub what: &'static str,
}

pub const AT_HOME: &[(&str, &str)] = &[
    (".config/systemd/user", "service of yours"),
    (".local/share/systemd/user", "service of yours"),
    (".local/share/dbus-1/services", "service of yours"),
    (".config/autostart", "program started at login"),
    (".config/environment.d", "login settings file"),
    (".config/plasma-workspace/env", "shell startup file"),
    (".config/plasma-workspace/shutdown", "script run at logout"),
    (".bashrc", "shell startup file"),
    (".bash_profile", "shell startup file"),
    (".bash_login", "shell startup file"),
    (".bash_logout", "shell startup file"),
    (".profile", "shell startup file"),
    (".zshrc", "shell startup file"),
    (".zshenv", "shell startup file"),
    (".zprofile", "shell startup file"),
    (".zlogin", "shell startup file"),
    (".zlogout", "shell startup file"),
    (".bash_aliases", "shell startup file"),
    (".config/fish/config.fish", "shell startup file"),
    (".config/fish/conf.d", "shell startup file"),
    (".xprofile", "shell startup file"),
    (".xinitrc", "shell startup file"),
    (".xsession", "shell startup file"),
    (".xsessionrc", "shell startup file"),
    (".ssh/authorized_keys", LOGIN_KEYS),
    (".ssh/rc", "shell startup file"),
];

pub fn places(root: &Path, home: &Path) -> Vec<Place> {
    let system = [
        ("etc/systemd/system", "system service"),
        ("etc/systemd/user", "service for every user"),
        ("usr/local/lib/systemd", "system service"),
        ("usr/lib/systemd/system", "system service"),
        ("usr/lib/systemd/user", "service for every user"),
        ("usr/lib/systemd/system-generators", "systemd generator"),
        ("etc/systemd/system-generators", "systemd generator"),
        ("usr/lib/systemd/user-generators", "systemd generator"),
        ("etc/systemd/user-generators", "systemd generator"),
        ("usr/lib/systemd/system-sleep", "script run at sleep"),
        ("usr/lib/systemd/system-shutdown", "script run at shutdown"),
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
        ("etc/bashrc", "shell startup file"),
        ("etc/zsh", "shell startup file"),
        ("etc/zshrc", "shell startup file"),
        ("etc/zshenv", "shell startup file"),
        ("etc/zprofile", "shell startup file"),
        ("etc/zlogin", "shell startup file"),
        ("etc/zlogout", "shell startup file"),
        ("etc/fish", "shell startup file"),
        ("etc/environment", "login settings file"),
        ("etc/xdg/autostart", "program started at login"),
        ("etc/xdg/plasma-workspace/env", "shell startup file"),
        ("etc/xdg/plasma-workspace/shutdown", "script run at logout"),
        ("etc/ld.so.preload", "library loaded into every program"),
        ("etc/modules-load.d", "list of kernel modules to load"),
        ("etc/modprobe.d", "rule for loading kernel modules"),
        ("etc/ld.so.conf", "list of library folders"),
        ("etc/ld.so.conf.d", "list of library folders"),
        ("etc/rc.local", "script run at start"),
        ("etc/local.d", "script run at start"),
        ("etc/rc.common", "script run at start"),
        ("etc/inittab", "list of programs run at start"),
        ("etc/init.d", "service script"),
        ("etc/conf.d", "shell startup file"),
        ("etc/runlevels", SWITCHED_ON),
        ("etc/sv", "service script"),
        ("etc/runit/sv", "service script"),
        ("etc/runit/runsvdir", SWITCHED_ON),
        ("etc/runit/1", "script run at start"),
        ("etc/runit/2", "script run at start"),
        ("etc/runit/core-services", "script run at start"),
        ("etc/runit/3", "script run at shutdown"),
        ("etc/runit/ctrlaltdel", "script run at shutdown"),
        ("etc/runit/shutdown.d", "script run at shutdown"),
        ("var/spool/at", "job to run later"),
        ("run/systemd/system", "system service until the next restart"),
        ("etc/NetworkManager/dispatcher.d", "script run when the network changes"),
        ("usr/lib/NetworkManager/dispatcher.d", "script run when the network changes"),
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
        ("usr/local/lib/udev/rules.d", "device rule"),
        ("usr/lib/udev/rules.d", "device rule"),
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
    let at = |base: &Path, list: &[(&str, &'static str)]| -> Vec<Place> {
        list.iter().map(|(p, what)| Place { path: base.join(p), what }).collect()
    };
    let mut all = at(root, &system);
    let uid = unsafe { libc::getuid() };
    for made in ["run/systemd/transient".to_string(), format!("run/user/{uid}/systemd/transient")] {
        all.push(Place { path: root.join(made), what: MADE_TIMER });
    }
    all.extend(at(home, AT_HOME));
    all.retain(|p| !p.path.ends_with("etc/conf.d") || root.join("etc/runlevels").exists());
    all.retain(|p| !(p.path.ends_with("spool/cron/crontabs") && p.path.is_symlink()));
    let mut there = HashSet::new();
    all.retain(|p| fs::canonicalize(&p.path).map_or(true, |real| there.insert((real, p.what))));
    all
}

#[derive(Default)]
pub struct Reach {
    pub dirs: BTreeSet<PathBuf>,
    targets: BTreeSet<PathBuf>,
}

impl Reach {
    pub fn of(place: &Path) -> Self {
        let mut r = Reach::default();
        r.dirs.extend(place.ancestors().skip(1).find(|p| p.is_dir()).map(Path::to_path_buf));
        r.add(place, 0);
        r
    }

    fn add(&mut self, path: &Path, depth: usize) {
        let Ok(meta) = fs::symlink_metadata(path) else { return };
        if meta.is_symlink() {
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

    pub fn concerns(&self, place: &Path, dir: &Path, name: &str) -> bool {
        let changed = dir.join(name);
        changed.starts_with(place)
            || place.starts_with(&changed)
            || self.targets.iter().any(|t| changed.starts_with(t) || t.starts_with(&changed))
    }
}

fn is_leftover(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
    let below = |dirs: &[&str]| path.ancestors().skip(1).any(|p| dirs.iter().any(|d| p.ends_with(d)));
    if below(&["etc/runlevels", "etc/runit/runsvdir"]) {
        return name.starts_with('.');
    }
    if below(RUNS_ALL) || path.parent().is_some_and(|p| p.to_string_lossy().ends_with("-generators")) {
        return name.starts_with('.') || name.ends_with('~');
    }
    let endings = ["~", ".swp", ".pacnew", ".pacsave", ".pacorig", ".dpkg-new", ".dpkg-tmp", ".dpkg-dist", ".dpkg-old", ".apk-new"];
    let unit = path.components().any(|c| c.as_os_str() == "systemd");
    let units = ["service", "socket", "timer", "path", "mount", "automount", "target", "slice", "swap", "conf"];
    let unfinished = name.rsplit_once(';').is_some_and(|(_, n)| n.len() == 8 && n.bytes().all(|b| b.is_ascii_hexdigit()));
    let unread = path.parent().is_some_and(|d| d.ends_with("sudoers.d")) && name.contains('.');
    let in_service = |p: &Path| p.ancestors().skip(2).any(|d| d.ends_with("etc/sv") || d.ends_with("etc/runit/sv"));
    let state = path.ancestors().any(|p| (p.ends_with("supervise") || p.ends_with("down")) && in_service(p));
    name.starts_with('.')
        || unread
        || state
        || unfinished
        || endings.iter().any(|e| name.ends_with(e))
        || unit && !path.extension().is_some_and(|e| units.iter().any(|u| *u == e))
}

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
            format!("link {} {}", target.display(), inside.map(|d| hash(&d)).unwrap_or_default())
        } else if meta.is_file() {
            read(path).map_or_else(
                || format!("closed {} {} {}", meta.len(), meta.mtime(), meta.ino()),
                |d| hash(&d),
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

pub fn hash(data: &[u8]) -> String {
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
    Later,
    Closed,
}

pub fn check(g: &mut Guard, place: &Place, wait: bool) -> Outcome {
    let first = g.first_look(&place.path.to_string_lossy());
    let Some(now) = scan(&place.path) else { return check_closed(g, place, first, wait) };
    let mut later = false;
    let start = Instant::now();
    let (files, links): (Vec<_>, Vec<_>) = now.iter().partition(|(_, print)| !print.starts_with("link "));
    for (path, print) in files.into_iter().chain(links) {
        let name = path.to_string_lossy();
        let old = g.log.memory.get("file", &name).map(String::from);
        let shell = place.what == SHELL_FILE;
        if place.what == MADE_TIMER && !STARTERS.iter().any(|e| name.ends_with(e)) {
            continue;
        }
        let touched = match g.written.is_empty() {
            true => None,
            false => fs::metadata(path).ok().and_then(|m| g.written.remove(&m.ino())),
        };
        if old.as_deref() == Some(print.as_str()) {
            if let Some(changes) = touched
                && !g.learning
                && !print.starts_with("link ")
            {
                tell_undone(g, place, path, changes);
            }
            if shell && g.log.memory.get("lines", &name).is_none() {
                remember_lines(g, path, &name);
            }
            continue;
        }
        if !g.learning && !(first && old.is_none()) {
            if start.elapsed() > LONGEST || g.stop.load(Ordering::Relaxed) {
                later = true;
                break;
            }
            let packaged = path.starts_with("/usr") || path.starts_with("/etc");
            if packaged && wait && packages_busy() && !is_urgent(path) {
                later = true;
                continue;
            }
            if !switches_on_reported(g, place, path) && !from_package(g, place, path) {
                let verb = if old.is_some() { "Changed" } else { "New" };
                let mut text = format!("{verb} {}: {name}", place.what);
                let unit = if place.what == MADE_TIMER { path.with_extension("service") } else { path.clone() };
                let program = started_by(&unit);
                if let Some(program) = &program {
                    text += &format!(", which starts {program}");
                }
                let health = place.what == MADE_TIMER
                    && program.as_deref() == Some("/usr/bin/podman")
                    && read(&unit).is_some_and(|t| String::from_utf8_lossy(&t).contains("healthcheck run"));
                if place.what == MADE_TIMER {
                    g.timers.insert(path.file_name().unwrap_or_default().to_string_lossy().into_owned());
                }
                let writer = g.writer(path);
                text += &written(writer.as_ref().map(|w| (&w.0, w.1.as_str())));
                let settings_only = shell && only_settings(g, path, &name);
                let ours = place.what == "guard setting";
                let told = match is_ours(path, g.log.dir().parent()) || settings_only || health {
                    true => g.note(CHECK, &format!("{name} {print}"), text),
                    false => g.strongly(ours, |g| match writer {
                        Some(w) => g.blaming(w.0, |g| g.report_again(CHECK, text)),
                        None => g.report_again(CHECK, text),
                    }),
                };
                if !told {
                    continue;
                }
                g.touched.remove(path);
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
    let names: BTreeSet<String> = now.keys().map(|p| plain(&p.to_string_lossy())).collect();
    for name in g.log.memory.names_in("file", &place.path.to_string_lossy()) {
        let own_folder = Path::new(&name) != place.path && g.log.memory.get("file", &name).is_some_and(|v| v.starts_with("closed folder "));
        if Path::new(&name).starts_with(&place.path) && !names.contains(&name) && !own_folder {
            g.log.memory.remove("file", &name);
            g.log.memory.remove("lines", &name);
        }
    }
    if later { Outcome::Later } else { Outcome::Done }
}

pub struct Fleeting {
    pub since: f64,
    pub name: String,
    pub by: Suspect,
}

pub fn is_made_timer(names: &[String]) -> bool {
    matches!(names, [unit, a, b, ..] if a == "transient" && b == "systemd" && STARTERS.iter().any(|e| unit.ends_with(e)))
}

pub fn tell_fleeting(g: &mut Guard, all: &mut Vec<Fleeting>, folders: &[PathBuf]) {
    const SETTLED: f64 = 3.0;
    let now = crate::time::awake();
    all.retain(|f| {
        if now - f.since < SETTLED {
            return true;
        }
        if folders.iter().any(|d| d.join(&f.name).exists()) || g.timers.contains(&f.name) {
            return false;
        }
        let text = format!("A {MADE_TIMER} came and went within a moment: {}", f.name);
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

pub fn made_folders<'a>(places: impl Iterator<Item = &'a Place>) -> Vec<PathBuf> {
    places.filter(|p| p.what == MADE_TIMER).map(|p| p.path.clone()).collect()
}

fn active_lines(path: &Path) -> Option<String> {
    let bytes = read(&fs::canonicalize(path).ok()?)?;
    if bytes.len() as u64 >= MAX_FILE {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let mark = |l: &str| Sha256::digest(l.as_bytes())[..12].iter().map(|b| format!("{b:02x}")).collect::<String>();
    let lines = text.lines().map(|l| l.trim_matches([' ', '\t'])).filter(|l| !settings::runs_nothing(l));
    Some(lines.map(mark).collect::<Vec<_>>().join(" "))
}

fn remember_lines(g: &mut Guard, path: &Path, name: &str) {
    if let Some(lines) = active_lines(path) {
        g.log.memory.set("lines", name, &lines);
    }
}

fn only_settings(g: &Guard, path: &Path, name: &str) -> bool {
    let before = g.log.memory.get("lines", name).unwrap_or_default();
    active_lines(path).is_some_and(|now| now == before)
}

pub fn tell_closed(g: &mut Guard, place: &Place, path: &Path, surely: bool, by: &str) {
    if is_leftover(path) {
        return;
    }
    let (what, file, key) = (place.what, path.display(), format!("{} {}", path.display(), crate::time::now()));
    match (surely, packages_busy()) {
        (true, false) => g.report_again(CHECK, format!("Changed {what}: {file}{by}")),
        (true, true) => g.note(CHECK, &key, format!("Changed {what}: {file}{by}, while packages changed")),
        (false, _) => {
            g.note(CHECK, &key, format!("Opened to be changed, {what}: {file}{by}"));
            return;
        }
    };
    if let Ok(m) = fs::metadata(&place.path) {
        g.log.memory.set("file", &place.path.to_string_lossy(), &closed_print(&m));
    }
}

fn closed_print(m: &fs::Metadata) -> String {
    format!("closed folder {} {}", m.mtime(), m.ino())
}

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

const PACKAGE_RUN: i64 = 900;

fn package_updated(folder: &str, at: i64) -> bool {
    let Owned::By(package) = owner(folder) else { return false };
    let near = |m: fs::Metadata| (-5..PACKAGE_RUN).contains(&(m.mtime() - at));
    let in_folder = |dir: &str| fs::read_dir(dir).into_iter().flatten().flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e));
    let pacman = in_folder("/var/lib/pacman/local").filter(|(n, _)| n.rsplitn(3, '-').last() == Some(&package));
    let dpkg = in_folder("/var/lib/dpkg/info").filter(|(n, _)| n.strip_suffix(".list").is_some_and(|n| n.split(':').next() == Some(&package)));
    let rpm = || run("rpm", &["-q", "--qf", "%{INSTALLTIME}\n", &package]).filter(|r| r.0);
    let rpm_near = |(_, times): (bool, String)| times.lines().filter_map(|t| t.parse::<i64>().ok()).any(|t| (-PACKAGE_RUN..PACKAGE_RUN).contains(&(t - at)));
    pacman.chain(dpkg).any(|(_, e)| e.metadata().is_ok_and(near)) || rpm().is_some_and(rpm_near)
}

pub fn packages_busy() -> bool {
    Path::new("/var/lib/pacman/db.lck").exists()
        || ["/usr/lib/sysimage/rpm/.rpm.lock", "/var/lib/rpm/.rpm.lock"].iter().any(|f| locked(f))
        || Path::new("/var/lib/dpkg").exists() && runs_as_root(&["dpkg", "apt-get", "apt"])
        || Path::new("/lib/apk").exists() && runs_as_root(&["apk"])
        || Path::new(XBPS).exists() && runs_as_root(&["xbps-install", "xbps-remove", "xbps-reconfigur"])
}

fn runs_as_root(names: &[&str]) -> bool {
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    all.filter(|e| e.metadata().is_ok_and(|m| m.uid() == 0))
        .any(|e| fs::read_to_string(e.path().join("comm")).is_ok_and(|c| names.contains(&c.trim_end())))
}

fn locked(path: &str) -> bool {
    let Ok(file) = File::open(path) else { return false };
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as libc::c_short;
    let asked = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) };
    asked == 0 && lock.l_type != libc::F_UNLCK as libc::c_short
}

fn is_urgent(path: &Path) -> bool {
    path.starts_with("/etc/systemd") || path.starts_with("/etc/ld.so.preload") || path.starts_with("/etc/rasd")
}

fn switched_on(place: &Place, path: &Path) -> Option<PathBuf> {
    let target = fs::read_link(path).ok().filter(|_| place.what == SWITCHED_ON)?;
    let target = path.parent()?.join(target);
    let target = fs::canonicalize(&target).unwrap_or(target);
    let etc = place.path.ancestors().find(|d| d.ends_with("etc"))?;
    let known = SERVICES.iter().any(|d| target.parent() == Some(&etc.join(d)));
    known.then(|| if target.is_dir() { target.join("run") } else { target })
}

fn switches_on_reported(g: &mut Guard, place: &Place, path: &Path) -> bool {
    g.reported_units.retain(|_, at| at.elapsed() < SAME_CHANGE);
    let folder = path.parent().and_then(Path::extension);
    let wanted = folder.is_some_and(|e| e == "wants" || e == "requires") && path.is_symlink();
    let unit = if wanted { fs::canonicalize(path).ok() } else { switched_on(place, path) };
    unit.is_some_and(|unit| g.reported_units.contains_key(&unit))
}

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

fn from_package(g: &mut Guard, place: &Place, path: &Path) -> bool {
    if let Some(service) = switched_on(place, path) {
        let gone = matches!(service.try_exists(), Ok(false)) && !is_leftover(&service);
        return gone || verified(g, &service);
    }
    if let Ok(target) = fs::read_link(path) {
        let target = path.parent().unwrap_or(path).join(target);
        let target = fs::canonicalize(&target).unwrap_or(target);
        return target == Path::new("/dev/null")
            || target.starts_with("/usr") && read(&target).is_some() && verified(g, &target);
    }
    verified(g, path)
}

pub type Verified = HashMap<String, (Instant, String)>;

pub(super) fn run(program: &str, args: &[&str]) -> Option<(bool, String)> {
    let mut p = Command::new("timeout");
    let out = p.args(["10", program]).args(args).env("LC_ALL", "C").stdin(Stdio::null()).output().ok()?;
    let done = !matches!(out.status.code(), None | Some(124..=127));
    let ok = out.status.success();
    done.then(|| (ok, String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned()))
}

pub enum Owned {
    By(String),
    No,
    Unclear,
    Nobody,
}

pub fn owner(path: &str) -> Owned {
    match fs::canonicalize(path) {
        _ if identity::is_elsewhere(path) => Owned::No,
        Ok(real) => owner_of(&real),
        Err(_) => Owned::Unclear,
    }
}

pub fn owner_of(real: &Path) -> Owned {
    let Some(real) = real.to_str() else { return Owned::Unclear };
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
    let mut answer = Owned::Nobody;
    if Path::new(XBPS).exists()
        && let Some((ok, text)) = run("xbps-query", &["-o", real])
    {
        match xbps_owner(&text, real) {
            Some(name) => return Owned::By(name.to_string()),
            None if ok => answer = Owned::No,
            None => return Owned::Unclear,
        }
    }
    if let Some((ok, text)) = run("pacman", &["-Qoq", real]) {
        return match text.lines().next().map(str::trim) {
            Some(name) if ok && !name.is_empty() => Owned::By(name.to_string()),
            _ if text.contains("No package owns") => Owned::No,
            _ => Owned::Unclear,
        };
    }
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
    match path.to_str().map(owner) {
        Some(Owned::By(owner)) => is_whole(g, path, &owner),
        _ => false,
    }
}

pub(super) fn is_whole(g: &mut Guard, path: &Path, owner: &str) -> bool {
    let Some(name) = path.to_str() else { return false };
    if let Ok(list) = fs::read_to_string(format!("{XBPS}/.{owner}-files.plist")) {
        let real = fs::canonicalize(path).unwrap_or_default();
        return xbps_sum(&list, &real.to_string_lossy()).is_some_and(|sum| fs::read(&real).is_ok_and(|d| hash(&d) == sum));
    }
    let folder = path.parent().filter(|_| Path::new("/lib/apk").exists() || Path::new("/usr/lib/apk").exists());
    let key = folder.map_or_else(|| owner.to_string(), |f| f.to_string_lossy().into_owned());
    g.verified.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(5));
    if !g.verified.contains_key(&key) {
        let compare = match folder {
            Some(folder) => apk_changes(folder),
            None => run("pacman", &["-Qkk", owner]).or_else(|| run("dpkg", &["-V", owner])).or_else(|| run("rpm", &["-V", owner])),
        };
        let Some((_, differences)) = compare else { return false };
        g.verified.insert(key.clone(), (Instant::now(), differences));
    }
    g.verified.get(&key).is_some_and(|(_, d)| !names(d, name))
}

fn names(differences: &str, path: &str) -> bool {
    let short = path.strip_prefix("/usr").filter(|p| p.starts_with("/bin/") || p.starts_with("/sbin/") || p.starts_with("/lib"));
    [Some(path), short].into_iter().flatten().any(|p| {
        let ends = |rest: &str| rest.chars().next().is_none_or(|c| c.is_whitespace() || c == ':');
        let starts = |before: &str| before.chars().next_back().is_none_or(|c| c.is_whitespace());
        differences.match_indices(p).any(|(i, _)| starts(&differences[..i]) && ends(&differences[i + p.len()..]))
    })
}

fn xbps_owner<'a>(text: &'a str, path: &str) -> Option<&'a str> {
    let ours = |rest: &str| rest.strip_prefix(path).is_some_and(|r| r.starts_with(" (") || r.starts_with(" -> "));
    let (package, _) = text.lines().filter_map(|l| l.split_once(": ")).find(|(_, rest)| ours(rest))?;
    package.rsplit_once('-').map(|(name, _)| name)
}

fn xbps_sum<'a>(list: &'a str, path: &str) -> Option<&'a str> {
    let path = path.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let value = |entry: &'a str, key: &str| {
        let (_, rest) = entry.split_once(&format!("<key>{key}</key>"))?;
        rest.trim_start().strip_prefix("<string>")?.split_once("</string>").map(|(v, _)| v)
    };
    let entries = list.split("<dict>").filter_map(|e| e.split("</dict>").next());
    entries.filter(|e| value(e, "file") == Some(&path)).find_map(|e| value(e, "sha256"))
}

fn apk_changes(folder: &Path) -> Option<(bool, String)> {
    let folder = folder.to_str()?.trim_start_matches('/');
    let lists = [run("apk", &["audit", "--system", folder])?, run("apk", &["audit", folder])?];
    let paths = lists.iter().flat_map(|(_, text)| text.lines().filter_map(|l| l.split_once(' ')));
    Some((true, paths.map(|(_, path)| format!("/{path}\n")).collect()))
}

const STRONG: &[&str] = &[
    "system service", "service for every user", "system service until the next restart", "systemd generator", "scheduled job",
    "library loaded into every program", "sudo rule", "rule for rights (polkit)", "login rule (PAM)", "login module (PAM)",
];
pub const SCRIPTS: &[&str] = &[
    "service script", SWITCHED_ON, "list of programs run at start", "script run at start", "script run at sleep",
    "script run at shutdown", "script run when the network changes",
];

pub fn tell_gone(g: &mut Guard, place: &Place, path: &Path, by: &str) {
    let plain = path.file_name().is_some_and(|n| n.as_encoded_bytes().iter().all(u8::is_ascii_digit));
    if is_leftover(path) || is_ours(path, g.log.dir().parent()) {
        return;
    }
    let text = format!("A {} came and went within a moment: {}{by}", place.what, path.display());
    match SCRIPTS.contains(&place.what) || STRONG.contains(&place.what) && !plain {
        true => g.report_again(CHECK, text),
        false => g.note(CHECK, &format!("gone {}", path.display()), text),
    };
}

fn tell_undone(g: &mut Guard, place: &Place, path: &Path, changes: bool) {
    let twice = g.touched.get(path).is_some_and(|n| *n > 1);
    if packages_busy() || !twice && from_package(g, place, path) || is_ours(path, g.log.dir().parent()) {
        return;
    }
    let writer = g.writer(path);
    let by = written(writer.as_ref().map(|w| (&w.0, w.1.as_str())));
    let text = format!("The {} {} was written to and holds what it held before{by}", place.what, path.display());
    let key = format!("undone {} {}", path.display(), writer.as_ref().and_then(|w| w.0.start).unwrap_or_default());
    let keys = changes && (place.what == LOGIN_KEYS || twice && (STRONG.contains(&place.what) || SCRIPTS.contains(&place.what)));
    match writer {
        Some(w) if keys => g.blaming(w.0, |g| g.report(CHECK, &key, text)),
        _ => g.note(CHECK, &key, text),
    };
}

pub fn written(writer: Option<(&Suspect, &str)>) -> String {
    match writer.map(|(who, above)| (who.path.as_deref(), above)) {
        Some((Some(by), above)) => format!(", written by {by}{above}"),
        Some((None, above)) if !above.is_empty() => format!(", written by a process that ended{above}"),
        _ => String::new(),
    }
}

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
    fn finds_whole_paths_in_differences() {
        let pacman = "warning: coreutils: /usr/bin/tac (Size mismatch)\n";
        let dpkg = "??5??????   /bin/ls\n";
        assert!(names(pacman, "/usr/bin/tac") && !names(pacman, "/usr/bin/ta") && !names(pacman, "/usr/bin/tac2"));
        assert!(names(dpkg, "/usr/bin/ls") && !names(dpkg, "/usr/bin/l") && !names(dpkg, "/usr/sbin/ls"));
    }

    #[test]
    fn reads_what_void_says() {
        let text = "openssh-9.9p2_1: /etc/sv/sshd/run (regular file)\nrunit-void-20250212_1: /etc/sv/x -> /etc/y (link)\n";
        assert_eq!(xbps_owner(text, "/etc/sv/sshd/run"), Some("openssh"));
        assert_eq!(xbps_owner(text, "/etc/sv/x"), Some("runit-void"));
        assert_eq!((xbps_owner(text, "/etc/sv/sshd"), xbps_owner(text, "/etc/sv/*/run"), xbps_owner("", "/etc/sv/x")), (None, None, None));
        let entry = |file: &str, more: &str| format!("\t\t<dict>\n\t\t\t<key>file</key>\n\t\t\t<string>{file}</string>\n{more}\t\t</dict>\n");
        let sum = |sum: &str| format!("\t\t\t<key>sha256</key>\n\t\t\t<string>{sum}</string>\n\t\t\t<key>size</key>\n\t\t\t<integer>1</integer>\n");
        let all = [entry("/etc/sv/sshd/supervise", ""), entry("/etc/sv/sshd/run", &sum("ab")), entry("/etc/a&amp;b", &sum("cd"))].concat();
        let list = format!("<plist version=\"1.0\">\n<dict>\n\t<key>files</key>\n\t<array>\n{all}\t</array>\n</dict>\n</plist>\n");
        assert_eq!((xbps_sum(&list, "/etc/sv/sshd/run"), xbps_sum(&list, "/etc/a&b")), (Some("ab"), Some("cd")));
        assert_eq!((xbps_sum(&list, "/etc/sv/sshd/supervise"), xbps_sum(&list, "/etc/sv/sshd/finish")), (None, None));
    }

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
        g.log.memory.set("file", &old.path.to_string_lossy(), "other");
        for p in [&old, &new, &empty] {
            check(&mut g, p, false);
        }
        let found = |g: &Guard| -> Vec<String> { g.found().iter().map(|f| f.split(" (").next().unwrap_or_default().into()).collect() };
        assert_eq!(found(&g), [format!("Changed list: {}", old.path.display())]);
        fs::write(&new.path, "b").unwrap();
        fs::write(&empty.path, "b").unwrap();
        check(&mut g, &new, false);
        check(&mut g, &empty, false);
        assert_eq!(found(&g)[1..], [format!("Changed list: {}", new.path.display()), format!("New list: {}", empty.path.display())]);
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
            ("/usr/lib/systemd/system-sleep/x", false),
            ("/usr/lib/systemd/system-sleep/x.pacnew", false),
            ("/usr/lib/systemd/system-sleep/x~", true),
            ("/usr/lib/systemd/system-shutdown/x.shutdown", false),
            ("/usr/local/lib/systemd/system-sleep/x", true),
            ("/usr/lib/systemd/user-generators/x", false),
            ("/usr/lib/NetworkManager/dispatcher.d/pre-up.d/x.pacsave", false),
            ("/home/a/.config/plasma-workspace/shutdown/x.pacnew", false),
            ("/etc/conf.d/sshd.apk-new", true),
            ("/etc/runlevels/default/x.pacnew", false),
            ("/etc/runlevels/default/x~", false),
            ("/etc/runlevels/default/.x", true),
            ("/etc/sv/x/run", false),
            ("/etc/sv/x/log/run", false),
            ("/etc/sv/x/down", true),
            ("/etc/sv/x/supervise", true),
            ("/etc/sv/x/supervise/status", true),
            ("/etc/runit/sv/x/log/supervise/pid", true),
            ("/etc/sv/supervise/run", false),
            ("/etc/sv/down/run", false),
            ("/etc/init.d/supervise", false),
        ] {
            assert_eq!(is_leftover(Path::new(path)), want, "{path}");
        }
    }

    fn put(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn made_up(name: &str) -> (Guard, [PathBuf; 2]) {
        let g = Guard::for_test(name);
        let top = g.log.dir().parent().unwrap().to_path_buf();
        fs::create_dir_all(top.join("root/etc/runlevels")).unwrap();
        (g, [top.join("root"), top.join("home")])
    }

    fn look(g: &mut Guard, [root, home]: &[PathBuf; 2]) -> Vec<String> {
        let before = g.found().len();
        for p in places(root, home) {
            while matches!(check(g, &p, false), Outcome::Later) {}
        }
        let near = |f: &String| f.replace(&format!("{}/", root.display()), "/").replace(&format!("{}/", home.display()), "~/");
        g.found()[before..].iter().map(near).collect()
    }

    #[test]
    fn tells_of_every_startup_place() {
        let (mut g, tops) = made_up("every-place");
        let all = [
            ("systemd generator", "/usr/lib/systemd/user-generators/new"),
            ("systemd generator", "/etc/systemd/user-generators/new"),
            ("system service", "/usr/local/lib/systemd/system-generators/new"),
            ("system service", "/usr/local/lib/systemd/user-generators/new"),
            ("script run at sleep", "/usr/lib/systemd/system-sleep/new"),
            ("script run at shutdown", "/usr/lib/systemd/system-shutdown/new"),
            ("shell startup file", "/etc/bashrc"),
            ("shell startup file", "/etc/zshrc"),
            ("shell startup file", "/etc/zshenv"),
            ("shell startup file", "/etc/zprofile"),
            ("shell startup file", "/etc/zlogin"),
            ("shell startup file", "/etc/zlogout"),
            ("shell startup file", "/etc/xdg/plasma-workspace/env/new.sh"),
            ("script run at logout", "/etc/xdg/plasma-workspace/shutdown/new"),
            ("script run when the network changes", "/usr/lib/NetworkManager/dispatcher.d/new"),
            ("device rule", "/usr/lib/udev/rules.d/new.rules"),
            ("device rule", "/usr/local/lib/udev/rules.d/new.rules"),
            ("list of programs run at start", "/etc/inittab"),
            ("shell startup file", "/etc/conf.d/new"),
            ("service script", "/etc/sv/new/run"),
            ("service script", "/etc/runit/sv/new/log/run"),
            ("script run at start", "/etc/runit/1"),
            ("script run at start", "/etc/runit/2"),
            ("script run at start", "/etc/runit/core-services/new.sh"),
            ("script run at shutdown", "/etc/runit/3"),
            ("script run at shutdown", "/etc/runit/ctrlaltdel"),
            ("script run at shutdown", "/etc/runit/shutdown.d/new.sh"),
            ("service switched on", "/etc/runit/runsvdir/default/new/run"),
            ("shell startup file", "~/.zlogout"),
            ("shell startup file", "~/.xsession"),
            ("shell startup file", "~/.xsessionrc"),
            ("shell startup file", "~/.config/plasma-workspace/env/new.sh"),
            ("script run at logout", "~/.config/plasma-workspace/shutdown/new"),
            ("service of yours", "~/.local/share/dbus-1/services/new.service"),
        ];
        let at = |path: &str| match path.strip_prefix("~/") {
            Some(rest) => tops[1].join(rest),
            None => tops[0].join(&path[1..]),
        };
        for (_, path) in all.iter().filter(|a| a.1.contains("new")) {
            put(&at(&path.replace("new", "old")), "Exec=/old");
        }
        assert_eq!(look(&mut g, &tops), [""; 0]);
        for (_, path) in all {
            put(&at(path), "Exec=/new");
        }
        let mut found = look(&mut g, &tops);
        let mut want: Vec<String> = all.iter().map(|(what, path)| format!("New {what}: {path}")).collect();
        want.iter_mut().filter(|w| w.ends_with(".service")).for_each(|w| *w += ", which starts /new");
        found.sort();
        want.sort();
        assert_eq!(found, want);
        assert_eq!(look(&mut g, &tops), [""; 0]);
    }

    #[test]
    fn tells_of_a_service_once() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let (mut g, tops) = made_up("switched-on");
        let etc = tops[0].join("etc");
        let (level, set) = (etc.join("runlevels/default"), etc.join("runit/runsvdir/default"));
        for d in [&level, &set] {
            fs::create_dir_all(d).unwrap();
        }
        put(&etc.join("init.d/old"), "a");
        put(&etc.join("sv/old/run"), "a");
        symlink(etc.join("init.d/old"), level.join("old")).unwrap();
        symlink(etc.join("sv/old"), set.join("old")).unwrap();
        symlink(tops[0].join("run/runit/supervise.old"), etc.join("sv/old/supervise")).unwrap();
        assert_eq!(look(&mut g, &tops), [""; 0]);

        put(&etc.join("init.d/new"), "a");
        symlink(etc.join("init.d/new"), level.join("new")).unwrap();
        put(&etc.join("sv/other/run"), "a");
        symlink(etc.join("sv/other"), set.join("other")).unwrap();
        assert_eq!(look(&mut g, &tops), ["New service script: /etc/init.d/new", "New service script: /etc/sv/other/run"]);

        fs::create_dir_all(tops[0].join("run/runit/supervise.old")).unwrap();
        put(&etc.join("sv/other/supervise/status"), "up");
        put(&etc.join("sv/other/down"), "");
        assert_eq!(look(&mut g, &tops), [""; 0]);

        fs::remove_file(etc.join("init.d/old")).unwrap();
        fs::remove_dir_all(etc.join("sv/old")).unwrap();
        assert_eq!(look(&mut g, &tops), [""; 0]);
        put(&etc.join("init.d/old"), "b");
        put(&etc.join("sv/old/run"), "b");
        assert_eq!(look(&mut g, &tops), ["New service script: /etc/init.d/old", "New service script: /etc/sv/old/run"]);

        put(&tops[0].join("opt/x/run"), "a");
        symlink(tops[0].join("opt/x/run"), level.join("far")).unwrap();
        symlink(tops[0].join("opt/x"), set.join("far")).unwrap();
        symlink(tops[0].join("opt/none"), level.join("none")).unwrap();
        symlink(etc.join("init.d/../../opt/none"), level.join("turn")).unwrap();
        symlink(etc.join("init.d/x~"), level.join("x~")).unwrap();
        let far = ["runlevels/default/far", "runlevels/default/none", "runlevels/default/turn", "runlevels/default/x~", "runit/runsvdir/default/far"];
        assert_eq!(look(&mut g, &tops), far.map(|f| format!("New service switched on: /etc/{f}")));

        put(&etc.join("sv/shut/run"), "a");
        fs::set_permissions(etc.join("sv/shut"), fs::Permissions::from_mode(0o000)).unwrap();
        symlink(etc.join("sv/shut"), set.join("shut")).unwrap();
        let found = look(&mut g, &tops);
        fs::set_permissions(etc.join("sv/shut"), fs::Permissions::from_mode(0o755)).unwrap();
        if unsafe { libc::getuid() } != 0 {
            assert_eq!(found, ["New service switched on: /etc/runit/runsvdir/default/shut"]);
        }
    }

    #[test]
    fn a_service_for_a_moment_is_an_alert() {
        let (mut g, [root, home]) = made_up("moment");
        let all = places(&root, &home);
        for (at, file, alert) in [
            ("etc/init.d", "x", true),
            ("etc/sv", "x/run", true),
            ("etc/runlevels", "default/x", true),
            ("usr/lib/systemd/system-sleep", "x", true),
            ("etc/runit/shutdown.d", "x.sh", true),
            ("etc/local.d", "x.start", true),
            ("etc/inittab", "", true),
            ("usr/lib/NetworkManager/dispatcher.d", "x", true),
            ("etc/init.d", "4913", true),
            ("etc/cron.d", "4913", false),
            ("etc/conf.d", "x", false),
        ] {
            let before = g.found().len();
            let place = all.iter().find(|p| p.path == root.join(at)).unwrap();
            tell_gone(&mut g, place, &place.path.join(file), "");
            assert_eq!(g.found().len() > before, alert, "{at}/{file}");
        }
    }

    #[test]
    fn stays_quiet_about_what_nothing_runs() {
        let (mut g, tops) = made_up("unread");
        fs::remove_dir(tops[0].join("etc/runlevels")).unwrap();
        assert!(!places(&tops[0], &tops[1]).iter().any(|p| p.path.ends_with("etc/conf.d")));
        fs::create_dir(tops[0].join("etc/runlevels")).unwrap();
        assert_eq!(look(&mut g, &tops), [""; 0]);
        put(&tops[0].join("etc/runit/stopit"), "");
        put(&tops[0].join("etc/runit/reboot"), "");
        put(&tops[0].join("etc/conf.d/sshd.apk-new"), "x");
        put(&tops[1].join(".config/plasma-workspace/env/editor.sh"), "export EDITOR=nano\n");
        assert_eq!(look(&mut g, &tops), [""; 0]);
        assert!(g.noted().iter().any(|n| n.starts_with("New shell startup file: ") && n.contains("env/editor.sh")), "{:?}", g.noted());
    }
}
