//! Watches the places from which programs get started again after a restart or a new login.

use super::Guard;
use super::log::{plain, short};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

pub const CHECK: &str = "Startup";
const MAX_FILE: u64 = 1 << 20;
const MAX_DEPTH: usize = 3;
/// How long after a new unit switching it on counts as a part of the same change.
const SAME_CHANGE: Duration = Duration::from_secs(600);
/// Time spent on one place before the other checks get their turn.
const LONGEST: Duration = Duration::from_millis(500);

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
        ("etc/profile", "shell startup file"),
        ("etc/profile.d", "shell startup file"),
        ("etc/bash.bashrc", "shell startup file"),
        ("etc/zsh", "shell startup file"),
        ("etc/fish", "shell startup file"),
        ("etc/environment", "login settings file"),
        ("etc/xdg/autostart", "program started at login"),
        ("etc/ld.so.preload", "library loaded into every program"),
        ("etc/modules-load.d", "list of kernel modules to load"),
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
        (".config/fish/config.fish", "shell startup file"),
        (".config/fish/conf.d", "shell startup file"),
        (".xprofile", "shell startup file"),
        (".xinitrc", "shell startup file"),
        (".ssh/authorized_keys", "list of keys that can log in"),
        (".ssh/rc", "shell startup file"),
    ];
    let at = |base: &Path, list: &[(&str, &'static str)]| -> Vec<Place> {
        list.iter().map(|(p, what)| Place { path: base.join(p), what }).collect()
    };
    let mut all = at(root, &system);
    all.extend(at(home, &user));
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
    name.starts_with('.')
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
        if old.as_deref() == Some(print.as_str()) {
            continue;
        }
        if !g.learning && !(first && old.is_none()) {
            // Asking about packages is slow, and the other checks must go on.
            if start.elapsed() > LONGEST || g.stop.load(Ordering::Relaxed) {
                later = true;
                break;
            }
            let packaged = path.starts_with("/usr") || path.starts_with("/etc");
            if packaged && wait && Path::new("/var/lib/pacman/db.lck").exists() && !is_urgent(path) {
                later = true;
                continue;
            }
            if !switches_on_reported(g, path) && !from_package(g, path) {
                let verb = if old.is_some() { "Changed" } else { "New" };
                let mut text = format!("{verb} {}: {name}", place.what);
                if let Some(program) = started_by(path) {
                    text += &format!(", which starts {program}");
                }
                let told = match is_ours(path) {
                    true => g.note(CHECK, &format!("{name} {print}"), text),
                    false => g.report_again(CHECK, text),
                };
                if !told {
                    continue;
                }
                if let Ok(real) = fs::canonicalize(path) {
                    g.reported_units.insert(real, Instant::now());
                }
            }
        }
        g.log.memory.set("file", &name, print);
    }
    // Forget what is gone, so that it counts as new if it comes back.
    let names: BTreeSet<String> = now.keys().map(|p| plain(&p.to_string_lossy())).collect();
    for name in g.log.memory.names("file") {
        if Path::new(&name).starts_with(&place.path) && !names.contains(&name) {
            g.log.memory.remove("file", &name);
        }
    }
    if later { Outcome::Later } else { Outcome::Done }
}

/// A folder that only root can look into still tells when a file in it was added, renamed or removed.
fn check_closed(g: &mut Guard, place: &Place, first: bool, wait: bool) -> Outcome {
    let Ok(m) = fs::metadata(&place.path) else { return Outcome::Closed };
    let (name, print) = (place.path.to_string_lossy(), format!("closed folder {} {}", m.mtime(), m.ino()));
    let old = g.log.memory.get("file", &name).map(String::from);
    if old.as_deref() == Some(&print) {
        return Outcome::Closed;
    }
    if !first && old.is_some() {
        if wait && Path::new("/var/lib/pacman/db.lck").exists() {
            return Outcome::Later;
        }
        let text = format!("Changed {}: {name}", place.what);
        if !g.report_again(CHECK, text) {
            return Outcome::Closed;
        }
    }
    g.log.memory.set("file", &name, &print);
    Outcome::Closed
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

/// Whether this is one of Rasd's own services, to the letter, or a link to one. A name alone would
/// be easy to borrow.
fn is_ours(path: &Path) -> bool {
    let units = [
        include_str!("../../contrib/rasd-recorder.service"),
        include_str!("../../contrib/rasd-setup@.service"),
        include_str!("../../contrib/rasd-vet.service"),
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
fn run(program: &str, args: &[&str]) -> Option<(bool, String)> {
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
    let Ok(real) = fs::canonicalize(path) else { return Owned::Unclear };
    let Some(real) = real.to_str() else { return Owned::Unclear };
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
    answer
}

fn verified(g: &mut Guard, path: &Path) -> bool {
    let Some(name) = path.to_str() else { return false };
    let Owned::By(owner) = owner(name) else { return false };
    g.verified.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(5));
    if !g.verified.contains_key(&owner) {
        let compare = run("pacman", &["-Qkk", &owner]).or_else(|| run("dpkg", &["-V", &owner]));
        let Some((_, differences)) = compare else { return false };
        g.verified.insert(owner.clone(), (Instant::now(), differences));
    }
    g.verified.get(&owner).is_some_and(|(_, d)| !d.contains(name))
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
    use super::*;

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
