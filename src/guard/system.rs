use super::cause::Suspect;
use super::opens::{Lent, Open};
use super::programs::{self, MODULES};
use super::startup::{self, Owned, packages_busy, written};
use super::identity::{self, Id};
use super::Guard;
use crate::time;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const CHECK: &str = "Commands";
const FOLDERS: &[&str] = &["usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin"];
const SETTLED: f64 = 2.0;
const NAME: usize = 31;
const MOST: usize = 4096;
const AT_ONCE: usize = 4;
const MANAGERS: &[&str] =
    &["/usr/bin/pacman", "/usr/bin/dpkg", "/usr/bin/dnf5", "/usr/bin/rpm", "/usr/bin/zypper", "/sbin/apk", "/usr/lib/packagekitd", "/usr/libexec/packagekitd"];

struct Changed {
    since: f64,
    inode: u64,
    path: PathBuf,
    times: u32,
    by: Suspect,
    told: String,
}

pub struct System {
    root: PathBuf,
    changed: Vec<Changed>,
}

pub fn is_manager(o: &Open) -> bool {
    MANAGERS.iter().any(|m| Id::of(Path::new(m)) == Some(o.exe))
}

pub fn place_of<'a>(o: &Open, dirs: impl Iterator<Item = &'a PathBuf>) -> Option<PathBuf> {
    let is = |d: &PathBuf, i: usize| {
        let named = fs::canonicalize(d).is_ok_and(|real| real.file_name().is_some_and(|n| *n == *o.names[i + 1]));
        named && fs::metadata(d).is_ok_and(|m| m.ino() == o.folders[i])
    };
    let mut above = None;
    for d in dirs {
        if is(d, 0) {
            return Some(d.join(&o.names[0]));
        }
        if above.is_none() && is(d, 1) {
            above = Some(d.join(&o.names[1]).join(&o.names[0]));
        }
    }
    above
}

pub fn exists(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if name.len() < NAME {
        return fs::symlink_metadata(path).is_ok();
    }
    let all = path.parent().and_then(|d| fs::read_dir(d).ok()).into_iter().flatten().flatten();
    all.into_iter().any(|e| e.file_name().to_string_lossy().starts_with(&name))
}

impl System {
    pub fn new(root: &Path) -> Self {
        System { root: root.into(), changed: Vec::new() }
    }

    pub fn saw(&mut self, o: &Open, by: &Suspect, told: &str) -> bool {
        let dirs: Vec<PathBuf> = FOLDERS.iter().map(|d| self.root.join(d)).collect();
        let Some(path) = place_of(o, dirs.iter()).filter(|p| o.changes && p.parent().is_some_and(|d| dirs.iter().any(|f| f == d))) else {
            return true;
        };
        let moved_on = || o.inode != 0 && self.changed.iter().any(|c| c.inode == o.inode && c.path != path) && !exists(&path);
        if is_manager(o) || moved_on() {
            return true;
        }
        if let Some(moved) = self.changed.iter().position(|c| o.inode != 0 && c.inode == o.inode && c.path != path && !exists(&c.path)) {
            self.changed.remove(moved);
        }
        let new = Changed { since: time::awake(), inode: o.inode, path, times: 1, by: by.clone(), told: told.into() };
        let full = self.changed.len() >= MOST;
        match self.changed.iter_mut().find(|c| c.path == new.path) {
            Some(c) => *c = Changed { since: c.since, times: c.times + 1, ..new },
            None if full => return false,
            None => self.changed.push(new),
        }
        true
    }

    pub fn look(&mut self, g: &mut Guard) {
        let now = time::awake();
        if !self.changed.iter().any(|c| now - c.since >= SETTLED) || packages_busy() {
            return;
        }
        let due = |c: &Changed| now - c.since >= SETTLED;
        let done: Vec<usize> = (0..self.changed.len()).filter(|i| due(&self.changed[*i])).take(AT_ONCE).collect();
        for i in done.into_iter().rev() {
            let c = self.changed.remove(i);
            self.tell(g, c);
        }
    }

    pub fn settle(&mut self, g: &mut Guard) {
        for c in std::mem::take(&mut self.changed).into_iter().take(AT_ONCE * AT_ONCE) {
            self.tell(g, c);
        }
    }

    fn tell(&self, g: &mut Guard, c: Changed) {
        let (path, told) = (c.path.display(), &c.told);
        let key = format!("system {path} {}", time::now());
        if !exists(&c.path) {
            g.blaming(c.by, |g| g.note(CHECK, &key, format!("{path} came and went within a moment{told}")));
            return;
        }
        let real = c.path.parent().and_then(|d| fs::canonicalize(d).ok()).zip(c.path.file_name()).map(|(d, n)| d.join(n));
        match startup::owner_of(real.as_deref().unwrap_or(&c.path)) {
            Owned::By(package) => {
                let whole = startup::is_whole(g, &c.path, &package);
                if whole && c.times < 2 {
                    return;
                }
                let text = match whole {
                    true => format!("{path} was changed and put back{told}"),
                    false => format!("{path} was changed, though it belongs to the package {package}{told}"),
                };
                g.blaming(c.by, |g| g.report_again(CHECK, text));
            }
            _ if c.path.starts_with(self.root.join("usr/local")) && c.times < 2 => {}
            _ => {
                g.blaming(c.by, |g| g.note(CHECK, &key, format!("{path} is new or was changed, and belongs to no package{told}")));
            }
        }
    }
}

pub fn check_module(g: &mut Guard, lent: &Lent, by: &Suspect, told: &str) {
    let name = lent.by.names[0].split(".ko").next().unwrap_or_default().replace('-', "_");
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let tree = Path::new("/usr/lib/modules").join(release.trim());
    let path = lent.path();
    let inside = path.as_ref().and_then(|p| fs::canonicalize(p).ok()).is_some_and(|p| p.starts_with(&tree));
    let foreign = match &path {
        Some(p) if inside => {
            let own_kernel = || !matches!(startup::owner_of(&tree.join("modules.builtin")), Owned::By(_));
            let known = g.log.memory.get("module", &name).is_some();
            !known && matches!(programs::module_owner(p, Path::new("/var/lib/dkms")), Owned::No) && !own_kernel()
        }
        Some(p) => !matches!(startup::owner(&p.to_string_lossy()), Owned::By(_)),
        None => true,
    };
    if !foreign {
        return;
    }
    let at = path.or_else(|| lent.places().into_iter().next()).map_or_else(|| lent.shown(), |p| p.display().to_string());
    let text = format!("{name} was given to the kernel to load, from {at}, which no package installed{told}");
    let key = if inside { format!("{name} foreign") } else { name.clone() };
    g.blaming(by.clone(), |g| g.report(MODULES, &key, text));
    if inside {
        g.log.memory.set("module", &name, "known");
    }
}

#[derive(Default)]
pub struct Services {
    names: HashSet<String>,
    next: f64,
}

impl Services {
    pub fn has(&mut self, path: &str) -> bool {
        const EVERY: f64 = 60.0;
        const COMM: usize = 15;
        if time::awake() >= self.next {
            self.next = time::awake() + EVERY;
            let own = fs::read_dir("/usr/lib/systemd").into_iter().flatten().flatten();
            self.names = own.filter(|e| e.file_type().is_ok_and(|t| t.is_file())).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            for pid in programs::pids().unwrap_or_default() {
                let name = programs::name(pid);
                let plain = crate::app::is_shell(None, &name) || super::connect::is_interpreter(&name);
                if programs::parent(pid) == Some(1) && programs::uid(pid) == Some(0) && !plain && !name.is_empty() {
                    self.names.insert(name);
                }
            }
        }
        let name = path.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or_default();
        self.names.contains(name) || name.len() > COMM && name.is_char_boundary(COMM) && self.names.contains(&name[..COMM])
    }
}

pub fn suspect(o: &Open, recent: &super::reads::Recent) -> (Suspect, String) {
    let path = super::reads::opener(o, recent);
    let start = Some(o.start / (1_000_000_000 / crate::procfs::ticks_per_second().max(1)));
    let trail = super::writers::trail(o, recent);
    let mut above = trail.above.into_iter();
    let parent = above.next().or(Some((o.parents[0], String::new())));
    let who = Suspect { start, uid: Some(o.uid), path, file: Some(o.exe), parent, above: above.collect(), ..Suspect::of(o.pid) };
    (who, trail.told)
}

pub fn is_others(o: &Open, own: Option<u64>) -> bool {
    own.is_some_and(|own| own != o.space) && identity::is_container(o.root)
}

pub fn told(who: &Suspect, trail: &str) -> String {
    written(Some((who, trail)))
}
