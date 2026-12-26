//! Programs that give whoever starts them more rights than they have: those with the SUID or SGID
//! bit, and those with capabilities.

use super::progress;
use std::sync::atomic::Ordering;
use super::packages::{Origin, Packages};
use super::{Level, Weak, quote};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, Metadata};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};

const SUID: u32 = 0o4000;
const SGID: u32 = 0o2000;
/// Groups up to this number belong to the system.
const LAST_SYSTEM: u32 = 999;

/// Capabilities that amount to root, with what they allow. The number is the kernel's.
const STRONG: &[(u32, &str)] = &[
    (0, "take over any file"), (1, "write any file"), (2, "read any file"), (3, "change any file's rights"),
    (6, "join any group"), (7, "become root"), (8, "take more rights"), (16, "load kernel modules"), (17, "write to memory and disks directly"),
    (19, "control any program"), (21, "administer the system"), (31, "give rights to other files"),
];
const WEAKER: &[(u32, &str)] = &[
    (5, "end any program"), (10, "open low ports"), (12, "change network settings"), (13, "read network traffic"),
];

/// Programs that run whatever they are told to, so that extra rights for them are rights for all.
const RUNNERS: &[&str] = &[
    "ash", "awk", "bash", "busybox", "chmod", "chown", "cp", "csh", "dash", "dd", "docker", "ed", "emacs", "env", "expect",
    "find", "fish", "gawk", "gdb", "install", "ksh", "less", "lua", "make", "mawk", "more", "mv", "nano", "nice", "nmap",
    "node", "nohup", "nvim", "perl", "php", "python", "rsync", "ruby", "sed", "setarch", "sh", "socat", "strace",
    "stdbuf", "tar", "taskset", "tclsh", "tcsh", "tee", "time", "timeout", "vi", "view", "vim", "watch", "xargs", "zip", "zsh",
];

/// Programs that distributions are known to give such rights. This only serves where the package
/// manager doesn't tell how a file should be, as with dpkg.
const USUAL: &[&str] = &[
    "Xorg.wrap", "arping", "at", "bsd-write", "btop", "bwrap", "camel-lock-helper", "chage", "chfn", "chrome-sandbox", "chsh", "clockdiff",
    "cockpit-session", "crontab", "dbus-daemon-launch-helper", "dotlockfile", "dumpcap", "exim4", "expiry", "firejail", "fusermount", "fusermount3",
    "gnome-keyring-daemon", "gpasswd", "grub2-set-bootflag", "gst-ptp-helper", "ksu", "kwin_wayland", "locate", "lockdev", "mlocate", "mount",
    "mount.cifs", "mount.ecryptfs_private", "mount.nfs", "mtr-packet", "newgidmap", "newgrp", "newuidmap", "ntfs-3g", "pam_extrausers_chkpwd",
    "pam_timestamp_check", "passwd", "ping", "ping6", "pkexec", "plocate", "polkit-agent-helper-1", "postdrop", "postqueue", "pppd", "screen",
    "sendmail", "sg", "snap-confine", "ssh-agent", "ssh-keysign", "staprun", "su", "sudo", "sudoedit", "traceroute6.iputils", "umount",
    "unix_chkpwd", "userhelper", "usernetctl", "utempter", "wall", "write", "write.ul",
];

/// Where containers, snaps and build tools keep whole systems of their own. Their files can only be reached by root, or
/// belong to users that have no rights outside of the container.
const STORES: &[&str] = &[
    "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/machines", "/var/lib/lxc", "/var/lib/lxd",
    "/var/lib/incus", "/var/lib/flatpak", "/var/lib/snapd", "/snap", "/var/lib/archbuild", "/var/lib/schroot", "/var/cache/pbuilder", "/timeshift",
];
/// Folders of this name hold earlier states of the disk.
const SNAPSHOTS: &str = ".snapshots";
const HOME_STORES: &[&str] = &[".local/share/docker", ".local/share/containers", ".local/share/flatpak"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Special {
    pub path: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
    caps: u64,
    size: u64,
    /// When its rights or content last changed. No program can set that time.
    changed: i64,
}

/// What a file's capabilities allow, one bit each.
pub fn caps(path: &Path) -> u64 {
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else { return 0 };
    let mut b = [0u8; 24];
    // SAFETY: both names are NUL-terminated, and the length is that of the buffer.
    let n = unsafe { libc::lgetxattr(path.as_ptr(), c"security.capability".as_ptr(), b.as_mut_ptr().cast(), b.len()) };
    let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as u64;
    match n {
        // The first form had room for 32 of them.
        12 => word(4),
        20 | 24 => word(4) | word(12) << 32,
        _ => 0,
    }
}

impl Special {
    /// Nothing for a file that gives no extra rights.
    pub fn read(path: &Path, m: &Metadata) -> Option<Self> {
        if !m.is_file() || m.mode() & 0o111 == 0 {
            return None;
        }
        // Becoming someone who isn't root is only of use against that user, as in rootless containers.
        let suid = m.mode() & SUID != 0 && m.uid() == 0;
        let sgid = m.mode() & SGID != 0 && m.mode() & 0o010 != 0 && m.gid() <= LAST_SYSTEM;
        let mode = m.mode() & 0o777 | if suid { SUID } else { 0 } | if sgid { SGID } else { 0 };
        let caps = caps(path);
        let s = Special { path: path.into(), mode, uid: m.uid(), gid: m.gid(), caps, size: m.size(), changed: m.ctime() };
        (suid || sgid || caps != 0).then_some(s)
    }

    /// How it looks, to tell when that changes.
    pub fn print(&self) -> String {
        format!("{:o} {} {} {:x} {} {}", self.mode, self.uid, self.gid, self.caps, self.size, self.changed)
    }

    fn powers(&self) -> (String, bool) {
        let has = |list: &[(u32, &str)]| -> Vec<String> {
            list.iter().filter(|c| self.caps >> c.0 & 1 == 1).map(|c| c.1.to_string()).collect()
        };
        let strong = has(STRONG);
        let is_strong = !strong.is_empty();
        let mut all = [strong, has(WEAKER)].concat();
        if all.is_empty() {
            all.push(format!("use capabilities {:x}", self.caps));
        }
        (all.join(", "), is_strong)
    }

    /// Tells what is wrong with it, if something is.
    pub fn judge(&self, packages: &Packages) -> Option<Weak> {
        if !packages.cover(&self.path) {
            return self.judge(&Packages::of_file(&self.path));
        }
        let shown = self.path.display();
        let name = self.path.file_name()?.to_string_lossy().into_owned();
        // `python3.14` is still Python.
        let plain = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
        let (powers, strong) = self.powers();
        let suid = self.mode & SUID != 0;
        let runner = RUNNERS.contains(&plain) && (suid || self.caps != 0 && strong);
        // Weaker capabilities are common, and there is no telling who gave them.
        let usual = USUAL.contains(&&*name) || !suid && self.mode & SGID == 0 && !strong;
        let does = match (suid, self.mode & SGID != 0) {
            (true, _) => "runs as root for whoever starts it".to_string(),
            (_, true) => format!("runs with the rights of group {} for whoever starts it", super::system::group_name(self.gid)),
            _ => format!("may {powers}, whoever starts it"),
        };
        let (level, but) = match packages.origin(&self.path) {
            _ if runner => (Level::Serious, "and it does whatever it is told".to_string()),
            Origin::Package(package, w) => {
                let bits = self.mode & (SUID | SGID);
                if w.mode.is_none() {
                    if usual || packages.script_grants(w, &self.path) {
                        return None;
                    }
                    (Level::Weak, format!("which isn't usual for it. Its package is {package}"))
                } else if w.mode.is_some_and(|m| bits & !m != 0) && !packages.script_grants(w, &self.path) {
                    (Level::Serious, format!("though its package {package} doesn't ask for that"))
                } else if self.caps != 0
                    && !packages.script_grants(w, &self.path)
                    && packages.touched_later(w, &fs::symlink_metadata(&self.path).ok()?) == Some(true)
                {
                    (if strong { Level::Serious } else { Level::Weak }, format!("and got that after {package} was installed"))
                } else {
                    return None;
                }
            }
            Origin::Nobody => {
                let odd = crate::guard::programs::oddity(&self.path.to_string_lossy()).is_some() || self.path.starts_with("/home");
                let level = if odd && (suid || strong) { Level::Serious } else { Level::Weak };
                (level, "and no package installed it".into())
            }
            // Without packages to ask, only odd places tell.
            Origin::Unknown if self.path.starts_with("/usr") && !self.path.starts_with("/usr/local") => {
                if usual {
                    return None;
                }
                (Level::Weak, "which isn't usual for it".into())
            }
            Origin::Unknown => (Level::Weak, "outside of the system's folders".into()),
        };
        let path = quote(&self.path.to_string_lossy());
        let mut fix = Vec::new();
        if self.mode & (SUID | SGID) != 0 {
            fix.push(format!("sudo chmod u-s,g-s {path}"));
        }
        if self.caps != 0 {
            fix.push(format!("sudo setcap -r {path}"));
        }
        Some(Weak {
            key: format!("special {shown} {:o} {:x}", self.mode & (SUID | SGID), self.caps),
            level,
            what: format!("{shown} {does}, {but}"),
            why: "A program like this is the classic back door: it turns any user into root. Some apps, such as those built on Electron, do need one.".into(),
            fix: fix.join(" && "),
        })
    }
}

/// Which folders not to look into.
pub struct Skip {
    folders: HashSet<PathBuf>,
}

impl Skip {
    /// `homes` are the home folders whose container stores are left out.
    pub fn new(home: &Path) -> Self {
        let mut folders: HashSet<PathBuf> = STORES.iter().map(PathBuf::from).collect();
        folders.extend(HOME_STORES.iter().map(|s| home.join(s)));
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        folders.extend(mounts.lines().filter_map(harmless_mount));
        Skip { folders }
    }

    fn is(&self, dir: &Path) -> bool {
        self.folders.contains(dir) || dir.file_name().is_some_and(|n| n == SNAPSHOTS)
    }

    /// Whether a file lies in one of them.
    pub fn covers(&self, path: &Path) -> bool {
        path.ancestors().skip(1).any(|d| self.is(d))
    }
}

/// A place where the kernel ignores extra rights, or that is another computer's.
fn harmless_mount(line: &str) -> Option<PathBuf> {
    let (at, kind) = line.split_once(" - ")?;
    let mut at = at.split(' ').skip(4);
    let (path, options) = (at.next()?, at.next()?);
    let kind = kind.split(' ').next()?;
    let far = ["nfs", "nfs4", "cifs", "smb3", "9p", "ceph", "autofs", "proc", "sysfs", "cgroup2", "devtmpfs"].contains(&kind) || kind.starts_with("fuse");
    (path != "/" && (far || options.split(',').any(|o| o == "nosuid"))).then(|| path.replace("\\040", " ").into())
}

/// Looks at the files of one folder. Returns the folders in it, or nothing if it is closed.
fn look_in(dir: &Path, skip: &Skip, found: &mut Vec<Special>) -> Option<Vec<PathBuf>> {
    let mut inside = Vec::new();
    for e in fs::read_dir(dir).ok()?.flatten() {
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_dir() {
            let path = e.path();
            if !skip.is(&path) {
                inside.push(path);
            }
        } else if kind.is_file()
            && let Ok(m) = e.metadata()
            && m.mode() & 0o111 != 0
        {
            found.extend(Special::read(&e.path(), &m));
        }
    }
    Some(inside)
}

/// Looks through folders on several threads. Returns what it found, and which folders are closed.
pub fn find(start: Vec<PathBuf>, skip: &Skip) -> (Vec<Special>, Vec<PathBuf>) {
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().div_ceil(2)).min(6);
    // Folders to look into, and how many are being looked into.
    let work = Mutex::new((start, 0));
    let news = Condvar::new();
    let done = Mutex::new((Vec::new(), Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let (mut found, mut closed) = (Vec::new(), Vec::new());
                let mut mine: Vec<PathBuf> = Vec::new();
                loop {
                    if mine.is_empty() {
                        let mut w = work.lock().unwrap();
                        while w.0.is_empty() && w.1 > 0 {
                            w = news.wait(w).unwrap();
                        }
                        let from = w.0.len().saturating_sub(32);
                        mine = w.0.split_off(from);
                        if mine.is_empty() {
                            break;
                        }
                        w.1 += 1;
                    }
                    let mut more = Vec::new();
                    for dir in mine.drain(..) {
                        progress::FOLDERS.fetch_add(1, Ordering::Relaxed);
                        progress::at(progress::At::Folders, &dir);
                        match look_in(&dir, skip, &mut found) {
                            Some(inside) => more.extend(inside),
                            None => closed.push(dir),
                        }
                    }
                    let mut w = work.lock().unwrap();
                    w.0.extend(more);
                    w.1 -= 1;
                    drop(w);
                    news.notify_all();
                }
                let mut d = done.lock().unwrap();
                d.0.extend(found);
                d.1.extend(closed);
            });
        }
    });
    let (mut found, mut closed) = done.into_inner().unwrap();
    found.sort_by(|a, b| a.path.cmp(&b.path));
    closed.sort();
    (found, closed)
}

/// The same in small steps, for the guard. It leaves out what lies deep in home folders, where
/// most files are.
pub struct Round {
    todo: Vec<PathBuf>,
    skip: Skip,
    /// Where to begin. It differs each time, so that rounds that are cut short still get everywhere.
    turn: Option<usize>,
}

/// How deep the guard looks into `/home`: the folders in a home folder, and those in them.
const HOME_DEPTH: usize = 5;

impl Round {
    pub fn new(root: &Path, home: &Path) -> Self {
        Round { todo: vec![root.to_path_buf()], skip: Skip::new(home), turn: Some(crate::time::now() as usize) }
    }

    /// Works for about this long. Returns whether the round is complete.
    pub fn step(&mut self, time: std::time::Duration, found: &mut Vec<Special>) -> bool {
        let start = std::time::Instant::now();
        while let Some(dir) = self.todo.pop() {
            let mut inside = look_in(&dir, &self.skip, found).unwrap_or_default();
            if dir.starts_with("/home") && dir.components().count() >= HOME_DEPTH {
                inside.clear();
            }
            if let Some(turn) = self.turn.take().filter(|_| !inside.is_empty()) {
                let n = inside.len();
                inside.rotate_left(turn % n);
            }
            self.todo.extend(inside);
            if start.elapsed() >= time {
                break;
            }
        }
        self.todo.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn special(path: &str, mode: u32, caps: u64) -> Special {
        Special { path: path.into(), mode, uid: 0, gid: 0, caps, size: 1, changed: 1 }
    }

    #[test]
    fn tells_harmful_from_usual() {
        let p = Packages::for_test(&["sudo", "bash"], "#mtree\n./usr/bin/sudo mode=4755 size=1 sha256digest=a\n#mtree\n./usr/bin/bash mode=755 size=1 sha256digest=a\n./usr/bin/bashbug mode=755 size=1 sha256digest=a\n");
        let judge = |path: &str, mode, caps| special(path, mode, caps).judge(&p).map(|w| w.level);
        assert_eq!(judge("/usr/bin/sudo", 0o4755, 0), None);
        assert_eq!(judge("/usr/bin/bash", 0o4755, 0), Some(Level::Serious));
        assert_eq!(judge("/usr/bin/bashbug", 0o4755, 0), Some(Level::Serious));
        assert_eq!(judge("/usr/local/bin/python3.14", 0o755, 1 << 7), Some(Level::Serious));
        assert_eq!(judge("/usr/local/bin/web", 0o755, 1 << 10), Some(Level::Weak));
        assert_eq!(judge("/home/me/.x/y", 0o4755, 0), Some(Level::Serious));
        assert_eq!(judge("/opt/app/chrome-sandbox", 0o4755, 0), Some(Level::Weak));
        let unknown = Packages::default();
        assert!(special("/usr/bin/su", 0o4755, 0).judge(&unknown).is_none());
        assert!(special("/usr/bin/vim", 0o4755, 0).judge(&unknown).is_some());
        assert_eq!(special("/usr/bin/xxd", 0o4755, 0).judge(&unknown).map(|w| w.level), Some(Level::Weak));
        assert!(special("/usr/bin/xxd", 0o755, 1 << 13).judge(&unknown).is_none());
        let skip = Skip::new(Path::new("/home/me"));
        assert!(skip.covers(Path::new("/snap/core/1/usr/bin/su")) && skip.covers(Path::new("/.snapshots/1/snapshot/usr/bin/su")));
        assert!(!skip.covers(Path::new("/usr/bin/su")));
    }

    #[test]
    fn leaves_out_places_without_extra_rights() {
        let of = |options: &str, kind: &str| harmless_mount(&format!("36 35 0:32 / /mnt/a\\040b {options} shared:1 - {kind} x rw"));
        assert_eq!(of("rw,nosuid,nodev", "tmpfs"), Some("/mnt/a b".into()));
        assert_eq!(of("rw", "nfs4"), Some("/mnt/a b".into()));
        assert_eq!(of("rw,relatime", "ext4"), None);
    }

    #[test]
    fn finds_files_on_all_threads() {
        // Only root can make one that counts, so this looks at what the system has.
        let dir = std::env::temp_dir().join(format!("rasd-special-{}", std::process::id()));
        fs::create_dir_all(dir.join("a/b/c")).unwrap();
        fs::write(dir.join("a/b/c/x"), "").unwrap();
        let (found, closed) = find(vec![dir.clone()], &Skip::new(Path::new("/nonexistent")));
        assert!(found.is_empty() && closed.is_empty());
        let mut round = Round::new(&dir, Path::new("/nonexistent"));
        while !round.step(std::time::Duration::ZERO, &mut Vec::new()) {}
        let _ = fs::remove_dir_all(dir);
    }
}
