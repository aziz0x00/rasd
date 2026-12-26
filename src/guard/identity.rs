//! Which file a process really runs.
//!
//! A path proves nothing by itself. Without any rights, a process can get a view of the files of its
//! own, in which `/usr/bin/ssh` is whatever it likes, or can start a program by a path that takes
//! turns only the kernel follows. The file behind it can't be made up: it has a number on a device.
//! So a path counts if it leads everybody to that file.
//!
//! What this can't tell is whether a real program does what it was made for. Whoever starts one can
//! give it other libraries to load, and so can speak through it. And on Btrfs, two volumes of one
//! disk number their files each for itself.

use super::starts::Start;
use super::{nix, programs};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Put before a path that holds only in the view of the process that it is of.
const ELSEWHERE: &str = "/…";

/// Whether a path is one that holds only for the process that goes by it.
pub fn is_elsewhere(path: &str) -> bool {
    path.starts_with(ELSEWHERE)
}

/// A file, by its number and that of the device it is on, as the kernel keeps them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Id {
    pub device: u32,
    pub inode: u64,
}

impl Id {
    pub fn of(path: &Path) -> Option<Id> {
        Id::seen_by(path, "self")
    }

    pub fn of_process(pid: i32) -> Option<Id> {
        Id::seen_by(Path::new(&format!("/proc/{pid}/exe")), &pid.to_string())
    }

    fn seen_by(path: &Path, who: &str) -> Option<Id> {
        // Only a handle to it, which reads nothing and never waits.
        let file = File::options().read(true).custom_flags(libc::O_PATH).open(path).ok()?;
        let meta = file.metadata().ok()?;
        let (major, minor) = (libc::major(meta.dev()), libc::minor(meta.dev()));
        // Filesystems that aren't one device, such as Btrfs, give out other numbers than the kernel
        // uses itself. The list of mounts has those.
        let device = match major {
            0 => mounted_device(&file, who).unwrap_or(minor),
            _ => major << 20 | minor,
        };
        Some(Id { device, inode: meta.ino() })
    }
}

fn mounted_device(file: &File, who: &str) -> Option<u32> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok()?;
    let id = info.lines().find_map(|l| l.strip_prefix("mnt_id:"))?.trim().to_string();
    mounts(who).into_iter().find(|m| m.id == id).map(|m| m.device)
}

struct Mount {
    id: String,
    device: u32,
    /// The folder of the filesystem that is mounted, and where.
    root: PathBuf,
    at: PathBuf,
}

fn mounts(who: &str) -> Vec<Mount> {
    parse_mounts(&fs::read_to_string(format!("/proc/{who}/mountinfo")).unwrap_or_default())
}

fn parse_mounts(text: &str) -> Vec<Mount> {
    let plain = |s: &str| PathBuf::from(s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\"));
    let one = |line: &str| {
        let mut f = line.split(' ');
        let (id, _, device, root, at) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
        let (major, minor) = device.split_once(':')?;
        let device = major.parse::<u32>().ok()? << 20 | minor.parse::<u32>().ok()?;
        Some(Mount { id: id.into(), device, root: plain(root), at: plain(at) })
    };
    text.lines().filter_map(one).collect()
}

/// Where everybody finds a file that lies at `path` in the view that has the mounts `its`.
fn places(path: &Path, its: &[Mount], own: &[Mount]) -> Vec<PathBuf> {
    // A later mount covers an earlier one at the same place.
    let Some(m) = its.iter().filter(|m| path.starts_with(&m.at)).max_by_key(|m| m.at.components().count()) else { return Vec::new() };
    let Ok(rest) = path.strip_prefix(&m.at) else { return Vec::new() };
    seen_at(m.device, &join(&m.root, rest), own)
}

/// A single file can be mounted as well, and has no rest.
fn join(to: &Path, rest: &Path) -> PathBuf {
    if rest.as_os_str().is_empty() { to.to_path_buf() } else { to.join(rest) }
}

fn seen_at(device: u32, inside: &Path, own: &[Mount]) -> Vec<PathBuf> {
    own.iter().filter(|o| o.device == device).filter_map(|o| Some(join(&o.at, inside.strip_prefix(&o.root).ok()?))).collect()
}

/// Where everybody finds what lies at `inside` in the filesystem on a device.
pub fn places_on(device: u32, inside: &Path) -> Vec<PathBuf> {
    seen_at(device, inside, &mounts("self"))
}

/// Whether files that start at `root` are those of a container. A process that hid in a group of
/// its own, as anyone can, still has the files of this computer.
pub fn is_container(root: Id) -> bool {
    static OWN: OnceLock<Option<Id>> = OnceLock::new();
    OWN.get_or_init(|| Id::of(Path::new("/"))).is_some_and(|own| own != root)
}

/// The group of users that a process belongs to. Only in one of its own can a process without
/// rights change what files it sees.
fn users(pid: &str) -> Option<u64> {
    fs::metadata(format!("/proc/{pid}/ns/user")).ok().map(|m| m.ino())
}

fn own_users() -> Option<u64> {
    static OWN: OnceLock<Option<u64>> = OnceLock::new();
    *OWN.get_or_init(|| users("self"))
}

/// Whether a program that started had the files that everybody sees.
pub fn sees_ours(s: &Start) -> bool {
    own_users().is_none_or(|own| own == s.users as u64) && !is_container(s.root)
}

/// The program of a process that still runs, by the path where everybody finds it.
pub fn exe(pid: i32) -> Option<String> {
    let link = fs::read_link(format!("/proc/{pid}/exe")).ok()?.to_string_lossy().into_owned();
    // Files in memory have no path, and give themselves a name that says so.
    if link.starts_with("/memfd:") || users(&pid.to_string()) == own_users() {
        return Some(link);
    }
    let plain = Path::new(link.trim_end_matches(" (deleted)"));
    let Some(id) = Id::of_process(pid) else { return Some(format!("{ELSEWHERE}{link}")) };
    if Id::of(plain) == Some(id) {
        return Some(link);
    }
    let real = places(plain, &mounts(&pid.to_string()), &mounts("self")).into_iter().find(|p| Id::of(p) == Some(id));
    Some(real.map_or_else(|| format!("{ELSEWHERE}{link}"), |p| p.to_string_lossy().into_owned()))
}

/// The path that a program was started by, as noted by the kernel, if it leads there for everybody.
pub fn started_as(s: &Start) -> Option<String> {
    let path = programs::noted_path(&s.path)?;
    if !path.starts_with('/') {
        return Some(path);
    }
    let here = Id::of(Path::new(&path));
    let own = own_users().is_none_or(|own| own == s.users as u64);
    // Its parts are taken as text here, but the kernel follows a link before it goes back up.
    let plain = own && !s.path.contains("/..") && !s.path.starts_with("/proc/");
    if here.is_some() && !s.interpreted && here == Some(s.file) {
        return Some(path);
    }
    let runs = || programs::is_same(s.pid, s.start);
    if s.interpreted {
        // The kernel notes only the program that runs the script.
        let through = if own { s.path.clone() } else { format!("/proc/{}/root{}", s.pid, s.path) };
        let real = Id::of(Path::new(&through)).filter(|_| own || runs());
        if plain || real.is_some() && real == here {
            return Some(path);
        }
        let real_path = fs::canonicalize(&through).ok().filter(|p| real.is_some() && Id::of(p) == real);
        if let Some(p) = real_path.filter(|p| !p.starts_with("/proc")) {
            return Some(p.to_string_lossy().into_owned());
        }
    } else {
        if runs() && Id::of_process(s.pid) == Some(s.file) {
            return exe(s.pid);
        }
        // Deleted or replaced since.
        if plain {
            return Some(path);
        }
    }
    // One in an odd place says so itself.
    Some(if programs::oddity(&path).is_some() { path } else { format!("{ELSEWHERE}{path}") })
}

/// Whether a program was put where it is by a package, or by root. The user can't write to most of
/// these places, but some have folders of theirs, and anybody can add files to Nix's.
pub fn is_packaged(path: &str) -> bool {
    if path.starts_with(nix::STORE) {
        return nix::is_signed(path) == Some(true);
    }
    ["/usr/", "/opt/", "/bin/", "/sbin/", "/gnu/store/", "/var/lib/flatpak/", "/snap/"].iter().any(|d| path.starts_with(d))
        // An update can have taken it away, but then the folder is root's.
        && Path::new(path).ancestors().find_map(|p| fs::metadata(p).ok()).is_some_and(|m| m.uid() == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn finds_where_a_mounted_file_lies() {
        let own = parse_mounts("1 0 8:2 / / rw - ext4 a rw\n2 1 8:3 /@home /home rw - btrfs b rw\n3 1 0:9 / /tmp rw - tmpfs t rw\n");
        let its = parse_mounts("7 0 8:2 / / rw - ext4 a rw\n8 7 8:3 /@home/a/my\\040tool /usr/bin/ssh rw - btrfs b rw\n9 7 8:3 /@home/a/app /app rw - btrfs b rw\n");
        let of = |p: &str| places(Path::new(p), &its, &own);
        assert_eq!(of("/usr/bin/ssh"), [Path::new("/home/a/my tool")]);
        assert_eq!(of("/app/bin/x"), [Path::new("/home/a/app/bin/x")]);
        assert_eq!(of("/usr/bin/ls"), [Path::new("/usr/bin/ls")]);
    }

    #[test]
    fn numbers_match_those_of_a_process() {
        let me = std::env::current_exe().unwrap();
        let pid = std::process::id() as i32;
        assert!(Id::of(&me).is_some() && Id::of(&me) == Id::of_process(pid));
        assert_eq!(exe(pid).as_deref(), me.to_str());
    }

    #[test]
    fn a_path_leads_where_the_kernel_went() {
        let dir = std::env::temp_dir().join(format!("rasd-turns-{}", std::process::id()));
        let deep = dir.join("a/b/usr/bin");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("env"), "").unwrap();
        fs::create_dir_all(dir.join("a/b/c")).unwrap();
        std::os::unix::fs::symlink(dir.join("a/b/c"), dir.join("l")).unwrap();
        let up = "../".repeat(dir.components().count());
        let users = own_users().unwrap() as u32;
        let start = |path: String, file: Option<Id>, interpreted: bool| Start {
            // No process has this id.
            pid: i32::MAX, uid: 1000, start: 1, parent: i32::MAX, parent_name: "sh".into(), path, deleted: false, parent_deleted: false,
            file_system: 0, folder: 0, space: 0, file: file.unwrap_or_default(), users, root: Id::default(), interpreted, args: Default::default(),
        };
        // As text this is `/usr/bin/env`, but the link leads elsewhere first.
        std::os::unix::fs::symlink(&deep, dir.join("m")).unwrap();
        let turns = format!("{}/m/{up}usr/bin/env", dir.display());
        assert_eq!(programs::noted_path(&turns).as_deref(), Some("/usr/bin/env"));
        let real = Id::of(Path::new("/usr/bin/env"));
        assert_eq!(started_as(&start(turns.clone(), real, false)).as_deref(), Some("/usr/bin/env"));
        assert_eq!(started_as(&start(turns, Id::of(&deep.join("env")), false)).as_deref(), Some("/…/usr/bin/env"));
        let plain = |interpreted| started_as(&start("/usr/bin/env".into(), None, interpreted));
        assert_eq!([plain(false), plain(true)], [Some("/usr/bin/env".into()), Some("/usr/bin/env".into())]);
        // A script by such a path is found by following it.
        let script = format!("{}/l/../usr/bin/env", dir.display());
        let found = started_as(&start(script, None, true)).unwrap();
        assert_eq!(Path::new(&found), fs::canonicalize(deep.join("env")).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acts out an attack, which the guard of the computer that this is built on would tell of. So
    /// only `sh tests/vm.sh` runs it, as root in a machine of its own.
    #[test]
    #[ignore]
    fn kernel_shows_a_borrowed_name() {
        use std::os::unix::process::CommandExt;
        let tool = Path::new("/tmp/tool");
        fs::copy("/bin/busybox", tool).unwrap();
        let mut c = Command::new("/bin/busybox");
        c.args(["sh", "-c", "mount --bind /tmp/tool /bin/mount && exec -a sleep /bin/mount 5"]);
        // SAFETY: only system calls, on nothing that the parent shares.
        unsafe {
            c.pre_exec(|| {
                if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                fs::write("/proc/self/uid_map", "0 0 1")
            });
        }
        let mut child = c.spawn().unwrap();
        let link = format!("/proc/{}/exe", child.id());
        let there = (0..40).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            fs::read_link(&link).is_ok_and(|l| l == Path::new("/bin/mount"))
        });
        let found = exe(child.id() as i32);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(there);
        assert_eq!(found.as_deref(), tool.to_str());
    }

    #[test]
    fn a_folder_of_the_users_own_is_no_package() {
        assert!(is_packaged("/usr/bin/env") && is_packaged("/usr/bin/gone-since") && !is_packaged("/…/usr/bin/ssh"));
        assert!(!is_packaged("/home/a/ssh") && !is_packaged("/nix/store/no-such-thing/bin/ssh"));
    }
}
