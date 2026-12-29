use super::starts::Start;
use super::{nix, programs};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const ELSEWHERE: &str = "/…";

pub fn is_elsewhere(path: &str) -> bool {
    path.starts_with(ELSEWHERE)
}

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
        let file = File::options().read(true).custom_flags(libc::O_PATH).open(path).ok()?;
        let meta = file.metadata().ok()?;
        let (major, minor) = (libc::major(meta.dev()), libc::minor(meta.dev()));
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
    [who, "self"].into_iter().find_map(|w| mounts(w).into_iter().find(|m| m.id == id)).map(|m| m.device)
}

struct Mount {
    id: String,
    device: u32,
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

fn places(path: &Path, its: &[Mount], own: &[Mount]) -> Vec<PathBuf> {
    let Some(m) = its.iter().filter(|m| path.starts_with(&m.at)).max_by_key(|m| m.at.components().count()) else { return Vec::new() };
    let Ok(rest) = path.strip_prefix(&m.at) else { return Vec::new() };
    seen_at(m.device, &join(&m.root, rest), own)
}

fn join(to: &Path, rest: &Path) -> PathBuf {
    if rest.as_os_str().is_empty() { to.to_path_buf() } else { to.join(rest) }
}

fn seen_at(device: u32, inside: &Path, own: &[Mount]) -> Vec<PathBuf> {
    own.iter().filter(|o| o.device == device).filter_map(|o| Some(join(&o.at, inside.strip_prefix(&o.root).ok()?))).collect()
}

pub fn places_on(device: u32, inside: &Path) -> Vec<PathBuf> {
    seen_at(device, inside, &mounts("self"))
}

pub fn is_container(root: Id) -> bool {
    static OWN: OnceLock<Option<Id>> = OnceLock::new();
    OWN.get_or_init(|| Id::of(Path::new("/"))).is_some_and(|own| own != root)
}

fn users(pid: &str) -> Option<u64> {
    fs::metadata(format!("/proc/{pid}/ns/user")).ok().map(|m| m.ino())
}

fn own_users() -> Option<u64> {
    static OWN: OnceLock<Option<u64>> = OnceLock::new();
    *OWN.get_or_init(|| users("self"))
}

pub fn sees_ours(s: &Start) -> bool {
    own_users().is_none_or(|own| own == s.users as u64) && !is_container(s.root)
}

pub fn exe(pid: i32) -> Option<String> {
    let link = fs::read_link(format!("/proc/{pid}/exe")).ok()?.to_string_lossy().into_owned();
    if link.starts_with("/memfd:") || users(&pid.to_string()) == own_users() {
        return Some(link);
    }
    let plain = Path::new(link.trim_end_matches(" (deleted)"));
    let file = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    if file(Path::new(&format!("/proc/{pid}/exe"))).is_some_and(|its| file(plain) == Some(its)) {
        return Some(link);
    }
    let Some(id) = Id::of_process(pid) else { return Some(format!("{ELSEWHERE}{link}")) };
    let real = places(plain, &mounts(&pid.to_string()), &mounts("self")).into_iter().find(|p| Id::of(p) == Some(id));
    Some(real.map_or_else(|| format!("{ELSEWHERE}{link}"), |p| p.to_string_lossy().into_owned()))
}

pub fn started_as(s: &Start) -> Option<String> {
    let path = programs::noted_path(&s.path)?;
    if !path.starts_with('/') {
        return Some(path);
    }
    let here = Id::of(Path::new(&path));
    let own = own_users().is_none_or(|own| own == s.users as u64);
    let plain = own && !s.path.contains("/..") && !s.path.starts_with("/proc/");
    if here.is_some() && !s.interpreted && here == Some(s.file) {
        return Some(path);
    }
    let runs = || programs::is_same(s.pid, s.start);
    if s.interpreted {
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
        if plain {
            return Some(path);
        }
    }
    Some(if programs::oddity(&path).is_some() { path } else { format!("{ELSEWHERE}{path}") })
}

pub fn is_packaged(path: &str) -> bool {
    if path.starts_with(nix::STORE) {
        return nix::is_signed(path) == Some(true);
    }
    ["/usr/", "/opt/", "/bin/", "/sbin/", "/gnu/store/", "/var/lib/flatpak/", "/snap/"].iter().any(|d| path.starts_with(d))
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
    #[ignore]
    fn sits_in_a_sandbox() {
        if std::env::var_os("SIT").is_some() {
            unsafe { libc::chroot(c"/proc/self/fdinfo".as_ptr()) };
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }

    #[test]
    fn knows_a_program_that_shut_itself_in() {
        use std::os::unix::process::CommandExt;
        let me = std::env::current_exe().unwrap();
        let map = format!("0 {} 1", unsafe { libc::getuid() });
        let sit = ["--ignored", "--exact", "guard::identity::tests::sits_in_a_sandbox", "--test-threads=1"];
        let mut c = Command::new(&me);
        c.args(sit).env("SIT", "yes").stdout(std::process::Stdio::null());
        unsafe {
            c.pre_exec(move || {
                if libc::unshare(libc::CLONE_NEWUSER) == 0 {
                    let _ = fs::write("/proc/self/uid_map", &map);
                }
                Ok(())
            });
        }
        let mut child = c.spawn().unwrap();
        let inside = (0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::read_to_string(format!("/proc/{}/mountinfo", child.id())).is_ok_and(|m| m.is_empty())
        });
        let apart = users(&child.id().to_string()) != own_users();
        let (found, id) = (exe(child.id() as i32), Id::of_process(child.id() as i32));
        child.kill().unwrap();
        child.wait().unwrap();
        if inside && apart {
            assert_eq!((found.as_deref(), id), (me.to_str(), Id::of(&me)));
        } else {
            println!("skipped: this computer allows no sandbox");
        }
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
            pid: i32::MAX, uid: 1000, start: 1, parent: i32::MAX, parent_name: "sh".into(), path, deleted: false, parent_deleted: false,
            file_system: 0, folder: 0, space: 0, file: file.unwrap_or_default(), users, root: Id::default(), interpreted, args: Default::default(), pipes: [None, None],
        };
        std::os::unix::fs::symlink(&deep, dir.join("m")).unwrap();
        let turns = format!("{}/m/{up}usr/bin/env", dir.display());
        assert_eq!(programs::noted_path(&turns).as_deref(), Some("/usr/bin/env"));
        let real = Id::of(Path::new("/usr/bin/env"));
        assert_eq!(started_as(&start(turns.clone(), real, false)).as_deref(), Some("/usr/bin/env"));
        assert_eq!(started_as(&start(turns, Id::of(&deep.join("env")), false)).as_deref(), Some("/…/usr/bin/env"));
        let plain = |interpreted| started_as(&start("/usr/bin/env".into(), None, interpreted));
        assert_eq!([plain(false), plain(true)], [Some("/usr/bin/env".into()), Some("/usr/bin/env".into())]);
        let script = format!("{}/l/../usr/bin/env", dir.display());
        let found = started_as(&start(script, None, true)).unwrap();
        assert_eq!(Path::new(&found), fs::canonicalize(deep.join("env")).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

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
