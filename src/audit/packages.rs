//! What packages say about their files: who owns one, and how it should look.

use crate::guard::startup::{Owned, hash, owner};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PACMAN: &str = "/var/lib/pacman/local";
const DPKG: &str = "/var/lib/dpkg/info";
/// Seconds that installing may take. What happens to a file after that wasn't the package.
const INSTALLING: i64 = 3600;

/// How a package wants one of its files to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    package: usize,
    /// The rest is missing with dpkg, which doesn't keep it.
    pub mode: Option<u32>,
    pub uid: u32,
    size: u64,
    sum: String,
}

/// Where a file comes from.
#[derive(Clone, Copy)]
pub enum Origin<'a> {
    Package(&'a str, &'a Wanted),
    /// No package installed it.
    Nobody,
    /// There is no package manager that Rasd can ask, or it gave no answer.
    Unknown,
}

#[derive(Default)]
pub struct Packages {
    /// Each with the folder or files where the package manager keeps what it knows.
    names: Vec<(String, PathBuf)>,
    files: HashMap<String, Wanted>,
    known: bool,
    /// Whether nothing was left out, as it is when only one package was read.
    all: bool,
    /// Files that dpkg says were changed, and whether each holds settings.
    changed: HashMap<String, bool>,
}

/// Folders whose files matter here. The rest would only fill the memory.
fn matters(path: &str) -> bool {
    ["/usr/", "/etc/", "/opt/", "/boot/"].iter().any(|d| path.starts_with(d))
        && !["/usr/share/", "/usr/include/", "/usr/src/"].iter().any(|d| path.starts_with(d))
}

/// What `dpkg -V` says, in lines such as `??5??????   /usr/bin/x`, or with a `c` before the path of
/// a settings file.
fn dpkg_changes(text: &str) -> HashMap<String, bool> {
    let read = |line: &str| {
        let (marks, rest) = line.split_once(' ')?;
        let rest = rest.trim();
        let path = rest.strip_prefix("c ").unwrap_or(rest).trim();
        (marks.as_bytes().get(2) == Some(&b'5') && path.starts_with('/')).then(|| (now_at(path), rest.starts_with("c ")))
    };
    text.lines().filter_map(read).collect()
}

fn dpkg_verify(package: Option<&str>) -> HashMap<String, bool> {
    let out = Command::new("dpkg").arg("-V").args(package).env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null()).output();
    dpkg_changes(&out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default())
}

/// Debian lists some files under their old place.
fn now_at(path: &str) -> String {
    let old = ["/bin/", "/sbin/", "/lib"].iter().any(|d| path.starts_with(d));
    if old { format!("/usr{path}") } else { path.to_string() }
}

/// Undoes how unusual letters are written in a list, as in `a\040b`.
fn unescape(text: &str) -> String {
    let (b, mut out, mut i) = (text.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        let code = (b[i] == b'\\').then(|| text.get(i + 1..i + 4).and_then(|d| u8::from_str_radix(d, 8).ok())).flatten();
        out.push(code.unwrap_or(b[i]));
        i += if code.is_some() { 4 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Packages {
    /// Reads all lists, which takes about a second.
    pub fn load() -> Self {
        Self::pacman(None).or_else(Self::dpkg).or_else(|| Self::rpm(None)).unwrap_or_default()
    }

    /// Reads only what is needed to judge one file.
    pub fn of_file(path: &Path) -> Self {
        match owner(&path.to_string_lossy()) {
            Owned::By(name) => Self::pacman(Some(&name)).or_else(|| Self::rpm(Some(&name)).filter(|_| !Path::new(DPKG).exists())).or_else(|| {
                // With neither list, as on Alpine, nothing is known about the file.
                if !Path::new(DPKG).exists() {
                    return None;
                }
                let file = Wanted { package: 0, mode: None, uid: 0, size: 0, sum: String::new() };
                let names = vec![(name.clone(), PathBuf::from(DPKG).join(name))];
                let files = HashMap::from([(path.to_string_lossy().into_owned(), file)]);
                Some(Packages { changed: dpkg_verify(Some(&names[0].0)), names, files, known: true, all: true })
            }).unwrap_or_default(),
            Owned::No => Packages { known: true, all: true, ..Default::default() },
            Owned::Unclear | Owned::Nobody => Self::default(),
        }
    }

    fn pacman(only: Option<&str>) -> Option<Self> {
        let mut dirs: Vec<(String, PathBuf)> = Vec::new();
        for e in fs::read_dir(PACMAN).ok()?.flatten() {
            let folder = e.file_name().to_string_lossy().into_owned();
            if let Some(name) = folder.rsplitn(3, '-').nth(2)
                && only.is_none_or(|o| o == name)
                && e.path().join("mtree").exists()
            {
                dirs.push((name.to_string(), e.path()));
            }
        }
        if dirs.is_empty() {
            return None;
        }
        let mut p = Packages { known: true, all: only.is_some(), ..Default::default() };
        // Few enough that their names fit into one command.
        for some in dirs.chunks(1000) {
            let mut gzip = Command::new("gzip");
            gzip.arg("-dc").args(some.iter().map(|d| d.1.join("mtree")));
            let mut child = gzip.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
            let first = p.names.len();
            p.names.extend_from_slice(some);
            p.read(BufReader::with_capacity(1 << 16, child.stdout.take()?), first);
            if !child.wait().is_ok_and(|s| s.success()) {
                return None;
            }
        }
        Some(p)
    }

    /// Reads the lists of several packages, one after another.
    fn read(&mut self, mut lists: impl BufRead, first: usize) {
        let mut package = first;
        let mut started = false;
        let mut usual: (u32, u32, bool) = (0o644, 0, true);
        let mut line = Vec::new();
        while lists.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            let text = String::from_utf8_lossy(&line).trim_end().to_string();
            line.clear();
            if text.starts_with("#mtree") {
                package = if started { package + 1 } else { first };
                (started, usual) = (true, (0o644, 0, true));
                continue;
            }
            let mut words = text.split(' ');
            let Some(name) = words.next() else { continue };
            let path = name.strip_prefix('.').unwrap_or("");
            let set = name == "/set";
            if !set && !self.all && !matters(path) {
                continue;
            }
            let ((mut mode, mut uid, mut file), mut size, mut sum) = (usual, 0, String::new());
            for (key, value) in words.filter_map(|w| w.split_once('=')) {
                match key {
                    "mode" => mode = u32::from_str_radix(value, 8).unwrap_or(mode),
                    "uid" => uid = value.parse().unwrap_or(uid),
                    "type" => file = value == "file",
                    "size" => size = value.parse().unwrap_or(0),
                    "sha256digest" => sum = value.to_string(),
                    _ => {}
                }
            }
            if set {
                usual = (mode, uid, file);
            } else if file {
                self.files.insert(unescape(path), Wanted { package, mode: Some(mode), uid, size, sum });
            }
        }
    }

    fn dpkg() -> Option<Self> {
        let mut p = Packages { known: true, ..Default::default() };
        for e in fs::read_dir(DPKG).ok()?.flatten() {
            let file = e.file_name().to_string_lossy().into_owned();
            let Some(name) = file.strip_suffix(".list") else { continue };
            let package = p.names.len();
            p.names.push((name.split(':').next().unwrap_or(name).to_string(), PathBuf::from(DPKG).join(name)));
            for path in fs::read_to_string(e.path()).unwrap_or_default().lines() {
                let path = now_at(path);
                if matters(&path) {
                    p.files.insert(path, Wanted { package, mode: None, uid: 0, size: 0, sum: String::new() });
                }
            }
        }
        p.changed = dpkg_verify(None);
        (!p.files.is_empty()).then_some(p)
    }

    /// What rpm knows, which is as much as pacman does.
    fn rpm(only: Option<&str>) -> Option<Self> {
        let format = "[%{=NAME}\t%{FILEMODES:octal}\t%{FILEUSERNAME}\t%{LONGFILESIZES}\t%{FILEDIGESTS}\t%{FILENAMES}\n]";
        let mut rpm = Command::new("rpm");
        rpm.args(["-q", "--qf", format]).args(only.map_or(vec!["-a"], |name| vec!["--", name]));
        let out = rpm.env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null()).output().ok().filter(|o| o.status.success())?;
        let users = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let p = Self::from_rpm(&String::from_utf8_lossy(&out.stdout), &users, only.is_some());
        (!p.files.is_empty()).then_some(p)
    }

    fn from_rpm(text: &str, users: &str, all: bool) -> Self {
        let number = |user: &str| users.lines().find_map(|l| l.strip_prefix(user)?.strip_prefix(':')?.split(':').nth(1)?.parse().ok());
        let mut uids: HashMap<&str, u32> = HashMap::from([("root", 0)]);
        let mut p = Packages { known: true, all, ..Default::default() };
        let mut known: HashMap<&str, usize> = HashMap::new();
        for line in text.lines() {
            let mut fields = line.splitn(6, '\t');
            let (Some(name), Some(mode), Some(user), Some(size), Some(sum), Some(path)) =
                (fields.next(), fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let Ok(mode) = u32::from_str_radix(mode, 8) else { continue };
            // Folders and links are left out, as with the others.
            if mode & libc::S_IFMT != libc::S_IFREG || !all && !matters(path) {
                continue;
            }
            let package = *known.entry(name).or_insert_with(|| {
                p.names.push((name.to_string(), PathBuf::from("/nonexistent")));
                p.names.len() - 1
            });
            let uid = *uids.entry(user).or_insert_with(|| number(user).unwrap_or(u32::MAX));
            let size = size.parse().unwrap_or(0);
            p.files.insert(now_at(path), Wanted { package, mode: Some(mode & 0o7777), uid, size, sum: sum.to_string() });
        }
        p
    }

    /// Whether these lists can tell where a file is from.
    pub fn cover(&self, path: &Path) -> bool {
        self.all || !self.known || matters(&self.listed(path))
    }

    /// Programs and libraries that dpkg says were changed. `None` without dpkg.
    pub fn changed_by_dpkg(&self) -> Option<Vec<&str>> {
        let some = self.changed.iter().filter(|(p, settings)| !**settings && matters(p) && File::open(p).is_ok());
        let mut some: Vec<&str> = some.map(|(p, _)| &**p).collect();
        some.sort();
        self.files.values().any(|w| w.mode.is_none()).then_some(some)
    }

    /// Whether there is a package manager that Rasd knows.
    pub fn known(&self) -> bool {
        self.known
    }

    /// The name a path goes by in the lists. A folder on the way can be a link, as `/lib`, `/sbin`
    /// or `/usr/lib64` often are, while packages list what it leads to. The file itself isn't
    /// followed: a link to a packaged file is not that file.
    fn listed<'a>(&self, path: &'a Path) -> Cow<'a, str> {
        let as_given = path.to_string_lossy();
        if self.files.contains_key(&*as_given) {
            return as_given;
        }
        let real = path.parent().and_then(|dir| fs::canonicalize(dir).ok()).zip(path.file_name());
        real.map_or(as_given, |(dir, name)| dir.join(name).to_string_lossy().into_owned().into())
    }

    pub fn origin(&self, path: &Path) -> Origin<'_> {
        match self.files.get(&*self.listed(path)) {
            Some(w) => Origin::Package(&self.names[w.package].0, w),
            None if self.known => Origin::Nobody,
            None => Origin::Unknown,
        }
    }

    /// Whether the package's own install script gives rights to this file.
    pub fn script_grants(&self, w: &Wanted, path: &Path) -> bool {
        let at = &self.names[w.package].1;
        let scripts = [at.join("install"), PathBuf::from(format!("{}.postinst", at.display()))];
        let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else { return false };
        scripts.iter().filter_map(|s| fs::read_to_string(s).ok()).any(|text| {
            text.contains(&*name) && ["setcap", "chmod", "statoverride"].iter().any(|c| text.contains(c))
        })
    }

    /// Whether a file was touched long after its package was installed. The time of that can't be
    /// set by hand. `None` if it isn't known, as when the whole disk was copied since.
    pub fn touched_later(&self, w: &Wanted, now: &fs::Metadata) -> Option<bool> {
        let desc = self.names[w.package].1.join("desc");
        let text = fs::read_to_string(&desc).ok()?;
        let at: i64 = text.lines().skip_while(|l| *l != "%INSTALLDATE%").nth(1)?.parse().ok()?;
        let copied = fs::metadata(&desc).ok()?.ctime() > at + INSTALLING;
        (!copied).then(|| now.ctime() > at + INSTALLING)
    }

    /// Whether a file still holds what its package put into it. `None` if that can't be told.
    pub fn same(&self, w: &Wanted, path: &Path) -> Option<bool> {
        let mut file = File::open(path).ok()?;
        if w.mode.is_none() {
            return Some(!self.changed.contains_key(&*self.listed(path)));
        }
        if w.sum.is_empty() {
            return None;
        }
        if file.metadata().ok()?.len() != w.size {
            return Some(false);
        }
        // Most are small, and the largest are read in parts.
        let mut data = Vec::new();
        if w.size < 1 << 20 {
            file.read_to_end(&mut data).ok()?;
            return Some(hash(data) == w.sum);
        }
        use sha2::{Digest, Sha256};
        let mut sum = Sha256::new();
        data.resize(1 << 18, 0);
        loop {
            match file.read(&mut data).ok()? {
                0 => break,
                n => sum.update(&data[..n]),
            }
        }
        Some(sum.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>() == w.sum)
    }

    /// Every file that a program of the system runs or loads early, with how it should be.
    pub fn core(&self) -> Vec<(PathBuf, &str, &Wanted)> {
        let core = |path: &str| {
            let Some(rest) = path.strip_prefix("/usr/") else { return false };
            let library = rest.strip_prefix("lib/").is_some_and(|l| !l.contains('/') && l.contains(".so"));
            library || ["bin/", "sbin/", "lib/security/", "lib/systemd/", "lib/sudo/", "lib/ssh/", "lib/polkit-1/"].iter().any(|d| rest.starts_with(d))
        };
        let some = self.files.iter().filter(|(path, w)| !w.sum.is_empty() && core(path));
        some.map(|(path, w)| (PathBuf::from(path), &*self.names[w.package].0, w)).collect()
    }
}

#[cfg(test)]
impl Packages {
    /// Packages from a list in pacman's form.
    pub fn for_test(names: &[&str], lists: &str) -> Self {
        let names = names.iter().map(|n| (n.to_string(), PathBuf::from("/nonexistent"))).collect();
        let mut p = Packages { names, known: true, all: true, ..Default::default() };
        p.read(lists.as_bytes(), 0);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_debian_says() {
        let all = dpkg_changes("??5??????   /bin/x\n??5?????? c /etc/pam.d/sudo\nmissing     /usr/bin/y\n??.......   /usr/bin/z\n");
        assert_eq!(all, HashMap::from([("/usr/bin/x".to_string(), false), ("/etc/pam.d/sudo".to_string(), true)]));
    }

    #[test]
    fn reads_what_rpm_says() {
        let p = Packages::from_rpm("sudo\t0104111\troot\t9\tab\t/usr/bin/sudo\nsudo\t040755\troot\t0\t\t/usr/lib/sudo\npolkit\t0100600\tpolkitd\t1\tcd\t/etc/polkit-1/x\n", "root:x:0:0::/:\npolkitd:x:114:114::/:\n", false);
        assert!(matches!(p.origin(Path::new("/usr/bin/sudo")), Origin::Package("sudo", w) if w.mode == Some(0o4111) && w.uid == 0));
        assert!(matches!(p.origin(Path::new("/etc/polkit-1/x")), Origin::Package("polkit", w) if w.uid == 114));
        assert!(matches!(p.origin(Path::new("/usr/lib/sudo")), Origin::Nobody));
    }

    #[test]
    fn finds_files_behind_linked_folders() {
        let dir = std::env::temp_dir().join(format!("rasd-listed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib")).unwrap();
        fs::write(dir.join("lib/pam_a.so"), "a").unwrap();
        std::os::unix::fs::symlink("lib", dir.join("lib64")).unwrap();
        std::os::unix::fs::symlink("pam_a.so", dir.join("lib/pam_b.so")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        let p = Packages::for_test(&["pam"], &format!("#mtree\n.{}/lib/pam_a.so size=1 sha256digest=a\n", dir.display()));
        assert!(matches!(p.origin(&dir.join("lib64/pam_a.so")), Origin::Package("pam", _)));
        // A link to a packaged file, or a file of one's own, still comes from nobody.
        assert!(matches!(p.origin(&dir.join("lib/pam_b.so")), Origin::Nobody));
        assert!(matches!(p.origin(&dir.join("lib64/pam_c.so")), Origin::Nobody));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_lists() {
        let p = Packages::for_test(&["sudo", "b"], "#mtree\n/set type=file uid=0 gid=0 mode=644\n./.PKGINFO time=1.0 size=5\n./usr time=1.0 mode=755 type=dir\n/set mode=755\n./usr/bin/sudo time=1.0 mode=4755 size=9 sha256digest=ab\n./usr/bin/a\\040b time=1.0 size=1 sha256digest=cd\n./usr/bin/l time=1.0 mode=777 type=link link=sudo\n#mtree\n./etc/x time=1.0 uid=7 size=3 sha256digest=ef\n");
        let of = |path: &str| match p.origin(Path::new(path)) {
            Origin::Package(name, w) => Some((name.to_string(), w.mode, w.uid)),
            _ => None,
        };
        assert_eq!(of("/usr/bin/sudo"), Some(("sudo".into(), Some(0o4755), 0)));
        assert_eq!(of("/usr/bin/a b"), Some(("sudo".into(), Some(0o755), 0)));
        assert_eq!(of("/etc/x"), Some(("b".into(), Some(0o644), 7)));
        assert_eq!(of("/usr/bin/l"), None);
        assert_eq!(p.core().len(), 2);
    }
}
