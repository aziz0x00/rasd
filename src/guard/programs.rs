use super::Guard;
use super::built::Family;
pub use super::identity::exe;
use super::identity::Id;
use super::opens::Open;
use super::startup::Owned;
use super::starts::Start;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const STARTS: &str = "Programs";
pub const HIDDEN: &str = "Hidden processes";
pub const MODULES: &str = "Kernel modules";
pub const FIRMWARE: &str = "Firmware";

const USUAL_HIDDEN: &[&str] = &[
    ".local", ".cargo", ".rustup", ".npm", ".nvm", ".bun", ".deno", ".yarn", ".pnpm", ".pnpm-store",
    ".volta", ".pyenv", ".rbenv", ".rvm", ".gem", ".asdf", ".sdkman", ".jdks", ".gradle", ".m2",
    ".dotnet", ".go", ".ghcup", ".cabal", ".stack", ".opam", ".elan", ".juliaup", ".julia",
    ".foundry", ".venv", ".tox", ".nox", ".direnv", ".bin", ".build", ".next", ".vscode",
    ".vscode-oss", ".vscode-server", ".cursor", ".cursor-server", ".zed", ".config", ".cache",
    ".steam", ".wine", ".var", ".docker", ".claude", ".codex", ".oh-my-zsh", ".tmux", ".vim",
    ".emacs.d", ".fzf", ".nix-profile", ".git", ".githooks", ".husky", ".opencode",
    ".conda", ".mamba", ".pixi", ".pub-cache", ".terraform", ".terraform.d", ".platformio", ".espressif",
    ".env", ".arduino15", ".android", ".flutter", ".fly", ".krew", ".antigen", ".zinit", ".zplug",
    ".mozilla", ".tor-browser", ".minecraft", ".lmstudio", ".ollama", ".gemini", ".windsurf",
];

const TEMPORARY: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

const TEMPORARY_FOLDER: &str = "was started from a folder for temporary files";
const HIDDEN_FOLDER: &str = "was started from a hidden folder";
const DELETED: &str = "deleted its own file as it started";

const REPLACED: &str = "lost its own file to another program as it started";

fn is_own_loss(lost: &[Open], pid: i32, parent: Option<i32>, file: Id, path: &str) -> Option<bool> {
    let by = lost.iter().rev().find(|o| (o.device, o.inode) == (file.device, file.inode))?;
    let under = |pid: i32| by.pid == pid || by.parents.contains(&pid);
    Some(under(pid) || by.exe == file || parent.is_some_and(|p| p > 1 && under(p)) && !Path::new(path).exists())
}

pub fn oddity(path: &str) -> Option<&'static str> {
    let (path, deleted) = match path.strip_suffix(" (deleted)") {
        Some(p) => (p, true),
        None => (path, false),
    };
    if let Some(name) = path.strip_prefix("/memfd:") {
        return (!name.starts_with("runc_cloned")).then_some("was started from memory, without a file");
    }
    if let Some(rest) = TEMPORARY.iter().find_map(|t| path.strip_prefix(t)) {
        if is_appimage(path) {
            return None;
        }
        return Some(hidden_twice(rest).or(deleted.then_some(DELETED)).unwrap_or(TEMPORARY_FOLDER));
    }
    if path.starts_with("/nix/store/") || path.starts_with("/gnu/store/") {
        return None;
    }
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    let file = parts.next_back().unwrap_or("");
    let hidden = |p: &str| p.starts_with('.') && p != "." && p != "..";
    if hidden(file) {
        return Some("is a hidden file");
    }
    let home = path.starts_with("/home/") || path.starts_with("/root/") || !path.starts_with('/');
    let usual = |p: &str| USUAL_HIDDEN.contains(&p) || p.starts_with(".venv");
    if parts.any(|p| hidden(p) && !(usual(p) && (home || !in_system(path)))) {
        return Some(if deleted { DELETED } else { HIDDEN_FOLDER });
    }
    deleted.then_some(DELETED)
}

fn hidden_twice(rest: &str) -> Option<&'static str> {
    let random = |p: &str| p.strip_prefix(".tmp").is_some_and(|r| r.len() == 6 && r.bytes().all(|b| b.is_ascii_alphanumeric()));
    let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
    let hides = |(i, p): (usize, &&str)| {
        p.starts_with('.') && *p != "." && *p != ".." && !random(p) && (i == 0 || !USUAL_HIDDEN.contains(p) && !p.starts_with(".venv"))
    };
    let at = parts.iter().enumerate().position(hides)?;
    Some(if at + 1 == parts.len() { "is a hidden file" } else { HIDDEN_FOLDER })
}

fn means_little(path: &str, why: &str) -> bool {
    match why {
        TEMPORARY_FOLDER => true,
        HIDDEN_FOLDER => !in_system(path) && !TEMPORARY.iter().any(|t| path.starts_with(t)),
        _ => false,
    }
}

pub fn in_system(path: &str) -> bool {
    ["/usr/", "/etc/", "/var/", "/opt/", "/bin/", "/lib/", "/boot/", "/run/"].iter().any(|d| path.starts_with(d))
}

fn is_appimage(path: &str) -> bool {
    const FUSE: i64 = 0x6573_5546;
    let Some(mount) = path.strip_prefix("/tmp/").and_then(|p| p.split('/').next()) else { return false };
    let Ok(at) = CString::new(format!("/tmp/{mount}")) else { return false };
    let kind = unsafe {
        let mut s: libc::statfs = std::mem::zeroed();
        if libc::statfs(at.as_ptr(), &mut s) != 0 {
            return mount.starts_with(".mount_") && io::Error::last_os_error().raw_os_error() == Some(libc::EACCES);
        }
        s.f_type as i64
    };
    mount.starts_with(".mount_") && kind == FUSE
}

pub fn is_build(path: &str, parent: Option<&str>, parent_name: &str) -> bool {
    let top = path.strip_prefix("/tmp/").and_then(|p| p.split('/').next()).unwrap_or("");
    let by = |builder: &str| match parent {
        Some(exe) => exe.rsplit('/').next() == Some(builder) && oddity(exe).is_none(),
        None => parent_name == builder,
    };
    [("go-build", "go"), ("cargo-install", "cargo"), ("rustdoctest", "rustdoc")]
        .iter()
        .any(|(folder, builder)| top.starts_with(folder) && by(builder))
        || !top.is_empty()
            && (path.contains("/build/") && path.contains("/build-script-") || path.contains("/deps/"))
            && by("cargo")
}

pub(crate) fn is_package_build(path: &str, mut pid: i32) -> bool {
    for _ in 0..16 {
        if pid <= 1 {
            break;
        }
        if name(pid) == "makepkg" {
            let within = fs::read_link(format!("/proc/{pid}/cwd")).unwrap_or_default();
            return path.starts_with(LOST) || within.starts_with("/tmp") && Path::new(path).starts_with(within);
        }
        pid = parent(pid).unwrap_or(0);
    }
    false
}

pub fn without_numbers(path: &str) -> String {
    let mut out = String::new();
    for c in path.chars() {
        match c {
            '0'..='9' if out.ends_with('#') => {}
            '0'..='9' => out.push('#'),
            _ => out.push(c),
        }
    }
    out
}

pub struct Starter<'a> {
    pub pid: Option<i32>,
    pub uid: Option<u32>,
    pub parent: Option<i32>,
    pub name: &'a str,
    pub family: &'a dyn Fn() -> Family,
}

pub fn check_start(g: &mut Guard, path: &str, by: &Starter) {
    let Some(mut why) = oddity(path) else { return };
    let shown = path.strip_suffix(" (deleted)").unwrap_or(path);
    if why == DELETED
        && let Some(pid) = by.pid
        && let Some(file) = Id::of_process(pid)
        && is_own_loss(&g.lost_files, pid, by.parent, file, shown) == Some(false)
    {
        why = REPLACED;
        if let Some(place) = oddity(shown) {
            why = place;
        } else {
            g.note(STARTS, &format!("{shown} {why}"), format!("{shown} {why}"));
            return;
        }
    }
    let build = is_build(shown, by.parent.and_then(exe).as_deref(), by.name)
        || shown.starts_with("/tmp/") && by.parent.is_some_and(|p| is_package_build(shown, p));
    if g.allowed(shown) || build {
        return;
    }
    let mut place = match TEMPORARY.iter().find(|t| shown.starts_with(*t)) {
        Some(t) => format!("{t}…/{} by {}", shown.rsplit('/').next().unwrap_or(""), by.name),
        None if shown.starts_with("/memfd:") => format!("{shown} by {}", by.name),
        None => shown.to_string(),
    };
    let mut starter = if by.name.is_empty() { String::new() } else { format!(", started by {}", by.name) };
    let family = (by.family)();
    let mut weak = means_little(shown, why) && g.sees_connections;
    if let Some(installer) = family.installer() {
        weak = false;
        place += " installing";
        if installer != by.name {
            starter += &format!(" under {installer}");
        }
    }
    if by.uid == Some(0) {
        weak = false;
        place += " as root";
        starter += " as root";
    }
    let (key, text) = (without_numbers(&place), format!("{shown} {why}{starter}"));
    match weak {
        true => g.note(STARTS, &key, text),
        false if means_little(shown, why) => g.report(STARTS, &key, text),
        false => g.report(STARTS, &format!("{key} {why}"), text),
    };
}

const LOST: &str = "/tmp/…/";

pub fn noted_path(path: &str) -> Option<String> {
    let (mut parts, mut absolute) = (Vec::new(), path.starts_with('/'));
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if absolute => {}
            _ => parts.push(part),
        }
    }
    match parts.as_slice() {
        ["dev", "fd", _] | ["proc", _, "fd", _] | ["proc", _, "exe"] if absolute => return None,
        ["proc", _, "cwd", ..] if absolute => {
            absolute = false;
            parts.drain(..3);
        }
        ["proc", _, "root", ..] if absolute => {
            parts.drain(..3);
        }
        _ => {}
    }
    Some(if absolute { format!("/{}", parts.join("/")) } else { parts.join("/") })
}

pub fn check_noted(g: &mut Guard, s: &Start, family: &dyn Fn() -> Family) -> Option<String> {
    const FUSE: u64 = 0x6573_5546;
    const TMPFS: u64 = 0x0102_1994;
    let path = noted_path(&s.path);
    if path.as_ref().is_some_and(|p| p.starts_with("/usr/") && oddity(p).is_none()) {
        return path;
    }
    let now = exe(s.pid).filter(|_| is_same(s.pid, s.start));
    let copy = now.is_some() && now == exe(s.parent);
    let found = match path {
        None => {
            let runtimes = ["runc", "crun", "containerd", "dockerd", "podman", "conmon", "youki"];
            let runtime = runtimes.iter().any(|r| s.parent_name.starts_with(r));
            match now {
                Some(exe) if !copy => exe,
                None if s.deleted && !s.parent_deleted && !runtime => "/memfd:unknown".into(),
                _ => return None,
            }
        }
        Some(path) if path.starts_with('/') => {
            if s.file_system == FUSE && path.starts_with("/tmp/.mount_") {
                return Some(path);
            }
            path
        }
        Some(path) => {
            let near = || {
                let near = fs::canonicalize(fs::read_link(format!("/proc/{}/cwd", s.parent)).ok()?.join(&path)).ok()?;
                near.is_file().then(|| near.to_string_lossy().into_owned())
            };
            let there = now.filter(|_| !copy).filter(|e| Path::new(e).ends_with(&path) || oddity(e).is_some()).or_else(near);
            let temporary = s.file_system == TMPFS || s.folder == TMPFS && !path.starts_with("..");
            match there {
                Some(exe) if !temporary || oddity(&exe).is_some() => exe,
                _ if temporary => format!("{LOST}{path}"),
                _ => path,
            }
        }
    };
    check_start(g, &found, &Starter { pid: Some(s.pid), uid: Some(s.uid), parent: Some(s.parent), name: &s.parent_name, family });
    Some(found).filter(|p| p.starts_with('/'))
}

pub fn space(pid: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(format!("/proc/{pid}/ns/pid")).ok().map(|m| m.ino())
}

pub fn contained(pid: i32) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let root = |path: String| fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    Some(root(format!("/proc/{pid}/root/"))? != root("/".into())?)
}

pub fn is_same(pid: i32, start: u64) -> bool {
    let tick = 1_000_000_000 / crate::procfs::ticks_per_second().max(1);
    made(pid).is_some_and(|ticks| ticks.abs_diff(start / tick) <= 1)
}

pub fn started(pid: i32) -> Option<u64> {
    let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let after = &stat[stat.iter().rposition(|b| *b == b')')? + 1..];
    let after = String::from_utf8_lossy(after).into_owned();
    let mut fields = after.split_whitespace();
    let ended = matches!(fields.next()?, "Z" | "X") && fs::read_dir(format!("/proc/{pid}/task")).map_or(0, |d| d.count()) < 2;
    if ended {
        return None;
    }
    fields.nth(18)?.parse().ok()
}

fn made(pid: i32) -> Option<u64> {
    let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let after = &stat[stat.iter().rposition(|b| *b == b')')? + 1..];
    String::from_utf8_lossy(after).split_whitespace().nth(19)?.parse().ok()
}

pub fn matches(pattern: &str, path: &str) -> bool {
    fn one(pattern: &[u8], name: &[u8]) -> bool {
        match pattern.split_first() {
            None => name.is_empty(),
            Some((b'*', rest)) => (0..=name.len()).any(|i| one(rest, &name[i..])),
            Some((b, rest)) => name.first() == Some(b) && one(rest, &name[1..]),
        }
    }
    let parts = |s: &str| s.split('/').filter(|p| !p.is_empty()).map(String::from).collect::<Vec<_>>();
    let (pattern, path) = (parts(pattern), parts(path));
    !pattern.is_empty()
        && pattern.len() <= path.len()
        && !path.iter().any(|p| p == "..")
        && pattern.iter().zip(&path).all(|(a, b)| one(a.as_bytes(), b.as_bytes()))
}

#[derive(Default)]
pub struct Poll {
    seen: HashMap<i32, Seen>,
    looks: u32,
}

#[derive(Default)]
struct Seen {
    exe: String,
    looks: u8,
}

const YOUNG: u8 = 5;
const RECHECK: u32 = 8;

impl Poll {
    pub fn started(&mut self, pids: &HashSet<i32>) -> Vec<(i32, String)> {
        let first = self.looks == 0;
        self.looks = self.looks.wrapping_add(1).max(1);
        self.seen.retain(|p, _| pids.contains(p));
        let mut out = Vec::new();
        for &pid in pids {
            let seen = self.seen.entry(pid).or_default();
            let young = seen.looks < YOUNG;
            if !young && !(self.looks.wrapping_add(pid as u32)).is_multiple_of(RECHECK) {
                continue;
            }
            seen.looks = seen.looks.saturating_add(1).min(YOUNG);
            let Some(mut exe) = exe(pid) else { continue };
            if first {
                seen.looks = YOUNG;
                if !exe.starts_with("/memfd:") {
                    exe = exe.trim_end_matches(" (deleted)").to_string();
                }
            }
            let same = exe == seen.exe
                || !young && exe.strip_suffix(" (deleted)") == Some(seen.exe.trim_end_matches(" (deleted)"));
            if !same {
                seen.exe.clone_from(&exe);
                out.push((pid, exe));
            }
        }
        out
    }
}

fn status(pid: i32, key: &str) -> io::Result<Option<String>> {
    let text = fs::read(format!("/proc/{pid}/status"))?;
    let text = String::from_utf8_lossy(&text);
    Ok(text.lines().find_map(|l| Some(l.strip_prefix(key)?.strip_prefix(':')?.trim().to_string())))
}

pub fn parent(pid: i32) -> Option<i32> {
    status(pid, "PPid").ok()??.parse().ok()
}

pub fn uid(pid: i32) -> Option<u32> {
    status(pid, "Uid").ok()??.split_whitespace().nth(1)?.parse().ok()
}

pub fn name(pid: i32) -> String {
    status(pid, "Name").ok().flatten().unwrap_or_default()
}

pub fn pids() -> io::Result<HashSet<i32>> {
    Ok(fs::read_dir("/proc")?.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect())
}

pub struct Sweep {
    next: i32,
    top: i32,
    last: i32,
    pub complete: bool,
}

const PER_CALL: i32 = 200_000;

impl Default for Sweep {
    fn default() -> Self {
        Sweep { next: 1, top: 0, last: 0, complete: false }
    }
}

pub fn exists(pid: i32) -> bool {
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub fn sees_all(listed: &HashSet<i32>) -> bool {
    listed.contains(&1)
}

impl Sweep {
    pub fn step(&mut self, pids: impl Fn() -> io::Result<HashSet<i32>>) -> io::Result<Vec<i32>> {
        if self.next == 1 {
            self.top = highest();
        }
        let from = self.next;
        let to = from.saturating_add(PER_CALL).min(self.top.saturating_add(1));
        let last = last_given().unwrap_or(0);
        let new = if self.last == 0 || last < self.last { last..last } else { self.last..last };
        self.last = last;
        let new = new.start.max(new.end.saturating_sub(PER_CALL)) + 1..new.end + 1;
        let before = pids()?;
        let found: Vec<i32> = (from..to).chain(new.filter(|p| !(from..to).contains(p))).filter(|p| !before.contains(p) && exists(*p)).collect();
        self.next = if to > self.top { 1 } else { to };
        self.complete |= self.next == 1;
        if found.is_empty() {
            return Ok(found);
        }
        confirm_hidden(found, pids)
    }
}

pub fn confirm_hidden(missing: Vec<i32>, pids: impl Fn() -> io::Result<HashSet<i32>>) -> io::Result<Vec<i32>> {
    let missing: Vec<i32> = missing.into_iter().filter(|p| exists(*p)).collect();
    if missing.is_empty() {
        return Ok(missing);
    }
    let after = pids()?;
    Ok(missing.into_iter().filter(|p| !after.contains(p) && exists(*p) && !is_thread(*p)).collect())
}

fn is_thread(id: i32) -> bool {
    match status(id, "Tgid") {
        Ok(Some(group)) => group != id.to_string(),
        _ => !exists(id),
    }
}

fn number(path: &str, field: usize) -> Option<i32> {
    fs::read_to_string(path).ok()?.split_whitespace().nth(field)?.parse().ok()
}

fn last_given() -> Option<i32> {
    number("/proc/loadavg", 4)
}

fn highest() -> i32 {
    let last = last_given().unwrap_or(0);
    let started_over = pids().is_ok_and(|p| p.iter().any(|p| *p > last + 1000));
    if last > 0 && !started_over { last } else { number("/proc/sys/kernel/pid_max", 0).unwrap_or(4 << 20) }
}

pub fn foreign_modules(loaded: &str, installed: &str) -> Vec<String> {
    let same = |n: &str| n.replace('-', "_");
    let known: HashSet<String> = installed
        .lines()
        .filter_map(|l| l.split(':').next()?.rsplit('/').next()?.split(".ko").next().map(same))
        .collect();
    loaded.lines().filter_map(|l| l.split(' ').next()).filter(|m| !known.contains(&same(m))).map(String::from).collect()
}

pub fn module_file<'a>(name: &str, installed: &'a str) -> Option<&'a str> {
    let same = |n: &str| n.replace('-', "_") == name.replace('-', "_");
    let mut files = installed.lines().filter_map(|l| l.split(':').next());
    files.find(|f| f.rsplit('/').next().and_then(|n| n.split(".ko").next()).is_some_and(same))
}

pub fn module_owner(file: &Path, dkms: &Path) -> Owned {
    match super::startup::owner(&file.to_string_lossy()) {
        Owned::No => {}
        known => return known,
    }
    let Some(name) = file.file_name() else { return Owned::No };
    let list = |d: &Path| -> Vec<PathBuf> { fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path()).collect() };
    for version in list(dkms).iter().flat_map(|p| list(p)) {
        let built = list(&version).iter().flat_map(|k| list(k)).any(|a| a.join("module").join(name).exists());
        if built {
            let source = version.join("source");
            return super::startup::owner(&source.join("dkms.conf").to_string_lossy());
        }
    }
    Owned::No
}

pub fn check_firmware(g: &mut Guard, dir: &Path) {
    for (file, what) in [("bios_version", "firmware"), ("ec_firmware_release", "controller firmware")] {
        let Ok(now) = fs::read_to_string(dir.join(file)) else { continue };
        let now = now.trim();
        let before = g.log.memory.get("firmware", file).map(String::from);
        if let Some(old) = before.filter(|o| o != now) {
            g.report_again(FIRMWARE, format!("This computer's {what} changed from {old} to {now}. That is fine if you updated it"));
        }
        g.log.memory.set("firmware", file, now);
    }
    let text = match dir.join("bios_version").exists() {
        true => "version changes only",
        false => "off: this computer doesn't tell its version",
    };
    g.log.status(FIRMWARE, text.into());
}

pub fn check_modules(g: &mut Guard, last: &mut String) -> String {
    let Ok(loaded) = fs::read_to_string("/proc/modules") else {
        return "off: kernel without modules".into();
    };
    let names: String = loaded.lines().filter_map(|l| l.split(' ').next()).flat_map(|n| [n, "\n"]).collect();
    if names == *last {
        return String::new();
    }
    *last = names;
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let folder = Path::new("/usr/lib/modules").join(release.trim());
    let Ok(installed) = fs::read_to_string(folder.join("modules.dep")) else {
        return "off: restart needed after kernel update".into();
    };
    for m in foreign_modules(&loaded, &installed) {
        g.report(MODULES, &m, format!("{m} is loaded, but isn't among the modules installed for this kernel"));
    }
    let first = g.first_look("module owners");
    for m in loaded.lines().filter_map(|l| l.split(' ').next()) {
        let marks = fs::read_to_string(format!("/sys/module/{m}/taint")).unwrap_or_default();
        if !marks.contains(['O', 'E']) || g.log.memory.get("module", m).is_some() {
            continue;
        }
        let Some(file) = module_file(m, &installed) else { continue };
        match module_owner(&folder.join(file), Path::new("/var/lib/dkms")) {
            Owned::Unclear | Owned::Nobody => continue,
            Owned::No if !first => {
                let text = format!("{m} is loaded. It wasn't made with this kernel, and no package installed it");
                if !g.report(MODULES, &format!("{m} foreign"), text) {
                    continue;
                }
            }
            _ => {}
        }
        g.log.memory.set("module", m, "known");
    }
    "all loaded".into()
}

pub fn only_root_writes(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let safe = |p: &Path| fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
    !path.as_os_str().as_bytes().is_empty() && path.ancestors().all(safe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn we_are_in_no_container() {
        assert_eq!(contained(std::process::id() as i32), Some(false));
    }

    #[test]
    fn odd_places() {
        for path in [
            "/tmp/x", "/var/tmp/a/b", "/dev/shm/.x", "/tmp/.mount_fake/usr/bin/x",
            "/home/a/.x/y", "/home/a/Downloads/.hidden", "/usr/lib/.cache/x", "/var/lib/.config/x",
            "/memfd:payload (deleted)", "/home/a/x (deleted)", "/usr/bin/.ls",
        ] {
            assert!(oddity(path).is_some(), "{path}");
        }
        for path in [
            "/usr/bin/ls", "/home/a/.cargo/bin/rasd", "/home/a/.local/share/x/y", "/home/a/p/.venv/bin/python3",
            "/home/a/p/node_modules/.bin/esbuild", "/nix/store/x/bin/.kitty-wrapped", "/opt/x/y",
            "/memfd:runc_cloned:/proc/self/exe (deleted)", "/home/a/p/../p/target/debug/x",
        ] {
            assert_eq!(oddity(path), None, "{path}");
        }
    }

    #[test]
    fn noted_programs() {
        const TMPFS: u64 = 0x0102_1994;
        let start = |path: &str| Start {
            pid: i32::MAX, uid: 1000, start: 1, parent: i32::MAX, parent_name: "sh".into(), path: path.into(),
            deleted: false, parent_deleted: false, file_system: 0xef53, folder: 0xef53, space: 0,
            file: Default::default(), users: 0, root: Default::default(), interpreted: false, args: Default::default(), pipes: [None, None],
        };
        let check = |s: Start| {
            let mut g = Guard::for_test("noted");
            check_noted(&mut g, &s, &Family::default);
            [g.found(), g.noted()].concat().pop().unwrap_or_default()
        };
        for path in ["/tmp/x", "//tmp/x", "/usr/../tmp/./x", "/proc/self/root/tmp/x"] {
            assert!(check(start(path)).starts_with("/tmp/x was started from a folder for temporary"), "{path}");
        }
        for path in ["./x", "/proc/self/cwd/x"] {
            assert!(check(Start { folder: TMPFS, ..start(path) }).starts_with("/tmp/…/x was started from"));
        }
        assert!(check(Start { file_system: TMPFS, ..start("x") }).starts_with("/tmp/…/x was started from"));
        let memory = Start { deleted: true, file_system: TMPFS, ..start("/proc/self/fd/7") };
        assert!(check(memory.clone()).contains("from memory"));
        for quiet in [
            start("./x"),
            start("/usr/bin/ls"),
            start("/dev/fd/9"),
            start("/tmp/go-build12/b001/x.test").by("go"),
            start("/tmp/cargo-installAb/release/build/x/build-script-build").by("cargo"),
            start("/tmp/x/target/debug/build/x-1/build-script-build").by("cargo"),
            start("/tmp/x/target/debug/deps/x-1").by("cargo"),
            memory.clone().by("runc"),
            Start { deleted: true, parent_deleted: true, ..start("/proc/self/exe") },
            Start { file_system: 0x6573_5546, ..start("/tmp/.mount_x/AppRun") },
        ] {
            assert_eq!(check(quiet.clone()), "", "{quiet:?}");
        }
        let mut g = Guard::for_test("noted-twice");
        check_noted(&mut g, &memory, &Family::default);
        check_noted(&mut g, &memory.clone().by("evil"), &Family::default);
        assert_eq!(g.found().len(), 2);
    }

    #[test]
    fn weighs_signs() {
        let look = |path: &str, uid, parents: &[&str], sees| {
            let mut g = Guard::for_test("weighs");
            g.sees_connections = sees;
            let family = || Family::by(parents);
            check_start(&mut g, path, &Starter { pid: None, uid: Some(uid), parent: None, name: parents[0], family: &family });
            (g.found().len(), g.noted().len())
        };
        let (shell, npm) = (&["zsh", "claude"][..], &["sh", "npm install", "zsh"][..]);
        for path in ["/tmp/x", "/dev/shm/app/bin/x", "/home/a/.x/y", "/tmp/.tmpAb12Cd/x", "/tmp/a/.git/hooks/x"] {
            assert_eq!(look(path, 1000, shell, true), (0, 1), "{path}");
            assert_eq!(look(path, 0, shell, true), (1, 0), "{path} as root");
            assert_eq!(look(path, 1000, npm, true), (1, 0), "{path} by an installer");
            assert_eq!(look(path, 1000, shell, false), (1, 0), "{path} without connections");
        }
        for path in [
            "/memfd:x (deleted)", "/tmp/.x", "/tmp/.x/y", "/tmp/.config/y", "/tmp/a/.x/y", "/dev/shm/.tmpx/y", "/home/a/.y", "/tmp/x (deleted)",
            "/home/a/x (deleted)", "/home/a/.x/y (deleted)", "/usr/lib/.x/y", "/var/lib/.config/x",
        ] {
            assert_eq!(look(path, 1000, shell, true), (1, 0), "{path}");
        }
        let mut g = Guard::for_test("weighs-later");
        for uid in [1000, 1000, 0, 0] {
            check_start(&mut g, "/tmp/x", &Starter { pid: None, uid: Some(uid), parent: None, name: "sh", family: &Family::default });
        }
        assert_eq!((g.found().len(), g.noted().len()), (1, 1));
    }

    #[test]
    fn tells_who_took_a_program_away() {
        let (me, gone, there) = (Id { device: 1, inode: 7 }, "/no/such/x", "/");
        let shell = Id { device: 1, inode: 8 };
        let by = |pid: i32, parents: [i32; 4], exe: Id| [Open { device: 1, inode: 7, pid, parents, exe, ..Open::default() }];
        let own = |by: &[Open], path: &str| is_own_loss(by, 50, Some(40), me, path);
        assert_eq!(own(&[], gone), None);
        for by in [by(50, [40, 1, 0, 0], me), by(51, [50, 40, 1, 0], shell), by(60, [1, 0, 0, 0], me)] {
            assert_eq!((own(&by, gone), own(&by, there)), (Some(true), Some(true)));
        }
        let starter = by(52, [40, 1, 0, 0], shell);
        assert_eq!((own(&starter, gone), own(&starter, there)), (Some(true), Some(false)));
        assert_eq!(own(&by(70, [60, 1, 0, 0], shell), gone), Some(false));
    }

    impl Start {
        fn by(self, name: &str) -> Self {
            Start { parent_name: name.into(), ..self }
        }
    }

    #[test]
    fn patterns() {
        for (pattern, path, want) in [
            ("/tmp/a", "/tmp/a/b", true),
            ("/tmp/a", "/tmp/ab", false),
            ("/tmp/build-*", "/tmp/build-x1/bin/y", true),
            ("/tmp/*/bin", "/tmp/a/b/bin", false),
            ("/tmp/a", "/tmp/a/../b", false),
            ("", "/tmp/a", false),
        ] {
            assert_eq!(matches(pattern, path), want, "{pattern} {path}");
        }
        assert!(is_build("/tmp/go-build12/b001/exe/x", Some("/usr/lib/go/bin/go"), ""));
        assert!(!is_build("/tmp/go-build12/b001/exe/x", Some("/usr/bin/bash"), "go"));
        assert!(!is_build("/tmp/go-build12/b001/exe/x", Some("/tmp/go"), "go"));
    }

    #[test]
    fn modules_not_installed() {
        let loaded = "snd_hda_intel 1 0 - Live 0x0\nevil 1 0 - Live 0x0 (OE)\n";
        let installed = "kernel/sound/snd-hda-intel.ko.zst: kernel/a.ko.zst\nkernel/a.ko.zst:\n";
        assert_eq!(foreign_modules(loaded, installed), ["evil"]);
    }

    #[test]
    fn finds_where_a_module_comes_from() {
        let installed = "kernel/sound/snd-hda-intel.ko.zst: kernel/a.ko.zst\nupdates/dkms/evil.ko.zst:\n";
        assert_eq!(module_file("snd_hda_intel", installed), Some("kernel/sound/snd-hda-intel.ko.zst"));
        assert_eq!(module_file("evil", installed), Some("updates/dkms/evil.ko.zst"));
        assert_eq!(module_file("a", installed), None);
    }

    #[test]
    fn tells_of_new_firmware() {
        let mut g = Guard::for_test("firmware");
        let dir = g.log.dir().to_path_buf();
        fs::write(dir.join("bios_version"), "N3CET70W\n").unwrap();
        check_firmware(&mut g, &dir);
        assert!(g.found().is_empty());
        fs::write(dir.join("bios_version"), "N3CET75W\n").unwrap();
        check_firmware(&mut g, &dir);
        check_firmware(&mut g, &dir);
        assert_eq!(g.found(), ["This computer's firmware changed from N3CET70W to N3CET75W. That is fine if you updated it"]);
    }

    #[test]
    fn nothing_here_is_hidden() {
        let mut sweep = Sweep::default();
        while !sweep.complete {
            let found = sweep.step(pids).unwrap();
            assert!(found.is_empty(), "{found:?}");
        }
    }

    #[test]
    fn finds_a_process_missing_from_the_list() {
        let mut child = std::process::Command::new("sleep").arg("20").spawn().unwrap();
        let hidden = child.id() as i32;
        let doctored = || {
            let mut all = pids()?;
            all.remove(&hidden);
            Ok(all)
        };
        let (mut sweep, mut found) = (Sweep::default(), Vec::new());
        while !sweep.complete {
            found.extend(sweep.step(doctored).unwrap());
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(found, [hidden]);
    }
}
