//! Looks at programs as they start, at processes that are hidden, and at kernel modules.

use super::Guard;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub const STARTS: &str = "Programs";
pub const HIDDEN: &str = "Hidden processes";
pub const MODULES: &str = "Kernel modules";

/// Hidden folders in which programs are commonly installed.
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

/// Why a program shouldn't be running from where it is.
pub fn oddity(path: &str) -> Option<&'static str> {
    let (path, deleted) = match path.strip_suffix(" (deleted)") {
        Some(p) => (p, true),
        None => (path, false),
    };
    if let Some(name) = path.strip_prefix("/memfd:") {
        // Container runtimes copy themselves into memory, to protect the original.
        return (!name.starts_with("runc_cloned")).then_some("was started from memory, without a file");
    }
    if TEMPORARY.iter().any(|t| path.starts_with(t)) {
        return (!is_appimage(path)).then_some("was started from a folder for temporary files");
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
    // In a system folder nothing should be hidden, whatever its name.
    let home = path.starts_with("/home/") || path.starts_with("/root/") || !path.starts_with('/');
    let usual = |p: &str| USUAL_HIDDEN.contains(&p) || p.starts_with(".venv");
    if parts.any(|p| hidden(p) && !(usual(p) && (home || !in_system(path)))) {
        return Some("was started from a hidden folder");
    }
    deleted.then_some("deleted its own file as it started")
}

fn in_system(path: &str) -> bool {
    ["/usr/", "/etc/", "/var/", "/opt/", "/bin/", "/lib/", "/boot/", "/run/"].iter().any(|d| path.starts_with(d))
}

/// AppImages mount themselves in `/tmp`. Only a real mount counts, not just a folder with that
/// kind of name.
fn is_appimage(path: &str) -> bool {
    const FUSE: i64 = 0x6573_5546;
    let Some(mount) = path.strip_prefix("/tmp/").and_then(|p| p.split('/').next()) else { return false };
    let Ok(at) = CString::new(format!("/tmp/{mount}")) else { return false };
    // SAFETY: the path is NUL-terminated, and `s` is valid for writing.
    let kind = unsafe {
        let mut s: libc::statfs = std::mem::zeroed();
        if libc::statfs(at.as_ptr(), &mut s) != 0 {
            // Others can't look into such a mount, not even root.
            return mount.starts_with(".mount_") && io::Error::last_os_error().raw_os_error() == Some(libc::EACCES);
        }
        s.f_type as i64
    };
    mount.starts_with(".mount_") && kind == FUSE
}

/// Programs that build others into `/tmp` and run them there, as `go run` and Rust's documentation
/// tests do.
fn is_build(path: &str, parent: &str) -> bool {
    let top = path.strip_prefix("/tmp/").and_then(|p| p.split('/').next()).unwrap_or("");
    let by = |builder: &str| parent.rsplit('/').next() == Some(builder) && oddity(parent).is_none();
    top.starts_with("go-build") && by("go") || top.starts_with("rustdoctest") && by("rustdoc")
}

/// Reports a program that runs from an odd place, once per place. In folders for temporary files
/// the place is often random, so there it is once per name and parent.
pub fn check_start(g: &mut Guard, path: &str, parent: Option<i32>) {
    let Some(why) = oddity(path) else { return };
    let shown = path.strip_suffix(" (deleted)").unwrap_or(path);
    if g.allowed(shown) || is_build(shown, &parent.and_then(exe).unwrap_or_default()) {
        return;
    }
    let parent = parent.map(name).unwrap_or_default();
    let place = match TEMPORARY.iter().find(|t| shown.starts_with(*t)) {
        Some(t) => format!("{t}…/{} by {parent}", shown.rsplit('/').next().unwrap_or("")),
        None => shown.to_string(),
    };
    let mut key = String::new();
    for c in place.chars() {
        match c {
            '0'..='9' if key.ends_with('#') => {}
            '0'..='9' => key.push('#'),
            _ => key.push(c),
        }
    }
    let by = if parent.is_empty() { String::new() } else { format!(", started by {parent}") };
    g.report(STARTS, &key, format!("{shown} {why}{by}"));
}

/// Whether a path is in a folder that a pattern names. `*` stands for any part of one name.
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

/// Finds programs that started, by listing `/proc`. Used while the kernel doesn't report starts
/// itself. It misses programs that end sooner than the next look, and can't tell where the
/// programs of other users run from.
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

/// Looks at a new process every second. A process can become another program at any time, most
/// often right after it was made.
const YOUNG: u8 = 5;
/// Older ones get their turn this often, in looks.
const RECHECK: u32 = 8;

impl Poll {
    /// Returns programs that are new, or that deleted their own file since the last look.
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
                // Whatever ran before the guard did may have lost its file to an update.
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

pub fn exe(pid: i32) -> Option<String> {
    Some(fs::read_link(format!("/proc/{pid}/exe")).ok()?.to_string_lossy().into_owned())
}

/// The value of one line of `/proc/<pid>/status`.
fn status(pid: i32, key: &str) -> io::Result<Option<String>> {
    let text = fs::read(format!("/proc/{pid}/status"))?;
    let text = String::from_utf8_lossy(&text);
    Ok(text.lines().find_map(|l| Some(l.strip_prefix(key)?.strip_prefix(':')?.trim().to_string())))
}

pub fn parent(pid: i32) -> Option<i32> {
    status(pid, "PPid").ok()??.parse().ok()
}

pub fn name(pid: i32) -> String {
    status(pid, "Name").ok().flatten().unwrap_or_default()
}

pub fn pids() -> io::Result<HashSet<i32>> {
    Ok(fs::read_dir("/proc")?.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect())
}

/// Asks the kernel about one process id after another, and compares with the list in `/proc`.
/// Malware that hides from the list, as the June rootkit did, still answers to its id.
pub struct Sweep {
    next: i32,
    top: i32,
    pub complete: bool,
}

/// Ids asked about per call, which takes about 10 ms.
const PER_CALL: i32 = 50_000;

impl Default for Sweep {
    fn default() -> Self {
        Sweep { next: 1, top: 0, complete: false }
    }
}

fn exists(pid: i32) -> bool {
    // SAFETY: signal 0 only asks whether the process is there.
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Whether `/proc` lists everyone's processes, as opposed to only one's own.
pub fn sees_all(listed: &HashSet<i32>) -> bool {
    listed.contains(&1)
}

impl Sweep {
    /// Asks about the next few ids, and returns the hidden processes among them. `pids` gives the
    /// list in `/proc`.
    pub fn step(&mut self, pids: impl Fn() -> io::Result<HashSet<i32>>) -> io::Result<Vec<i32>> {
        if self.next == 1 {
            self.top = highest();
        }
        let from = self.next;
        let to = from.saturating_add(PER_CALL).min(self.top.saturating_add(1));
        let before = pids()?;
        let found: Vec<i32> = (from..to).filter(|p| !before.contains(p) && exists(*p)).collect();
        self.next = if to > self.top { 1 } else { to };
        self.complete |= self.next == 1;
        if found.is_empty() {
            return Ok(found);
        }
        // Processes come and go between the two looks, so only one that is there before and after
        // a second list, and still not in it, is hidden.
        let after = pids()?;
        Ok(found.into_iter().filter(|p| !after.contains(p) && exists(*p) && !is_thread(*p)).collect())
    }
}

/// Threads answer to their id as well, and are rightly missing from the list.
fn is_thread(id: i32) -> bool {
    match status(id, "Tgid") {
        Ok(Some(group)) => group != id.to_string(),
        // The kernel says it exists, but its folder can't be opened. That is what hiding looks
        // like, unless it has just ended.
        _ => !exists(id),
    }
}

/// The highest process id that can be in use.
fn highest() -> i32 {
    let number = |path: &str, field: usize| -> Option<i32> {
        fs::read_to_string(path).ok()?.split_whitespace().nth(field)?.parse().ok()
    };
    // Ids are given out in order, so until they start over, the last one is the highest.
    let last = number("/proc/loadavg", 4).unwrap_or(0);
    let started_over = pids().is_ok_and(|p| p.iter().any(|p| *p > last + 1000));
    if last > 0 && !started_over { last } else { number("/proc/sys/kernel/pid_max", 0).unwrap_or(4 << 20) }
}

/// Modules that are loaded but aren't among those installed for this kernel.
pub fn foreign_modules(loaded: &str, installed: &str) -> Vec<String> {
    let same = |n: &str| n.replace('-', "_");
    let known: HashSet<String> = installed
        .lines()
        .filter_map(|l| l.split(':').next()?.rsplit('/').next()?.split(".ko").next().map(same))
        .collect();
    loaded.lines().filter_map(|l| l.split(' ').next()).filter(|m| !known.contains(&same(m))).map(String::from).collect()
}

/// Checks the loaded modules, and says how far that reached.
pub fn check_modules(g: &mut Guard, last: &mut String) -> String {
    let Ok(loaded) = fs::read_to_string("/proc/modules") else {
        return "not checked: this kernel has no modules".into();
    };
    // The rest of each line is about use, and changes all the time.
    let names: String = loaded.lines().filter_map(|l| l.split(' ').next()).flat_map(|n| [n, "\n"]).collect();
    if names == *last {
        return String::new();
    }
    *last = names;
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let list = Path::new("/usr/lib/modules").join(release.trim()).join("modules.dep");
    let Ok(installed) = fs::read_to_string(list) else {
        return "not checked: the modules of the running kernel are gone, as after a kernel update. Restart to check them".into();
    };
    for m in foreign_modules(&loaded, &installed) {
        g.report(MODULES, &m, format!("{m} is loaded, but isn't among the modules installed for this kernel"));
    }
    "every loaded one, once a second".into()
}

/// Whether only root could have written a file.
pub fn only_root_writes(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let safe = |p: &Path| fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
    !path.as_os_str().as_bytes().is_empty() && path.ancestors().all(safe)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(is_build("/tmp/go-build12/b001/exe/x", "/usr/lib/go/bin/go"));
        assert!(!is_build("/tmp/go-build12/b001/exe/x", "/usr/bin/bash"));
        assert!(!is_build("/tmp/go-build12/b001/exe/x", "/tmp/go"));
    }

    #[test]
    fn modules_not_installed() {
        let loaded = "snd_hda_intel 1 0 - Live 0x0\nevil 1 0 - Live 0x0 (OE)\n";
        let installed = "kernel/sound/snd-hda-intel.ko.zst: kernel/a.ko.zst\nkernel/a.ko.zst:\n";
        assert_eq!(foreign_modules(loaded, installed), ["evil"]);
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
