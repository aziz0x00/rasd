//! Tells when a program that no package installed connects to the internet for the first time.
//!
//! Every program does that once, so without the package manager's word this would mostly report
//! what someone just installed on purpose. What was compiled here is only noted, but a program in an
//! odd place is reported from the first second on, also if it only talks to a computer nearby.

use super::Guard;
use super::cause::Suspect;
use super::identity::{self, is_packaged};
use super::starts::Start;
use super::programs::{self, is_build, oddity, space, without_numbers};
use super::{built, ways};
use super::startup::{Owned, owner};
use crate::kernel::bpf::{Reader, open_map};
use crate::time;
use crate::net::{APP_KEY, APP_VALUE, APPS, PEER_KEY, PEER_VALUE, PEERS, app_pin, peer_pin};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;

pub const CHECK: &str = "Connections";

/// Asking the package manager takes a while, so only a few programs get their turn per look.
const PER_LOOK: usize = 2;
/// Seconds of watching during which programs are only remembered. By then most of those in use
/// have been seen. Time that the computer is off doesn't count.
const LEARNING: i64 = 8 * 3600;
/// Ports of the services that scripts commonly talk to.
const USUAL_PORTS: &[u16] = &[
    21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3000, 3306, 5432, 6379, 8000, 8080, 8443, 9418, 27017,
];
/// Programs that move text and files around, and have no business on the internet. A shell does
/// with `/dev/tcp`, and what it starts with that as its output.
const NEVER_ONLINE: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "ksh", "cat", "base64", "dd", "tar", "gzip", "xxd", "head"];
const INTERPRETERS: &[&str] = &["python", "perl", "ruby", "node", "php", "lua", "bun", "deno"];
/// How often the progress of that is written down.
const NOTE_EVERY: i64 = 600;

/// A process: its id, and its start in nanoseconds after boot.
type Process = (i32, u64);

#[derive(Default)]
pub struct Connections {
    /// Processes that were judged, and whether by a connection to an unusual port.
    done: HashSet<(Process, bool)>,
    /// Those of which nothing was known at the last look.
    unknown: HashSet<(Process, bool)>,
    /// Seconds watched since that was last written down.
    watched: i64,
}

/// Whether an address is out on the internet, as opposed to this computer or its network.
fn is_far(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            let [a0, a1, ..] = a.octets();
            // 100.64.0.0/10 is what Tailscale and providers use inside their own networks.
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast())
                && a0 != 0
                && !(a0 == 100 && (64..128).contains(&a1))
        }
        // Global addresses all start this way.
        IpAddr::V6(a) => a.segments()[0] & 0xe000 == 0x2000,
    }
}

/// Whether an address is another computer at all.
pub(super) fn is_other(addr: IpAddr) -> bool {
    let near = match addr {
        IpAddr::V4(a) => !a.is_link_local() && !a.is_broadcast() && !(a.is_private() && a.octets()[3] == 255),
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 != 0xfe80,
    };
    near && !addr.is_loopback() && !addr.is_unspecified() && !addr.is_multicast()
}

/// Whether the kernel tells who talks to whom.
pub fn sees(dir: &Path) -> bool {
    open_map(&peer_pin(dir)).is_ok()
}

/// The parents of each process that used the network, as noted while it did.
fn parents(dir: &Path) -> HashMap<Process, ([i32; 4], String)> {
    let mut all = HashMap::new();
    if let Ok(table) = open_map(&app_pin(dir)) {
        let _ = Reader::<APP_KEY, APP_VALUE>::new(APPS).read(&table, |k, v| {
            let pid = i32::from_ne_bytes(*k.first_chunk().unwrap_or(&[0; 4]));
            let start = u64::from_ne_bytes(*k[8..].first_chunk().unwrap_or(&[0; 8]));
            let above = std::array::from_fn(|i| i32::from_ne_bytes(*v[16 + 4 * i..].first_chunk().unwrap_or(&[0; 4])));
            let comm = String::from_utf8_lossy(v[32..].split(|b| *b == 0).next().unwrap_or_default()).into_owned();
            all.insert((pid, start), (above, comm));
        });
    }
    all
}

/// Who talks to the internet: each process, one address, and the processes above it.
pub(super) fn talkers(dir: &Path) -> Vec<(i32, SocketAddr, [i32; 4])> {
    let Ok(table) = open_map(&peer_pin(dir)) else { return Vec::new() };
    let above = parents(dir);
    let mut all = HashMap::new();
    let _ = Reader::<PEER_KEY, PEER_VALUE>::new(PEERS).read(&table, |k, _| {
        let (process, addr, port, incoming) = peer(k);
        if !incoming && is_far(addr) {
            all.entry(process).or_insert(SocketAddr::from((addr, port)));
        }
    });
    all.into_iter().map(|(p, to)| (p.0, to, above.get(&p).map(|a| a.0).unwrap_or_default())).collect()
}

/// What an entry of the table of peers says.
fn peer(k: &[u8; PEER_KEY]) -> (Process, IpAddr, u16, bool) {
    let pid = i32::from_ne_bytes(*k.first_chunk().unwrap_or(&[0; 4]));
    let start = u64::from_ne_bytes(*k[8..].first_chunk().unwrap_or(&[0; 8]));
    let addr = Ipv6Addr::from(*k[16..].first_chunk::<16>().unwrap_or(&[0; 16])).to_canonical();
    ((pid, start), addr, u16::from_ne_bytes([k[4], k[5]]), k[7] != 0)
}

/// Programs in containers come from an image, which the package manager knows nothing about.
fn in_container(pid: i32) -> bool {
    if let (Some(own), Some(its)) = (space("self"), space(&pid.to_string())) {
        return own != its && programs::contained(pid) != Some(false);
    }
    // Only root may know that of other users' processes.
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    ["docker", "libpod", "containerd", "kubepods", "lxc", "machine.slice"].iter().any(|c| cgroup.contains(c))
}

/// What came of looking at a program that connected.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Done,
    /// It may still go further, or there was no room to write it down.
    Later,
    /// There is no package manager to ask.
    NoPackages,
}

fn is_unusual(to: (IpAddr, u16)) -> bool {
    is_far(to.0) && !USUAL_PORTS.contains(&to.1)
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub(super) fn is_interpreter(path: &str) -> bool {
    let name = file_name(path);
    INTERPRETERS.iter().any(|i| name.strip_prefix(i).is_some_and(|r| r.chars().all(|c| c.is_ascii_digit() || c == '.')))
}

/// Root's home counts as well, and that of systems which keep homes under `/var`.
fn is_at_home(path: &str) -> bool {
    ["/home/", "/root/", "/var/home/"].iter().any(|h| path.starts_with(h))
}

/// Whether a program runs whatever script it is given.
pub(super) fn runs_scripts(path: &str) -> bool {
    is_interpreter(path) || ["sh", "bash", "dash", "zsh", "fish", "ksh", "nu"].contains(&file_name(path))
}

/// The script that a program was given as it started, and whether it surely runs that one. It lies
/// where the program worked, or else its parent, most often.
pub(super) fn script_given(s: &Start, path: &str) -> Option<(String, bool)> {
    let (script, sure) = runs_scripts(path).then(|| s.script(!is_interpreter(path)))??;
    let ran = programs::is_same(s.pid, s.start).then_some(s.pid);
    let near = |pid: i32| {
        let at = fs::canonicalize(fs::read_link(format!("/proc/{pid}/cwd")).ok()?.join(script)).ok()?;
        at.is_file().then(|| at.to_string_lossy().into_owned())
    };
    let found = if script.starts_with('/') {
        Some(fs::canonicalize(script).map_or_else(|_| script.to_string(), |p| p.to_string_lossy().into_owned()))
    } else {
        ran.and_then(near).map(|p| (p, true)).or_else(|| near(s.parent).map(|p| (p, false))).map(|(p, its)| if its || !is_packaged(&p) { p } else { format!("…/{script}") })
    };
    // A link can lead elsewhere by now, and in a view of its own a path says nothing.
    let sure = sure && identity::sees_ours(s) && programs::noted_path(script).as_deref() == Some(script) && is_packaged(script);
    Some((found.unwrap_or_else(|| format!("…/{script}")), sure))
}

/// The script that an interpreter was given, as far as it is a file. Nothing else of what it was
/// started with is kept.
pub(super) fn script_of(pid: i32) -> Option<String> {
    let text = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args = text.split(|b| *b == 0).skip(1).map(|a| String::from_utf8_lossy(a).into_owned());
    // Code on the command line, or a module, is no file.
    let file = args.take_while(|a| !matches!(a.as_str(), "-c" | "-m" | "-e")).find(|a| !a.starts_with('-') && !a.is_empty())?;
    let path = fs::canonicalize(fs::read_link(format!("/proc/{pid}/cwd")).ok()?.join(file)).ok()?;
    path.is_file().then(|| path.to_string_lossy().into_owned())
}

/// Where a link leads, if it was there before the program started. One that was put in its own
/// place afterwards, to pass for a known program, is not followed.
fn leads_to(path: &str, suspect: &Suspect) -> Option<String> {
    let link = fs::symlink_metadata(path).ok().filter(|m| m.is_symlink())?;
    let start = suspect.start.or_else(|| programs::started(suspect.pid))?;
    let age = time::since_start() - start as f64 / crate::procfs::ticks_per_second().max(1) as f64;
    (link.ctime() <= time::now() - age as i64 + 1).then(|| fs::canonicalize(path).ok())?.map(|p| p.to_string_lossy().into_owned())
}

/// Whether a file was here as it is before the guard. A file system of the user's own can claim any
/// age, and what an interpreter runs may be new.
fn was_here(g: &Guard, path: &str) -> bool {
    const FUSE: i64 = 0x6573_5546;
    let Ok(at) = std::ffi::CString::new(path) else { return false };
    // SAFETY: the path is NUL-terminated, and `s` is valid for writing.
    let fuse = unsafe {
        let mut s: libc::statfs = std::mem::zeroed();
        libc::statfs(at.as_ptr(), &mut s) != 0 || s.f_type as i64 == FUSE
    };
    !fuse && !is_interpreter(path) && g.was_here(path)
}

/// Judges the first connection of a program. `ask` tells which package it belongs to, and `learning`
/// is whether programs that no package installed are only remembered.
fn judge(
    g: &mut Guard, suspect: Suspect, path: &str, script: Option<String>, to: (IpAddr, u16), learning: bool, ask: impl FnOnce(&str) -> Owned,
) -> Outcome {
    let far = is_far(to.0);
    let place = if far { "the internet" } else { "a computer nearby" };
    let went = format!("connected to {place} for the first time, to {}", SocketAddr::from(to));
    let after = |told| if told { Outcome::Done } else { Outcome::Later };
    // A link and the file that it leads to are one program.
    let real = leads_to(path, &suspect);
    let real = real.as_deref().unwrap_or(path);
    // Builds have another hash in their name each time.
    let key = ways::steady(real);
    let parent = suspect.parent.as_ref().map_or("", |p| &p.1);
    // Older versions remembered it by the second.
    let earlier = [&key, &ways::steady(path), &without_numbers(path)];
    let known = earlier.into_iter().find_map(|k| g.log.memory.get("connected", k));
    let stamp = format!("built {}", built::changed(path).unwrap_or(0));
    // Not for what speaks for another: an interpreter that was compiled here runs any script.
    if known == Some(&stamp) && script.is_none() && suspect.from.is_none() {
        return Outcome::Done;
    }
    // Anything but a file that was compiled here alone.
    let known = known.map(|k| !k.starts_with("built"));
    if let Some(why) = oddity(path).filter(|_| !suspect.built && !is_build(path, None, parent)) {
        let text = format!("{path}, which no package installed, {why} and {went}");
        // One that only exists in memory has no business anywhere.
        let in_memory = path.starts_with("/memfd:");
        return after(g.blaming(suspect, |g| {
            if in_memory {
                g.would_pause(CHECK, &text);
            }
            g.report(CHECK, &format!("odd {key}"), text)
        }));
    }
    if !far {
        return Outcome::Later;
    }
    // What a program in an odd place starts to talk for it, such as `curl`.
    if let Some(from) = suspect.from.clone().filter(|f| f != path && !g.allowed(f))
        && let Some(why) = oddity(&from)
    {
        let text = format!("{from}, which no package installed, {why} and had {path} do this: it {went}");
        let key = format!("through {} {key}", ways::steady(&from));
        return after(g.blaming(suspect, |g| g.report(CHECK, &key, text)));
    }
    let system = path.starts_with("/usr/") || path.starts_with("/bin/");
    if far && system && NEVER_ONLINE.contains(&file_name(path)) {
        let text = format!("{path}, which has no business on the internet, {went}");
        let key = format!("direct {key} {}", to.0);
        return after(g.blaming(suspect, |g| g.report(CHECK, &key, text)));
    }
    if let Some(script) = script.filter(|s| is_unusual(to) && !g.allowed(s)) {
        let text = format!("{script}, which {path} runs, {went}, on an unusual port");
        let key = format!("port {} {}", ways::steady(&script), to.1);
        return after(g.blaming(suspect, |g| g.report(CHECK, &key, text)));
    }
    // Another file in the place of one that was compiled here is news.
    if known.is_some_and(|others| others || suspect.built) {
        return Outcome::Done;
    }
    let known = if suspect.built {
        if !g.note(CHECK, &key, format!("{path}, which was compiled here, {went}")) {
            return Outcome::Later;
        }
        &stamp
    } else {
        match ask(path) {
            Owned::By(_) => "package",
            Owned::Nobody => return Outcome::NoPackages,
            Owned::Unclear => return Outcome::Done,
            Owned::No if learning => "before",
            // Not new, only quiet until now.
            Owned::No if was_here(g, real) => {
                if !g.note(CHECK, &key, format!("{path}, which was here before Rasd, {went}")) {
                    return Outcome::Later;
                }
                "before"
            }
            Owned::No => {
                let text = format!("{path}, which no package installed, {went}");
                if !g.blaming(suspect, |g| g.report_again(CHECK, text)) {
                    return Outcome::Later;
                }
                "told"
            }
        }
    };
    g.log.memory.set("connected", &key, known);
    Outcome::Done
}

impl Connections {
    /// A process that has become another program is to be judged again.
    pub fn forget(&mut self, process: Process) {
        self.done.retain(|d| d.0 != process);
    }

    /// `who` tells the program of a process, with its path, and `passed` is the time in seconds since the last
    /// look. Returns how far the check reaches.
    pub fn look(&mut self, g: &mut Guard, dir: &Path, who: impl Fn(Process) -> Option<Suspect>, passed: i64) -> String {
        const OFF: &str = "off: needs rasd-setup";
        let Ok(table) = open_map(&peer_pin(dir)) else { return OFF.into() };
        // One address of each process, on the internet if there is one.
        let mut talking: HashMap<Process, (IpAddr, u16)> = HashMap::new();
        let read = Reader::<PEER_KEY, PEER_VALUE>::new(PEERS).read(&table, |k, _| {
            let (process, addr, port, incoming) = peer(k);
            if !incoming && is_other(addr) {
                let first = talking.entry(process).or_insert((addr, port));
                if is_far(addr) && !is_far(first.0) || is_unusual((addr, port)) && !is_unusual(*first) {
                    *first = (addr, port);
                }
            }
        });
        if read.is_err() {
            return OFF.into();
        }
        self.done.retain(|d| talking.contains_key(&d.0));
        let before_this = std::mem::take(&mut self.unknown);
        let before = g.log.memory.get("state", "connections").and_then(|t| t.parse::<i64>().ok()).unwrap_or(0);
        self.watched += passed;
        let learning = before + self.watched < LEARNING;
        if before < LEARNING && (!learning || self.watched >= NOTE_EVERY) {
            g.log.memory.set("state", "connections", &(before + self.watched).to_string());
            self.watched = 0;
        }
        let (mut asked, mut packages) = (0, true);
        let mut above = None;
        for (process, to) in talking {
            // One that was judged by a usual port is looked at again for another.
            let judged = (process, is_unusual(to));
            if self.done.contains(&judged) {
                continue;
            }
            let known = who(process).or_else(|| {
                // A copy that a program made of itself, and that has ended, is that program.
                let all = above.get_or_insert_with(|| parents(dir));
                let copy = fs::metadata(format!("/proc/{}", process.0)).is_err();
                let (above, comm) = copy.then(|| all.get(&process))??;
                // A copy has the name of the one that made it. What ran in a container doesn't count.
                let its = who((above[0], 0)).filter(|_| !in_container(above[0]))?;
                let ended = fs::metadata(format!("/proc/{}", above[0])).is_err();
                let same = match ended {
                    // The kernel keeps 15 bytes of a name.
                    true => its.path.as_deref().is_some_and(|p| !comm.is_empty() && file_name(p).bytes().take(15).eq(comm.bytes())),
                    false => programs::name(above[0]) == *comm,
                };
                same.then_some(its)
            });
            let Some((suspect, path)) = known.and_then(|s| Some((s.clone(), s.path?))) else {
                // It may have started after the last look at what started, so the next one can tell.
                match before_this.contains(&judged) {
                    true => self.done.insert(judged),
                    false => self.unknown.insert(judged),
                };
                continue;
            };
            let path = path.strip_suffix(" (deleted)").unwrap_or(&path);
            if !path.starts_with('/') || in_container(process.0) || g.allowed(path) {
                self.done.insert(judged);
                continue;
            }
            let ask = |path: &str| {
                asked += 1;
                if asked > PER_LOOK { Owned::Unclear } else { owner(path) }
            };
            let script = (is_interpreter(path) && is_unusual(to)).then(|| suspect.script.clone().map(|s| s.0).or_else(|| script_of(process.0))).flatten();
            let outcome = judge(g, suspect, path, script.filter(|s| is_at_home(s) || s.starts_with('…') || oddity(s).is_some()), to, learning, ask);
            packages &= outcome != Outcome::NoPackages;
            if outcome == Outcome::Done && asked <= PER_LOOK {
                self.done.insert(judged);
            }
        }
        if !packages {
            return "programs in odd places; the rest needs a package manager that Rasd knows".into();
        }
        let mut reach = "programs from no package".to_string();
        if learning {
            let left = (LEARNING - before - self.watched + 3599) / 3600;
            reach += &format!("; learning, {left} h left");
        }
        reach
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A day of a developer's and an agent's work as it really went, and attacks that look alike.
    #[test]
    fn tells_work_from_attacks() {
        let mut g = Guard::for_test("work");
        let mut go = |path: &str, built, to: &str, learning| {
            let suspect = Suspect { built, ..Suspect::of(i32::MAX) };
            judge(&mut g, suspect, path, None, (to.parse().unwrap(), 443), learning, |_| Owned::No)
        };
        const FAR: &str = "9.9.9.9";
        for (path, built) in [
            ("/home/a/w/target/fast/harnessd", true),
            ("/home/a/w/target/debug/deps/core-bd615813c59cd61a", true),
            ("/home/a/w/target/debug/deps/core-52ef94953ef3ba78", true),
            ("/tmp/claude-1000/s/585/scratchpad/walk", true),
        ] {
            assert_eq!(go(path, built, FAR, false), Outcome::Done);
        }
        assert_eq!(go("/home/a/w/target/fast/other", true, "192.168.1.9", false), Outcome::Later);
        // The names are right, but nobody compiled them.
        go("/home/a/x/target/debug/deps/core-bd615813c59cd61a", false, FAR, false);
        go("/tmp/x", false, FAR, true);
        go("/tmp/x", false, FAR, true);
        go("/home/a/.x/y", false, "192.168.1.9", false);
        go("/home/a/learned", false, FAR, true);
        assert_eq!(g.noted().len(), 3);
        assert_eq!(g.found(), [
            "/home/a/x/target/debug/deps/core-bd615813c59cd61a, which no package installed, connected to the internet for the first time, to 9.9.9.9:443",
            "/tmp/x, which no package installed, was started from a folder for temporary files and connected to the internet for the first time, to 9.9.9.9:443",
            "/home/a/.x/y, which no package installed, was started from a hidden folder and connected to a computer nearby for the first time, to 192.168.1.9:443",
        ]);
        let through = Suspect { from: Some("/tmp/x.sh".into()), ..Suspect::of(i32::MAX) };
        judge(&mut g, through, "/usr/bin/curl", None, (FAR.parse().unwrap(), 443), false, |_| Owned::By("curl".into()));
        assert!(g.found()[3].starts_with("/tmp/x.sh, which no package installed, was started from a folder for temporary files and had /usr/bin/curl do this: it connected to the internet"));
        // After a restart, a file that was compiled here is still known, but not another in its place.
        let file = "/etc/passwd";
        for (stamp, found) in [(built::changed(file).unwrap(), 4), (5, 5)] {
            g.log.memory.set("connected", file, &format!("built {stamp}"));
            judge(&mut g, Suspect::of(i32::MAX), file, None, (FAR.parse().unwrap(), 443), false, |_| Owned::No);
            assert_eq!(g.found().len(), found);
        }
    }

    #[test]
    fn tells_of_shells_and_scripts_that_call_out() {
        let mut g = Guard::for_test("direct");
        let mut go = |path: &str, script: Option<&str>, to: &str| {
            let to: SocketAddr = to.parse().unwrap();
            let script = script.map(String::from);
            judge(&mut g, Suspect::of(i32::MAX), path, script, (to.ip(), to.port()), false, |_| Owned::By("x".into()));
        };
        go("/usr/bin/bash", None, "192.168.1.9:4444");
        go("/usr/bin/curl", None, "9.9.9.9:4444");
        go("/usr/bin/python3.13", None, "9.9.9.9:4444");
        go("/usr/bin/python3.13", Some("/home/a/x.py"), "9.9.9.9:443");
        go("/usr/bin/bash", None, "9.9.9.9:443");
        go("/usr/bin/bash", None, "9.9.9.9:443");
        go("/usr/bin/python3.13", Some("/home/a/x.py"), "9.9.9.9:4444");
        // The interpreter is long known by now.
        go("/usr/bin/python3.13", None, "9.9.9.9:8000");
        go("/usr/bin/python3.13", Some("/home/a/x.py"), "9.9.9.9:4444");
        go("/usr/bin/python3.13", Some("/home/a/new.py"), "203.0.113.1:4444");
        assert_eq!(g.found(), [
            "/usr/bin/bash, which has no business on the internet, connected to the internet for the first time, to 9.9.9.9:443",
            "/home/a/x.py, which /usr/bin/python3.13 runs, connected to the internet for the first time, to 9.9.9.9:4444, on an unusual port",
            "/home/a/new.py, which /usr/bin/python3.13 runs, connected to the internet for the first time, to 203.0.113.1:4444, on an unusual port",
        ]);
        g.log.memory.set("connected", "/home/a/py/python", "built 0");
        judge(&mut g, Suspect::of(i32::MAX), "/home/a/py/python", Some("/root/r.py".into()), ("9.9.9.9".parse().unwrap(), 4444), false, |_| Owned::No);
        assert!(is_at_home("/root/r.py") && !is_at_home("/opt/r.py"));
        assert!(g.found()[3].starts_with("/root/r.py, which /home/a/py/python runs"));
        assert!(is_interpreter("/usr/bin/node") && is_interpreter("/usr/bin/python3.13") && !is_interpreter("/usr/bin/python-build"));
    }

    #[test]
    fn knows_what_was_there_and_where_links_lead() {
        use std::os::unix::fs::symlink;
        let mut g = Guard::for_test("there");
        // Not in a folder for temporary files, which would be told of anyway.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/there-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (file, link) = (dir.join("tool"), dir.join("link"));
        fs::write(&file, "x").unwrap();
        symlink(&file, &link).unwrap();
        g.log.memory.set("state", "since", &(time::now() + 100).to_string());
        let to = ("9.9.9.9".parse().unwrap(), 443);
        for path in [&file, &link] {
            let me = Suspect::of(std::process::id() as i32);
            judge(&mut g, me, path.to_str().unwrap(), None, to, false, |_| Owned::No);
        }
        // Old, so only noted, and once for both names.
        assert_eq!((g.found().len(), g.noted().len()), (0, 1));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn finds_the_script_of_an_interpreter() {
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!("rasd-script-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x.sh"), "sleep 5; true\n").unwrap();
        let run = |args: &[&str]| Command::new("sh").args(args).current_dir(&dir).spawn().unwrap();
        let (mut script, mut code) = (run(&["-u", "x.sh"]), run(&["-c", "sleep 5; true", "x.sh"]));
        let found = [&script, &code].map(|c| script_of(c.id() as i32));
        let _ = (script.kill(), script.wait(), code.kill(), code.wait());
        assert_eq!(found, [Some(fs::canonicalize(dir.join("x.sh")).unwrap().to_string_lossy().into_owned()), None]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn far_addresses() {
        for (addr, want) in [
            ("1.1.1.1", true), ("192.168.1.1", false), ("10.0.0.1", false), ("127.0.0.1", false), ("0.0.0.0", false),
            ("100.100.1.1", false), ("224.0.0.251", false), ("2606:4700::1111", true), ("fe80::1", false),
            ("fd00::1", false), ("::", false), ("ff02::fb", false),
        ] {
            assert_eq!(is_far(addr.parse().unwrap()), want, "{addr}");
        }
        for (addr, want) in [("192.168.1.9", true), ("192.168.1.255", false), ("127.0.0.1", false), ("fd00::1", true), ("fe80::1", false), ("224.0.0.251", false)] {
            assert_eq!(is_other(addr.parse().unwrap()), want, "{addr}");
        }
    }
}
