//! The process behind a finding, kept so that it can still be told once it has ended.
//!
//! This is only kept for findings, never for every process. What a process was started with isn't
//! part of it, as that can hold passwords.

use super::log::plain;
use super::identity::{self, Id};
use super::starts::Start;
use crate::app::{self, Info};
use crate::procfs::{Proc, ticks_per_second};
use crate::time;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

/// The file that causes are kept in, next to the findings.
pub const FILE: &str = "causes";
/// Seconds within which a process that is gone has just ended. What the kernel noted can be read
/// much later, after a restart.
const JUST: i64 = 15;
/// Parents kept per process.
const PARENTS: usize = 32;

/// Which process is behind what is being looked at. The rest is only read if that leads to a
/// finding.
#[derive(Clone, Debug, Default)]
pub struct Suspect {
    pub pid: i32,
    /// In clock ticks after boot, if it is known. Another process can get the same id.
    pub start: Option<u64>,
    pub uid: Option<u32>,
    pub path: Option<String>,
    /// The file that it ran when it was noted, as its path can be one that holds only for itself.
    pub file: Option<Id>,
    /// The script that it was given to run, and whether it surely runs that one.
    pub script: Option<(String, bool)>,
    pub parent: Option<(i32, String)>,
    /// Those above the parent, the closest first, where they were noted while they ran.
    pub above: Vec<(i32, String)>,
    /// Whether it was compiled here, by whoever started it.
    pub built: bool,
    /// The program in an odd place that it is, or that started it.
    pub from: Option<String>,
}

impl Suspect {
    pub fn of(pid: i32) -> Self {
        Suspect { pid, ..Default::default() }
    }

    pub fn noted(s: &Start, path: Option<String>) -> Self {
        let start = Some(s.start / (1_000_000_000 / ticks_per_second().max(1)));
        Suspect { pid: s.pid, start, uid: Some(s.uid), path, file: Some(s.file), parent: Some((s.parent, s.parent_name.clone())), ..Default::default() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parent {
    pub pid: i32,
    /// Missing if it had ended before it could be read.
    pub start: Option<u64>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cause {
    /// Which start of the computer it ran in, as ids and clock ticks begin anew with each.
    pub boot: String,
    pub pid: i32,
    /// In clock ticks after boot.
    pub start: u64,
    pub name: String,
    /// The program, or the script that it runs.
    pub path: Option<String>,
    pub uid: Option<u32>,
    /// The app that it counts as in the history.
    pub app: Option<String>,
    pub started: i64,
    /// Missing while it runs, and if it ended when nobody looked.
    pub ended: Option<i64>,
    /// The closest one first.
    pub parents: Vec<Parent>,
}

/// Stands for this start of the computer.
pub fn boot() -> &'static str {
    static BOOT: OnceLock<String> = OnceLock::new();
    BOOT.get_or_init(|| {
        let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        id.chars().take(8).collect()
    })
}

/// When the process with this id was made, in clock ticks after boot.
fn made(pid: i32) -> Option<u64> {
    Some(Proc::open().ok()?.stat(pid, &mut None, &mut Vec::new())?.0.start)
}

/// Reads what the rules for apps need to know about a process, and when it was made.
fn info(proc: &mut Proc, pid: i32) -> Option<(Info, u64)> {
    let mut comm = Vec::new();
    let stat = proc.stat(pid, &mut None, &mut comm)?.0;
    let (exe, comm) = (identity::exe(pid), String::from_utf8_lossy(&comm).into_owned());
    let info = Info {
        ppid: stat.ppid,
        tty: stat.tty,
        name: app::program_name(exe.as_deref(), &comm, || proc.first_arg(pid)),
        shell: app::is_shell(exe.as_deref(), &comm),
        cgroup: proc.cgroup(pid).unwrap_or_default(),
    };
    Some((info, stat.start))
}

impl Cause {
    /// Reads what there is to know about a process, or what is left of it.
    pub fn read(s: &Suspect) -> Option<Cause> {
        let mut proc = Proc::open().ok()?;
        let me = info(&mut proc, s.pid).filter(|(_, start)| s.start.is_none_or(|t| t.abs_diff(*start) <= 1));
        let start = me.as_ref().map(|m| m.1).or(s.start)?;
        let mut all = HashMap::new();
        let mut parents: Vec<Parent> = Vec::new();
        let noted = || s.parent.iter().chain(&s.above);
        // Where the whole line was noted, it holds even after a parent has ended and another process
        // has taken its children in.
        let line = s.parent.as_ref().filter(|_| !s.above.is_empty()).map(|p| p.0);
        let mut next = line.or(me.as_ref().map(|m| m.0.ppid)).or(s.parent.as_ref().map(|p| p.0)).unwrap_or(0);
        while next > 0 && parents.len() < PARENTS && !all.contains_key(&next) {
            // A later process can have the id of a parent that ended.
            let Some((info, made)) = info(&mut proc, next).filter(|p| p.1 <= start) else {
                let Some(at) = noted().position(|p| p.0 == next && !p.1.is_empty()) else { break };
                parents.extend(noted().nth(at).map(|p| Parent { pid: next, start: None, name: p.1.clone() }));
                next = noted().nth(at + 1).map_or(0, |p| p.0);
                continue;
            };
            parents.push(Parent { pid: next, start: Some(made), name: info.name.clone() });
            next = all.entry(next).or_insert(info).ppid;
        }
        // What ends within a second counts as a part of what started it.
        let counts = if me.is_some() { s.pid } else { parents.first().map_or(0, |p| p.pid) };
        let file = |p: &String| p.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(p).to_string();
        let name = me.as_ref().map(|m| m.0.name.clone()).or(s.path.as_ref().map(file)).unwrap_or_else(|| "?".into());
        let running = me.is_some();
        let uid = if running { proc.user_and_swap(s.pid).map(|u| u.0) } else { None };
        if let Some(me) = me {
            all.insert(s.pid, me.0);
        }
        let since = time::since_start() - start as f64 / ticks_per_second().max(1) as f64;
        let (now, started) = (time::now(), time::now() - since.max(0.0) as i64);
        Some(Cause {
            boot: boot().into(),
            pid: s.pid,
            start,
            name,
            path: s.path.clone().or_else(|| proc.exe(s.pid).filter(|_| running)),
            uid: uid.or(s.uid),
            app: app::resolve(counts, |pid| all.get(&pid)).map(|g| g.key),
            started,
            ended: (!running && now - started <= JUST).then_some(now),
            parents,
        })
    }

    /// Whether this very process still runs.
    pub fn runs(&self) -> bool {
        self.boot == boot() && made(self.pid) == Some(self.start)
    }

    fn write(&self) -> String {
        let number = |n: Option<i64>| n.map(|n| n.to_string()).unwrap_or_default();
        let mut parts = vec![
            self.boot.clone(),
            self.pid.to_string(),
            self.start.to_string(),
            self.started.to_string(),
            number(self.ended),
            number(self.uid.map(i64::from)),
            self.name.clone(),
            self.app.clone().unwrap_or_default(),
            self.path.clone().unwrap_or_default(),
        ];
        for p in &self.parents {
            parts.extend([p.pid.to_string(), number(p.start.map(|s| s as i64)), p.name.clone()]);
        }
        parts.iter().map(|p| plain(p)).collect::<Vec<_>>().join("\t")
    }

    fn parse(text: &str) -> Option<Cause> {
        let parts: Vec<&str> = text.split('\t').collect();
        let [boot, pid, start, started, ended, uid, name, app, path, parents @ ..] = parts.as_slice() else { return None };
        let some = |text: &str| Some(plain(text)).filter(|t| !t.is_empty());
        let parent = |p: &[&str; 3]| Some(Parent { pid: p[0].parse().ok()?, start: p[1].parse().ok(), name: plain(p[2]) });
        Some(Cause {
            boot: plain(boot),
            pid: pid.parse().ok()?,
            start: start.parse().ok()?,
            name: plain(name),
            path: some(path),
            uid: uid.parse().ok(),
            app: some(app),
            started: started.parse().ok()?,
            ended: ended.parse().ok(),
            parents: parents.as_chunks().0.iter().filter_map(parent).collect(),
        })
    }

    /// One line of the file. `finding` is the line of the finding that this belongs to.
    pub fn line(&self, finding: &str) -> String {
        format!("cause\t{finding}\t{}\n", self.write())
    }

    /// The line that tells when a process ended.
    pub fn end_line(&self, ts: i64) -> String {
        format!("end\t{}\t{}\t{}\t{ts}\n", self.boot, self.pid, self.start)
    }
}

/// Reads the causes back, by the line of their finding.
pub fn causes(dir: &Path) -> HashMap<String, Cause> {
    let mut all = HashMap::new();
    let mut ends = HashMap::new();
    for name in ["causes.old", FILE] {
        let text = fs::read(dir.join("guard").join(name)).unwrap_or_default();
        for line in String::from_utf8_lossy(&text).lines() {
            if let Some(line) = line.strip_prefix("cause\t") {
                // The finding is a time, a check and a text.
                let Some((at, _)) = line.match_indices('\t').nth(2) else { continue };
                if let Some(cause) = Cause::parse(&line[at + 1..]) {
                    all.insert(line[..at].to_string(), cause);
                }
            } else if let Some((process, ts)) = line.strip_prefix("end\t").and_then(|l| l.rsplit_once('\t')) {
                ends.insert(process.to_string(), ts.parse().ok());
            }
        }
    }
    for c in all.values_mut().filter(|c: &&mut Cause| c.ended.is_none()) {
        c.ended = ends.get(&format!("{}\t{}\t{}", c.boot, c.pid, c.start)).copied().flatten();
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_process_and_what_is_left_of_it() {
        let mut child = std::process::Command::new("sleep").arg("3141.59").spawn().unwrap();
        let me = std::process::id() as i32;
        let pid = child.id() as i32;
        let cause = Cause::read(&Suspect::of(pid)).unwrap();
        assert_eq!((cause.pid, cause.parents[0].pid, cause.ended), (pid, me, None));
        assert!((time::now() - cause.started).abs() <= 1 && cause.runs());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!cause.runs());
        assert!(!cause.write().contains("3141"));

        // It is gone, but the kernel noted it.
        let path = Some("/tmp/x/tool".to_string());
        let gone = Suspect { pid, start: Some(cause.start), uid: Some(7), path, parent: Some((me, "me".into())), ..Default::default() };
        let left = Cause::read(&gone).unwrap();
        assert_eq!((&*left.name, left.uid, left.parents[0].pid), ("tool", Some(7), me));
        assert!(left.ended.is_some() && left.app.is_some());
        // A parent that has ended too doesn't hide what was above it.
        let (shell, above) = (Some((i32::MAX, "zsh".into())), vec![(me, "me".into())]);
        let further = Cause::read(&Suspect { parent: shell, above, ..gone.clone() }).unwrap();
        let names: Vec<(i32, &str)> = further.parents.iter().take(2).map(|p| (p.pid, &*p.name)).collect();
        assert_eq!((names[0], names[1].0), ((i32::MAX, "zsh"), me));
        // Read long after, nobody can tell when it ended.
        let old = Cause::read(&Suspect { start: Some(1), ..gone }).unwrap();
        assert_eq!((old.ended, old.runs()), (None, false));
        assert_eq!(Cause::parse(&left.write()), Some(left.clone()));

        // One that got the id later isn't it.
        let other = Suspect { start: Some(1), ..Suspect::of(me) };
        assert!(!Cause::read(&other).unwrap().runs());
        assert!(Cause::read(&Suspect::of(pid)).is_none());
    }
}
