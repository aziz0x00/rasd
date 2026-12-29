use super::log::plain;
use super::pause::Doers;
use super::identity::{self, Id};
use super::starts::Start;
use crate::app::{self, Info};
use crate::procfs::{Proc, ticks_per_second};
use crate::time;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

pub const FILE: &str = "causes";
const JUST: i64 = 15;
const PARENTS: usize = 32;

#[derive(Clone, Debug, Default)]
pub struct Suspect {
    pub pid: i32,
    pub start: Option<u64>,
    pub uid: Option<u32>,
    pub path: Option<String>,
    pub file: Option<Id>,
    pub script: Option<(String, bool)>,
    pub args: [String; 2],
    pub parent: Option<(i32, String)>,
    pub above: Vec<(i32, String)>,
    pub built: bool,
    pub from: Option<String>,
}

impl Suspect {
    pub fn of(pid: i32) -> Self {
        Suspect { pid, ..Default::default() }
    }

    pub fn runs_as(&self) -> Option<(i32, u64)> {
        let start = super::programs::started(self.pid)?;
        self.start.is_none_or(|s| s.abs_diff(start) <= 1).then_some((self.pid, start))
    }

    pub fn noted(s: &Start, path: Option<String>) -> Self {
        let start = Some(s.start / (1_000_000_000 / ticks_per_second().max(1)));
        Suspect { pid: s.pid, start, uid: Some(s.uid), path, file: Some(s.file), parent: Some((s.parent, s.parent_name.clone())), args: s.args.clone(), ..Default::default() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parent {
    pub pid: i32,
    pub start: Option<u64>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cause {
    pub boot: String,
    pub pid: i32,
    pub start: u64,
    pub name: String,
    pub path: Option<String>,
    pub uid: Option<u32>,
    pub app: Option<String>,
    pub started: i64,
    pub ended: Option<i64>,
    pub parents: Vec<Parent>,
    pub with: Doers,
}

pub fn boot() -> &'static str {
    static BOOT: OnceLock<String> = OnceLock::new();
    BOOT.get_or_init(|| {
        let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        id.chars().take(8).collect()
    })
}

fn made(pid: i32) -> Option<u64> {
    Some(Proc::open().ok()?.stat(pid, &mut None, &mut Vec::new())?.0.start)
}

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
    pub fn read(s: &Suspect) -> Option<Cause> {
        let mut proc = Proc::open().ok()?;
        let me = info(&mut proc, s.pid).filter(|(_, start)| s.start.is_none_or(|t| t.abs_diff(*start) <= 1));
        let start = me.as_ref().map(|m| m.1).or(s.start)?;
        let mut all = HashMap::new();
        let mut parents: Vec<Parent> = Vec::new();
        let noted = || s.parent.iter().chain(&s.above);
        let line = s.parent.as_ref().filter(|_| !s.above.is_empty()).map(|p| p.0);
        let mut next = line.or(me.as_ref().map(|m| m.0.ppid)).or(s.parent.as_ref().map(|p| p.0)).unwrap_or(0);
        while next > 0 && parents.len() < PARENTS && !all.contains_key(&next) {
            let Some((info, made)) = info(&mut proc, next).filter(|p| p.1 <= start) else {
                let Some(at) = noted().position(|p| p.0 == next && !p.1.is_empty()) else { break };
                parents.extend(noted().nth(at).map(|p| Parent { pid: next, start: None, name: p.1.clone() }));
                next = noted().nth(at + 1).map_or(0, |p| p.0);
                continue;
            };
            parents.push(Parent { pid: next, start: Some(made), name: info.name.clone() });
            next = all.entry(next).or_insert(info).ppid;
        }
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
            with: Doers::default(),
        })
    }

    pub fn runs(&self) -> bool {
        self.boot == boot() && made(self.pid) == Some(self.start)
    }

    pub fn doers(&self) -> Doers {
        match self.with.all.is_empty() {
            _ if self.boot != boot() => Doers::default(),
            true => Doers { all: vec![(self.pid, self.start)], more: 0 },
            false => self.with.clone(),
        }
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
            with: Doers::default(),
        })
    }

    pub fn line(&self, finding: &str) -> String {
        let with = match self.with.all.len() {
            0 | 1 => String::new(),
            _ => format!("with\t{finding}\t{}\n", self.with.write()),
        };
        format!("cause\t{finding}\t{}\n{with}", self.write())
    }

    pub fn end_line(&self, ts: i64) -> String {
        format!("end\t{}\t{}\t{}\t{ts}\n", self.boot, self.pid, self.start)
    }
}

pub fn causes(dir: &Path) -> HashMap<String, Cause> {
    let mut all = HashMap::new();
    let mut ends = HashMap::new();
    let mut with = HashMap::new();
    for name in ["causes.old", FILE] {
        let text = fs::read(dir.join("guard").join(name)).unwrap_or_default();
        for line in String::from_utf8_lossy(&text).lines() {
            if let Some(line) = line.strip_prefix("cause\t") {
                let Some((at, _)) = line.match_indices('\t').nth(2) else { continue };
                if let Some(cause) = Cause::parse(&line[at + 1..]) {
                    all.insert(line[..at].to_string(), cause);
                }
            } else if let Some((finding, doers)) = line.strip_prefix("with\t").and_then(|l| l.rsplit_once('\t')) {
                with.insert(finding.to_string(), Doers::parse(doers));
            } else if let Some((process, ts)) = line.strip_prefix("end\t").and_then(|l| l.rsplit_once('\t')) {
                ends.insert(process.to_string(), ts.parse().ok());
            }
        }
    }
    for (finding, doers) in with {
        if let Some(c) = all.get_mut(&finding) {
            c.with = doers;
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

        let path = Some("/tmp/x/tool".to_string());
        let gone = Suspect { pid, start: Some(cause.start), uid: Some(7), path, parent: Some((me, "me".into())), ..Default::default() };
        let left = Cause::read(&gone).unwrap();
        assert_eq!((&*left.name, left.uid, left.parents[0].pid), ("tool", Some(7), me));
        assert!(left.ended.is_some() && left.app.is_some());
        let (shell, above) = (Some((i32::MAX, "zsh".into())), vec![(me, "me".into())]);
        let further = Cause::read(&Suspect { parent: shell, above, ..gone.clone() }).unwrap();
        let names: Vec<(i32, &str)> = further.parents.iter().take(2).map(|p| (p.pid, &*p.name)).collect();
        assert_eq!((names[0], names[1].0), ((i32::MAX, "zsh"), me));
        let old = Cause::read(&Suspect { start: Some(1), ..gone }).unwrap();
        assert_eq!((old.ended, old.runs()), (None, false));
        assert_eq!(Cause::parse(&left.write()), Some(left.clone()));

        let dir = std::env::temp_dir().join(format!("rasd-causes-{}", std::process::id()));
        fs::create_dir_all(dir.join("guard")).unwrap();
        let several = Cause { with: Doers { all: vec![(left.pid, left.start), (8, 9)], more: 2 }, ..left.clone() };
        fs::write(dir.join("guard").join(FILE), left.line("1\tx\ta") + &several.line("2\tx\tb") + "with\t3\tx\tc\t0 5:5\n").unwrap();
        let all = causes(&dir);
        assert_eq!((all.len(), &all["1\tx\ta"], &all["2\tx\tb"]), (2, &left, &several));
        assert_eq!((left.doers().all, several.doers().more), (vec![(left.pid, left.start)], 2));
        assert_eq!(Cause { boot: "before".into(), ..several }.doers(), Doers::default(), "numbers of an earlier start of the computer mean nothing");
        fs::remove_dir_all(dir).unwrap();

        let other = Suspect { start: Some(1), ..Suspect::of(me) };
        assert!(!Cause::read(&other).unwrap().runs());
        assert!(Cause::read(&Suspect::of(pid)).is_none());
    }
}
