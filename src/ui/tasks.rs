//! Lists of processes: their columns, the tree, and ending one.

use super::data::Task;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::io;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Column {
    Pid,
    User,
    Priority,
    Nice,
    Virtual,
    Memory,
    Shared,
    Swap,
    Disk,
    State,
    Cpu,
    Share,
    Time,
    Command,
}
use Column::*;

/// From this width on there is room for what each process has in swap and moves to disk.
pub const WIDE: i32 = 150;

/// The columns that fit, from left to right. The command takes what is left.
pub fn columns(w: i32) -> Vec<Column> {
    let all = [
        Pid, User, Priority, Nice, Virtual, Memory, Shared, Swap, Disk, State, Cpu, Share, Time, Command,
    ];
    let from = |c: &Column| match c {
        Swap | Disk => WIDE - 4,
        Virtual | Shared => 110,
        Priority | Nice => 98,
        Share => 88,
        State => 76,
        User => 68,
        Time => 56,
        _ => 0,
    };
    all.into_iter().filter(|c| w >= from(c)).collect()
}

impl Column {
    pub fn name(self) -> &'static str {
        match self {
            Pid => "PID",
            User => "user",
            Priority => "pri",
            Nice => "nice",
            Virtual => "virtual",
            Memory => "memory",
            Shared => "shared",
            Swap => "swap",
            Disk => "disk",
            State => "state",
            Cpu => "CPU",
            Share => "mem %",
            Time => "time",
            Command => "command",
        }
    }

    pub fn width(self) -> i32 {
        match self {
            Pid | Virtual | Memory | Shared | Swap => 8,
            User => 8,
            Priority => 3,
            Nice => 4,
            Disk => 10,
            State | Cpu | Share => 5,
            Time => 9,
            Command => 7,
        }
    }

    /// Words start at the left, and numbers end at the right.
    pub fn is_text(self) -> bool {
        matches!(self, User | State | Command)
    }

    /// The largest number first, and words by the alphabet.
    pub fn compare(self, a: &Task, b: &Task) -> Ordering {
        let number = |t: &Task| match self {
            Virtual => t.stat.size as f64,
            Memory | Share => t.mem,
            Shared => t.shared,
            Swap => t.swap,
            Disk => t.disk.iter().filter(|v| !v.is_nan()).sum(),
            Cpu => t.cpu,
            Time => t.stat.time as f64,
            _ => 0.0,
        };
        match self {
            Pid => a.pid.cmp(&b.pid),
            User => a.user.cmp(&b.user),
            Priority => a.stat.priority.cmp(&b.stat.priority),
            Nice => a.stat.nice.cmp(&b.stat.nice),
            State => state(a.stat.state).0.cmp(&state(b.stat.state).0),
            Command => title(a).to_lowercase().cmp(&title(b).to_lowercase()),
            // Of two that are idle, the one that used more before.
            _ => number(b).total_cmp(&number(a)).then(b.stat.time.cmp(&a.stat.time)),
        }
    }
}

/// A word for a state, with the ones that matter most first.
pub fn state(letter: u8) -> (u8, &'static str) {
    match letter {
        b'R' => (0, "run"),
        b'D' => (1, "disk"),
        b'Z' | b'X' => (2, "ended"),
        b'T' | b't' => (3, "pause"),
        b'S' => (4, "sleep"),
        _ => (5, "idle"),
    }
}

/// The command without the folder of the program, or the name of a kernel thread.
pub fn title(t: &Task) -> String {
    let (program, rest) = t.command.split_once(' ').unwrap_or((&t.command, ""));
    // Some programs write a sentence there instead, such as `nginx: worker process`.
    let short = if program.starts_with('/') { program.rsplit('/').next().unwrap_or(program) } else { program };
    match (short, rest) {
        ("", _) => t.name.clone(),
        (_, "") => short.into(),
        _ => format!("{short} {rest}"),
    }
}

/// Clock ticks as `4:41` or `2:10:53`.
pub fn clock(ticks: u64, hz: u64) -> String {
    let s = ticks / hz.max(1);
    let (h, m, s) = (s / 3600, s / 60 % 60, s % 60);
    if h > 0 { format!("{h}:{m:02}:{s:02}") } else { format!("{m}:{s:02}") }
}

/// One line of the list.
pub struct Line {
    /// Its place among the processes.
    pub task: usize,
    /// The branches in front of the name.
    pub lead: String,
    pub kids: bool,
    /// How many are folded away below it.
    pub hidden: usize,
}

impl Line {
    pub fn plain(task: usize) -> Self {
        Line { task, lead: String::new(), kids: false, hidden: 0 }
    }
}

/// Every process below the one that started it.
pub fn tree(tasks: &[Task], folded: &HashSet<i32>) -> Vec<Line> {
    let known: HashSet<i32> = tasks.iter().map(|t| t.pid).collect();
    let mut below: HashMap<i32, Vec<usize>> = HashMap::new();
    let mut order: Vec<usize> = (0..tasks.len()).collect();
    order.sort_by_key(|i| std::cmp::Reverse(tasks[*i].pid));
    // What is left to add, with the last one next: its place, its depth, and the branches before it.
    let mut todo = Vec::new();
    for i in order {
        let t = &tasks[i];
        // The parent can have ended since, and in a container the numbers may go in circles.
        if t.parent != t.pid && known.contains(&t.parent) {
            below.entry(t.parent).or_default().push(i);
        } else {
            todo.push((i, String::new(), String::new()));
        }
    }
    let mut lines = Vec::new();
    while let Some((i, lead, rest)) = todo.pop() {
        let pid = tasks[i].pid;
        let kids = below.remove(&pid).unwrap_or_default();
        let mut line = Line { task: i, lead, kids: !kids.is_empty(), hidden: 0 };
        if folded.contains(&pid) {
            let mut all = kids;
            while let Some(k) = all.pop() {
                line.hidden += 1;
                all.extend(below.remove(&tasks[k].pid).unwrap_or_default());
            }
        } else {
            for (n, k) in kids.into_iter().enumerate() {
                let (branch, on) = if n == 0 { ("└─", "  ") } else { ("├─", "│ ") };
                todo.push((k, format!("{rest}{branch}"), format!("{rest}{on}")));
            }
        }
        lines.push(line);
    }
    lines
}

pub const SIGNALS: [(&str, libc::c_int, &str); 4] = [
    ("End", libc::SIGTERM, "asks it to close"),
    ("Kill", libc::SIGKILL, "stops it at once"),
    ("Pause", libc::SIGSTOP, "until continued"),
    ("Continue", libc::SIGCONT, "after a pause"),
];

/// Sends a signal to this very process, and never to another one that got its number since.
pub fn send(pid: i32, start: u64, signal: libc::c_int) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let gone = || io::Error::other("already ended");
    let check = |result: libc::c_long| {
        if result >= 0 {
            return Ok(result);
        }
        let e = io::Error::last_os_error();
        Err(match e.raw_os_error() {
            Some(libc::ESRCH) => gone(),
            Some(libc::EPERM) => io::Error::other("not allowed"),
            _ => e,
        })
    };
    // SAFETY: the call takes no pointers, and the new descriptor is owned right away.
    let process = unsafe {
        OwnedFd::from_raw_fd(check(libc::syscall(libc::SYS_pidfd_open, pid, 0))? as libc::c_int)
    };
    // From here on the descriptor stands for one process, so it only has to be the right one.
    let mut proc = crate::procfs::Proc::open()?;
    if proc.stat(pid, &mut None, &mut Vec::new()).is_none_or(|s| s.0.start != start) {
        return Err(gone());
    }
    if cfg!(test) && pid as u32 != TESTED.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(io::Error::other("not in a test"));
    }
    let none = std::ptr::null::<libc::siginfo_t>();
    // SAFETY: the descriptor is open, and the call accepts a null pointer.
    check(unsafe { libc::syscall(libc::SYS_pidfd_send_signal, process.as_raw_fd(), signal, none, 0) })?;
    Ok(())
}

/// The only process that tests may send anything to.
static TESTED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procfs::{Proc, Stat};

    fn task(pid: i32, parent: i32, command: &str) -> Task {
        Task {
            pid, parent, app: "a".into(), name: "name".into(), user: "me".into(), command: command.into(),
            stat: Stat::default(), cpu: 0.0, mem: 0.0, shared: 0.0, swap: 0.0, disk: [0.0; 2],
        }
    }

    #[test]
    fn draws_a_tree() {
        let tasks: Vec<Task> =
            [(1, 0), (5, 1), (9, 5), (7, 1), (8, 5), (12, 8), (30, 99), (40, 40)].map(|(p, q)| task(p, q, "")).into();
        let show = |folded: &[i32]| {
            let lines = tree(&tasks, &folded.iter().copied().collect());
            lines.iter().map(|l| format!("{}{} +{}", l.lead, tasks[l.task].pid, l.hidden)).collect::<Vec<_>>()
        };
        assert_eq!(show(&[]), ["1 +0", "├─5 +0", "│ ├─8 +0", "│ │ └─12 +0", "│ └─9 +0", "└─7 +0", "30 +0", "40 +0"]);
        assert_eq!(show(&[5]), ["1 +0", "├─5 +3", "└─7 +0", "30 +0", "40 +0"]);
    }

    #[test]
    fn shortens_commands() {
        let of = |command: &str| title(&task(1, 0, command));
        assert_eq!(of("/usr/bin/brave --type=renderer /x/y"), "brave --type=renderer /x/y");
        assert_eq!((of(""), of("/bin/sh"), of("sshd: me [priv]")), ("name".into(), "sh".into(), "sshd: me [priv]".into()));
        assert_eq!((clock(28_100, 100), clock(785_300, 100)), ("4:41".into(), "2:10:53".into()));
    }

    #[test]
    fn fits_columns() {
        let mut last = 0;
        for w in 40..200 {
            let all = columns(w);
            assert!(all.len() >= last && all[0] == Pid && all.last() == Some(&Command));
            let used: i32 = all.iter().map(|c| c.width() + 2).sum();
            assert!(used <= w, "{used} of {w}");
            last = all.len();
        }
    }

    #[test]
    fn ends_only_the_right_process() {
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;
        let start = Proc::open().unwrap().stat(pid, &mut None, &mut Vec::new()).unwrap().0.start;
        assert_eq!(send(pid, start, libc::SIGTERM).unwrap_err().to_string(), "not in a test");
        TESTED.store(pid as u32, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(send(pid, start + 1, libc::SIGTERM).unwrap_err().to_string(), "already ended");
        assert!(child.try_wait().unwrap().is_none());
        send(pid, start, libc::SIGTERM).unwrap();
        assert!(!child.wait().unwrap().success());
        assert_eq!(send(pid, start, libc::SIGTERM).unwrap_err().to_string(), "already ended");
    }
}
