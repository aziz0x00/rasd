use std::collections::BTreeMap;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub static COMPARED: AtomicUsize = AtomicUsize::new(0);
pub static TO_COMPARE: AtomicUsize = AtomicUsize::new(0);
pub static FOLDERS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
pub enum At {
    Files,
    Folders,
}

static WANTED: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
static WHERE: [Mutex<String>; 2] = [Mutex::new(String::new()), Mutex::new(String::new())];

pub fn at(which: At, path: &Path) {
    let i = which as usize;
    if WANTED[i].load(Relaxed) && WANTED[i].swap(false, Relaxed) {
        *WHERE[i].lock().unwrap() = path.to_string_lossy().chars().filter(|c| !c.is_control()).collect();
    }
}

pub struct Step {
    pub key: &'static str,
    name: &'static str,
    lane: u8,
}

const AFTER: u8 = 3;

const fn step(key: &'static str, name: &'static str, lane: u8) -> Step {
    Step { key, name, lane }
}

pub const SCAN: &[Step] = &[
    step("packages", "What the packages installed", 0),
    step("files", "System files against their packages", 0),
    step("rights", "Programs with extra rights", 1),
    step("running", "Programs running now", 2),
    step("accounts", "Accounts, keys, SSH and root's files", AFTER),
    step("logins", "Login rules", AFTER),
    step("starts", "What starts by itself", AFTER),
    step("ports", "Open ports", AFTER),
];

pub const AS_ROOT: &[Step] = &[
    step("root.packages", "What the packages installed", 0),
    step("root.sudo", "Sudo rules", 0),
    step("root.accounts", "Passwords and accounts", 0),
    step("root.starts", "Root's scheduled jobs and SSH keys", 0),
    step("root.closed", "Folders only root can open", 0),
];

#[derive(Default, Clone, Debug, PartialEq)]
pub struct Times(pub BTreeMap<String, f64>);

const TIMES: &str = "audit-times";

impl Times {
    pub fn parse(text: &str) -> Self {
        let line = |l: &str| l.split_once('\t').and_then(|(k, v)| Some((k.to_string(), v.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)?)));
        Times(text.lines().filter_map(line).collect())
    }

    pub fn text(&self) -> String {
        self.0.iter().map(|(k, v)| format!("{k}\t{v:.2}\n")).collect()
    }

    pub fn read(dir: &Path) -> Self {
        Self::parse(&fs::read_to_string(dir.join(TIMES)).unwrap_or_default())
    }

    pub fn keep(&self, dir: &Path) {
        let mut all = Self::read(dir);
        all.0.extend(self.0.clone());
        let _ = fs::write(dir.join(TIMES), all.text());
    }

    pub fn get(&self, key: &str) -> Option<f64> {
        self.0.get(key).copied()
    }
}

#[derive(Clone, PartialEq, Debug)]
enum State {
    Waiting,
    Running(Instant),
    Done(String, bool),
}

struct Board {
    steps: &'static [Step],
    states: Vec<State>,
    last: Times,
    now: Times,
    start: Instant,
    bar: f64,
}

fn left(key: &str, state: &State, last: &Times, counted: (usize, usize)) -> Option<f64> {
    let State::Running(since) = state else {
        return match state {
            State::Waiting => last.get(key),
            _ => Some(0.0),
        };
    };
    let spent = since.elapsed().as_secs_f64();
    let by_last = last.get(key).map(|t| t - spent).filter(|t| *t > 0.0);
    let (done, all) = counted;
    if done == 0 || done >= all || spent < 2.0 {
        return by_last;
    }
    let by_pace = spent * (all - done) as f64 / done as f64;
    let share = done as f64 / all as f64;
    Some(by_last.map_or(by_pace, |l| share * by_pace + (1.0 - share) * l))
}

fn all_left(steps: &[Step], each: impl Fn(usize) -> Option<f64>) -> Option<f64> {
    let mut lanes = [0.0; AFTER as usize + 1];
    for (i, s) in steps.iter().enumerate() {
        lanes[s.lane as usize] += each(i)?;
    }
    let (after, side_by_side) = lanes.split_last()?;
    Some(side_by_side.iter().fold(0.0f64, |a, b| a.max(*b)) + after)
}

pub fn about(secs: f64) -> String {
    match secs {
        s if s < 5.0 => "a few seconds".into(),
        s if s < 20.0 => format!("about {s:.0} s"),
        s if s < 90.0 => format!("about {:.0} s", (s / 5.0).round() * 5.0),
        s => format!("about {:.0} min", (s / 60.0).round()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub mark: char,
    pub name: String,
    pub said: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    pub lines: Vec<Line>,
    pub bar: Option<(u8, String)>,
}

impl View {
    pub fn text(&self) -> String {
        let mut out: String = self.lines.iter().map(|l| format!("{}\t{}\t{}\n", l.mark, l.name, l.said)).collect();
        out += &self.bar.as_ref().map_or(String::new(), |(p, said)| format!("bar\t{p}\t{said}\n"));
        out
    }

    pub fn parse(text: &str) -> Self {
        let mut v = View::default();
        for line in text.lines() {
            let mut f = line.splitn(3, '\t');
            let (Some(a), Some(b), Some(c)) = (f.next(), f.next(), f.next()) else { continue };
            if a == "bar" {
                v.bar = b.parse().ok().map(|p| (p, c.to_string()));
            } else if let Some(mark) = a.chars().next() {
                v.lines.push(Line { mark, name: b.into(), said: c.into() });
            }
        }
        v
    }
}

pub fn bar(percent: u8, width: usize) -> String {
    let full = width * percent.min(100) as usize / 100;
    "█".repeat(full) + &"░".repeat(width - full)
}

impl Board {
    fn view(&mut self, over: bool) -> View {
        let compared = (COMPARED.load(Relaxed), TO_COMPARE.load(Relaxed));
        let folders = FOLDERS.load(Relaxed);
        let walked = (folders, self.last.get("folders").map_or(0, |n| n as usize));
        let counted = |key: &str| match key {
            "files" => compared,
            "rights" => walked,
            _ => (0, 0),
        };
        let lines = self.steps.iter().zip(&self.states).map(|(s, state)| {
            let here = |which: At| WHERE[which as usize].lock().unwrap().clone();
            let (mark, said) = match state {
                State::Waiting => ('·', String::new()),
                State::Done(said, odd) => (if *odd { '!' } else { '✓' }, said.clone()),
                State::Running(_) => (
                    '›',
                    match s.key {
                        "files" if compared.1 > 0 => format!("{} of {}  {}", compared.0, compared.1, here(At::Files)),
                        "rights" | "root.closed" => format!("{folders} folders  {}", here(At::Folders)),
                        _ => String::new(),
                    },
                ),
            };
            Line { mark, name: s.name.into(), said }
        });
        let lines = lines.collect();
        if over {
            return View { lines, bar: None };
        }
        let done = self.states.iter().filter(|s| matches!(s, State::Done(..))).count();
        let spent = self.start.elapsed().as_secs_f64();
        let each = |i: usize| left(self.steps[i].key, &self.states[i], &self.last, counted(self.steps[i].key));
        let timed = self.steps.iter().all(|s| self.last.get(s.key).is_some());
        let (share, said) = match all_left(self.steps, each) {
            Some(left) if timed => (spent / (spent + left.max(0.5)), format!("{} left", about(left))),
            _ => {
                let said = format!("{done} of {} checks done", self.steps.len());
                let longer = if timed { ", taking longer than last time" } else { "" };
                (if timed { 0.0 } else { done as f64 / self.steps.len() as f64 }, said + longer)
            }
        };
        self.bar = self.bar.max(share.min(0.99));
        View { lines, bar: Some(((self.bar * 100.0) as u8, said)) }
    }
}

pub enum Sink {
    None,
    Terminal { columns: usize, rows: usize },
    File(PathBuf),
}

pub struct Progress {
    board: Arc<Mutex<Board>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

fn paint(line: &Line, columns: usize, wide: usize) -> String {
    let code = match line.mark {
        '✓' => "32",
        '!' => "1;33",
        '›' => "36",
        _ => "2",
    };
    let room = columns.saturating_sub(wide + 7);
    let mut said = line.said.clone();
    let n = said.chars().count();
    if n > room {
        let (head, path) = said.split_once('/').map_or((said.as_str(), None), |(h, p)| (h, Some(p)));
        said = match path.filter(|_| head.chars().count() + 4 < room) {
            Some(path) => {
                let keep = room - head.chars().count() - 1;
                let skip = (path.chars().count() + 1).saturating_sub(keep);
                format!("{head}…{}", std::iter::once('/').chain(path.chars()).skip(skip).collect::<String>())
            }
            None => said.chars().take(room.saturating_sub(1)).chain(['…']).collect(),
        };
    }
    let name: String = line.name.chars().take(columns.saturating_sub(5)).collect();
    let dim = if line.mark == '·' { "\x1b[2m" } else { "" };
    let mark = if crate::ui::console::here() { crate::ui::console::glyph(line.mark) } else { line.mark };
    format!("  \x1b[{code}m{mark}\x1b[0m {dim}{name:wide$}\x1b[0m  \x1b[2m{said}\x1b[0m")
}

fn frame(v: &View, columns: usize, rows: usize) -> Vec<String> {
    let wide = v.lines.iter().map(|l| l.name.chars().count()).max().unwrap_or(0);
    let wide = wide.min(columns.saturating_sub(30).max(20));
    let mut out = Vec::new();
    if v.bar.is_none() || rows > v.lines.len() + 2 {
        out.extend(v.lines.iter().map(|l| paint(l, columns, wide)));
    }
    if let Some((percent, said)) = &v.bar {
        let cells = columns.saturating_sub(said.chars().count() + 12).min(30);
        let said: String = said.chars().take(columns.saturating_sub(cells + 10)).collect();
        out.push(format!("  {} {percent:>2}%  {said}", bar(*percent, cells)));
    }
    out
}

impl Progress {
    pub fn start(steps: &'static [Step], last: Times, sink: Sink) -> Self {
        [&COMPARED, &TO_COMPARE, &FOLDERS].iter().for_each(|c| c.store(0, Relaxed));
        let board = Board { steps, states: vec![State::Waiting; steps.len()], last, now: Times::default(), start: Instant::now(), bar: 0.0 };
        let board = Arc::new(Mutex::new(board));
        let stop = Arc::new(AtomicBool::new(false));
        let (b, stopped) = (board.clone(), stop.clone());
        let thread = (!matches!(sink, Sink::None)).then(|| {
            thread::spawn(move || {
                let mut up = 0;
                for turn in 0.. {
                    let over = stopped.load(Relaxed);
                    if turn % 2 == 0 {
                        WANTED.iter().for_each(|w| w.store(true, Relaxed));
                    }
                    let view = b.lock().unwrap().view(over);
                    match &sink {
                        Sink::Terminal { columns, rows } => {
                            let lines = frame(&view, *columns, *rows);
                            let back = if up > 0 { format!("\x1b[{up}A") } else { String::new() };
                            let end = if over { "\n" } else { "" };
                            let _ = write!(io::stderr(), "\r{back}\x1b[J{}{end}", lines.join("\n"));
                            up = lines.len().saturating_sub(1);
                        }
                        Sink::File(path) => {
                            let part = path.with_extension("part");
                            let _ = fs::write(&part, view.text()).and_then(|()| fs::rename(&part, path));
                        }
                        Sink::None => {}
                    }
                    if over {
                        break;
                    }
                    thread::park_timeout(Duration::from_millis(250));
                }
            })
        });
        Progress { board, stop, thread }
    }

    fn set(&self, key: &str, state: State) {
        let mut b = self.board.lock().unwrap();
        let Some(i) = b.steps.iter().position(|s| s.key == key) else { return };
        if let State::Running(since) = b.states[i]
            && let State::Done(..) = state
        {
            b.now.0.insert(key.into(), since.elapsed().as_secs_f64());
        }
        b.states[i] = state;
    }

    pub fn begin(&self, key: &str) {
        self.set(key, State::Running(Instant::now()));
    }

    pub fn end(&self, key: &str, said: impl Into<String>, odd: bool) {
        self.set(key, State::Done(said.into(), odd));
    }

    pub fn finish(mut self) -> Times {
        self.halt();
        let mut b = self.board.lock().unwrap();
        let total = b.start.elapsed().as_secs_f64();
        let name = if b.steps.first().is_some_and(|s| s.key.starts_with("root.")) { "root" } else { "scan" };
        b.now.0.insert(name.into(), total);
        let folders = FOLDERS.load(Relaxed);
        if name == "scan" {
            b.now.0.insert("folders".into(), folders as f64);
        }
        std::mem::take(&mut b.now)
    }

    fn halt(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.stop.store(true, Relaxed);
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.halt();
    }
}

pub fn terminal(wanted: bool, (columns, rows): (usize, usize)) -> Sink {
    if !wanted || !io::stderr().is_terminal() {
        return Sink::None;
    }
    Sink::Terminal { columns: if columns == 0 { 80 } else { columns - 1 }, rows: if rows == 0 { 25 } else { rows } }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn times(all: &[(&str, f64)]) -> Times {
        Times(all.iter().map(|(k, v)| (k.to_string(), *v)).collect())
    }

    #[test]
    fn counts_lanes_side_by_side() {
        let secs = [2.0, 30.0, 40.0, 1.0, 1.0, 1.0, 1.0, 1.0];
        assert_eq!(all_left(SCAN, |i| Some(secs[i])), Some(44.0));
        assert_eq!(all_left(SCAN, |i| (i != 1).then_some(1.0)), None);
    }

    #[test]
    fn gives_time_only_when_it_has_some_and_never_runs_back() {
        let mut b = Board { steps: AS_ROOT, states: vec![State::Waiting; 5], last: Times::default(), now: Times::default(), start: Instant::now(), bar: 0.0 };
        b.states[0] = State::Done(String::new(), false);
        assert_eq!(b.view(false).bar, Some((20, "1 of 5 checks done".into())));
        b.last = times(&AS_ROOT.iter().map(|s| (s.key, 10.0)).collect::<Vec<_>>());
        let (percent, said) = b.view(false).bar.unwrap();
        assert_eq!((percent, &*said), (20, "about 40 s left"));
        b.states = vec![State::Done(String::new(), false); 5];
        b.states[4] = State::Running(Instant::now() - Duration::from_secs(60));
        let (percent, said) = b.view(false).bar.unwrap();
        assert_eq!((percent, &*said), (20, "4 of 5 checks done, taking longer than last time"));
        b.states[4] = State::Done(String::new(), false);
        b.start -= Duration::from_secs(100);
        assert_eq!(b.view(false).bar.unwrap().0, 99);
        assert_eq!(b.view(true).bar, None);
    }

    #[test]
    fn passes_the_list_and_times_on_as_text() {
        let v = View { lines: vec![Line { mark: '✓', name: "a b".into(), said: "".into() }], bar: Some((3, "x left".into())) };
        assert_eq!(View::parse(&v.text()), v);
        let t = times(&[("files", 2.5)]);
        assert_eq!(Times::parse(&(t.text() + "bad\tNaN\nworse\n")), t);
    }

    #[test]
    fn keeps_each_line_within_the_window() {
        let line = Line { mark: '›', name: "Programs".into(), said: "12 of 34  /usr/lib/a/very/long/path/to/a/file.so".into() };
        let v = View { lines: vec![line], bar: Some((50, "about 10 s left".into())) };
        for columns in [40, 60, 100] {
            for l in frame(&v, columns, 30) {
                let mut seen = 0;
                let mut inside = false;
                for c in l.chars() {
                    inside |= c == '\x1b';
                    seen += usize::from(!inside);
                    inside &= c != 'm';
                }
                assert!(seen <= columns, "{columns}: {l}");
            }
        }
        assert_eq!(frame(&v, 60, 3).len(), 1);
    }
}
