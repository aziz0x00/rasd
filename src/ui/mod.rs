//! The full-screen interface. Home and the processes always show the present. The history and an
//! open app can also show the past.

mod alerts;
mod canvas;
mod config;
mod data;
mod pages;
mod tasks;
mod term;
mod theme;
mod when;

use crate::disks::{self, Space};
use crate::row::{App, CPUS, SWAP};
use crate::store::Store;
use crate::time;
use alerts::Alerts;
use config::Config;
use data::{HOUR, History, Live, NET, Stretch, Task, Uses, Wanted, app_uses, hour_of, midnight};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tasks::{Column, Line, SIGNALS};
use term::{Key, Term};
use theme::Theme;

const TICK: Duration = Duration::from_secs(1);
/// How long reading old files may hold up the next key.
const SLICE: Duration = Duration::from_millis(15);
/// How often to look for the first numbers.
const SOON: Duration = Duration::from_millis(20);
/// How long one page takes to turn into another, and how often it is drawn meanwhile.
const FADE: Duration = Duration::from_millis(140);
const FRAME: Duration = Duration::from_millis(16);
/// How long lists keep their order, so that rows can be read and picked.
const ORDER: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum View {
    Home,
    Processes,
    History,
    Alerts,
}
const VIEWS: [(View, &str); 4] = [
    (View::Home, "Home"), (View::Processes, "Processes"), (View::History, "History"), (View::Alerts, "Alerts"),
];

const RANGES: [&str; 5] = ["Day", "Week", "Month", "Year", "All"];
const DAYS: usize = 0;
const WEEK: usize = 1;
const MONTH: usize = 2;
const YEAR: usize = 3;
const ALL: usize = 4;

const METRICS: [&str; 4] = ["CPU", "memory", "disk", "network"];
/// Sorts apps by swap, which has no column of its own.
const BY_SWAP: usize = 4;

/// What is open over a page.
#[derive(Clone, PartialEq, Eq)]
enum Open {
    App(App),
    /// Its id, when it started, and its name.
    Process(i32, u64, String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Page,
    Filter,
    /// The box that goes to anything.
    Go,
    Help,
    Settings,
    /// Asks before it ends a process.
    End,
}

/// One of the rows at the top of the first page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Meter {
    Cpu,
    Memory,
    Swap,
    /// The place of the file system in the list.
    Space(usize),
    Disk,
    Network,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Fine,
    Warn,
    Bad,
}

/// What a click or a choice does.
#[derive(Clone)]
pub enum Act {
    Press(Key),
    View(usize),
    /// Gives a section the keys.
    Focus(usize),
    Select(App),
    Open(App),
    Task(i32),
    Process(i32),
    Sort(usize),
    SortTasks(Column),
    Range(usize),
    At(i64),
    Meter(Meter),
    Alert(usize),
    Theme(&'static str),
    Setting(usize),
    Signal(usize),
    Show(Overlay),
    /// Closes the box first.
    Go(Box<Act>),
    /// Takes the click without doing anything.
    Nothing,
}

#[derive(Clone, Copy)]
pub enum Overlay {
    Help,
    Settings,
}

/// Keeps a list in the same order for a while.
struct Steady<K> {
    since: Instant,
    /// What it was sorted by.
    by: (usize, bool, String),
    ranks: HashMap<K, usize>,
}

impl<K: Hash + Eq> Steady<K> {
    fn new() -> Self {
        Steady { since: Instant::now(), by: Default::default(), ranks: HashMap::new() }
    }

    fn sort<T>(
        &mut self,
        items: &mut [T],
        by: (usize, bool, String),
        name: impl Fn(&T) -> K,
        compare: impl Fn(&T, &T) -> Ordering,
    ) {
        items.sort_by(&compare);
        if self.ranks.is_empty() || self.by != by || self.since.elapsed() >= ORDER {
            self.ranks = items.iter().enumerate().map(|(i, t)| (name(t), i)).collect();
            (self.by, self.since) = (by, Instant::now());
        } else {
            // What is new goes to the end until the next time.
            items.sort_by_key(|t| self.ranks.get(&name(t)).copied().unwrap_or(usize::MAX));
        }
    }
}

struct Ui {
    live: Live,
    history: History,
    config: Config,
    config_path: Option<PathBuf>,
    theme: Theme,
    /// The colors of the terminal, if it told them.
    own: Option<theme::Palette>,
    clock: i64,
    /// The hour being looked at in the history or in an app, if it isn't the present.
    past: Option<i64>,
    range: usize,
    /// The range that a chosen day or hour was picked in.
    wider: Option<usize>,
    view: View,
    /// The last one is on the screen.
    open: Vec<Open>,
    /// The section that has the keys. 0 is the main one.
    focus: usize,

    /// The apps in the current list, in order.
    list: Vec<(App, Uses)>,
    order: Steady<App>,
    /// What to sort apps and draw their history by, and whether the other way around.
    sort: usize,
    reverse: bool,
    /// The selected app, and its place, which is kept when the app goes away.
    selected: Option<App>,
    cursor: usize,

    /// The processes in the current list, in order.
    lines: Vec<Line>,
    task_order: Steady<i32>,
    task_sort: Column,
    task_reverse: bool,
    task: Option<i32>,
    row: usize,
    tree: bool,
    folded: HashSet<i32>,
    /// Whether someone chose the row, so that it stays on what it shows even at the top.
    held: bool,
    /// How far a list without a selection is scrolled.
    scroll: usize,

    /// The row at the top whose graph is shown, and whether someone chose it.
    meter: Meter,
    picked: bool,
    trouble: Vec<(Meter, Level)>,
    /// What the graph already pointed at, and when that was last a trouble.
    known: Vec<(Meter, Level, Instant)>,
    /// The file systems that the rows stand for.
    places: Vec<String>,
    /// How full the disks were, and when that was read.
    room: (i64, Vec<(i64, Space)>),

    alerts: Alerts,
    alert: usize,
    /// Whether cleared alerts are shown too.
    cleared: bool,

    filter: String,
    mode: Mode,
    input: String,
    pick: usize,
    /// The process that the open box is about.
    ending: Option<(i32, u64, String)>,
    /// After a first `g`.
    toast: Option<(String, Instant)>,
    size: (i32, i32),
    /// Whether to go to the background.
    pause: bool,
    quit: bool,
}

pub fn run(store: Store) -> io::Result<()> {
    match show(store) {
        // The window was closed.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof || e.raw_os_error() == Some(libc::EIO) => Ok(()),
        done => done,
    }
}

fn show(store: Store) -> io::Result<()> {
    let config_path = config::path();
    let (config, wrong) = match config_path.as_ref().map(std::fs::read_to_string) {
        Some(Ok(text)) => Config::parse(&text),
        _ => Default::default(),
    };
    let mut term = Term::open()?;
    let live = Live::start(&store);
    let mut ui = Ui::new(live, History::open(store), config, time::now());
    ui.config_path = config_path;
    ui.alerts.refresh(ui.history.store.dir(), ui.clock);
    if let Some(wrong) = wrong {
        ui.say(&wrong);
    }
    term.hear()?;
    ui.own = term.own;
    ui.set_theme(ui.config.theme);
    let mut next = Instant::now();
    let mut scene = ui.scene();
    let mut fade: Option<(Instant, Vec<canvas::Cell>)> = None;
    while !ui.quit && !term.stopped() {
        if !ui.live.is_ready()? {
            next = Instant::now() + SOON;
        } else if Instant::now() >= next {
            ui.tick()?;
            // A steady beat, but without catching up after the computer was asleep.
            next = (next + TICK).max(Instant::now() + TICK / 2);
        }
        term.resume()?;
        ui.size = term.size();
        ui.prepare();
        let mut canvas = pages::draw(&ui);
        if scene != ui.scene() {
            scene = ui.scene();
            let on = ui.config.motion && term.true_color;
            fade = on.then(|| (Instant::now(), term.shown.clone()));
        }
        fade = fade.filter(|f| f.0.elapsed() < FADE && f.1.len() == canvas.cells.len());
        if let Some((start, from)) = &fade {
            // The first frame already moves, and the last ones slow down.
            let left = 1.0 - (start.elapsed() + FRAME).as_secs_f64() / FADE.as_secs_f64();
            canvas.blend(from, 1.0 - left.max(0.0).powi(2));
        }
        term.draw(&canvas)?;
        let busy = ui.history.work(SLICE);
        let wait = if busy { Duration::ZERO } else { next.saturating_duration_since(Instant::now()) };
        let wait = if fade.is_some() { wait.min(FRAME) } else { wait };
        if std::mem::take(&mut ui.pause) {
            term.suspend()?;
        }
        let mut canvas = Some(canvas);
        for key in term.read(wait)? {
            match key {
                Key::Ctrl('z') => term.suspend()?,
                Key::Ctrl('l') => term.forget(),
                Key::Click(x, y) => {
                    // After one click, the picture is out of date until it is drawn again.
                    if let Some(act) = canvas.take().and_then(|c| c.into_hit(x, y)) {
                        ui.act(act);
                        ui.prepare();
                    } else if ui.mode != Mode::Page && ui.mode != Mode::Filter {
                        ui.mode = Mode::Page;
                    }
                }
                key => {
                    ui.press(key);
                    // Later keys may depend on the list that this one changed.
                    ui.prepare();
                }
            }
        }
    }
    ui.leave();
    Ok(())
}

impl Ui {
    fn new(live: Live, history: History, config: Config, clock: i64) -> Self {
        Ui {
            live,
            history,
            theme: Theme::named(config.theme, None).expect("a listed theme is missing"),
            own: None,
            config,
            config_path: None,
            clock,
            past: None,
            range: DAYS,
            wider: None,
            view: View::Home,
            open: Vec::new(),
            focus: 0,
            list: Vec::new(),
            order: Steady::new(),
            sort: 0,
            reverse: false,
            selected: None,
            cursor: 0,
            lines: Vec::new(),
            task_order: Steady::new(),
            task_sort: Column::Cpu,
            task_reverse: false,
            task: None,
            row: 0,
            tree: false,
            // The kernel's own threads are many, and rarely what someone looks for.
            folded: HashSet::from([2]),
            held: false,
            scroll: 0,
            meter: Meter::Cpu,
            picked: false,
            trouble: Vec::new(),
            known: Vec::new(),
            places: Vec::new(),
            room: (i64::MIN, Vec::new()),
            alerts: Alerts::default(),
            alert: 0,
            cleared: false,
            filter: String::new(),
            mode: Mode::Page,
            input: String::new(),
            pick: 0,
            ending: None,
            toast: None,
            size: (80, 24),
            pause: false,
            quit: false,
        }
    }

    /// What has to change for the page to fade into another one.
    fn scene(&self) -> (View, usize, Mode) {
        let mode = if self.mode == Mode::Filter { Mode::Page } else { self.mode };
        (self.view, self.open.len(), mode)
    }

    fn tick(&mut self) -> io::Result<()> {
        self.clock = time::now();
        self.live.tick()?;
        self.history.refresh(self.clock);
        let had = self.alerts.open();
        self.alerts.refresh(self.history.store.dir(), self.clock);
        // The one being read stays selected.
        if self.page() == Some(View::Alerts) && had > 0 {
            self.alert += self.alerts.open().saturating_sub(had);
        }
        self.toast.take_if(|t| t.1.elapsed() > Duration::from_secs(6));
        Ok(())
    }

    /// The hour being looked at. An hour that just began has nothing to show yet.
    fn at(&self) -> i64 {
        let now = hour_of(self.clock);
        let known = |ts: i64| self.history.over(ts, ts + HOUR).is_some();
        self.past.unwrap_or_else(|| if !known(now) && known(now - HOUR) { now - HOUR } else { now })
    }

    /// The app on the screen, if one is open.
    fn app(&self) -> Option<&App> {
        match self.open.last() {
            Some(Open::App(app)) => Some(app),
            _ => None,
        }
    }

    fn process(&self) -> Option<i32> {
        match self.open.last() {
            Some(Open::Process(pid, ..)) => Some(*pid),
            _ => None,
        }
    }

    /// The page on the screen, if nothing is open over it.
    fn page(&self) -> Option<View> {
        self.open.is_empty().then_some(self.view)
    }

    /// The stretch of time that is shown. The history goes by the calendar, while an app shows the
    /// time up to the hour being looked at, so that a week is never almost empty.
    fn stretch(&self) -> Stretch {
        let at = self.at();
        let end = hour_of(self.clock) + HOUR;
        let day = |n| midnight(at, n);
        let first = self.history.first().unwrap_or(at);
        let calendar = self.open.is_empty();
        let (from, to) = match self.range {
            DAYS => (day(0), day(1)),
            ALL => (when::month_start(first, 0), when::month_start(end, 1)),
            WEEK if calendar => (day(-time::local(at).weekday), day(7 - time::local(at).weekday)),
            MONTH if calendar => (when::month_start(at, 0), when::month_start(at, 1)),
            YEAR if calendar => {
                let year = time::local(at).year;
                (time::at(year, 1, 1, 0), time::at(year + 1, 1, 1, 0))
            }
            WEEK => (day(-6), day(1)),
            MONTH => (day(-29), day(1)),
            _ => (day(-364), day(1)),
        };
        let days = |step: fn(i64, i64) -> i64| {
            std::iter::successors(Some(from), move |ts| Some(step(*ts, 1))).take_while(|ts| *ts < to).collect()
        };
        let marks: Vec<i64> = match self.range {
            DAYS | WEEK => (hour_of(from + HOUR - 1)..to).step_by(HOUR as usize).collect(),
            MONTH => days(midnight),
            _ => days(when::month_start),
        };
        Stretch { from, to, until: if self.range == ALL { end } else { to.min(end) }, marks }
    }

    fn usage(&self) -> &data::Usage {
        self.history.usage_for(&self.stretch())
    }

    fn matches(&self, name: &str) -> bool {
        name.to_lowercase().contains(&self.filter.to_lowercase())
    }

    fn matches_task(&self, t: &Task) -> bool {
        self.filter.is_empty()
            || t.pid.to_string() == self.filter
            || [&t.name, &*t.user, &*t.command].iter().any(|s| self.matches(s))
    }

    /// The sections of the page that can have the keys. The first is the main one.
    fn sections(&self) -> usize {
        match (self.open.last(), self.view) {
            (Some(Open::App(_)), _) => 2,
            (Some(_), _) => 1,
            (_, View::Home) => 1 + (self.size.1 >= pages::LOW) as usize,
            (_, View::History) => 2,
            _ => 1,
        }
    }

    /// Whether the keys go to the list of apps, or to the one of processes.
    fn in_apps(&self) -> bool {
        matches!((self.page(), self.focus), (Some(View::Home), 0) | (Some(View::History), 1))
    }

    fn in_tasks(&self) -> bool {
        (self.page() == Some(View::Processes) || self.app().is_some()) && self.focus == 0
    }

    /// Brings everything that a page needs up to date with what was chosen.
    fn prepare(&mut self) {
        let page = self.page();
        let home = page == Some(View::Home);
        self.focus = self.focus.min(self.sections() - 1);
        self.watch_meters();
        let swap_shown = home && (self.sort == BY_SWAP || self.meter == Meter::Swap);
        let tasks = page == Some(View::Processes) || !self.open.is_empty();
        self.live.want(Wanted {
            tasks,
            swap: swap_shown || self.open.last().is_some() || tasks && self.size.0 >= tasks::WIDE,
            threads: self.process(),
        });
        if home {
            self.history.look_at(hour_of(self.clock));
            let minute = self.clock / 60;
            if self.room.0 != minute {
                self.room = (minute, disks::past(self.history.store.dir()));
            }
        }
        if page == Some(View::History) || self.app().is_some() {
            let time = self.stretch();
            self.history.add_up(&time);
            if self.app().is_some() {
                self.history.listen(time.from, time.until);
            } else if self.range == DAYS {
                self.history.look_at(self.at());
            }
            // Most stretches are ready right away, which avoids a flash of half an answer.
            if !self.history.usage_for(&time).is_done() {
                self.history.work(SLICE);
            }
        }
        if home || page == Some(View::History) {
            self.list_apps();
        }
        if tasks {
            self.list_tasks();
        } else {
            // They point into what is known only while a page shows processes.
            self.lines.clear();
        }
        let most = self.alert_rows().saturating_sub(1);
        self.alert = self.alert.min(most);
    }

    fn list_apps(&mut self) {
        let secs = |row: &crate::row::Row| row.secs.max(1) as f64;
        let mut list: Vec<(App, Uses)> = if self.view == View::Home {
            let row = self.live.now.as_ref();
            row.map_or(Vec::new(), |row| {
                let per = |u: Uses| [u[0], u[1], u[2] / secs(row), u[NET] / secs(row)];
                row.apps.iter().map(|(a, c)| (a.clone(), per(app_uses(row, c)))).collect()
            })
        } else if self.range == DAYS {
            let row = self.history.around.row(self.at());
            row.map_or(Vec::new(), |row| row.apps.iter().map(|(a, c)| (a.clone(), app_uses(row, c))).collect())
        } else {
            let usage = self.usage();
            let (all, unknown) = (usage.all.secs.max(1.0), usage.net_share() == 0.0);
            let of = |u: &data::Use| {
                let net = if unknown { f64::NAN } else { u.sum[NET] };
                [u.sum[0] / all, u.sum[1] / u.secs.max(1.0), u.sum[2], net]
            };
            usage.apps.iter().map(|(a, u)| (a.clone(), of(u))).collect()
        };
        list.retain(|(app, u)| u.iter().any(|v| *v > 0.0) && (self.filter.is_empty() || self.matches(app)));
        let swaps = &self.live.swaps;
        let (k, sign) = (self.sort, self.reverse);
        let value = |x: &(App, Uses)| match k {
            BY_SWAP => swaps.get(&x.0).copied().unwrap_or(0.0),
            k if x.1[k].is_nan() => 0.0,
            k => x.1[k],
        };
        let place = (self.view as usize, self.range, self.past);
        let by = (k, sign, format!("{} {place:?}", self.filter));
        self.order.sort(&mut list, by, |x| x.0.clone(), |x, y| {
            let order = value(y).total_cmp(&value(x)).then(y.1[1].total_cmp(&x.1[1]));
            if sign { order.reverse() } else { order }.then_with(|| x.0.cmp(&y.0))
        });
        self.list = list;
        // The selection follows its app when the order changes. Until someone chooses one, it stays
        // on whatever is on top.
        if self.cursor == 0 && !self.held {
            self.selected = None;
        }
        let place = self.list.iter().position(|(a, _)| Some(a) == self.selected.as_ref());
        self.cursor = place.unwrap_or(self.cursor.min(self.list.len().saturating_sub(1)));
        if place.is_none() {
            self.selected = self.list.get(self.cursor).map(|(a, _)| a.clone());
        }
    }

    fn list_tasks(&mut self) {
        let app = self.app().cloned();
        let here = |t: &Task| app.as_ref().is_none_or(|a| *a == t.app);
        let mut order: Vec<usize> = (0..self.live.tasks.len())
            .filter(|i| here(&self.live.tasks[*i]) && self.matches_task(&self.live.tasks[*i]))
            .collect();
        let (tasks, column, reverse) = (&self.live.tasks, self.task_sort, self.task_reverse);
        self.lines = if self.tree && app.is_none() && self.filter.is_empty() {
            tasks::tree(tasks, &self.folded)
        } else {
            let by = (column as usize, reverse, format!("{} {app:?}", self.filter));
            self.task_order.sort(&mut order, by, |i| tasks[*i].pid, |x, y| {
                let order = column.compare(&tasks[*x], &tasks[*y]);
                if reverse { order.reverse() } else { order }.then(tasks[*x].pid.cmp(&tasks[*y].pid))
            });
            order.into_iter().map(Line::plain).collect()
        };
        if self.row == 0 && !self.held {
            self.task = None;
        }
        let pid = |l: &Line| self.live.tasks[l.task].pid;
        let place = self.lines.iter().position(|l| Some(pid(l)) == self.task);
        self.row = place.unwrap_or(self.row.min(self.lines.len().saturating_sub(1)));
        if place.is_none() {
            self.task = self.lines.get(self.row).map(pid);
        }
    }

    // ---------- the rows at the top ----------

    /// The rows that this computer has, from top to bottom.
    fn meters(&self) -> Vec<Meter> {
        let mut all = vec![Meter::Cpu, Meter::Memory];
        if self.live.machine.swap_total > 0 {
            all.push(Meter::Swap);
        }
        // With many disks, those in trouble and those with the least room.
        let mut spaces: Vec<usize> = (0..self.live.spaces.len()).collect();
        let judged = |i: usize| (self.judge(Meter::Space(i)), self.live.spaces[i].share());
        spaces.sort_by(|a, b| {
            let (a, b) = (judged(*a), judged(*b));
            b.0.cmp(&a.0).then(b.1.total_cmp(&a.1))
        });
        spaces.truncate(3);
        spaces.sort();
        all.extend(spaces.into_iter().map(Meter::Space));
        all.extend([Meter::Disk, Meter::Network]);
        all
    }

    /// How bad a row is, which is judged by what is about to go wrong and not by what is busy.
    fn judge(&self, meter: Meter) -> Level {
        let m = &self.live.machine;
        let left = 1.0 - m.mem_used as f64 / m.mem_total.max(1) as f64;
        const GB: u64 = 1 << 30;
        match meter {
            Meter::Memory if left < 0.05 => Level::Bad,
            Meter::Memory if left < 0.10 => Level::Warn,
            Meter::Swap if m.swap_used * 10 > m.swap_total * 9 => Level::Warn,
            Meter::Swap if self.live.swapping >= 10 && left < 0.10 => Level::Warn,
            Meter::Space(i) => match self.live.spaces.get(i) {
                Some(s) if s.share() > 0.9 && s.free < 5 * GB => Level::Bad,
                Some(s) if s.share() > 0.9 && s.free < 20 * GB => Level::Warn,
                _ => Level::Fine,
            },
            Meter::Disk if !self.live.hanging.is_empty() => Level::Bad,
            _ => Level::Fine,
        }
    }

    fn level(&self, meter: Meter) -> Level {
        self.trouble.iter().find(|t| t.0 == meter).map_or(Level::Fine, |t| t.1)
    }

    /// Shows the graph of what gets into trouble, once, and unless another one was chosen.
    fn watch_meters(&mut self) {
        let places: Vec<String> = self.live.spaces.iter().map(|s| s.place.clone()).collect();
        if places != self.places {
            // A row stands for the same disk after another one was added or taken away.
            let old = std::mem::replace(&mut self.places, places);
            let moved = |m: Meter| match m {
                Meter::Space(i) => self.places.iter().position(|p| Some(p) == old.get(i)).map(Meter::Space),
                m => Some(m),
            };
            self.meter = moved(self.meter).unwrap_or(Meter::Cpu);
            self.known = self.known.iter().filter_map(|k| Some((moved(k.0)?, k.1, k.2))).collect();
        }
        let meters = self.meters();
        let now: Vec<(Meter, Level)> =
            meters.iter().map(|m| (*m, self.judge(*m))).filter(|t| t.1 > Level::Fine).collect();
        // What comes and goes around a limit is one trouble.
        self.known.retain(|k| k.2.elapsed() < Duration::from_secs(300));
        let is_new = now.iter().any(|(m, l)| !self.known.iter().any(|k| k.0 == *m && k.1 >= *l));
        for (m, l) in &now {
            let level = self.known.iter().find(|k| k.0 == *m).map_or(*l, |k| k.1.max(*l));
            self.known.retain(|k| k.0 != *m);
            self.known.push((*m, level, Instant::now()));
        }
        if !self.picked && is_new {
            // The first of the worst.
            let worst = now.iter().rev().max_by_key(|t| t.1).map(|t| t.0);
            self.meter = worst.unwrap_or(Meter::Cpu);
        } else if !self.picked && now.is_empty() || !meters.contains(&self.meter) {
            self.meter = Meter::Cpu;
        }
        self.trouble = now;
    }

    /// The app that matters most for a row, with how much it uses.
    fn culprit(&self, meter: Meter) -> Option<(&App, f64)> {
        let most = |k: usize| {
            let of = self.live.now.iter().flat_map(|r| r.apps.iter().map(|(a, c)| (a, app_uses(r, c)[k])));
            of.filter(|a| a.1 > 0.0).max_by(|a, b| a.1.total_cmp(&b.1))
        };
        match meter {
            Meter::Memory => most(1),
            Meter::Swap => {
                let all = self.live.swaps.iter().map(|(a, v)| (a, *v)).filter(|a| a.1 > 0.0);
                all.max_by(|a, b| a.1.total_cmp(&b.1))
            }
            _ => None,
        }
    }

    // ---------- choosing ----------

    fn say(&mut self, text: &str) {
        self.toast = Some((text.into(), Instant::now()));
    }

    fn act(&mut self, act: Act) {
        match act {
            Act::Press(key) => self.press(key),
            Act::View(i) => self.show(i),
            Act::Focus(i) => self.focus = i,
            Act::Select(app) => {
                self.focus = if self.view == View::History { 1 } else { 0 };
                if self.selected.as_ref() == Some(&app) {
                    return self.enter(Open::App(app));
                }
                self.cursor = self.list.iter().position(|r| r.0 == app).unwrap_or(0);
                (self.selected, self.held) = (Some(app), true);
            }
            Act::Open(app) => {
                self.filter.clear();
                self.enter(Open::App(app));
            }
            Act::Task(pid) => {
                self.focus = 0;
                if self.task == Some(pid) {
                    return self.act(Act::Process(pid));
                }
                self.row = self.lines.iter().position(|l| self.live.tasks[l.task].pid == pid).unwrap_or(0);
                (self.task, self.held) = (Some(pid), true);
            }
            Act::Process(pid) => {
                if let Some((start, name, _)) = self.live.find(pid) {
                    self.enter(Open::Process(pid, start, name));
                }
            }
            Act::Sort(i) if self.sort == i => self.reverse = !self.reverse,
            Act::Sort(i) => (self.sort, self.reverse) = (i, false),
            Act::SortTasks(c) if self.task_sort == c => self.task_reverse = !self.task_reverse,
            Act::SortTasks(c) => (self.task_sort, self.task_reverse, self.tree) = (c, false, false),
            Act::Meter(m) => (self.meter, self.picked, self.focus) = (m, true, 1),
            Act::Alert(i) if self.alert == i => self.press(Key::Enter),
            Act::Alert(i) => self.alert = i,
            Act::Range(i) => (self.range, self.wider) = (i, None),
            Act::At(ts) => {
                if self.view != View::History || !self.open.is_empty() {
                    self.show(2);
                    self.range = DAYS;
                } else if ts == self.at() {
                    return self.press(Key::Enter);
                }
                self.focus = 0;
                self.go(ts);
            }
            Act::Theme(name) => {
                self.set_theme(name);
                self.save("theme");
            }
            Act::Setting(i) => {
                self.pick = i;
                self.turn(1);
            }
            Act::Signal(i) if self.pick == i => self.press(Key::Enter),
            Act::Signal(i) => self.pick = i,
            Act::Show(overlay) => {
                self.mode = match overlay {
                    Overlay::Help => Mode::Help,
                    Overlay::Settings => Mode::Settings,
                };
                self.pick = 0;
            }
            Act::Go(act) => {
                self.mode = Mode::Page;
                self.act(*act);
            }
            Act::Nothing => {}
        }
    }

    /// Whatever was on the page with the alerts counts as seen once it is left.
    fn leave(&mut self) {
        if self.page() == Some(View::Alerts) {
            let done = self.alerts.see(self.history.store.dir(), self.clock);
            self.report(done);
        }
    }

    fn report(&mut self, done: io::Result<()>) {
        if let Err(e) = done {
            self.say(&format!("Not saved: {e}"));
        }
    }

    fn show(&mut self, view: usize) {
        self.leave();
        self.view = VIEWS[view % VIEWS.len()].0;
        self.known.clear();
        self.only_home_has_swap();
        self.open.clear();
        self.reset();
        (self.past, self.range, self.wider, self.picked, self.cleared) = (None, DAYS, None, false, false);
        (self.cursor, self.selected, self.alert) = (0, None, 0);
    }

    fn only_home_has_swap(&mut self) {
        if self.sort == BY_SWAP {
            self.sort = 1;
        }
    }

    /// Starts at the top of a page.
    fn reset(&mut self) {
        self.filter.clear();
        (self.focus, self.scroll, self.row, self.task, self.held) = (0, 0, 0, None, false);
    }

    fn enter(&mut self, open: Open) {
        self.leave();
        if self.open.last() == Some(&open) {
            return;
        }
        if self.page() == Some(View::Home) {
            self.range = WEEK;
        }
        self.only_home_has_swap();
        if let Open::App(app) = &open {
            self.selected = Some(app.clone());
        }
        // Going from one to another by name doesn't pile them up.
        if self.open.len() >= 2 || matches!((self.open.last(), &open), (Some(_), Open::App(_))) {
            self.open.pop();
        }
        self.open.push(open);
        self.reset();
        self.prepare();
    }

    /// Closes what is open, and selects it in the list below.
    fn close(&mut self) {
        let closed = self.open.pop();
        self.reset();
        self.held = true;
        if self.open.is_empty() && self.view == View::Home {
            self.past = None;
        }
        self.prepare();
        if let Some(Open::Process(pid, ..)) = closed {
            self.row = self.lines.iter().position(|l| self.live.tasks[l.task].pid == pid).unwrap_or(0);
            self.task = Some(pid);
        } else if self.page() == Some(View::History) {
            self.focus = 1;
        }
    }

    /// Goes to the hour of `ts`, within what was recorded.
    fn go(&mut self, ts: i64) {
        let Some(first) = self.history.first() else {
            return self.say("No history");
        };
        if ts < hour_of(first) {
            self.say(&format!("History starts {}", when::full(first)));
        }
        let ts = hour_of(ts.max(first));
        self.past = (ts < hour_of(self.clock)).then_some(ts);
    }

    /// Moves by so many days, weeks, months or years, whichever is shown.
    fn step_period(&mut self, by: i64) {
        self.go(match self.range {
            DAYS => when::days_from(self.at(), by),
            WEEK => when::days_from(self.at(), 7 * by),
            MONTH => when::months_from(self.at(), by),
            YEAR => when::months_from(self.at(), 12 * by),
            _ => return,
        });
    }

    fn set_range(&mut self, by: isize) {
        self.range = self.range.saturating_add_signed(by).min(ALL);
        self.wider = None;
    }

    fn set_theme(&mut self, name: &'static str) {
        if let Some(theme) = Theme::named(name, self.own) {
            (self.config.theme, self.theme) = (name, theme);
        }
    }

    /// Changes the chosen setting.
    fn turn(&mut self, by: isize) {
        if self.pick == 0 {
            let names = theme::NAMES;
            let i = names.iter().position(|n| *n == self.config.theme).unwrap_or(0) as isize;
            self.set_theme(names[(i + by).rem_euclid(names.len() as isize) as usize]);
        } else {
            self.config.motion = !self.config.motion;
        }
        self.save(config::NAMES[self.pick.min(1)].0);
    }

    fn save(&mut self, name: &str) {
        let Some(path) = self.config_path.clone() else { return };
        if let Err(e) = self.config.save(&path, name) {
            self.say(&format!("Not saved: {}: {e}", path.display()));
        }
    }

    // ---------- keys ----------

    fn press(&mut self, key: Key) {
        if key == Key::Ctrl('c') {
            // Leaves what is open first, as people press it to get out of things.
            match self.mode {
                Mode::Page => self.quit = true,
                _ => self.mode = Mode::Page,
            }
            return;
        }
        let down = matches!(key, Key::Char('j') | Key::Down | Key::Tab | Key::Wheel(1));
        let up = matches!(key, Key::Char('k') | Key::Up | Key::BackTab | Key::Wheel(_));
        match self.mode {
            Mode::Page => self.page_key(key),
            Mode::Filter | Mode::Go => self.typing_key(key),
            Mode::Help if down => self.pick = (self.pick + 1).min(pages::help_hidden(self.size)),
            Mode::Help if up => self.pick = self.pick.saturating_sub(1),
            Mode::Help if matches!(key, Key::Click(..)) => {}
            Mode::Help => self.mode = Mode::Page,
            Mode::Settings | Mode::End => {
                let n = if self.mode == Mode::End { SIGNALS.len() } else { config::NAMES.len() };
                match key {
                    _ if down => self.pick = (self.pick + 1) % n,
                    _ if up => self.pick = (self.pick + n - 1) % n,
                    Key::Enter if self.mode == Mode::End => self.signal(),
                    Key::Esc | Key::Char('q') => self.mode = Mode::Page,
                    _ if self.mode == Mode::End => {}
                    Key::Char('l' | ' ') | Key::Right | Key::Enter => self.turn(1),
                    Key::Char('h') | Key::Left => self.turn(-1),
                    Key::Char(',') => self.mode = Mode::Page,
                    _ => {}
                }
            }
        }
    }

    /// Sends what was chosen to the process that the box asked about.
    fn signal(&mut self) {
        self.mode = Mode::Page;
        let (Some((pid, start, name)), Some(s)) = (self.ending.take(), SIGNALS.get(self.pick)) else { return };
        // The terminal has to be left in order first.
        if pid as u32 == std::process::id() && s.1 == libc::SIGSTOP {
            self.pause = true;
            return;
        } else if pid as u32 == std::process::id() && s.1 == libc::SIGKILL {
            self.quit = true;
            return;
        }
        match tasks::send(pid, start, s.1) {
            Ok(()) => self.say(&format!("{}: {name} {pid}", s.0)),
            Err(e) => self.say(&format!("{name} {pid}: {e}")),
        }
    }

    fn typing_key(&mut self, key: Key) {
        let down = matches!(key, Key::Down | Key::Ctrl('n' | 'j') | Key::Tab | Key::Wheel(1));
        let up = matches!(key, Key::Up | Key::Ctrl('p' | 'k') | Key::BackTab | Key::Wheel(_));
        match key {
            Key::Char(c) => {
                self.input.push(c);
                self.pick = 0;
            }
            Key::Backspace => {
                if self.input.pop().is_none() {
                    self.mode = Mode::Page;
                }
            }
            Key::Ctrl('u') => self.input.clear(),
            Key::Ctrl('w') => {
                let kept = self.input.trim_end().rfind(' ').map_or(0, |i| i + 1);
                self.input.truncate(kept);
            }
            Key::Esc => {
                if self.mode == Mode::Filter {
                    self.filter.clear();
                }
                self.mode = Mode::Page;
                return;
            }
            Key::Enter if self.mode == Mode::Go => {
                let mut items = self.places();
                self.mode = Mode::Page;
                if self.pick < items.len() {
                    self.act(items.swap_remove(self.pick).2);
                }
                return;
            }
            Key::Enter => self.mode = Mode::Page,
            _ if self.mode == Mode::Go && down => self.pick += 1,
            _ if self.mode == Mode::Go && up => self.pick = self.pick.saturating_sub(1),
            _ if down || up => return self.step(if down { 1 } else { -1 }),
            _ => {}
        }
        match self.mode {
            Mode::Go => self.pick = self.pick.min(self.places().len().saturating_sub(1)),
            _ if self.filter != self.input.trim() => {
                self.filter = self.input.trim().into();
                (self.cursor, self.row, self.held) = (0, 0, false);
            }
            _ => {}
        }
    }

    /// Everything that the box behind `:` can go to and that fits what was typed, best first.
    fn places(&self) -> Vec<(String, &'static str, Act)> {
        let mut all: Vec<(String, &'static str, Act)> = VIEWS
            .iter()
            .enumerate()
            .map(|(i, v)| (v.1.to_string(), "page", Act::View(i)))
            .collect();
        let live = self.live.now.iter().flat_map(|r| r.apps.iter().map(|a| &a.0));
        let mut apps: Vec<&App> = live.chain(self.history.around.names()).collect();
        apps.sort();
        apps.dedup();
        all.extend(apps.iter().map(|a| (a.to_string(), "app", Act::Open((*a).clone()))));
        for (name, days) in [("Yesterday", -1), ("Last week", -7)] {
            all.push((name.into(), "time", Act::At(when::days_from(hour_of(self.clock), days))));
        }
        all.extend(theme::NAMES.iter().map(|n| (format!("Theme {n}"), "setting", Act::Theme(n))));
        all.push(("Settings".into(), "setting", Act::Show(Overlay::Settings)));
        all.push(("Keys".into(), "help", Act::Show(Overlay::Help)));
        let wanted = self.input.trim().to_lowercase();
        let mut found: Vec<(u8, _)> =
            all.into_iter().filter_map(|p| Some((fits(&p.0.to_lowercase(), &wanted)?, p))).collect();
        found.sort_by_key(|f| f.0);
        // The number of a process, or what can be read as a time, is one, whatever else matches.
        let pid = wanted.parse().ok().and_then(|pid| Some((pid, self.live.find(pid)?.1)));
        let process = pid.map(|(pid, name)| (format!("{name} {pid}"), "process", Act::Process(pid)));
        let time = when::parse(&self.input, self.clock).map(|ts| (when::full(ts), "time", Act::At(ts)));
        process.into_iter().chain(time).chain(found.into_iter().map(|f| f.1)).collect()
    }

    /// Lines on the page with the alerts: those that aren't cleared, a line for the others, and
    /// those too if it was opened.
    fn alert_rows(&self) -> usize {
        let (open, all) = (self.alerts.open(), self.alerts.all.len());
        open + if all == open { 0 } else { 1 + if self.cleared { all - open } else { 0 } }
    }

    /// The alert on a line, or nothing for the line that opens the cleared ones.
    fn alert_at(&self, row: usize) -> Option<usize> {
        let open = self.alerts.open();
        match row {
            r if r < open => Some(r),
            r if r == open => None,
            r => Some(r - 1).filter(|i| *i < self.alerts.all.len()),
        }
    }

    /// Moves within what has the keys.
    fn step(&mut self, by: i64) {
        let to = |at: usize, len: usize| {
            (at as i64).saturating_add(by).clamp(0, len.saturating_sub(1) as i64) as usize
        };
        // All the way up means the top, whatever is there.
        self.held = by > i64::MIN / 4;
        if self.in_apps() {
            self.cursor = to(self.cursor, self.list.len());
            self.selected = self.list.get(self.cursor).map(|(a, _)| a.clone());
        } else if self.in_tasks() {
            self.row = to(self.row, self.lines.len());
            self.task = self.lines.get(self.row).map(|l| self.live.tasks[l.task].pid);
        } else if self.process().is_some() {
            self.scroll = to(self.scroll, self.live.threads.len());
        } else if self.page() == Some(View::Home) {
            let all = self.meters();
            let at = all.iter().position(|m| *m == self.meter).unwrap_or(0);
            (self.meter, self.picked) = (all[to(at, all.len())], true);
        } else if self.app().is_some() {
            self.sort = to(self.sort.min(NET), METRICS.len());
        } else if self.page() == Some(View::Alerts) {
            self.alert = to(self.alert, self.alert_rows());
        }
    }

    /// Moves in the big chart of the history, sideways or up and down.
    fn step_time(&mut self, x: i64, y: i64) {
        let at = self.at();
        match self.range {
            DAYS if y > 0 => self.focus = 1,
            DAYS => self.go(at + x * HOUR),
            WEEK => self.go(when::days_from(at + x * HOUR, y)),
            MONTH if y > 0 => self.focus = 1,
            MONTH => self.go(when::days_from(at, x)),
            YEAR => self.go(when::days_from(at, 7 * x + y)),
            _ if y > 0 => self.focus = 1,
            _ => self.go(when::months_from(at, x)),
        }
    }

    fn sort_by(&mut self, by: isize) {
        if self.in_tasks() {
            let all = tasks::columns(self.size.0 - 4);
            let at = all.iter().position(|c| *c == self.task_sort).unwrap_or(0);
            self.task_sort = all[at.saturating_add_signed(by).min(all.len() - 1)];
            self.task_reverse = false;
        } else {
            let at = if self.sort == BY_SWAP { 1 } else { self.sort };
            (self.sort, self.reverse) = (at.saturating_add_signed(by).min(NET), false);
        }
    }

    /// Opens or closes what is below a process in the tree, or goes to its parent.
    fn fold(&mut self, open: bool) {
        let Some(line) = self.lines.get(self.row) else { return };
        let t = &self.live.tasks[line.task];
        if open {
            self.folded.remove(&t.pid);
        } else if line.kids && line.hidden == 0 {
            self.folded.insert(t.pid);
        } else if let Some(i) = self.lines.iter().position(|l| self.live.tasks[l.task].pid == t.parent) {
            (self.row, self.task) = (i, Some(t.parent));
        }
    }

    fn page_key(&mut self, key: Key) {
        self.toast = None;
        let half = (self.size.1 / 3).max(3) as i64;
        let timeline = self.page() == Some(View::History) && self.focus == 0;
        let in_time = self.page() == Some(View::History) || self.app().is_some();
        let lists = self.in_apps() || self.in_tasks();
        let tree = self.tree && self.in_tasks() && self.app().is_none() && self.filter.is_empty();
        match key {
            Key::Char('q') => self.quit = true,
            Key::Char(c @ '1'..='4') => self.show(c as usize - '1' as usize),
            Key::Tab => self.focus = (self.focus + 1) % self.sections(),
            Key::BackTab => self.focus = (self.focus + self.sections() - 1) % self.sections(),
            Key::Esc | Key::Backspace => self.back(),
            Key::Enter => self.choose(),
            Key::Char('h') | Key::Left if timeline => self.step_time(-1, 0),
            Key::Char('l') | Key::Right if timeline => self.step_time(1, 0),
            Key::Char('j') | Key::Down if timeline => self.step_time(0, 1),
            Key::Char('k') | Key::Up if timeline => self.step_time(0, -1),
            Key::Wheel(by) if timeline => {
                self.focus = 1;
                self.step(by as i64);
                self.focus = 0;
            }
            Key::Char('G') | Key::End if timeline => self.past = None,
            Key::Char('g') | Key::Home if timeline => self.go(self.history.first().unwrap_or(0)),
            Key::Char('h') | Key::Left if tree => self.fold(false),
            Key::Char('l') | Key::Right if tree => self.fold(true),
            Key::Char('h') | Key::Left if lists => self.sort_by(-1),
            Key::Char('l') | Key::Right if lists => self.sort_by(1),
            Key::Char('j') | Key::Down | Key::Wheel(1) => self.step(1),
            Key::Char('k') | Key::Up | Key::Wheel(_) => self.step(-1),
            Key::Ctrl('d') | Key::PageDown => self.step(half),
            Key::Ctrl('u') | Key::PageUp => self.step(-half),
            Key::Char('G') | Key::End => self.step(i64::MAX / 2),
            Key::Char('g') | Key::Home => self.step(i64::MIN / 2),
            Key::Char('r') if self.in_tasks() => self.task_reverse = !self.task_reverse,
            Key::Char('r') if self.in_apps() => self.reverse = !self.reverse,
            Key::Char('t') if self.page() == Some(View::Processes) => {
                self.tree = !self.tree;
                self.filter.clear();
            }
            Key::Char('x') if self.page() == Some(View::Alerts) => {
                if let Some(i) = self.alert_at(self.alert) {
                    let done = self.alerts.clear(self.history.store.dir(), i);
                    self.report(done);
                }
            }
            Key::Char('X') if self.page() == Some(View::Alerts) => {
                let done = self.alerts.clear_all(self.history.store.dir());
                self.report(done);
                self.alert = 0;
            }
            Key::Char('x') if self.in_tasks() || self.process().is_some() => {
                self.ending = self.endable();
                self.held = true;
                if self.ending.is_some() {
                    (self.mode, self.pick) = (Mode::End, 0);
                }
            }
            Key::Char('[') if in_time => self.step_period(-1),
            Key::Char(']') if in_time => self.step_period(1),
            Key::Char('-') if in_time => self.set_range(1),
            Key::Char('+' | '=') if in_time => self.set_range(-1),
            Key::Char('/') if lists || timeline => {
                if timeline {
                    self.focus = 1;
                }
                (self.mode, self.input) = (Mode::Filter, self.filter.clone());
            }
            Key::Char(':') => (self.mode, self.input, self.pick) = (Mode::Go, String::new(), 0),
            Key::Char('?') => self.act(Act::Show(Overlay::Help)),
            Key::Char(',') => self.act(Act::Show(Overlay::Settings)),
            _ => {}
        }
    }

    /// The process that `x` is about. Another one may have the number of the one on the screen.
    fn endable(&self) -> Option<(i32, u64, String)> {
        let pid = self.process().or(self.task)?;
        let (start, name, _) = self.live.find(pid)?;
        match self.open.last() {
            Some(Open::Process(_, s, _)) if *s != start => None,
            _ => Some((pid, start, name)),
        }
    }

    /// Enter: goes into what is selected.
    fn choose(&mut self) {
        if self.in_apps() {
            if let Some(app) = self.selected.clone() {
                self.enter(Open::App(app));
            }
        } else if self.in_tasks() {
            if let Some(pid) = self.task {
                self.act(Act::Process(pid));
            }
        } else if self.page() == Some(View::Home) {
            self.sort = match self.meter {
                Meter::Cpu => 0,
                Meter::Memory => 1,
                Meter::Swap => BY_SWAP,
                Meter::Disk | Meter::Space(_) => 2,
                Meter::Network => NET,
            };
            (self.reverse, self.focus, self.cursor) = (false, 0, 0);
        } else if self.page() == Some(View::History) {
            if self.range == DAYS {
                self.focus = 1;
            } else {
                self.wider = Some(self.range);
                self.range = if self.range == ALL { YEAR } else { DAYS };
            }
        } else if self.page() == Some(View::Alerts) {
            match self.alert_at(self.alert) {
                Some(i) => {
                    let ts = self.alerts.all[i].ts;
                    self.show(2);
                    self.go(ts);
                }
                None if self.alert_rows() > 0 => self.cleared = !self.cleared,
                None => {}
            }
        }
    }

    /// Esc: undoes the last step into something.
    fn back(&mut self) {
        if !self.filter.is_empty() {
            self.filter.clear();
        } else if self.focus > 0 {
            self.focus = 0;
        } else if !self.open.is_empty() {
            self.close();
        } else if let Some(range) = self.wider.take() {
            self.range = range;
        } else if self.past.is_some() {
            self.past = None;
        } else if self.view != View::Home {
            self.show(0);
        }
    }

    /// Swap in use, which the history keeps too.
    fn swap_trail(&self) -> impl Iterator<Item = (i64, u32, f64)> + '_ {
        self.live.trail.iter().map(|(ts, secs, sys)| (*ts, *secs, sys[SWAP] as f64))
    }

    fn cpus(&self) -> f64 {
        self.live.now.as_ref().map_or(1, |r| r.sys[CPUS].max(1)) as f64
    }
}

/// How well a name fits what was typed: 0 at its start, 1 inside, 2 with gaps.
fn fits(name: &str, wanted: &str) -> Option<u8> {
    match name.find(wanted) {
        Some(0) => Some(0),
        Some(_) => Some(1),
        None => {
            let mut rest = name.chars();
            wanted.chars().all(|c| rest.any(|n| n == c)).then_some(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec;
    use crate::net::counters::{Peer, Talk};
    use crate::net::log;
    use crate::row::*;

    /// A history of the hours up to now, in a folder of its own.
    fn history(name: &str, hours: i64) -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("rasd-ui-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("hours")).unwrap();
        let now = hour_of(time::now());
        let row = |i: i64| {
            let mut sys = [0; SYS_COLS];
            (sys[CPU], sys[CPU_PEAK], sys[CPUS]) = (10_000, 40_000, 4);
            (sys[MEM], sys[MEM_TOTAL]) = (4 << 20, 8 << 20);
            let apps = ["brave", "service:docker", "container:", "日本\u{202e}\n"];
            let mut cols = [0; APP_COLS];
            (cols[CPU], cols[CPU_PEAK], cols[MEM], cols[MEM_PEAK]) = (2500, 9000, 1 << 20, 2 << 20);
            (cols[READ], cols[WRITE]) = (5000, i as u64 % 999);
            let apps = apps.map(|a| (App::from(a), cols));
            let ts = now - i * HOUR;
            Row { ts, secs: 3600, sys, peak_ts: ts + 5, peak_app: Some("brave".into()), apps: apps.into() }
        };
        // With a gap of two days.
        let rows: Vec<Row> = (0..hours).rev().filter(|i| !(60..108).contains(i)).map(row).collect();
        for rows in rows.chunk_by(|a, b| data::file_name(a.ts)[..7] == data::file_name(b.ts)[..7]) {
            let file = dir.join("hours").join(data::file_name(rows[0].ts)[..7].to_string() + ".rasd");
            std::fs::write(file, codec::encode(rows, 3).unwrap()).unwrap();
        }
        (dir.clone(), Store::open(dir))
    }

    fn ui(store: Store) -> Ui {
        let live = Live::start(&store);
        let mut ui = Ui::new(live, History::open(store), Config::default(), time::now());
        while ui.history.work(SLICE) {}
        while !ui.live.is_ready().unwrap() {
            std::thread::sleep(SOON);
        }
        ui.tick().unwrap();
        ui.prepare();
        ui
    }

    fn text(ui: &mut Ui) -> String {
        ui.prepare();
        while ui.history.work(SLICE) {}
        ui.prepare();
        let canvas = pages::draw(ui);
        let lines = canvas.cells.chunks(canvas.w as usize);
        lines.map(|l| l.iter().map(|c| c.c).collect::<String>() + "\n").collect()
    }

    #[test]
    fn shows_the_past() {
        let (dir, store) = history("past", 24 * 70);
        let mut ui = ui(store);
        ui.size = (130, 42);
        ui.press(Key::Char('3'));
        ui.press(Key::Char('h'));
        let page = text(&mut ui);
        assert_eq!(ui.past, Some(hour_of(ui.clock) - HOUR));
        assert!(page.contains("docker service"), "{page}");
        // A quarter of one of four threads.
        assert!(page.contains("6.3%") && page.contains("1.0 GB"), "{page}");
        ui.act(Act::Open("service:docker".into()));
        ui.press(Key::Char('-'));
        let page = text(&mut ui);
        assert!(ui.usage().is_done() && ui.range == WEEK);
        let docker = &ui.usage().apps["service:docker"];
        assert!((docker.threads - docker.secs * 0.25).abs() < docker.secs * 0.01, "{page}");
        assert!(page.contains("Hours"), "{page}");
        ui.press(Key::Esc);
        ui.range = ALL;
        text(&mut ui);
        assert_eq!(ui.usage().apps["brave"].secs, ((24 * 70 - 48) * 3600) as f64);
        // In the gap there is nothing, and that is said.
        ui.range = DAYS;
        ui.go(hour_of(ui.clock) - 80 * HOUR);
        assert!(text(&mut ui).contains("No data"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn goes_in_and_out_of_periods() {
        let (dir, store) = history("periods", 24 * 70);
        let mut ui = ui(store);
        ui.size = (120, 40);
        ui.press(Key::Char('3'));
        for _ in 0..6 {
            ui.press(Key::Char('-'));
            text(&mut ui);
        }
        assert_eq!(ui.range, ALL);
        // A month back, into its year, and into its day.
        ui.press(Key::Char('h'));
        let at = ui.at();
        assert!(ui.past.is_some());
        ui.press(Key::Enter);
        assert_eq!(ui.range, YEAR);
        ui.press(Key::Enter);
        assert_eq!((ui.range, ui.at()), (DAYS, at));
        ui.press(Key::Esc);
        assert_eq!((ui.range, ui.at()), (YEAR, at));
        ui.press(Key::Char('G'));
        assert_eq!(ui.past, None);
        // Every period starts by the calendar, and holds the present.
        for range in 0..RANGES.len() {
            ui.range = range;
            let s = ui.stretch();
            assert!(s.from <= ui.clock && ui.clock < s.to && s.until <= s.to, "{range}");
            assert!(s.marks[0] >= s.from && *s.marks.last().unwrap() < s.to);
        }
        ui.range = WEEK;
        assert_eq!(time::local(ui.stretch().from).weekday, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn works_without_a_history() {
        let mut ui = ui(Store::open("/nonexistent"));
        for key in ['1', '2', '3', 'l', 'k', '[', '-', 'g', ']', '4', '3'] {
            ui.press(Key::Char(key));
            text(&mut ui);
        }
        assert_eq!(ui.past, None);
        assert!(text(&mut ui).contains("No history"));
    }

    #[test]
    fn keeps_the_selection() {
        let (dir, store) = history("selection", 30);
        let mut ui = ui(store);
        ui.act(Act::At(hour_of(ui.clock) - HOUR));
        ui.prepare();
        let names = |ui: &Ui| ui.list.iter().map(|r| r.0.clone()).collect::<Vec<_>>();
        let (first, third) = (names(&ui)[0].clone(), names(&ui)[2].clone());
        // As if another app had been on top before.
        ui.selected = Some(third.clone());
        ui.prepare();
        assert_eq!((ui.cursor, ui.selected.as_ref()), (0, Some(&first)));
        ui.act(Act::Select(third.clone()));
        ui.prepare();
        assert_eq!((ui.cursor, ui.selected.as_ref()), (2, Some(&third)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn keeps_the_order_for_a_while() {
        let mut order = Steady::new();
        let mut sort = |values: &[(char, i32)], by: usize| {
            let mut all = values.to_vec();
            order.sort(&mut all, (by, false, String::new()), |v| v.0, |a, b| b.1.cmp(&a.1));
            all.iter().map(|v| v.0).collect::<String>()
        };
        assert_eq!(sort(&[('a', 1), ('b', 2), ('c', 3)], 0), "cba");
        assert_eq!(sort(&[('a', 9), ('b', 2), ('d', 5)], 0), "bad");
        assert_eq!(sort(&[('a', 9), ('b', 2), ('d', 5)], 1), "adb");
    }

    #[test]
    fn shows_processes() {
        let mut ui = ui(Store::open("/nonexistent"));
        ui.size = (160, 50);
        ui.press(Key::Char('2'));
        text(&mut ui);
        ui.tick().unwrap();
        let me = std::process::id() as i32;
        for c in format!("/{me}").chars() {
            ui.press(Key::Char(c));
        }
        ui.press(Key::Enter);
        let page = text(&mut ui);
        assert!(page.contains("command") && page.contains("cached"), "{page}");
        assert_eq!((ui.lines.len(), ui.task), (1, Some(me)));
        ui.press(Key::Enter);
        assert_eq!(ui.process(), Some(me));
        text(&mut ui);
        ui.tick().unwrap();
        let page = text(&mut ui);
        assert!(page.contains("Threads") && page.contains("Started") && page.contains(&me.to_string()), "{page}");
        // Asks first, and Esc does nothing to the process.
        ui.press(Key::Char('x'));
        assert!(ui.mode == Mode::End && text(&mut ui).contains("Continue"));
        ui.press(Key::Esc);
        assert!(ui.mode == Mode::Page && ui.toast.is_none());
        ui.press(Key::Char('x'));
        ui.press(Key::Enter);
        assert!(ui.toast.as_ref().unwrap().0.contains("not in a test"));
        ui.press(Key::Esc);
        assert_eq!((ui.process(), ui.task), (None, Some(me)));
        ui.press(Key::Char('t'));
        assert!(text(&mut ui).contains("└─"));
    }

    #[test]
    fn keeps_to_the_process_it_shows() {
        let mut ui = ui(Store::open("/nonexistent"));
        let me = std::process::id() as i32;
        // From a page without processes and back.
        for view in ['1', '3', '4'] {
            ui.press(Key::Char(view));
            ui.prepare();
            ui.act(Act::Process(me));
            assert_eq!(ui.process(), Some(me));
            ui.press(Key::Char('x'));
            assert_eq!(ui.ending.as_ref().map(|e| e.0), Some(me));
            ui.press(Key::Esc);
            ui.press(Key::Esc);
            assert!(ui.open.is_empty() && ui.lines.is_empty());
        }
        // Another one that has the number of one that ended.
        ui.open.push(Open::Process(me, 1, "old".into()));
        ui.prepare();
        ui.press(Key::Char('x'));
        assert!(ui.mode == Mode::Page && ui.ending.is_none());
        // What someone chose stays, even at the top.
        ui.press(Key::Char('2'));
        ui.prepare();
        ui.press(Key::Char('j'));
        ui.press(Key::Char('k'));
        let top = ui.task;
        (ui.task_sort, ui.task_reverse) = (Column::Pid, true);
        ui.prepare();
        assert_eq!(ui.task, top);
        ui.press(Key::Char('g'));
        ui.prepare();
        assert_eq!((ui.row, ui.task), (0, Some(ui.live.tasks[ui.lines[0].task].pid)));
    }

    #[test]
    fn points_at_trouble_once() {
        let mut ui = ui(Store::open("/nonexistent"));
        ui.size = (120, 36);
        let m = &mut ui.live.machine;
        (m.mem_total, m.mem_used, m.swap_total, m.swap_used) = (1000, 500, 0, 0);
        ui.live.spaces.clear();
        ui.live.hanging.clear();
        ui.prepare();
        assert_eq!((ui.meter, ui.trouble.len()), (Meter::Cpu, 0));
        assert!(!ui.meters().contains(&Meter::Swap));
        ui.live.machine.mem_used = 930;
        ui.prepare();
        assert_eq!((ui.meter, ui.level(Meter::Memory)), (Meter::Memory, Level::Warn));
        assert!(text(&mut ui).contains("Memory !"));
        // Another one was chosen, so it stays, even when it gets worse.
        ui.act(Act::Meter(Meter::Network));
        ui.live.machine.mem_used = 990;
        ui.prepare();
        assert_eq!((ui.meter, ui.level(Meter::Memory)), (Meter::Network, Level::Bad));
        ui.press(Key::Char('1'));
        ui.prepare();
        assert_eq!(ui.meter, Meter::Memory);
        ui.live.machine.mem_used = 500;
        ui.prepare();
        assert_eq!(ui.meter, Meter::Cpu);
        // The same trouble again, a moment later.
        ui.live.machine.mem_used = 930;
        ui.prepare();
        assert_eq!((ui.meter, ui.level(Meter::Memory)), (Meter::Cpu, Level::Warn));
        // A small disk in trouble comes before large ones that are fuller, and rows follow theirs.
        let space = |place: &str, used: u64, free: u64| Space { place: place.into(), used: used << 30, free: free << 30 };
        ui.live.spaces = vec![space("/", 57, 3), space("/b", 980, 20), space("/c", 980, 20), space("/d", 980, 20)];
        ui.prepare();
        assert!(ui.meters().contains(&Meter::Space(0)) && ui.meter == Meter::Space(0));
        ui.live.spaces.insert(0, space("", 1, 90));
        ui.prepare();
        assert_eq!(ui.meter, Meter::Space(1));
        // Swap is only known now.
        ui.sort = BY_SWAP;
        ui.press(Key::Char('3'));
        assert_eq!(ui.sort, 1);
    }

    #[test]
    fn tells_unmeasured_from_none() {
        let (dir, store) = history("network", 0);
        let ts = hour_of(time::now());
        let talk = |app: &str, bytes| Talk {
            app: app.into(),
            peer: Peer { addr: [203, 0, 113, 7].into(), port: 443, udp: false, incoming: false },
            bytes,
        };
        let row = |ago: i64, counted: u64| {
            let mut sys = [0; SYS_COLS];
            (sys[CPUS], sys[NET_SECS]) = (4, counted);
            let mut cols = [0; APP_COLS];
            (cols[CPU], cols[NET_RX], cols[NET_TX]) = (100, (3 * counted) << 10, counted << 10);
            let apps = vec![("brave".into(), cols)];
            Row { ts: ts - ago * HOUR, secs: 3600, sys, peak_ts: ts, peak_app: None, apps }
        };
        let file = |tier: &str, ts: i64, len: usize| {
            std::fs::create_dir_all(dir.join(tier)).unwrap();
            dir.join(tier).join(data::file_name(ts)[..len].to_string() + ".rasd")
        };
        for r in [row(3, 0), row(2, 3600)] {
            let path = file("hours", r.ts, 7);
            let mut data = std::fs::read(&path).unwrap_or_default();
            data.extend(codec::encode(&[r], 3).unwrap());
            std::fs::write(path, data).unwrap();
        }
        let talks = vec![talk("brave", [5 << 20, 1 << 20])];
        std::fs::write(file("talks", ts - 2 * HOUR, 10), log::encode(&[(ts - 2 * HOUR, talks)], 3).unwrap()).unwrap();

        let mut ui = ui(store);
        ui.size = (130, 50);
        ui.press(Key::Char('3'));
        ui.sort = NET;
        ui.go(ts - 3 * HOUR);
        assert!(text(&mut ui).contains("n/a"));
        ui.act(Act::Open("brave".into()));
        ui.range = ALL;
        let page = text(&mut ui);
        for part in ["50% measured", "14.2 MB", "203.0.113.7", "tcp 443", "5.1 MB in", "1.0 MB out"] {
            assert!(page.contains(part), "{part} is not in:\n{page}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn moves_between_sections() {
        let (dir, store) = history("sections", 24 * 20);
        let mut ui = ui(store);
        ui.size = (150, 50);
        for view in ['1', '2', '3', '4'] {
            ui.press(Key::Char(view));
            ui.prepare();
            let before = ui.view;
            for i in 1..=ui.sections() {
                ui.press(Key::Tab);
                assert_eq!((ui.focus, ui.view == before), (i % ui.sections(), true));
            }
            ui.press(Key::BackTab);
            assert_eq!(ui.focus, ui.sections() - 1);
            ui.press(Key::Esc);
            assert!(ui.focus == 0);
        }
        // The rows at the top choose the graph, and Enter sorts by them.
        ui.press(Key::Char('1'));
        ui.press(Key::Tab);
        ui.press(Key::Char('j'));
        assert_eq!(ui.meter, Meter::Memory);
        ui.press(Key::Enter);
        assert_eq!((ui.sort, ui.focus), (1, 0));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shows_alerts() {
        let (dir, store) = history("alerts", 5);
        let ts = hour_of(time::now()) - 2 * HOUR;
        let mut ui = ui(store);
        ui.size = (120, 30);
        ui.press(Key::Char('4'));
        let page = text(&mut ui);
        assert!(page.contains("None") && page.contains("Off"), "{page}");
        std::fs::create_dir_all(dir.join("guard")).unwrap();
        let lines = format!("{}\tStartup\told one\n{ts}\tPrograms\tnew one\n", ts - HOUR);
        std::fs::write(dir.join("guard/findings"), lines).unwrap();
        std::fs::write(dir.join("guard/status"), "Programs\tonly yours\n").unwrap();
        ui.history.recording = true;
        ui.alerts.refresh(&dir, ui.clock);
        let page = text(&mut ui);
        assert!(page.contains("4 Alerts 2") && page.contains("only yours"), "{page}");
        assert!(page.find("new one") < page.find("old one"), "{page}");
        ui.press(Key::Char('x'));
        let page = text(&mut ui);
        assert!(page.contains("1 cleared") && !page.contains("new one"), "{page}");
        // The line opens, and the alert can be brought back there.
        ui.press(Key::Char('j'));
        ui.press(Key::Enter);
        assert!(text(&mut ui).contains("new one"));
        ui.press(Key::Char('j'));
        ui.press(Key::Char('x'));
        assert_eq!(ui.alerts.open(), 2);
        ui.press(Key::Char('G'));
        ui.press(Key::Enter);
        assert!(ui.view == View::History && ui.past == Some(ts - HOUR));
        // Seen by now.
        assert_eq!(ui.alerts.news().0, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn finds_places() {
        let (dir, store) = history("places", 100);
        let mut ui = ui(store);
        for c in [':', 'd', 'o', 'c', 'k'] {
            ui.press(Key::Char(c));
        }
        ui.press(Key::Enter);
        assert!(ui.app().is_some_and(|a| a.contains("dock")));
        ui.press(Key::Esc);
        for c in ":yesterday 9".chars() {
            ui.press(Key::Char(c));
        }
        ui.press(Key::Enter);
        assert!(ui.view == View::History);
        assert_eq!(ui.past.map(|t| time::local(t + HOUR / 2).hour), Some(9));
        ui.press(Key::Esc);
        ui.press(Key::Char('q'));
        assert_eq!((ui.past, ui.quit), (None, true));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Presses keys and clicks at random, in windows of any size. Nothing may panic, and the
    /// moment has to stay within the record.
    #[test]
    fn survives_anything() {
        let (dir, store) = history("anything", 24 * 100);
        std::fs::create_dir_all(dir.join("guard")).unwrap();
        let lines: String = (0..90).map(|i| format!("{}\tPrograms\t{} é\n", i * 40_000_000, "/x".repeat(i))).collect();
        std::fs::write(dir.join("guard/findings"), lines).unwrap();
        let mut ui = ui(store);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 20) as usize % n
        };
        let special = [
            Key::Up, Key::Down, Key::Left, Key::Right, Key::Home, Key::End, Key::PageUp, Key::PageDown,
            Key::Enter, Key::Enter, Key::Esc, Key::Tab, Key::BackTab, Key::Backspace, Key::Wheel(1),
            Key::Wheel(-1), Key::Ctrl('u'), Key::Ctrl('d'), Key::Ctrl('w'), Key::Ctrl('p'), Key::Ctrl('c'),
        ];
        let chars: Vec<char> = "jkhlgG1234[]-+tr/:?, aoné9xX".chars().collect();
        for i in 0..3000 {
            if i % 20 == 0 {
                ui.size = (1 + random(200) as i32, 1 + random(70) as i32);
            }
            let canvas = pages::draw(&ui);
            assert_eq!(canvas.cells.len() as i32, ui.size.0 * ui.size.1);
            if random(4) == 0 {
                let (x, y) = (random(ui.size.0 as usize) as i32, random(ui.size.1 as usize) as i32);
                if let Some(act) = canvas.into_hit(x, y) {
                    ui.act(act);
                }
            } else if random(3) == 0 {
                ui.press(special[random(special.len())]);
            } else {
                ui.press(Key::Char(chars[random(chars.len())]));
            }
            ui.prepare();
            ui.history.work(Duration::from_millis(1));
            let first = ui.history.first().unwrap();
            assert!(ui.past.is_none_or(|t| t >= first && t < hour_of(ui.clock)));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
