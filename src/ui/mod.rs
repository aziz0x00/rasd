//! The full-screen interface. Home and the processes always show the present. The history and an
//! open app can also show the past.

mod alerts;
mod brand;
mod canvas;
mod cause;
mod config;
mod data;
mod file;
mod filter;
mod inside;
mod outside;
mod pages;
mod select;
mod setup;
mod shell;
mod tasks;
mod term;
mod theme;
mod when;

use crate::disks::{self, Space};
use crate::memory;
use crate::net::counters::Peer;
use crate::net::log::OTHERS;
use crate::row::{App, CPUS, MEM, SWAP};
use crate::procfs;
use crate::store::{MINUTES, Store};
use crate::time;
use alerts::Alerts;
use config::Config;
use file::File;
use filter::{Filter, Has};
use inside::Inside;
use data::{HOUR, History, Live, NET, Side, Stretch, Task, Uses, Wanted, app_uses, hour_of, midnight};
use outside::Outside;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io;
use std::net::IpAddr;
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
/// How often freed memory is given back.
const TRIM: Duration = Duration::from_secs(10);
const FRAME: Duration = Duration::from_millis(16);
/// How long lists keep their order, so that rows can be read and picked.
const ORDER: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum View {
    Home,
    Processes,
    Ways,
    History,
    Alerts,
}
const VIEWS: [(View, &str); 5] = [
    (View::Home, "Home"), (View::Processes, "Processes"), (View::Ways, "Connections"),
    (View::History, "History"), (View::Alerts, "Alerts"),
];

const RANGES: [&str; 5] = ["Day", "Week", "Month", "Year", "All"];
/// The section with the connections, on the page of an app or a process.
const LINKS: usize = 1;
/// The other sections with what belongs to a process. The first one has its family.
const THREADS: usize = 2;
const FILES: usize = 3;
const ENVIRONMENT: usize = 4;
/// The section with the heat map, on the first page.
const MAP: usize = 2;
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
    /// The other end of connections.
    Address(IpAddr),
    /// A file or a folder.
    File(PathBuf),
    /// The process behind an alert, which is given by the line of its finding.
    Cause(String),
}

/// A place to come back to: a page with what is open over it, and what was selected there.
#[derive(Clone)]
struct Place {
    view: View,
    open: Vec<Open>,
    marks: Vec<Option<(App, Peer)>>,
    linked: Option<(App, Peer)>,
    selected: Option<App>,
    task: Option<i32>,
    /// The section, and the selected rows.
    at: [usize; 7],
    held: bool,
    time: (usize, Option<i64>, Option<usize>),
    map: (Option<i64>, Option<Left>),
    meter: (Meter, bool),
    /// What was selected of a process.
    inside: (Option<i32>, Option<Option<i32>>, usize, Option<usize>),
    /// The alert by its time and name, as others may come in above it.
    alert: Option<(i64, String)>,
    cleared: bool,
    origin: Option<(i64, String, bool)>,
    filter: (String, Option<(usize, Filter)>),
}

/// The range, moment and section that a heat map was left from.
type Left = (usize, Option<i64>, usize);

/// How many places are remembered in each direction.
const PLACES: usize = 100;

/// The connections of an app with one peer.
#[derive(Clone)]
struct Link {
    app: App,
    peer: Peer,
    /// Received and sent.
    bytes: [u64; 2],
    /// The hours of the first and the last one, where that is known.
    seen: Option<(i64, i64)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Page,
    Filter,
    /// The box that goes to anything.
    Go,
    Help,
    Settings,
    /// Asks which signal to send to processes.
    End,
    /// Asks for their priority.
    Nice,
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
    Link(usize),
    /// One of the family of the open process, one of its files, and one of its variables.
    Kin(i32),
    Held(Option<i32>),
    Var(usize),
    /// A line of a file.
    Line(usize),
    Port(usize),
    /// The number of an open port, wherever it is in the list.
    PortNumber(u16),
    Address(IpAddr),
    Sort(usize),
    SortTasks(Column),
    Range(usize),
    /// The name in the corner.
    Name,
    At(i64),
    /// An app in the part of the time that starts then, on a heat map.
    Moment(App, i64),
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

/// A process by its id, its start and its name.
type Target = (i32, u64, String);

/// The values that a process can have for its priority. Less means more of the processor.
const NICE: std::ops::Range<i32> = -20..20;

struct Ui {
    live: Live,
    history: History,
    config: Config,
    config_path: Option<PathBuf>,
    /// Whether the guard that runs as a service is older than this.
    guard_old: bool,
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

    /// The processes that were tagged.
    tags: BTreeMap<i32, (u64, String)>,
    /// Whether the list of processes stays as it is.
    still: bool,

    /// The open process between its parents and its children, and which of them is selected.
    family: Vec<Line>,
    kin: Option<i32>,
    /// What it has open, and the selected file and variable.
    inside: Option<Inside>,
    fd: Option<Option<i32>>,
    var: usize,
    /// Which section is shown next to its family, if someone chose one.
    tab: Option<usize>,

    /// The file that is open, and the selected line of it.
    file: Option<File>,
    line: usize,
    /// The hour that is selected on the heat map.
    cell: Option<i64>,
    left: Option<Left>,

    /// The address whose names are all shown.
    named: Option<IpAddr>,

    /// The connections on the page, and the selected one.
    links: Vec<Link>,
    /// The same without a filter.
    all_links: Vec<Link>,
    /// How many apps and processes there are without a filter.
    all_apps: usize,
    all_tasks: usize,
    all_family: usize,
    link: usize,
    linked: Option<(App, Peer)>,
    /// What was selected below each open page, to come back to it.
    marks: Vec<Option<(App, Peer)>>,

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

    /// What can get into this computer.
    outside: Outside,

    alerts: Alerts,
    alert: usize,
    /// Whether cleared alerts are shown too.
    cleared: bool,
    /// The alert that led to the history, by time and name, and whether cleared ones were shown.
    origin: Option<(i64, String, bool)>,
    /// The lines of the page about the process behind an alert, and when they were made.
    leads: Vec<cause::Lead>,
    led: Instant,

    /// Where Ctrl-O and Ctrl-I go, with the nearest place at the end.
    before: Vec<Place>,
    after: Vec<Place>,

    /// What was typed after `/`, the section whose list it is for, and what it means.
    filter: String,
    sieve: Option<(usize, Filter)>,
    /// The processes that hold the port of the filter, when that was found out, and whether some
    /// are hidden.
    holders: Option<(String, Instant, HashSet<i32>, bool)>,
    mode: Mode,
    input: String,
    pick: usize,
    /// The processes that the open box is about: id, start and name.
    targets: Vec<Target>,
    /// What is selected, and since when.
    spot: (u64, Instant),
    toast: Option<(String, Instant)>,
    size: (i32, i32),
    /// Whether to open the setup.
    setting_up: bool,
    /// The name was clicked.
    play: bool,
    /// Whether to go to the background.
    pause: bool,
    quit: bool,
}

/// Shows what can be set up, and does what is chosen. Returns whether to open Rasd afterwards.
pub fn set_up() -> io::Result<bool> {
    match setup::alone() {
        // The window was closed.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof || e.raw_os_error() == Some(libc::EIO) => Ok(false),
        done => done,
    }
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
    ui.guard_old = crate::setup::guard_is_old();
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
    let mut trim = next + TRIM;
    let mut brand = brand::Brand::new(next, ui.clock as u64);
    let mut fade: Option<(Instant, Vec<canvas::Cell>)> = None;
    let mut select = select::Select::default();
    while !ui.quit && !term.stopped() {
        if !ui.live.is_ready()? {
            next = Instant::now() + SOON;
        } else if Instant::now() >= next {
            ui.tick()?;
            // A steady beat, but without catching up after the computer was asleep.
            next = (next + TICK).max(Instant::now() + TICK / 2);
        }
        // Reading and drawing leave holes in the heap, which would stay for as long as this runs.
        if Instant::now() >= trim {
            memory::release();
            trim = Instant::now() + TRIM;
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
        // Boxes and windows too small for the header have none of it.
        let room = ui.size.0 >= 44 && ui.size.1 >= 12 && matches!(ui.mode, Mode::Page | Mode::Filter);
        if std::mem::take(&mut ui.play) {
            brand.play(Instant::now());
        }
        let moving = brand.draw(&mut canvas, Instant::now(), ui.config.motion && term.true_color && room);
        fade = fade.filter(|f| f.0.elapsed() < FADE && f.1.len() == canvas.cells.len());
        if let Some((start, from)) = &fade {
            // The first frame already moves, and the last ones slow down.
            let left = 1.0 - (start.elapsed() + FRAME).as_secs_f64() / FADE.as_secs_f64();
            canvas.blend(from, 1.0 - left.max(0.0).powi(2));
        }
        let held = select.frame(ui.size);
        term.draw(held.as_ref().unwrap_or(&canvas))?;
        let busy = ui.history.work(SLICE);
        let wait = if busy { Duration::ZERO } else { next.saturating_duration_since(Instant::now()) };
        let wait = if fade.is_some() { wait.min(FRAME) } else { wait };
        let wait = moving.map_or(wait, |frame| wait.min(frame));
        // Text that moves takes its next step.
        let wait = canvas.next.map_or(wait, |next| wait.min(Duration::from_secs_f64(next + 0.002)));
        let wait = select.wait(wait);
        if std::mem::take(&mut ui.setting_up) {
            match crate::setup::Place::find() {
                Ok(place) => {
                    setup::show(&mut term, place, ui.theme, &mut ui.config, true)?;
                    ui.guard_old = crate::setup::guard_is_old();
                    ui.history.look_again();
                }
                Err(why) => ui.say(&why),
            }
            continue;
        }
        if std::mem::take(&mut ui.pause) {
            term.suspend()?;
        }
        let mut canvas = Some(canvas);
        for key in term.read(wait)? {
            let key = match select.take(key, &mut canvas) {
                select::Mouse::Nothing => continue,
                select::Mouse::Copy(text) => {
                    term.copy(&text)?;
                    let n = text.chars().count();
                    ui.say(&format!("Copied {n} character{}", if n == 1 { "" } else { "s" }));
                    continue;
                }
                select::Mouse::Click(x, y, frame) => {
                    // After one click, the picture is out of date until it is drawn again.
                    canvas = None;
                    if let Some(act) = frame.into_hit(x, y) {
                        ui.jump(|ui| ui.act(act));
                        ui.prepare();
                    } else if ui.mode != Mode::Page && ui.mode != Mode::Filter {
                        ui.mode = Mode::Page;
                    }
                    continue;
                }
                select::Mouse::Key(key) => key,
            };
            match key {
                Key::Ctrl('z') => term.suspend()?,
                Key::Ctrl('l') => term.forget(),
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
            guard_old: false,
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
            tags: BTreeMap::new(),
            still: false,
            family: Vec::new(),
            kin: None,
            inside: None,
            fd: None,
            var: 0,
            tab: None,
            file: None,
            line: 0,
            cell: None,
            left: None,
            named: None,
            links: Vec::new(),
            all_links: Vec::new(),
            all_apps: 0,
            all_tasks: 0,
            all_family: 0,
            link: 0,
            linked: None,
            marks: Vec::new(),
            meter: Meter::Cpu,
            picked: false,
            trouble: Vec::new(),
            known: Vec::new(),
            setting_up: false, play: false,
            places: Vec::new(),
            room: (i64::MIN, Vec::new()),
            outside: Outside::default(),
            alerts: Alerts::default(),
            alert: 0,
            cleared: false,
            origin: None,
            leads: Vec::new(),
            led: Instant::now(),
            before: Vec::new(),
            after: Vec::new(),
            filter: String::new(),
            sieve: None,
            holders: None,
            mode: Mode::Page,
            input: String::new(),
            pick: 0,
            targets: Vec::new(),
            spot: (0, Instant::now()),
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
        if self.view == View::Alerts && had > 0 {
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

    /// The section of the page whose list `/` is about, and what its rows have.
    fn sifted(&self) -> Option<(usize, Has)> {
        let at = self.focus;
        Some(match (self.open.last(), self.view) {
            (Some(Open::App(_)), _) if at == LINKS => (LINKS, Has::Ports),
            (Some(Open::App(_)), _) => (0, Has::Users),
            (Some(Open::Process(..)), _) => (at, if at == LINKS { Has::Ports } else { Has::Text }),
            (Some(Open::Address(_)), _) => (0, Has::Ports),
            (Some(Open::File(_)), _) => (0, Has::Text),
            (Some(Open::Cause(_)), _) => return None,
            (_, View::Home | View::Alerts) => (0, Has::Text),
            (_, View::Processes) => (0, Has::Users),
            (_, View::History) => (1, Has::Text),
            (_, View::Ways) => (at, Has::Ports),
        })
    }

    /// The filter of a section, if it has one.
    fn sieve(&self, section: usize) -> Option<&Filter> {
        self.sieve.as_ref().filter(|s| s.0 == section).map(|s| &s.1)
    }

    /// Changes what a list is filtered by, which starts it from the top.
    fn sift(&mut self, section: usize, has: Has, text: &str) {
        self.filter = text.trim().into();
        self.sieve = (!self.filter.is_empty()).then(|| (section, Filter::new(&self.filter, has)));
        (self.cursor, self.row, self.held) = (0, 0, false);
        (self.link, self.linked, self.line, self.scroll) = (0, None, 0, 0);
        (self.kin, self.fd, self.alert) = (None, None, 0);
        self.select_var(0);
    }

    fn unsift(&mut self) {
        self.filter.clear();
        self.sieve = None;
    }

    /// The rows of a list that are shown, of `n`. `fits` tells which ones fit the filter.
    fn shown(&self, section: usize, n: usize, fits: impl Fn(&Filter, usize) -> bool) -> Vec<usize> {
        match self.sieve(section) {
            Some(f) => (0..n).filter(|i| fits(f, *i)).collect(),
            None => (0..n).collect(),
        }
    }

    fn ports(&self) -> &[outside::Port] {
        self.outside.ways.as_ref().map_or(&[], |w| &w.ports)
    }

    fn port_rows(&self) -> Vec<usize> {
        let all = self.ports();
        self.shown(0, all.len(), |f, i| {
            let p = &all[i];
            f.fits(&[&p.port.to_string(), if p.tcp { "tcp" } else { "udp" }, &p.owner.name, &p.addr, p.word()], Some(p.port))
        })
    }

    fn thread_rows(&self) -> Vec<usize> {
        let all = &self.live.threads;
        self.shown(THREADS, all.len(), |f, i| f.fits(&[&all[i].0.to_string(), &all[i].1], None))
    }

    fn file_rows(&self) -> Vec<usize> {
        let all = self.files();
        self.shown(FILES, all.len(), |f, i| f.fits(&[&all[i].path, all[i].kind], None))
    }

    /// Only names are looked at, as a filter would tell something about the values.
    fn var_rows(&self) -> Vec<usize> {
        let all = self.vars();
        self.shown(ENVIRONMENT, all.len(), |f, i| f.fits(&[&all[i]], None))
    }

    fn line_rows(&self) -> Vec<usize> {
        let all = self.file.as_ref().map_or(&[][..], |f| &f.lines);
        self.shown(0, all.len(), |f, i| f.fits(&[&all[i]], None))
    }

    /// The processes that fit the filter.
    fn fitting(&mut self) -> impl Fn(&Task) -> bool + use<> {
        let here = self.page() == Some(View::Processes) || self.app().is_some();
        let sieve = self.sieve(0).filter(|_| here).cloned();
        let port = sieve.as_ref().and_then(|f| f.port()).map(str::to_string);
        if self.holders.as_ref().map(|h| &h.0) != port.as_ref() || self.holders.as_ref().is_some_and(|h| h.1.elapsed() > ORDER) {
            self.holders = port.map(|p| {
                let (pids, hidden) = filter::holders(&p);
                (p, Instant::now(), pids, hidden)
            });
        }
        let holders = self.holders.as_ref().map(|h| h.2.clone());
        // While a name is being typed, its start is enough.
        let user = sieve.as_ref().and_then(|f| f.user()).unwrap_or_default();
        let whole = self.live.tasks.iter().any(|t| t.user.to_lowercase() == user);
        move |t| {
            let Some(f) = &sieve else { return true };
            let name = t.user.to_lowercase();
            let is = |user: &str| if whole { name == user } else { name.starts_with(user) };
            let holds = |_: &str| holders.as_ref().is_none_or(|h| h.contains(&t.pid));
            f.fits_with(&[&t.name, &t.user, &t.command, &t.pid.to_string()], holds, is)
        }
    }

    /// The sections of the page that can have the keys. The first is the main one.
    fn sections(&self) -> usize {
        match (self.open.last(), self.view) {
            (Some(Open::App(_)), _) => 3,
            (Some(Open::Process(..)), _) => 5,
            (Some(_), _) => 1,
            (_, View::Home) if self.size.1 < pages::LOW => 1,
            (_, View::Home) => 2 + pages::has_map(self) as usize,
            (_, View::History | View::Ways) => 2,
            _ => 1,
        }
    }

    /// Whether a section is on the page, as there may be no connections, or no room for them.
    fn has_section(&self, i: usize) -> bool {
        self.app().is_none() || i != LINKS || !self.all_links.is_empty() && pages::has_room(self.size)
    }

    /// Gives the keys to the next section, or the one before.
    fn next_section(&mut self, by: usize) {
        if self.process().is_some() {
            // The family is one, and what belongs to the process is the other.
            self.focus = if self.focus == 0 { self.tab() } else { 0 };
            return;
        }
        let n = self.sections();
        let next = |i: usize| (i + by) % n;
        self.focus = std::iter::successors(Some(next(self.focus)), |i| Some(next(*i)))
            .find(|i| self.has_section(*i))
            .unwrap_or(0);
    }

    fn in_links(&self) -> bool {
        match self.open.last() {
            Some(Open::App(_) | Open::Process(..)) => self.focus == LINKS,
            Some(Open::Address(_)) => true,
            Some(Open::File(_) | Open::Cause(_)) => false,
            None => self.view == View::Ways && self.focus == LINKS,
        }
    }

    /// Whether the keys go to the heat map of the first page.
    fn in_map(&self) -> bool {
        self.page() == Some(View::Home) && self.focus == MAP
    }

    /// The selected hour on that map, which shows a week.
    fn map_hour(&self) -> i64 {
        let now = hour_of(self.clock);
        self.cell.unwrap_or(now).clamp(midnight(now, -6), now)
    }

    /// Whether the keys go to the list of apps, or to the one of processes.
    fn in_apps(&self) -> bool {
        matches!((self.page(), self.focus), (Some(View::Home), 0) | (Some(View::History), 1))
    }

    /// Shows the next part of what belongs to the open process, or the one before.
    fn next_tab(&mut self, by: usize) {
        self.focus = LINKS + (self.focus - LINKS + by) % ENVIRONMENT;
    }

    /// Which section with what belongs to the open process is shown next to its family.
    fn tab(&self) -> usize {
        self.tab.unwrap_or(if self.links.is_empty() { THREADS } else { LINKS })
    }

    fn files(&self) -> &[inside::Held] {
        self.inside.as_ref().and_then(|i| i.files.as_deref().ok()).unwrap_or_default()
    }

    fn vars(&self) -> &[String] {
        self.inside.as_ref().and_then(|i| i.names.as_deref().ok()).unwrap_or_default()
    }

    /// The selected one of the open files, by its place among all.
    fn file_row(&self) -> usize {
        let rows = self.file_rows();
        let chosen = self.fd.and_then(|fd| self.files().iter().position(|f| f.fd == fd));
        chosen.filter(|i| rows.contains(i)).or(rows.first().copied()).unwrap_or(0)
    }

    /// The selected process of the family, which is the open one until someone chooses.
    fn kin(&self) -> Option<i32> {
        let pid = |l: &Line| self.live.tasks[l.task].pid;
        let there = |p: &i32| self.family.iter().any(|l| pid(l) == *p);
        self.kin.filter(there).or(self.process().filter(there)).or(self.family.first().map(pid))
    }

    fn in_family(&self) -> bool {
        self.process().is_some() && self.focus == 0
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
        let card = home && pages::has_map(self);
        let mut wanted = Wanted {
            tasks: tasks || card,
            only: self.selected.clone().filter(|_| card),
            swap: swap_shown || self.open.last().is_some() || tasks && self.size.0 >= tasks::WIDE,
            threads: self.process(),
            talks: match self.open.last() {
                Some(Open::Process(pid, ..)) => Some(Side::Process(*pid)),
                Some(Open::Address(addr)) => Some(Side::Address(*addr)),
                None if self.view == View::Ways => Some(Side::All),
                _ => None,
            },
        };
        self.live.hold(self.still);
        self.live.want(wanted.clone());
        if !self.tags.is_empty() {
            let alive = inside::alive(self.tags.iter().map(|(pid, t)| (*pid, t.0)));
            self.tags.retain(|pid, t| alive.contains(&(*pid, t.0)));
        }
        self.look_inside();
        // A number that is typed there can be a port.
        if self.mode == Mode::Go && self.input.bytes().any(|b| b.is_ascii_digit()) {
            self.outside.look();
        }
        if page == Some(View::Ways) {
            self.outside.look();
            let rows = self.port_rows();
            if !rows.contains(&self.line) {
                self.line = rows.iter().rev().find(|i| **i < self.line).or(rows.first()).copied().unwrap_or(0);
            }
            let hour = hour_of(self.clock);
            self.history.listen(midnight(hour, 0), hour + HOUR);
        }
        if let Some(Open::Address(addr)) = self.open.last() {
            self.history.ask(*addr);
        }
        if let Some(Open::File(path)) = self.open.last() {
            if self.file.as_ref().is_none_or(|f| f.path != *path || f.is_old()) {
                self.file = Some(File::read(path));
            }
            let rows = self.line_rows();
            if !rows.contains(&self.line) {
                self.line = rows.iter().rev().find(|i| **i < self.line).or(rows.first()).copied().unwrap_or(0);
            }
        } else {
            self.file = None;
        }
        if !matches!(self.open.last(), Some(Open::Cause(_))) {
            self.leads.clear();
        } else if self.leads.is_empty() || self.led.elapsed() > ORDER {
            (self.leads, self.led) = (self.find_leads(), Instant::now());
        }
        if home {
            let hour = hour_of(self.clock);
            self.history.look_at(hour, 7);
            if card {
                self.history.listen(midnight(hour, -6), hour + HOUR);
            }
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
                if self.past.is_some() {
                    self.history.look_at(self.at(), 1);
                }
            } else if self.range == DAYS {
                self.history.look_at(self.at(), 1);
            }
            // Most stretches are ready right away, which avoids a flash of half an answer.
            if !self.history.usage_for(&time).is_done() {
                self.history.work(SLICE);
            }
        }
        if home || page == Some(View::History) {
            self.list_apps();
        }
        if card && wanted.only != self.selected {
            wanted.only = self.selected.clone();
            self.live.want(wanted);
        }
        if tasks {
            self.list_tasks();
        } else {
            // They point into what is known only while a page shows processes.
            self.lines.clear();
        }
        self.list_links();
        if !self.has_section(self.focus) {
            self.focus = 0;
        }
        let most = self.alert_rows().saturating_sub(1);
        self.alert = self.alert.min(most);
        let mut spot = std::hash::DefaultHasher::new();
        (self.view as u8, self.open.len(), self.focus, self.mode as u8, self.pick).hash(&mut spot);
        (&self.selected, self.task, self.link, self.line, self.alert, self.size).hash(&mut spot);
        (self.kin, self.fd, self.var, self.scroll).hash(&mut spot);
        if self.spot.0 != spot.finish() {
            self.spot = (spot.finish(), Instant::now());
        }
    }

    /// Reads what the open process has, and finds its family.
    fn look_inside(&mut self) {
        self.family.clear();
        let Some(Open::Process(pid, start, _)) = self.open.last() else {
            self.inside = None;
            return;
        };
        let (pid, start) = (*pid, *start);
        if !self.live.tasks.iter().any(|t| (t.pid, t.stat.start) == (pid, start)) {
            self.inside = None;
            return;
        }
        self.family = tasks::family(&self.live.tasks, pid);
        self.all_family = self.family.len();
        if let Some(f) = self.sieve(0).cloned() {
            let tasks = &self.live.tasks;
            self.family.retain(|l| f.fits(&[&tasks[l.task].name, &tasks[l.task].pid.to_string()], None));
            // Without what is in between, the branches would lead nowhere.
            self.family.iter_mut().for_each(|l| l.lead.clear());
        }
        if self.focus > 0 {
            self.tab = Some(self.focus);
        }
        if !self.inside.as_ref().is_some_and(|i| i.is_of(pid, start)) {
            self.inside = Some(Inside::new(pid, start));
        }
        let whole = self.tab == Some(FILES);
        let task = self.live.tasks.iter().find(|t| t.pid == pid);
        if let (Some(inside), Some(task)) = (&mut self.inside, task) {
            let minute = self.clock.div_euclid(60);
            if inside.asked != minute {
                inside.asked = minute;
                let age = self.live.machine.up - start as f64 / procfs::ticks_per_second() as f64;
                let from = (self.clock - HOUR).max(self.clock - age.max(0.0) as i64);
                let rows = self.history.store.range(&MINUTES, from, self.clock).unwrap_or_default();
                inside.before = rows.iter().find_map(|r| Some((r.ts, r.apps.iter().find(|a| a.0 == task.app)?.1[MEM])));
            }
            inside.look(self.live.taken(), whole);
            if self.focus != ENVIRONMENT {
                inside.shown = None;
            }
        }
        let keep = |rows: Vec<usize>, at: usize| if rows.contains(&at) { at } else { rows.first().copied().unwrap_or(0) };
        self.select_var(keep(self.var_rows(), self.var));
        self.scroll = keep(self.thread_rows(), self.scroll);
    }

    fn list_links(&mut self) {
        let live = |t: &crate::net::counters::Talk| Link { app: t.app.clone(), peer: t.peer, bytes: t.bytes, seen: None };
        self.links = match self.open.last() {
            Some(Open::App(app)) => {
                let peers = self.history.talks.by_app.get(app).into_iter().flatten();
                peers.map(|(peer, bytes)| Link { app: app.clone(), peer: *peer, bytes: *bytes, seen: None }).collect()
            }
            // Another process may have the number of one that ended.
            Some(Open::Process(pid, start, _)) if self.live.find(*pid).is_some_and(|p| p.0 == *start) => {
                self.live.talks.iter().map(live).collect()
            }
            Some(Open::Address(addr)) => {
                let past = self.history.contacts(*addr).into_iter().flatten();
                let mut all: HashMap<(App, Peer), Link> = past
                    .map(|((app, peer), (bytes, first, last))| {
                        let link = Link { app: app.clone(), peer: *peer, bytes: *bytes, seen: Some((*first, *last)) };
                        ((app.clone(), *peer), link)
                    })
                    .collect();
                // The last minutes aren't written yet. Otherwise the same bytes are in both.
                let now = hour_of(self.clock);
                for t in &self.live.talks {
                    let link = all.entry((t.app.clone(), t.peer)).or_insert_with(|| live(t));
                    link.bytes = [0, 1].map(|i| link.bytes[i].max(t.bytes[i]));
                    link.seen = link.seen.or(Some((now, now)));
                }
                all.into_values().collect()
            }
            None if self.view == View::Ways => {
                let past = self.history.talks.by_app.iter().flat_map(|(app, peers)| peers.iter().map(move |p| (app, p)));
                let mut all: HashMap<(App, Peer), Link> = past
                    .map(|(app, (peer, bytes))| {
                        ((app.clone(), *peer), Link { app: app.clone(), peer: *peer, bytes: *bytes, seen: None })
                    })
                    .collect();
                for t in &self.live.talks {
                    let link = all.entry((t.app.clone(), t.peer)).or_insert_with(|| live(t));
                    link.bytes = [0, 1].map(|i| link.bytes[i].max(t.bytes[i]));
                }
                all.into_values().collect()
            }
            _ => Vec::new(),
        };
        // Those that were added up when they were stored go last.
        self.links.sort_by(|a, b| {
            let key = |l: &Link| (l.peer == OTHERS, std::cmp::Reverse(l.bytes[0].saturating_add(l.bytes[1])), l.peer);
            key(a).cmp(&key(b)).then_with(|| a.app.cmp(&b.app))
        });
        let section = if matches!(self.open.last(), Some(Open::Address(_))) { 0 } else { LINKS };
        self.all_links = self.links.clone();
        if let Some(f) = self.sieve(section).cloned() {
            let names = &self.history.names;
            self.links.retain(|l| {
                let (address, kind) = pages::parts(&l.peer);
                f.fits(&[&*l.app, &address, &kind, names.of(l.peer.addr).unwrap_or_default()], Some(l.peer.port))
            });
        }
        let same = |l: &Link| self.linked.as_ref().is_some_and(|k| k.0 == l.app && k.1 == l.peer);
        let place = self.links.iter().position(same);
        self.link = place.unwrap_or(self.link.min(self.links.len().saturating_sub(1)));
    }

    fn select_link(&mut self, i: usize) {
        self.link = i.min(self.links.len().saturating_sub(1));
        self.linked = self.links.get(self.link).map(|l| (l.app.clone(), l.peer));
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
        list.retain(|(_, u)| u.iter().any(|v| *v > 0.0));
        self.all_apps = list.len();
        if let Some(f) = self.sieve((self.view == View::History) as usize) {
            list.retain(|(app, _)| f.fits(&[app], None));
        }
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
        let fits = self.fitting();
        let mut order: Vec<usize> = (0..self.live.tasks.len()).filter(|i| here(&self.live.tasks[*i])).collect();
        self.all_tasks = order.len();
        order.retain(|i| fits(&self.live.tasks[*i]));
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

    /// Whether nothing was set up, and nobody said that this is fine.
    fn is_new(&self) -> bool {
        !self.history.recording && self.config.setup.is_empty()
    }

    fn say(&mut self, text: &str) {
        self.toast = Some((text.into(), Instant::now()));
    }

    fn act(&mut self, act: Act) {
        if self.mode == Mode::Filter {
            self.mode = Mode::Page;
        }
        match act {
            Act::Press(key) => self.handle(key),
            Act::Name => self.play = true,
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
                self.unsift();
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
                // A list that was paused can hold what ended since, and its number may be taken again.
                let listed = self.live.tasks.iter().find(|t| t.pid == pid).map(|t| t.stat.start);
                match self.live.find(pid) {
                    Some((start, name, _)) if listed.is_none_or(|s| s == start) => {
                        self.enter(Open::Process(pid, start, name));
                    }
                    _ => self.say("Ended"),
                }
            }
            Act::Link(i) => {
                let again = self.in_links() && self.link == i;
                if self.app().is_some() || self.process().is_some() || self.page() == Some(View::Ways) {
                    self.focus = LINKS;
                }
                self.select_link(i);
                if again {
                    self.choose();
                }
            }
            Act::Kin(pid) => {
                let again = self.focus == 0 && self.kin() == Some(pid);
                (self.focus, self.kin) = (0, Some(pid));
                if again {
                    self.choose();
                }
            }
            Act::Held(fd) => {
                let again = self.focus == FILES && self.files().get(self.file_row()).is_some_and(|f| f.fd == fd);
                (self.focus, self.fd) = (FILES, Some(fd));
                if again {
                    self.choose();
                }
            }
            Act::Var(i) => {
                let again = self.focus == ENVIRONMENT && self.var == i;
                self.focus = ENVIRONMENT;
                self.select_var(i);
                if again {
                    self.choose();
                }
            }
            Act::Address(addr) => self.enter(Open::Address(addr)),
            Act::PortNumber(port) => {
                self.show(View::Ways as usize);
                self.sift(0, Has::Ports, &format!(":{port}"));
            }
            Act::Port(i) => {
                let again = self.focus == 0 && self.line == i;
                (self.focus, self.line) = (0, i);
                if again {
                    self.choose();
                }
            }
            Act::Line(i) if self.line == i => self.choose(),
            Act::Line(i) => self.line = i,
            Act::Sort(i) if self.sort == i => self.reverse = !self.reverse,
            Act::Sort(i) => (self.sort, self.reverse) = (i, false),
            Act::SortTasks(c) if self.task_sort == c => self.task_reverse = !self.task_reverse,
            Act::SortTasks(c) => (self.task_sort, self.task_reverse, self.tree) = (c, false, false),
            Act::Meter(m) => (self.meter, self.picked, self.focus) = (m, true, 1),
            Act::Alert(i) if self.alert == i => self.handle(Key::Enter),
            Act::Alert(i) => self.alert = i,
            Act::Range(i) => (self.range, self.wider) = (i, None),
            Act::At(ts) => {
                if self.view != View::History || !self.open.is_empty() {
                    self.show(View::History as usize);
                    self.range = DAYS;
                } else if ts == self.at() {
                    return self.handle(Key::Enter);
                }
                self.focus = 0;
                self.go(ts);
            }
            Act::Moment(app, ts) => {
                let left = (self.range, self.past, if self.view == View::Home { MAP } else { 1 });
                let months = self.view == View::History && self.range >= YEAR;
                if self.view == View::Home {
                    self.cell = Some(ts);
                }
                self.act(Act::Open(app));
                // An app shows the time before the moment, so a month is seen from its end.
                self.range = if months { MONTH } else { DAYS };
                self.go(if months { when::month_start(ts, 1) - HOUR } else { ts });
                self.left = Some(left);
            }
            Act::Theme(name) => {
                self.set_theme(name);
                self.save("theme");
            }
            Act::Setting(i) => {
                self.pick = i;
                self.turn(1);
            }
            Act::Signal(i) if self.pick == i => self.handle(Key::Enter),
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

    fn select_var(&mut self, i: usize) {
        // A value stays on the screen only as long as its line is selected.
        if let Some(inside) = self.inside.as_mut().filter(|_| self.var != i) {
            inside.shown = None;
        }
        self.var = i;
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
        (self.cursor, self.selected, self.alert, self.origin) = (0, None, 0, None);
        (self.cell, self.left) = (None, None);
        self.tags.clear();
    }

    fn only_home_has_swap(&mut self) {
        if self.sort == BY_SWAP {
            self.sort = 1;
        }
    }

    /// Starts at the top of a page.
    fn reset(&mut self) {
        self.unsift();
        if self.mode == Mode::Filter {
            self.mode = Mode::Page;
        }
        (self.focus, self.scroll, self.row, self.task, self.held) = (0, 0, 0, None, false);
        (self.link, self.linked, self.line) = (0, None, 0);
        self.leads.clear();
        (self.kin, self.fd, self.var, self.still) = (None, None, 0, false);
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
        let file = matches!(open, Open::File(_));
        let same = |a: &Open| !file && std::mem::discriminant(a) == std::mem::discriminant(&open);
        if self.open.last().is_some_and(|last| same(last) || matches!((last, &open), (Open::Process(..), Open::App(_)))) {
            self.open.pop();
        }
        self.marks.resize(self.open.len(), None);
        self.marks.push(self.linked.take());
        self.open.push(open);
        self.reset();
        self.prepare();
    }

    /// Closes what is open, and selects it in the list below.
    fn close(&mut self) {
        let closed = self.open.pop();
        self.reset();
        self.linked = self.marks.get(self.open.len()).cloned().flatten();
        self.held = true;
        if self.open.is_empty() && self.view == View::Home {
            self.past = None;
        }
        if let Some((range, past, focus)) = self.left.take_if(|_| self.open.is_empty()) {
            (self.range, self.past, self.focus) = (range, past, focus);
        }
        self.prepare();
        if !self.leads.is_empty() {
            self.line = self.lead_to(closed.as_ref());
        } else if let Some(Open::Process(pid, ..)) = closed {
            self.row = self.lines.iter().position(|l| self.live.tasks[l.task].pid == pid).unwrap_or(0);
            self.task = Some(pid);
        } else if let Some(Open::Address(addr)) = closed {
            if self.links.iter().any(|l| l.peer.addr == addr) {
                self.focus = LINKS;
            }
        } else if let (Some(Open::File(path)), Some(file)) = (&closed, &self.file) {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            self.line = file.lines.iter().position(|l| l.trim_end_matches('/') == name).unwrap_or(0);
        } else if let (Some(Open::File(path)), Some(_)) = (&closed, self.process()) {
            self.focus = FILES;
            self.fd = self.files().iter().find(|f| f.open.as_ref() == Some(path)).map(|f| f.fd);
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

    // ---------- places ----------

    fn here(&self) -> Place {
        let alert = self.alert_at(self.alert).and_then(|i| self.alerts.all.get(i));
        Place {
            view: self.view,
            open: self.open.clone(),
            marks: self.marks.clone(),
            linked: self.linked.clone(),
            selected: self.selected.clone(),
            task: self.task,
            at: [self.focus, self.cursor, self.row, self.scroll, self.link, self.line, self.alert],
            held: self.held,
            time: (self.range, self.past, self.wider),
            map: (self.cell, self.left),
            meter: (self.meter, self.picked),
            inside: (self.kin, self.fd, self.var, self.tab),
            alert: alert.map(|a| (a.ts, a.name.clone())),
            cleared: self.cleared,
            origin: self.origin.clone(),
            filter: (self.filter.clone(), self.sieve.clone()),
        }
    }

    /// Does something, and remembers the place if that led to another one.
    fn jump(&mut self, what: impl FnOnce(&mut Self)) {
        let from = self.here();
        what(self);
        if from.view != self.view || from.open != self.open {
            self.after.clear();
            self.before.push(from);
            let extra = self.before.len().saturating_sub(PLACES);
            self.before.drain(..extra);
        }
    }

    /// Goes to the place before this one, or after it.
    fn travel(&mut self, back: bool) {
        let here = self.here();
        let (from, to) = if back { (&mut self.before, &mut self.after) } else { (&mut self.after, &mut self.before) };
        let Some(p) = from.pop() else { return };
        to.push(here);
        self.restore(p);
    }

    /// Opens a page. If it is open already, goes back to the one before it, as that was left. From
    /// something that is open over the page, it first goes to the page itself.
    fn flip(&mut self, view: usize) {
        if self.view != VIEWS[view].0 || !self.open.is_empty() {
            return self.show(view);
        }
        let other = |p: &&Place| p.view != self.view;
        let last = self.before.iter().rev().find(other).or(self.after.iter().rev().find(other));
        match last.cloned() {
            Some(p) => self.restore(p),
            None => self.show(view),
        }
    }

    fn restore(&mut self, p: Place) {
        self.leave();
        self.reset();
        if self.view != p.view {
            self.tags.clear();
        }
        (self.view, self.open, self.marks, self.linked) = (p.view, p.open, p.marks, p.linked);
        (self.selected, self.task, self.held) = (p.selected, p.task, p.held);
        [self.focus, self.cursor, self.row, self.scroll, self.link, self.line, self.alert] = p.at;
        (self.range, self.past, self.wider) = p.time;
        (self.cell, self.left) = p.map;
        (self.meter, self.picked) = p.meter;
        (self.kin, self.fd, self.var, self.tab) = p.inside;
        (self.cleared, self.origin) = (p.cleared, p.origin);
        (self.filter, self.sieve) = p.filter;
        if let Some((ts, name)) = p.alert {
            self.find_alert(ts, &name);
        }
        self.only_home_has_swap();
    }

    /// Selects an alert again, wherever it is in the list by now.
    fn find_alert(&mut self, ts: i64, name: &str) {
        let same = |r: &usize| self.alert_at(*r).is_some_and(|i| {
            let a = &self.alerts.all[i];
            a.ts == ts && a.name == name
        });
        self.alert = (0..self.alert_rows()).find(same).unwrap_or(0);
    }

    // ---------- keys ----------

    fn press(&mut self, key: Key) {
        match key {
            Key::Ctrl('o') if self.mode == Mode::Page => self.travel(true),
            Key::Ctrl('i') if self.mode == Mode::Page => self.travel(false),
            _ => self.jump(|ui| ui.handle(key)),
        }
    }

    fn handle(&mut self, key: Key) {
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
            Mode::Help => self.mode = Mode::Page,
            Mode::Nice => match key {
                _ if up || down => {
                    self.pick = if down { (self.pick + 1).min(NICE.len() - 1) } else { self.pick.saturating_sub(1) };
                    self.input.clear();
                }
                Key::Enter => self.renice(),
                Key::Esc | Key::Char('q') => self.mode = Mode::Page,
                Key::Char('-') => self.input = "-".into(),
                Key::Char(c @ '0'..='9') => {
                    // Another digit adds to those before it if there is such a value.
                    let typed = [format!("{}{c}", self.input), c.to_string()];
                    let find = |t: &String| t.parse().ok().filter(|v| NICE.contains(v));
                    if let Some((t, v)) = typed.iter().find_map(|t| Some((t, find(t)?))) {
                        (self.input, self.pick) = (t.clone(), (v - NICE.start) as usize);
                    }
                }
                _ => {}
            },
            Mode::Settings | Mode::End => {
                let n = if self.mode == Mode::End { SIGNALS.len() } else { config::NAMES.len() };
                match key {
                    _ if down => self.pick = (self.pick + 1) % n,
                    _ if up => self.pick = (self.pick + n - 1) % n,
                    Key::Enter if self.mode == Mode::End => self.signal(),
                    Key::Esc | Key::Char('q') => self.mode = Mode::Page,
                    Key::Char(c @ '0'..='9') if self.mode == Mode::End => {
                        // A second digit adds to the first if there is such a signal.
                        let typed = [format!("{}{c}", self.input), c.to_string()];
                        let find = |t: &String| SIGNALS.iter().position(|s| s.1.to_string() == *t);
                        if let Some((t, i)) = typed.iter().find_map(|t| Some((t, find(t)?))) {
                            (self.input, self.pick) = (t.clone(), i);
                        }
                    }
                    _ if self.mode == Mode::End => {}
                    Key::Char('l' | ' ') | Key::Right | Key::Enter => self.turn(1),
                    Key::Char('h') | Key::Left => self.turn(-1),
                    Key::Char(',') => self.mode = Mode::Page,
                    _ => {}
                }
            }
        }
    }

    /// Sends what was chosen to the processes that the box asked about.
    fn signal(&mut self) {
        self.mode = Mode::Page;
        let Some(&(name, number, _)) = SIGNALS.get(self.pick) else { return };
        let (me, others): (Vec<Target>, _) = self.targets.drain(..).partition(|t| t.0 as u32 == std::process::id());
        if !others.is_empty() {
            self.each(name, others, |pid, start| tasks::send(pid, start, number));
        }
        if !me.is_empty() {
            // The terminal has to be left in order first.
            match number {
                libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU => self.pause = true,
                libc::SIGCONT | libc::SIGCHLD | libc::SIGURG | libc::SIGWINCH => {}
                _ => self.quit = true,
            }
        }
    }

    /// Gives them the nice value that was chosen.
    fn renice(&mut self) {
        self.mode = Mode::Page;
        let nice = NICE.start + self.pick as i32;
        let all = std::mem::take(&mut self.targets);
        self.each(&format!("Nice {nice}"), all, |pid, start| tasks::renice(pid, start, nice));
    }

    /// Does something to each of these processes, and says how that went.
    fn each(&mut self, what: &str, all: Vec<Target>, act: impl Fn(i32, u64) -> io::Result<()>) {
        let (n, mut failed) = (all.len(), Vec::new());
        let one = all.first().map(|(pid, _, name)| format!("{name} {pid}")).unwrap_or_default();
        for (pid, start, name) in all {
            if let Err(e) = act(pid, start) {
                failed.push(format!("{name} {pid}: {e}"));
            }
        }
        self.say(&match (n, failed.len()) {
            (1, 0) => format!("{what}: {one}"),
            (1, _) => failed.remove(0),
            (_, 0) => format!("{what}: {n} processes"),
            (_, bad) => format!("{what}: {} of {n}. {}", n - bad, failed.join(", ")),
        });
    }

    /// The nice values that the processes of the box have.
    fn nices(&self) -> impl Iterator<Item = i32> {
        let of = |t: &Target| self.live.tasks.iter().find(|k| (k.pid, k.stat.start) == (t.0, t.1)).map(|k| k.stat.nice);
        self.targets.iter().filter_map(of)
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
                    self.unsift();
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
                if let Some((section, has)) = self.sifted() {
                    self.sift(section, has, &self.input.clone());
                }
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
        let address = wanted.parse().ok().map(|a: IpAddr| (a.to_string(), "address", Act::Address(a)));
        let process = pid.map(|(pid, name)| (format!("{name} {pid}"), "process", Act::Process(pid)));
        let time = when::parse(&self.input, self.clock).map(|ts| (when::full(ts), "time", Act::At(ts)));
        // With or without the colon, as `/` wants one.
        let number: Option<u16> = wanted.trim_start_matches(':').parse().ok();
        let held = self.ports().iter().filter(|p| Some(p.port) == number);
        let mut ports: Vec<_> = held.map(|p| (format!("{} {}", p.owner.name, p.port), "port", Act::PortNumber(p.port))).collect();
        ports.dedup_by(|a, b| a.0 == b.0);
        process.into_iter().chain(ports).chain(address).chain(time).chain(found.into_iter().map(|f| f.1)).collect()
    }

    /// Lines on the page with the alerts: those that aren't cleared, a line for the others, and
    /// those too if it was opened.
    fn alert_rows(&self) -> usize {
        self.alert_list().len()
    }

    /// The alert on each line, and nothing for the line that opens the cleared ones.
    fn alert_list(&self) -> Vec<Option<usize>> {
        let all = &self.alerts.all;
        let fit = self.shown(0, all.len(), |f, i| {
            let facts = all[i].facts.iter().map(|x| &*x.1);
            f.fits(&[&*all[i].name, &*all[i].reason].into_iter().chain(facts).collect::<Vec<_>>(), None)
        });
        let (open, cleared): (Vec<_>, Vec<_>) = fit.into_iter().map(Some).partition(|i| i.is_some_and(|i| !all[i].cleared));
        let more = (!cleared.is_empty()).then_some(None);
        open.into_iter().chain(more).chain(cleared.into_iter().filter(|_| self.cleared)).collect()
    }

    fn alert_at(&self, row: usize) -> Option<usize> {
        self.alert_list().get(row).copied().flatten()
    }

    /// Moves within what has the keys.
    fn step(&mut self, by: i64) {
        let to = |at: usize, len: usize| {
            (at as i64).saturating_add(by).clamp(0, len.saturating_sub(1) as i64) as usize
        };
        // The same among rows that a filter left.
        let along = |rows: &[usize], at: usize| {
            let place = rows.iter().position(|r| *r == at).unwrap_or(0);
            rows.get(to(place, rows.len())).copied().unwrap_or(0)
        };
        // All the way up means the top, whatever is there.
        self.held = by > i64::MIN / 4;
        if self.in_map() {
            // Up and down are days, as on the map of the history.
            self.cell = Some(when::days_from(self.map_hour(), by.clamp(-6, 6)));
        } else if self.in_apps() {
            self.cursor = to(self.cursor, self.list.len());
            self.selected = self.list.get(self.cursor).map(|(a, _)| a.clone());
        } else if self.in_tasks() {
            self.row = to(self.row, self.lines.len());
            self.task = self.lines.get(self.row).map(|l| self.live.tasks[l.task].pid);
        } else if self.in_links() {
            self.select_link(to(self.link, self.links.len()));
        } else if !self.leads.is_empty() {
            self.line = to(self.line, self.leads.len());
        } else if self.file.is_some() {
            self.line = along(&self.line_rows(), self.line);
        } else if self.in_family() {
            let pids: Vec<i32> = self.family.iter().map(|l| self.live.tasks[l.task].pid).collect();
            let at = pids.iter().position(|p| Some(*p) == self.kin()).unwrap_or(0);
            self.kin = pids.get(to(at, pids.len())).copied();
        } else if self.process().is_some() && self.focus == FILES {
            self.fd = self.files().get(along(&self.file_rows(), self.file_row())).map(|f| f.fd);
        } else if self.process().is_some() && self.focus == ENVIRONMENT {
            self.select_var(along(&self.var_rows(), self.var));
        } else if self.process().is_some() {
            self.scroll = along(&self.thread_rows(), self.scroll);
        } else if self.page() == Some(View::Ways) {
            self.line = along(&self.port_rows(), self.line);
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
            Key::Char(c @ '1'..='5') => self.flip(c as usize - '1' as usize),
            Key::Tab => self.next_section(1),
            Key::BackTab => self.next_section(self.sections() - 1),
            Key::Esc | Key::Backspace => self.back(),
            Key::Enter => self.choose(),
            Key::Char('h') | Key::Left if self.process().is_some() && self.focus > 0 => self.next_tab(ENVIRONMENT - 1),
            Key::Char('l') | Key::Right if self.process().is_some() && self.focus > 0 => self.next_tab(1),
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
            Key::Char('h') | Key::Left if self.in_map() => self.cell = Some(self.map_hour() - HOUR),
            Key::Char('l') | Key::Right if self.in_map() => self.cell = Some(self.map_hour() + HOUR),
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
            Key::Char('a') if matches!(self.open.last(), Some(Open::Address(_))) => {
                if let Some(Open::Address(addr)) = self.open.last() {
                    self.named = (self.named != Some(*addr)).then_some(*addr);
                }
            }
            Key::Char('r') if self.in_tasks() => self.task_reverse = !self.task_reverse,
            Key::Char('r') if self.in_apps() => self.reverse = !self.reverse,
            Key::Char('t') if self.page() == Some(View::Processes) => {
                self.tree = !self.tree;
                self.unsift();
            }
            Key::Char('x') if self.page() == Some(View::Alerts) => {
                if let Some(i) = self.alert_at(self.alert) {
                    let done = self.alerts.clear(self.history.store.dir(), i);
                    self.report(done);
                }
            }
            Key::Char(k @ ('c' | 'E')) if self.page() == Some(View::Alerts) => {
                if let Some(i) = self.alert_at(self.alert).filter(|i| self.alerts.all[*i].held.is_some()) {
                    let dir = self.history.store.dir().to_path_buf();
                    let done = self.alerts.answer(&dir, i, k == 'c');
                    self.alerts.refresh(&dir, crate::time::now());
                    self.say(&match done {
                        Ok(()) if k == 'c' => "It goes on".into(),
                        Ok(()) => "It was ended".into(),
                        Err(e) => format!("Not done: {e}"),
                    });
                }
            }
            Key::Char('X') if self.page() == Some(View::Alerts) => {
                let these: Vec<usize> = self.alert_list().into_iter().flatten().collect();
                let done = self.alerts.clear_these(self.history.store.dir(), &these);
                self.report(done);
                self.alert = 0;
            }
            Key::Char(' ') if self.in_tasks() => {
                if let Some(t) = self.task.and_then(|pid| self.live.tasks.iter().find(|t| t.pid == pid)) {
                    if self.tags.remove(&t.pid).is_none() {
                        self.tags.insert(t.pid, (t.stat.start, t.name.clone()));
                    }
                    self.step(1);
                }
            }
            Key::Char('p') if self.in_tasks() => {
                self.still = !self.still;
                self.live.hold(self.still);
            }
            Key::Char('n') if self.in_tasks() || self.process().is_some() => {
                self.targets = self.chosen();
                self.held = true;
                if let Some(now) = self.nices().min() {
                    (self.mode, self.input) = (Mode::Nice, String::new());
                    self.pick = (now - NICE.start).clamp(0, NICE.len() as i32 - 1) as usize;
                }
            }
            Key::Char('x') if self.in_tasks() || self.process().is_some() => {
                self.targets = self.chosen();
                self.held = true;
                if !self.targets.is_empty() {
                    let usual = SIGNALS.iter().position(|s| s.1 == libc::SIGTERM);
                    (self.mode, self.pick, self.input) = (Mode::End, usual.unwrap_or(0), String::new());
                }
            }
            Key::Char('[') if in_time => self.step_period(-1),
            Key::Char(']') if in_time => self.step_period(1),
            Key::Char('-') if in_time => self.set_range(1),
            Key::Char('+' | '=') if in_time => self.set_range(-1),
            Key::Char('/') => {
                // Where there is no list, the one of the page is meant.
                match self.open.last() {
                    Some(Open::App(_)) if self.focus > LINKS => self.focus = 0,
                    None if self.view == View::Home => self.focus = 0,
                    None if self.view == View::History => self.focus = 1,
                    _ => {}
                }
                let Some((section, _)) = self.sifted() else { return };
                // The filter of another list is over.
                if self.sieve.as_ref().is_some_and(|s| s.0 != section) {
                    self.unsift();
                }
                (self.mode, self.input) = (Mode::Filter, self.filter.clone());
            }
            Key::Char(':') => (self.mode, self.input, self.pick) = (Mode::Go, String::new(), 0),
            Key::Char('?') => self.act(Act::Show(Overlay::Help)),
            Key::Char(',') => self.act(Act::Show(Overlay::Settings)),
            Key::Char('S') => self.setting_up = true,
            _ => {}
        }
    }

    /// The processes that a key such as `x` is about: those that were tagged, or the selected one.
    /// Another one may have the number of the one on the screen.
    fn chosen(&self) -> Vec<Target> {
        if self.in_tasks() && !self.tags.is_empty() {
            return self.tags.iter().map(|(pid, (start, name))| (*pid, *start, name.clone())).collect();
        }
        let pid = if self.in_family() { self.kin() } else { self.process().or(self.task) };
        let same = |t: &&Task| match self.open.last() {
            Some(Open::Process(p, start, _)) if *p == t.pid => *start == t.stat.start,
            _ => Some(t.pid) == pid,
        };
        let found = self.live.tasks.iter().find(|t| Some(t.pid) == pid).filter(same);
        found.map(|t| (t.pid, t.stat.start, t.name.clone())).into_iter().collect()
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
        } else if self.in_links() {
            self.select_link(self.link);
            let Some(link) = self.links.get(self.link) else { return };
            if matches!(self.open.last(), Some(Open::Address(_))) {
                self.act(Act::Open(link.app.clone()));
            } else if !link.peer.addr.is_unspecified() {
                self.act(Act::Address(link.peer.addr));
            }
        } else if self.in_family() {
            if let Some(pid) = self.kin().filter(|pid| Some(*pid) != self.process()) {
                self.act(Act::Process(pid));
            }
        } else if self.process().is_some() {
            if self.focus == FILES {
                match self.files().get(self.file_row()).filter(|_| !self.file_rows().is_empty()).map(|f| f.open.clone()) {
                    Some(Some(path)) => self.enter(Open::File(path)),
                    Some(None) => self.say("Not a file"),
                    None => {}
                }
            } else if self.focus == ENVIRONMENT && !self.var_rows().is_empty() {
                let i = self.var;
                self.inside.iter_mut().for_each(|x| x.turn(i));
            }
        } else if !self.leads.is_empty() {
            self.follow();
        } else if let Some(file) = &self.file {
            if let Some(name) = file.lines.get(self.line).filter(|_| file.folder) {
                let path = file.path.join(name.trim_end_matches('/'));
                self.enter(Open::File(path));
            }
        } else if self.in_map() {
            if let Some(app) = self.selected.clone() {
                self.act(Act::Moment(app, self.map_hour()));
            }
        } else if self.page() == Some(View::Ways) {
            let chosen = Some(self.line).filter(|i| self.port_rows().contains(i));
            let Some(owner) = chosen.map(|i| self.ports()[i].owner.clone()) else { return };
            // An app may run many programs, and a script is run by one that others use too.
            let running = owner.path.and_then(|p| self.live.running(&p)).and_then(|p| self.live.find(p)).map(|p| p.2);
            let named = || {
                let apps = self.live.now.iter().flat_map(|r| &r.apps).map(|a| &a.0);
                apps.filter(|a| pages::split_name(a).0 == owner.name).max_by_key(|a| a.len()).cloned()
            };
            match named().or(running) {
                Some(app) => self.enter(Open::App(app)),
                None => self.say("Not known without root"),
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
                Some(i) => self.trace(i),
                None if self.alert_rows() > 0 => self.cleared = !self.cleared,
                None => {}
            }
        }
    }

    /// Goes to the process behind an alert. If that isn't known, to what the alert is about: a
    /// program that runs, the address, or the file. When that is gone, to the hour, with the app that was behind it.
    fn trace(&mut self, i: usize) {
        let alert = self.alerts.all[i].clone();
        if self.trace_cause(&alert) {
            return;
        }
        let program = alert.fact("Program").or(alert.fact("Starts"));
        if let Some(pid) = program.and_then(|p| self.live.running(p)) {
            return self.act(Act::Process(pid));
        }
        if let Some(pid) = alert.fact("PID").and_then(|p| p.parse().ok()).filter(|p| self.live.find(*p).is_some()) {
            return self.act(Act::Process(pid));
        }
        if let Some(to) = alert.fact("Address").and_then(|a| a.parse::<std::net::SocketAddr>().ok()) {
            return self.act(Act::Address(to.ip()));
        }
        let gone = match alert.place() {
            Some(Ok(path)) => {
                self.enter(Open::File(path));
                let at = alert.fact("Command").and_then(|c| self.file.as_ref()?.find(c));
                (self.line, self.held) = (at.unwrap_or(0), true);
                return;
            }
            Some(Err(path)) => path.file_name().map(|n| format!("Deleted: {}", n.to_string_lossy())),
            None => None,
        };
        self.show_moment(&alert);
        if let Some(gone) = gone {
            self.say(&gone);
        }
    }

    /// Esc: undoes the last step into something.
    fn back(&mut self) {
        if !self.filter.is_empty() {
            self.unsift();
        } else if self.in_tasks() && !self.tags.is_empty() {
            self.tags.clear();
        } else if let Some((ts, name, cleared)) = self.origin.take_if(|_| self.open.is_empty()) {
            self.show(View::Alerts as usize);
            self.cleared = cleared;
            self.find_alert(ts, &name);
        } else if self.focus > 0 {
            self.focus = 0;
        } else if !self.open.is_empty() {
            self.close();
        } else if let Some(range) = self.wider.take() {
            self.range = range;
        } else if self.past.is_some() {
            self.past = None;
        } else if self.view != View::Home {
            self.show(View::Home as usize);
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
    use crate::guard::Cause;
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

    /// Readings of a computer with nothing wrong, in place of those of the one that runs the test.
    fn calm(ui: &mut Ui) {
        let m = &mut ui.live.machine;
        (m.mem_total, m.mem_used, m.swap_total, m.swap_used) = (1000, 500, 0, 0);
        ui.live.spaces.clear();
        ui.live.hanging.clear();
        ui.known.clear();
        ui.trouble.clear();
        (ui.meter, ui.picked) = (Meter::Cpu, false);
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
        ui.press(Key::Char('4'));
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
        ui.press(Key::Char('4'));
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
        for key in ['1', '2', '4', 'l', 'k', '[', '-', 'g', ']', '5', '3', 'j', '4'] {
            ui.press(Key::Char(key));
            text(&mut ui);
        }
        assert_eq!(ui.past, None);
        assert!(text(&mut ui).contains("No history"));
    }

    #[test]
    fn the_same_number_goes_back() {
        let mut ui = ui(Store::open("/nonexistent"));
        // There is no page before the first one.
        ui.press(Key::Char('1'));
        assert!(ui.view == View::Home && ui.before.is_empty());
        for (key, view) in [('3', View::Ways), ('3', View::Home), ('3', View::Ways), ('4', View::History), ('4', View::Ways)] {
            ui.press(Key::Char(key));
            text(&mut ui);
            assert!(ui.view == view, "{key}");
        }
        // Ctrl-O takes the same steps back.
        ui.press(Key::Ctrl('o'));
        assert!(ui.view == View::History);
        // The page is as it was left, with its filter and row.
        ui.press(Key::Char('2'));
        ui.tick().unwrap();
        let me = std::process::id() as i32;
        for c in format!("/{me}").chars() {
            ui.press(Key::Char(c));
        }
        ui.press(Key::Enter);
        text(&mut ui);
        ui.press(Key::Char('5'));
        text(&mut ui);
        // A click on the page's name does the same.
        ui.jump(|ui| ui.act(Act::Press(Key::Char('5'))));
        text(&mut ui);
        assert_eq!((ui.view == View::Processes, ui.lines.len() < 9, ui.task), (true, true, Some(me)));
        // From a process, first to its page.
        ui.press(Key::Enter);
        text(&mut ui);
        assert_eq!(ui.process(), Some(me));
        ui.press(Key::Char('2'));
        assert!(ui.view == View::Processes && ui.open.is_empty());
        ui.press(Key::Char('2'));
        assert!(ui.view == View::Alerts);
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
        // Other tests may run programs that name this one.
        assert_eq!((ui.lines.len() < 20, ui.task), (true, Some(me)));
        ui.press(Key::Enter);
        assert_eq!(ui.process(), Some(me));
        text(&mut ui);
        ui.tick().unwrap();
        let page = text(&mut ui);
        assert!(page.contains("Threads") && page.contains("Started") && page.contains(&me.to_string()), "{page}");
        // Asks first, and Esc does nothing to the process.
        ui.press(Key::Char('x'));
        assert!(ui.mode == Mode::End && text(&mut ui).contains("SIGCONT"));
        assert_eq!(SIGNALS[ui.pick].0, "SIGTERM");
        for (key, name) in [('1', "SIGHUP"), ('9', "SIGSTOP"), ('9', "SIGKILL"), ('k', "SIGFPE")] {
            ui.press(Key::Char(key));
            assert_eq!(SIGNALS[ui.pick].0, name);
        }
        ui.press(Key::Esc);
        assert!(ui.mode == Mode::Page && ui.toast.is_none());
        ui.press(Key::Char('x'));
        ui.press(Key::Enter);
        // To itself, that means to leave in order.
        assert!(std::mem::take(&mut ui.quit));
        ui.press(Key::Esc);
        assert_eq!((ui.process(), ui.task), (None, Some(me)));
        ui.press(Key::Char('t'));
        assert!(text(&mut ui).contains("└─"));
    }

    #[test]
    fn walks_a_family_and_what_a_process_has() {
        let mut ui = ui(Store::open("/nonexistent"));
        ui.size = (120, 40);
        let me = std::process::id() as i32;
        let mut child = std::process::Command::new("sleep").arg("60").env("RASD_A", "hush").spawn().unwrap();
        let kid = child.id() as i32;
        ui.press(Key::Char('2'));
        text(&mut ui);
        ui.tick().unwrap();
        ui.act(Act::Process(me));
        text(&mut ui);
        // From itself down to the child, in and back.
        assert_eq!(ui.kin(), Some(me));
        ui.act(Act::Kin(kid));
        assert_eq!((ui.kin(), ui.chosen()[0].0), (Some(kid), kid));
        ui.press(Key::Enter);
        let page = text(&mut ui);
        assert_eq!(ui.process(), Some(kid));
        assert!(page.contains("Tree") && page.contains("Environment") && page.contains(&me.to_string()), "{page}");
        // The child runs in the same cgroup, whose unit is at the end of the path, cut or not.
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let unit: String = cgroup.trim_end().chars().rev().take(20).collect();
        let unit: String = unit.chars().rev().collect();
        assert!(page.lines().any(|l| l.contains("cgroup ") && l.trim_end().ends_with(&unit)), "{page}");
        // Values stay hidden until someone asks, and again as soon as the line changes.
        // Tab goes to the other half and back, and h and l go around within it.
        ui.press(Key::Tab);
        let from = ui.focus;
        let around: Vec<usize> = (0..4).map(|_| { ui.press(Key::Char('l')); ui.focus }).collect();
        assert!(from > 0 && around[3] == from && !around.contains(&0), "{around:?}");
        ui.act(Act::Focus(LINKS));
        ui.press(Key::Left);
        text(&mut ui);
        ui.press(Key::Tab);
        assert_eq!(ui.focus, 0);
        ui.press(Key::Tab);
        let page = text(&mut ui);
        assert!(ui.focus == ENVIRONMENT && page.contains("***") && !page.contains("hush"), "{page}");
        let i = ui.vars().iter().position(|v| v == "RASD_A").unwrap();
        ui.act(Act::Var(i));
        assert!(!text(&mut ui).contains("hush"));
        ui.press(Key::Enter);
        assert!(text(&mut ui).contains("hush"));
        ui.press(Key::Char(if i == 0 { 'j' } else { 'k' }));
        assert!(!text(&mut ui).contains("hush"));
        ui.act(Act::Var(i));
        ui.press(Key::Enter);
        ui.press(Key::Char('h'));
        assert!(ui.focus == FILES && !text(&mut ui).contains("hush"));
        // The folder it is in opens, and closing that comes back to its line.
        ui.press(Key::Enter);
        assert!(matches!(ui.open.last(), Some(Open::File(_))));
        text(&mut ui);
        ui.press(Key::Esc);
        text(&mut ui);
        assert_eq!((ui.process(), ui.focus, ui.file_row()), (Some(kid), FILES, 0));
        ui.press(Key::Ctrl('o'));
        ui.press(Key::Ctrl('o'));
        text(&mut ui);
        assert_eq!(ui.process(), Some(kid));
        ui.press(Key::Ctrl('o'));
        text(&mut ui);
        assert_eq!((ui.process(), ui.kin()), (Some(me), Some(kid)));
        child.kill().unwrap();
        child.wait().unwrap();
        ui.tick().unwrap();
        text(&mut ui);
        assert_eq!(ui.kin(), Some(me));
    }

    #[test]
    fn tags_and_pauses() {
        let mut ui = ui(Store::open("/nonexistent"));
        ui.size = (120, 40);
        ui.press(Key::Char('2'));
        text(&mut ui);
        ui.tick().unwrap();
        text(&mut ui);
        // Others may end while this runs.
        for pid in [std::process::id() as i32, 1] {
            (ui.task, ui.held) = (Some(pid), true);
            text(&mut ui);
            ui.press(Key::Char(' '));
        }
        assert!(ui.tags.len() == 2 && text(&mut ui).contains("2 tagged"));
        // Both keys are about all of them, and leaving the box does nothing.
        for (key, mode) in [('x', Mode::End), ('n', Mode::Nice)] {
            ui.press(Key::Char(key));
            assert!(ui.mode == mode && ui.targets.len() == 2 && text(&mut ui).contains("2 processes"));
            ui.press(Key::Esc);
        }
        ui.press(Key::Char('n'));
        for (key, nice) in [('1', 1), ('5', 15), ('9', 9), ('-', 9), ('5', -5), ('k', -6)] {
            ui.press(Key::Char(key));
            assert_eq!(NICE.start + ui.pick as i32, nice);
        }
        let page = text(&mut ui);
        assert!(page.contains("▲") && page.contains("Runs before others"), "{page}");
        // The arrows can be clicked, and stop at the ends.
        ui.act(Act::Press(Key::Down));
        assert_eq!((NICE.start + ui.pick as i32, ui.mode == Mode::Nice), (-5, true));
        for _ in 0..50 {
            ui.press(Key::Wheel(1));
        }
        assert_eq!(NICE.start + ui.pick as i32, 19);
        assert!(text(&mut ui).contains("Gives way to others"));
        ui.press(Key::Esc);
        // What has the number of a tagged one by now isn't tagged.
        let pid = *ui.tags.keys().next().unwrap();
        ui.tags.get_mut(&pid).unwrap().0 += 1;
        text(&mut ui);
        assert_eq!(ui.tags.len(), 1);
        ui.press(Key::Esc);
        assert!(ui.tags.is_empty());
        // One that ended stays in a paused list, but nothing can be opened or done there.
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let kid = child.id() as i32;
        ui.tick().unwrap();
        text(&mut ui);
        ui.press(Key::Char('p'));
        child.kill().unwrap();
        child.wait().unwrap();
        ui.tick().unwrap();
        assert!(text(&mut ui).contains("Paused") && ui.live.tasks.iter().any(|t| t.pid == kid));
        ui.act(Act::Process(kid));
        assert_eq!((ui.process(), ui.toast.as_ref().map(|t| &*t.0)), (None, Some("Ended")));
        ui.press(Key::Char('p'));
        assert!(!text(&mut ui).contains("Paused") && !ui.live.tasks.iter().any(|t| t.pid == kid));
        // Another page goes on.
        ui.press(Key::Char('p'));
        ui.press(Key::Char('1'));
        text(&mut ui);
        assert!(!ui.still);
    }

    #[test]
    fn filters_every_list() {
        let mut ui = ui(Store::open("/nonexistent"));
        ui.size = (120, 40);
        use crate::ways::firewall::Access;
        let port = |port, name: &str, reach| outside::Port {
            tcp: true, port, addr: "any".into(), reach, access: (reach != Reach::Local).then_some(Access::Open),
            owner: crate::ways::ports::Owner { name: name.into(), path: None, pid: None },
        };
        use crate::ways::ports::Reach;
        let ports = vec![port(8765, "web", Reach::Local), port(80, "web", Reach::Network), port(1080, "x", Reach::Network)];
        ui.view = View::Ways;
        ui.outside.ways = Some(outside::Ways { ports, ..Default::default() });
        for (text, rows) in [("web", vec![0, 1]), (":80", vec![1]), ("80", vec![1, 2]), ("open web", vec![1]), (":87", vec![0]), ("zz", vec![])] {
            ui.sift(0, Has::Ports, text);
            assert_eq!(ui.port_rows(), rows, "{text}");
        }
        // Nothing happens without a row.
        ui.choose();
        assert!(ui.open.is_empty() && ui.toast.is_none());
        ui.outside.ways = None;

        // Variables are found by name, never by value.
        let mut child = std::process::Command::new("sleep").arg("60").env_clear().env("AA", "hush").env("BB", "1").spawn().unwrap();
        ui.press(Key::Char('2'));
        text(&mut ui);
        ui.tick().unwrap();
        text(&mut ui);
        ui.act(Act::Process(child.id() as i32));
        ui.act(Act::Focus(ENVIRONMENT));
        text(&mut ui);
        for c in "/hush".chars() {
            ui.press(Key::Char(c));
        }
        let page = text(&mut ui);
        assert!(ui.var_rows().is_empty() && page.contains("0 of 2") && page.contains("No matches"), "{page}");
        ui.press(Key::Ctrl('u'));
        ui.press(Key::Char('b'));
        assert!(text(&mut ui).contains("1 of 2") && ui.var_rows() == [1]);
        ui.press(Key::Enter);
        text(&mut ui);
        assert_eq!((ui.mode == Mode::Page, ui.var), (true, 1));
        // The filter stays with its list, and goes when another one gets one.
        ui.press(Key::Char('h'));
        text(&mut ui);
        assert!(ui.focus == FILES && ui.sieve(ENVIRONMENT).is_some() && ui.sieve(FILES).is_none());
        ui.press(Key::Char('/'));
        assert!(ui.sieve(ENVIRONMENT).is_none() && ui.mode == Mode::Filter);
        ui.press(Key::Esc);
        ui.press(Key::Esc);
        ui.press(Key::Esc);
        assert_eq!(ui.process(), None);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn filters_by_user() {
        let mut ui = ui(Store::open("/nonexistent"));
        ui.press(Key::Char('2'));
        text(&mut ui);
        ui.tick().unwrap();
        text(&mut ui);
        let me = std::process::id() as i32;
        let user = ui.live.tasks.iter().find(|t| t.pid == me).unwrap().user.to_string();
        for (filter, there) in [(format!("@{user}"), true), (format!("@{user} {me}"), true), ("@nobody-here".into(), false), ("@".into(), true)] {
            ui.sift(0, Has::Users, &filter);
            text(&mut ui);
            let all: Vec<&Task> = ui.lines.iter().map(|l| &ui.live.tasks[l.task]).collect();
            assert_eq!(all.iter().any(|t| t.pid == me), there, "{}", ui.filter);
            assert!(ui.filter == "@" || all.iter().all(|t| *t.user == *user));
        }
    }

    #[test]
    fn keeps_to_the_process_it_shows() {
        let mut ui = ui(Store::open("/nonexistent"));
        let me = std::process::id() as i32;
        // From a page without processes and back.
        for view in ['1', '4', '3', '5'] {
            ui.press(Key::Char(view));
            ui.prepare();
            ui.act(Act::Process(me));
            assert_eq!(ui.process(), Some(me));
            ui.press(Key::Char('x'));
            assert_eq!(ui.targets.first().map(|e| e.0), Some(me));
            ui.press(Key::Esc);
            ui.press(Key::Esc);
            assert!(ui.open.is_empty() && ui.lines.is_empty());
        }
        // Another one that has the number of one that ended.
        ui.open.push(Open::Process(me, 1, "old".into()));
        ui.prepare();
        ui.press(Key::Char('x'));
        assert!(ui.mode == Mode::Page && ui.targets.is_empty());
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
        calm(&mut ui);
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
        ui.press(Key::Char('4'));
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
        ui.press(Key::Char('4'));
        ui.sort = NET;
        ui.go(ts - 3 * HOUR);
        assert!(text(&mut ui).contains("n/a"));
        ui.act(Act::Open("brave".into()));
        ui.range = ALL;
        let page = text(&mut ui);
        for part in ["50% measured", "14.2 MB", "203.0.113.7", "tcp 443", "5.1 MB in", "1.0 MB out"] {
            assert!(page.contains(part), "{part} is not in:\n{page}");
        }
        // The connections are the next section, and an address opens with what is known about it.
        ui.press(Key::Tab);
        assert!(ui.in_links() && ui.focus == LINKS);
        ui.press(Key::Enter);
        let page = text(&mut ui);
        for part in ["203.0.113.7  internet", "First", "Alerts", "brave", "tcp 443 https", "1.0 MB out"] {
            assert!(page.contains(part), "{part} is not in:\n{page}");
        }
        ui.press(Key::Enter);
        assert!(ui.app().is_some_and(|a| **a == *"brave"));
        ui.press(Key::Esc);
        assert!(matches!(ui.open.last(), Some(Open::Address(_))));
        ui.press(Key::Esc);
        assert!(ui.app().is_some() && ui.in_links());
        // Too low for connections, so they can't have the keys.
        ui.size.1 = 18;
        ui.prepare();
        assert_eq!(ui.focus, 0);
        ui.press(Key::Tab);
        assert_eq!(ui.focus, 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn moves_between_sections() {
        let (dir, store) = history("sections", 24 * 20);
        let mut ui = ui(store);
        ui.size = (150, 50);
        calm(&mut ui);
        for view in ['1', '2', '4', '3', '5'] {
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
        ui.act(Act::View(0));
        ui.press(Key::Tab);
        ui.press(Key::Char('j'));
        assert_eq!(ui.meter, Meter::Memory);
        ui.press(Key::Enter);
        assert_eq!((ui.sort, ui.focus), (1, 0));
        // The heat map opens an app at an hour, and Esc comes back to the same place.
        ui.press(Key::BackTab);
        ui.prepare();
        assert!(ui.in_map());
        for key in ['h', 'h', 'l', 'h', 'k', 'j'] {
            ui.press(Key::Char(key));
        }
        let (app, hour) = (ui.selected.clone().unwrap(), hour_of(ui.clock) - 2 * HOUR);
        ui.press(Key::Enter);
        assert!(ui.app() == Some(&app) && (ui.range, ui.past) == (DAYS, Some(hour)));
        ui.press(Key::Esc);
        ui.prepare();
        assert_eq!((ui.in_map(), ui.map_hour(), ui.past, ui.selected.as_ref()), (true, hour, None, Some(&app)));
        ui.press(Key::Char('4'));
        ui.range = YEAR;
        ui.prepare();
        ui.act(Act::Moment("brave".into(), when::month_start(ui.clock, 0)));
        assert_eq!((ui.range, ui.past), (MONTH, None));
        ui.press(Key::Esc);
        assert_eq!((ui.range, ui.past, ui.focus), (YEAR, None, 1));
        // Back through the places that led here, and forth again.
        ui.before.clear();
        ui.press(Key::Char('1'));
        ui.prepare();
        for key in ['j', 'j'] {
            ui.press(Key::Char(key));
        }
        let app = ui.selected.clone();
        ui.press(Key::Enter);
        ui.prepare();
        ui.press(Key::Char('5'));
        ui.prepare();
        let mut go = |c, view, open, n: usize| {
            ui.press(Key::Ctrl(c));
            ui.prepare();
            assert_eq!((ui.view, ui.app().is_some(), ui.before.len()), (view, open, n));
        };
        go('o', View::Home, true, 2);
        go('o', View::Home, false, 1);
        go('o', View::History, false, 0);
        go('o', View::History, false, 0);
        go('i', View::Home, false, 1);
        assert_eq!((ui.cursor, &ui.selected), (2, &app));
        // Tab only changes the section. A new way drops the places ahead.
        ui.press(Key::Tab);
        assert_eq!((ui.view, ui.after.len()), (View::Home, 2));
        ui.press(Key::Char('2'));
        assert!(ui.after.is_empty() && ui.before.len() == 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shows_ways_in() {
        let mut ui = ui(Store::open("/nonexistent"));
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = open.local_addr().unwrap().port();
        ui.size = (120, 200);
        ui.press(Key::Char('3'));
        let start = Instant::now();
        while !text(&mut ui).contains("USB") && start.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(SOON);
        }
        let page = text(&mut ui);
        let line = page.lines().find(|l| l.contains(&format!("tcp {port:>5}"))).unwrap_or_else(|| panic!("{page}"));
        assert!(line.contains("127.0.0.1") && line.contains("local"), "{line}");
        ui.line = ui.outside.ways.as_ref().unwrap().ports.iter().position(|p| p.port == port).unwrap();
        ui.press(Key::Enter);
        assert!(ui.app().is_some());
        ui.press(Key::Esc);
        assert_eq!((ui.view, ui.app()), (View::Ways, None));
    }

    #[test]
    fn shows_alerts() {
        let (dir, store) = history("alerts", 5);
        let ts = hour_of(time::now()) - 2 * HOUR;
        let mut ui = ui(store);
        ui.size = (120, 30);
        ui.press(Key::Char('5'));
        let page = text(&mut ui);
        assert!(page.contains("Nothing is watched"), "{page}");
        std::fs::create_dir_all(dir.join("guard")).unwrap();
        let lines = format!("{}\tStartup\told one\n{ts}\tPrograms\tnew one\n", ts - HOUR);
        std::fs::write(dir.join("guard/findings"), lines).unwrap();
        std::fs::write(dir.join("guard/status"), "Programs\tonly yours\n").unwrap();
        ui.history.recording = true;
        ui.alerts.refresh(&dir, ui.clock);
        let page = text(&mut ui);
        assert!(page.contains("5 Alerts 2") && !page.contains("only yours"), "{page}");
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
        // Back to the same one.
        ui.press(Key::Esc);
        assert_eq!((ui.view, ui.alert), (View::Alerts, 1));
        // A program that still runs is shown itself.
        let me = std::env::current_exe().unwrap();
        ui.alerts.all[1].facts = vec![("Program", me.display().to_string())];
        ui.press(Key::Enter);
        // The newest one, which is another run of these tests if there are several.
        assert!(ui.process().is_some());
        ui.press(Key::Esc);
        assert_eq!((ui.page(), ui.alert), (Some(View::Alerts), 1));
        ui.press(Key::Char('1'));
        // Seen by now.
        assert_eq!(ui.alerts.news().0, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn goes_to_the_cause_of_an_alert() {
        let (dir, store) = history("cause", 100);
        let mut ui = ui(store);
        let mut child = std::process::Command::new("sleep").arg("3141.59").spawn().unwrap();
        let (me, pid) = (std::process::id() as i32, child.id() as i32);
        ui.tick().unwrap();
        std::fs::create_dir_all(dir.join("guard")).unwrap();
        let finding = format!("{}\tPrograms\t/tmp/x/sleep was started from a folder for temporary files", ui.clock - 60);
        std::fs::write(dir.join("guard/findings"), format!("{finding}\n")).unwrap();
        let cause = crate::guard::cause_of(pid).unwrap();
        std::fs::write(dir.join("guard/causes"), cause.line(&finding)).unwrap();
        ui.press(Key::Char('5'));
        ui.alerts.refresh(&dir, ui.clock);
        let page = text(&mut ui);
        assert!(page.contains(&format!("{} {pid}, running", cause.name)), "{page}");
        ui.press(Key::Enter);
        assert_eq!(ui.process(), Some(pid));
        ui.press(Key::Esc);

        // Another process with its id isn't it.
        let other = Cause { start: cause.start - 1, ..cause.clone() };
        std::fs::write(dir.join("guard/causes"), other.line(&finding) + &other.end_line(ui.clock)).unwrap();
        ui.alerts.changed_for_test();
        ui.alerts.refresh(&dir, ui.clock);
        assert!(ui.alerts.all[0].cause.as_ref().is_some_and(|c| c.ended == Some(ui.clock)));
        ui.press(Key::Enter);
        let page = text(&mut ui);
        assert!(ui.process().is_none() && page.contains("Ended") && page.contains("Related"), "{page}");
        assert!(page.contains(&format!("{} {pid}", cause.name)) && page.contains(&me.to_string()), "{page}");
        // A parent that still runs opens, and going back comes to its line.
        let at = ui.leads.iter().position(|l| l.text.ends_with(&format!(" {me}"))).unwrap();
        ui.act(Act::Line(at));
        ui.press(Key::Enter);
        assert_eq!(ui.process(), Some(me));
        ui.press(Key::Esc);
        text(&mut ui);
        assert_eq!((ui.leads.is_empty(), ui.line), (false, at));
        // The way on that is selected first is the moment, and from there it goes back to the list.
        ui.press(Key::Esc);
        ui.press(Key::Enter);
        ui.press(Key::Enter);
        assert!(ui.view == View::History);
        ui.press(Key::Esc);
        assert_eq!(ui.page(), Some(View::Alerts));
        // Nothing to filter there, and nothing to break.
        ui.press(Key::Enter);
        for key in [Key::Char('/'), Key::Char('G'), Key::Tab, Key::Char('x'), Key::Char('k')] {
            ui.press(key);
            text(&mut ui);
        }
        child.kill().unwrap();
        child.wait().unwrap();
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
        let ts = hour_of(time::now()) - HOUR;
        let talk = |i: u8| Talk {
            app: ["brave", "service:docker"][i as usize % 2].into(),
            peer: Peer { addr: [10, 0, 0, i / 3].into(), port: i as u16, udp: i.is_multiple_of(3), incoming: i.is_multiple_of(5) },
            bytes: [i as u64 * 999, 5],
        };
        std::fs::create_dir_all(dir.join("talks")).unwrap();
        let file = dir.join("talks").join(data::file_name(ts)[..10].to_string() + ".rasd");
        std::fs::write(file, log::encode(&[(ts, (0..60).map(talk).collect())], 3).unwrap()).unwrap();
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
        let chars: Vec<char> = "jkhlgG12345[]-+tr/:?, aoné9xX".chars().collect();
        for i in 0..3000 {
            if i % 20 == 0 {
                ui.size = (1 + random(200) as i32, 1 + random(70) as i32);
            }
            let canvas = pages::draw(&ui);
            assert_eq!(canvas.cells.len() as i32, ui.size.0 * ui.size.1);
            let mut point = || (random(ui.size.0 as usize) as i32, random(ui.size.1 as usize) as i32);
            canvas.selected(point(), point());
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
