//! The full-screen interface. One selected moment, now or an hour in the past, is what every
//! page shows.

mod canvas;
mod config;
mod data;
mod pages;
mod term;
mod theme;
mod when;

use crate::row::App;
use crate::store::Store;
use crate::time;
use config::{Config, SWITCHES};
use data::{Alerts, DAY, HOUR, NET, History, Live, Uses, app_uses, hour_of, midnight};
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Now,
    Usage,
    History,
    Alerts,
}
const VIEWS: [(View, &str); 4] =
    [(View::Now, "Now"), (View::Usage, "Usage"), (View::History, "History"), (View::Alerts, "Alerts")];
const RANGES: [&str; 5] = ["Today", "Week", "Month", "Year", "All"];
const METRICS: [&str; 4] = ["processor", "memory", "disk", "network"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Page,
    Filter,
    /// The box that goes to anything.
    Go,
    Time,
    Help,
    Settings,
}

/// What a click or a choice does.
#[derive(Clone)]
pub enum Act {
    Press(Key),
    View(usize),
    Select(App),
    Open(App),
    Sort(usize),
    Range(usize),
    At(i64),
    Alert(usize),
    Theme(&'static str),
    Setting(usize),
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
    Time,
}

struct Ui {
    live: Live,
    history: History,
    config: Config,
    config_path: Option<PathBuf>,
    theme: Theme,
    /// The colors of the terminal, if it told them.
    own: Option<theme::Palette>,
    /// The clock, and the hour being looked at if it isn't the present.
    clock: i64,
    past: Option<i64>,
    view: View,
    open: Option<App>,
    /// The selected app, and its place, which is kept when the app goes away.
    selected: Option<App>,
    cursor: usize,
    /// The apps in the current list, in order.
    list: Vec<(App, Uses)>,
    /// What to sort and draw by.
    metric: usize,
    alerts: Alerts,
    /// The chosen alert.
    alert: usize,
    range: usize,
    filter: String,
    mode: Mode,
    input: String,
    pick: usize,
    /// The section that has the keys, and the place in it. 0 is the main list.
    focus: usize,
    spot: Option<(i32, i32)>,
    /// After a first `g`.
    g: bool,
    toast: Option<(String, Instant)>,
    size: (i32, i32),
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
            let on = ui.config.on[config::MOTION] && term.true_color;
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
        let mut canvas = Some(canvas);
        for key in term.read(wait)? {
            match key {
                Key::Ctrl('z') => term.suspend()?,
                Key::Ctrl('l') => term.forget(),
                Key::Click(x, y) => {
                    // After one click, the picture is out of date until it is drawn again.
                    if let Some(act) = canvas.take().and_then(|c| c.into_hit(x, y)) {
                        ui.act(act);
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
            view: View::Now,
            open: None,
            selected: None,
            cursor: 0,
            list: Vec::new(),
            metric: 0,
            alerts: Alerts::default(),
            alert: 0,
            range: 2,
            filter: String::new(),
            mode: Mode::Page,
            input: String::new(),
            pick: 0,
            focus: 0,
            spot: None,
            g: false,
            toast: None,
            size: (80, 24),
            quit: false,
        }
    }

    /// What has to change for the page to fade into another one.
    fn scene(&self) -> (View, bool, Mode) {
        let mode = if self.mode == Mode::Filter { Mode::Page } else { self.mode };
        (self.view, self.open.is_some(), mode)
    }

    fn tick(&mut self) -> io::Result<()> {
        self.clock = time::now();
        self.live.tick()?;
        self.history.refresh(self.clock);
        let new = self.alerts.refresh(self.history.store.dir());
        // The top shows what is new, and any other place keeps its alert.
        if self.alert > 0 {
            self.alert += new;
        }
        self.alert = self.alert.min(self.alerts.found.len().saturating_sub(1));
        self.toast.take_if(|t| t.1.elapsed() > Duration::from_secs(6));
        Ok(())
    }

    /// The hour being looked at.
    fn at(&self) -> i64 {
        self.past.unwrap_or(hour_of(self.clock))
    }

    /// The stretch of time chosen on the usage page, and the last moment of it to look at.
    fn stretch(&self) -> (i64, i64, i64) {
        let until = self.at() + HOUR;
        let first = self.history.first().map_or(self.at(), |t| midnight(t, 0));
        let today = midnight(self.at(), 0);
        let from = match self.range {
            0 => return (today, midnight(self.at(), 1), until),
            1 => midnight(self.at(), -6),
            2 => midnight(self.at(), -29),
            3 => midnight(self.at(), -364),
            _ => first,
        };
        // Time before the first record would only be empty.
        (hour_of(from.max(first).min(today)), until, until)
    }

    fn usage(&self) -> &data::Usage {
        let (from, to, until) = self.stretch();
        self.history.usage_for(from, to, until)
    }

    fn matches(&self, app: &str) -> bool {
        self.filter.is_empty() || app.to_lowercase().contains(&self.filter.to_lowercase())
    }

    /// Brings everything that a page needs up to date with what was chosen.
    fn prepare(&mut self) {
        self.history.look_at(self.at());
        if self.view == View::Usage || self.open.is_some() {
            let (from, to, until) = self.stretch();
            self.history.add_up(from, to, until);
            if self.open.is_some() {
                self.history.listen(from, until);
            }
            // Most stretches are ready right away, which avoids a flash of half an answer.
            if !self.history.usage_for(from, to, until).is_done() {
                self.history.work(SLICE);
            }
        }
        let mut list: Vec<(App, Uses)> = match self.view {
            View::Usage => {
                let usage = self.usage();
                usage.apps.iter().map(|(a, u)| {
                    let mem = if u.secs > 0.0 { u.sum[1] / u.secs } else { 0.0 };
                    (a.clone(), [u.threads, mem, u.sum[2], u.sum[NET]])
                }).filter(|(_, u)| u[self.metric] > 0.0).collect()
            }
            _ => {
                let row = match self.past {
                    Some(at) => self.history.around.row(at),
                    None => self.live.now.as_ref(),
                };
                row.map_or(Vec::new(), |row| {
                    let secs = if self.past.is_some() { 1.0 } else { row.secs.max(1) as f64 };
                    let per = |u: Uses| [u[0], u[1], u[2] / secs, u[NET] / secs];
                    row.apps.iter().map(|(a, c)| (a.clone(), per(app_uses(row, c)))).collect()
                })
            }
        };
        list.retain(|(app, u)| u.iter().any(|v| *v > 0.0) && self.matches(app));
        let k = self.metric;
        list.sort_by(|(a, x), (b, y)| {
            y[k].total_cmp(&x[k]).then(y[1].total_cmp(&x[1])).then_with(|| a.cmp(b))
        });
        self.list = list;
        // The selection follows its app when the order changes, except from the top, where people
        // want to see what is on top.
        if self.cursor == 0 && self.open.is_none() {
            self.selected = None;
        }
        let place = self.list.iter().position(|(a, _)| Some(a) == self.selected.as_ref());
        self.cursor = place.unwrap_or(self.cursor.min(self.list.len().saturating_sub(1)));
        if place.is_none() && self.open.is_none() {
            self.selected = self.list.get(self.cursor).map(|(a, _)| a.clone());
        }
        let watched = self.open.as_ref().or(self.selected.as_ref());
        let watching = self.past.is_none() && !matches!(self.view, View::History | View::Alerts);
        self.live.watch(watched.filter(|_| watching));
    }

    fn say(&mut self, text: &str) {
        self.toast = Some((text.into(), Instant::now()));
    }

    fn act(&mut self, act: Act) {
        match act {
            Act::Press(key) => self.press(key),
            Act::View(i) => self.show(i),
            Act::Select(app) if self.selected.as_ref() == Some(&app) => self.enter(app),
            Act::Select(app) => {
                self.cursor = self.list.iter().position(|r| r.0 == app).unwrap_or(0);
                self.selected = Some(app);
            }
            Act::Open(app) => {
                self.filter.clear();
                self.enter(app);
            }
            Act::Sort(i) => self.metric = i,
            Act::Alert(i) => self.alert = i,
            Act::Range(i) => self.range = i,
            Act::At(ts) => self.go(ts),
            Act::Theme(name) => {
                self.set_theme(name);
                self.save("theme");
            }
            Act::Setting(i) => {
                self.pick = i;
                self.turn(1);
            }
            Act::Show(overlay) => {
                self.mode = match overlay {
                    Overlay::Help => Mode::Help,
                    Overlay::Settings => Mode::Settings,
                    Overlay::Time => Mode::Time,
                };
                (self.pick, self.input) = (0, String::new());
            }
            Act::Go(act) => {
                self.mode = Mode::Page;
                self.act(*act);
            }
            Act::Nothing => {}
        }
    }

    fn show(&mut self, view: usize) {
        self.view = VIEWS[view % VIEWS.len()].0;
        self.open = None;
        self.focus = 0;
        self.filter.clear();
        self.cursor = 0;
        self.selected = None;
    }

    fn enter(&mut self, app: App) {
        self.selected = Some(app.clone());
        self.open = Some(app);
        self.focus = 0;
        if matches!(self.view, View::History | View::Alerts) {
            self.view = View::Now;
        }
    }

    /// Goes to the hour of `ts`, within what was recorded.
    fn go(&mut self, ts: i64) {
        let Some(first) = self.history.first() else {
            return self.say("No history");
        };
        if ts < first {
            self.say(&format!("History starts {}", when::full(first)));
        }
        let ts = hour_of(ts.max(first));
        self.past = (ts < hour_of(self.clock)).then_some(ts);
    }

    fn go_days(&mut self, days: i64) {
        self.go(when::days_from(self.at(), days));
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
            self.save("theme");
        } else if let Some(on) = self.config.on.get_mut(self.pick - 1) {
            *on = !*on;
            self.save(SWITCHES[self.pick - 1].0);
        }
    }

    fn save(&mut self, name: &str) {
        let Some(path) = self.config_path.clone() else { return };
        if let Err(e) = self.config.save(&path, name) {
            self.say(&format!("Not saved: {}: {e}", path.display()));
        }
    }

    fn press(&mut self, key: Key) {
        if key == Key::Ctrl('c') {
            // Leaves what is open first, as people press it to get out of things.
            match self.mode {
                Mode::Page => self.quit = true,
                _ => self.mode = Mode::Page,
            }
            return;
        }
        match self.mode {
            Mode::Page => self.page_key(key),
            Mode::Filter | Mode::Go | Mode::Time => self.typing_key(key),
            Mode::Help => match key {
                Key::Char('j') | Key::Down | Key::Wheel(1) => {
                    self.pick = (self.pick + 1).min(pages::help_hidden(self.size));
                }
                Key::Char('k') | Key::Up | Key::Wheel(_) => self.pick = self.pick.saturating_sub(1),
                Key::Click(..) => {}
                _ => self.mode = Mode::Page,
            },
            Mode::Settings => {
                let n = SWITCHES.len() + 1;
                match key {
                    Key::Char('j') | Key::Down | Key::Tab => self.pick = (self.pick + 1) % n,
                    Key::Char('k') | Key::Up | Key::BackTab => self.pick = (self.pick + n - 1) % n,
                    Key::Char('l' | ' ') | Key::Right | Key::Enter => self.turn(1),
                    Key::Char('h') | Key::Left => self.turn(-1),
                    Key::Char('q' | ',') | Key::Esc => self.mode = Mode::Page,
                    _ => {}
                }
            }
        }
    }

    fn typing_key(&mut self, key: Key) {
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
            Key::Down | Key::Ctrl('n' | 'j') | Key::Tab | Key::Wheel(1) => self.pick += 1,
            Key::Up | Key::Ctrl('p' | 'k') | Key::BackTab | Key::Wheel(_) => {
                self.pick = self.pick.saturating_sub(1);
            }
            Key::Enter => match self.mode {
                Mode::Go => {
                    let mut items = self.places();
                    self.mode = Mode::Page;
                    if self.pick < items.len() {
                        self.act(items.swap_remove(self.pick).2);
                    }
                    return;
                }
                Mode::Time => {
                    if let Some(ts) = when::parse(&self.input, self.clock) {
                        self.mode = Mode::Page;
                        self.go(ts);
                    }
                    return;
                }
                _ => self.mode = Mode::Page,
            },
            _ => {}
        }
        match self.mode {
            Mode::Filter => {
                self.filter = self.input.trim().into();
                if matches!(key, Key::Down | Key::Up | Key::Ctrl('n' | 'p') | Key::Wheel(_)) {
                    self.step(if matches!(key, Key::Down | Key::Ctrl('n') | Key::Wheel(1)) { 1 } else { -1 });
                }
            }
            Mode::Go => self.pick = self.pick.min(self.places().len().saturating_sub(1)),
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
        let mut moments = vec![("Now".to_string(), self.clock)];
        if let Some((ts, h)) = self.busiest(self.clock - 7 * DAY) {
            moments.push((format!("Week peak, {}", when::full(ts)), h.peak_ts));
        }
        moments.push(("Yesterday".into(), when::days_from(hour_of(self.clock), -1)));
        moments.push(("Last week".into(), when::days_from(hour_of(self.clock), -7)));
        // A moment that can be read as a time is one, whatever else matches.
        let typed = when::parse(&self.input, self.clock).filter(|_| self.mode == Mode::Go);
        all.extend(apps.iter().map(|a| (a.to_string(), "app", Act::Open((*a).clone()))));
        all.extend(moments.into_iter().map(|(n, ts)| (n, "time", Act::At(ts))));
        all.push(("Time".into(), "time", Act::Show(Overlay::Time)));
        all.extend(theme::NAMES.iter().map(|n| (format!("Theme {n}"), "setting", Act::Theme(n))));
        all.push(("Settings".into(), "setting", Act::Show(Overlay::Settings)));
        all.push(("Keys".into(), "help", Act::Show(Overlay::Help)));
        let wanted = self.input.trim().to_lowercase();
        let mut found: Vec<(u8, _)> =
            all.into_iter().filter_map(|p| Some((fits(&p.0.to_lowercase(), &wanted)?, p))).collect();
        found.sort_by_key(|f| f.0);
        let typed = typed.map(|ts| (when::full(ts), "time", Act::At(ts)));
        typed.into_iter().chain(found.into_iter().map(|f| f.1)).collect()
    }

    /// The hour since `from` with the most work, up to the one before the current.
    fn busiest(&self, from: i64) -> Option<(i64, &data::Hour)> {
        let hours = self.history.hours.range(from..hour_of(self.clock).max(from));
        hours.map(|(ts, h)| (*ts, h)).max_by(|a, b| a.1.uses[0].total_cmp(&b.1.uses[0]))
    }

    /// Moves the selection.
    fn step(&mut self, by: i64) {
        let last = self.list.len().saturating_sub(1) as i64;
        self.cursor = (self.cursor as i64).saturating_add(by).clamp(0, last) as usize;
        self.selected = self.list.get(self.cursor).map(|(a, _)| a.clone());
    }

    /// Handles a key that moves between sections, or within one other than the main list.
    fn section_key(&mut self, key: Key) -> bool {
        let to_other = matches!(key, Key::Tab | Key::BackTab);
        if self.focus == 0 && !to_other {
            return false;
        }
        // What is on the screen depends on its size, so the picture itself is what to ask.
        let page = pages::draw(self);
        if to_other {
            let all = page.panes();
            let i = all.iter().position(|p| *p == self.focus).unwrap_or(0);
            let by = if key == Key::Tab { 1 } else { all.len() - 1 };
            (self.focus, self.spot) = (all[(i + by) % all.len()], None);
            return true;
        }
        let Some(at) = pages::spot(self, &page) else {
            // The window became too small for this section.
            self.focus = 0;
            return false;
        };
        let to = match key {
            Key::Char('h') | Key::Left => (-1, 0),
            Key::Char('l') | Key::Right => (1, 0),
            Key::Char('j') | Key::Down => (0, 1),
            Key::Char('k') | Key::Up => (0, -1),
            Key::Enter => {
                // A chosen hour moves to where the present was, and the mark goes with it.
                self.spot = if matches!(at.act, Act::At(_)) { None } else { Some((at.x, at.y)) };
                self.act(at.act);
                return true;
            }
            Key::Esc | Key::Backspace => {
                self.focus = 0;
                return true;
            }
            _ => return false,
        };
        let next = pages::beside(&page, &at, to).unwrap_or(at);
        self.spot = Some((next.x, next.y));
        true
    }

    fn page_key(&mut self, key: Key) {
        let g = std::mem::take(&mut self.g);
        self.toast = None;
        if self.section_key(key) {
            return;
        }
        let half = (self.size.1 / 3).max(3) as i64;
        let last_alert = self.alerts.found.len().saturating_sub(1) as i64;
        let history = self.view == View::History && self.open.is_none();
        let alerts = self.view == View::Alerts && self.open.is_none();
        let choose = |i: usize, by: i64| (i as i64).saturating_add(by).clamp(0, last_alert) as usize;
        match key {
            Key::Char('q') => self.quit = true,
            Key::Char(c @ '1'..='4') => self.show(c as usize - '1' as usize),
            // On the calendar, down is a day and right is a week.
            Key::Char('j') | Key::Down if history => self.go_days(1),
            Key::Char('k') | Key::Up if history => self.go_days(-1),
            Key::Char('l') | Key::Right if history => self.go_days(7),
            Key::Char('h') | Key::Left if history => self.go_days(-7),
            Key::Wheel(by) if history => self.go_days(by as i64),
            Key::Char('L') if history => self.years(1),
            Key::Char('H') if history => self.years(-1),
            Key::Char('G') | Key::End if history => self.past = None,
            Key::Char('g') if history && !g => self.g = true,
            Key::Char('g') | Key::Home if history => self.go(self.history.first().unwrap_or(0)),
            Key::Enter if history => self.show(0),
            Key::Char('j') | Key::Down | Key::Wheel(1) if alerts => self.alert = choose(self.alert, 1),
            Key::Char('k') | Key::Up | Key::Wheel(_) if alerts => self.alert = choose(self.alert, -1),
            Key::Ctrl('d') | Key::PageDown if alerts => self.alert = choose(self.alert, half),
            Key::Ctrl('u') | Key::PageUp if alerts => self.alert = choose(self.alert, -half),
            Key::Char('G') | Key::End if alerts => self.alert = last_alert as usize,
            Key::Char('g') if alerts && !g => self.g = true,
            Key::Char('g') | Key::Home if alerts => self.alert = 0,
            Key::Enter if alerts => {
                if let Some(ts) = self.alerts.found.get(self.alert).map(|f| f.ts) {
                    self.show(0);
                    self.go(ts);
                }
            }
            Key::Char('l') | Key::Right if self.open.is_some() || self.view == View::Usage => {
                self.range = (self.range + 1).min(RANGES.len() - 1);
            }
            Key::Char('h') | Key::Left if self.open.is_some() || self.view == View::Usage => {
                match self.range {
                    0 if self.open.is_some() => self.open = None,
                    r => self.range = r.saturating_sub(1),
                }
            }
            Key::Char('j' | 'J') | Key::Down | Key::Wheel(1) => self.next(1),
            Key::Char('k' | 'K') | Key::Up | Key::Wheel(_) => self.next(-1),
            Key::Ctrl('d' | 'u') | Key::PageDown | Key::PageUp if history => {}
            Key::Ctrl('d') | Key::PageDown => self.next(half),
            Key::Ctrl('u') | Key::PageUp => self.next(-half),
            Key::Char('G') | Key::End => self.next(i64::MAX / 2),
            Key::Char('g') if !g => self.g = true,
            Key::Char('g') | Key::Home => self.next(i64::MIN / 2),
            Key::Enter | Key::Char('l') | Key::Right if self.open.is_none() => {
                if let Some(app) = self.selected.clone() {
                    self.enter(app);
                }
            }
            Key::Esc | Key::Backspace | Key::Char('h') | Key::Left => {
                if self.open.is_some() {
                    self.open = None;
                } else if !self.filter.is_empty() {
                    self.filter.clear();
                } else if self.past.is_some() {
                    self.past = None;
                } else if self.view != View::Now {
                    self.show(0);
                }
            }
            Key::Char('[') => self.go(self.at() - HOUR),
            Key::Char(']') => self.go(self.at() + HOUR),
            Key::Char('{') => self.go_days(-1),
            Key::Char('}') => self.go_days(1),
            Key::Char('p') => {
                let busy = self.history.hours.range(..self.at()).rev().find(|h| h.1.peak >= 70.0);
                match busy.map(|h| *h.0) {
                    Some(ts) => self.go(ts),
                    None => self.say("No earlier peak"),
                }
            }
            Key::Char('s' | 'm') if !history && !alerts => self.metric = (self.metric + 1) % METRICS.len(),
            Key::Char('/') if !history && !alerts && self.open.is_none() => {
                (self.mode, self.input) = (Mode::Filter, self.filter.clone());
            }
            Key::Char(':') | Key::Ctrl('p') => {
                (self.mode, self.input, self.pick) = (Mode::Go, String::new(), 0);
            }
            Key::Char('t') => self.act(Act::Show(Overlay::Time)),
            Key::Char('?') => self.act(Act::Show(Overlay::Help)),
            Key::Char(',') => self.act(Act::Show(Overlay::Settings)),
            _ => {}
        }
    }

    /// Moves in the list, or to another app while one is open.
    fn next(&mut self, by: i64) {
        if self.list.is_empty() {
            return;
        }
        self.step(by);
        if self.open.is_some() {
            self.open = self.selected.clone();
        }
    }

    fn years(&mut self, by: i64) {
        self.go(when::months_from(self.at(), 12 * by));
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

    /// A history of the hours before now, in a folder of its own.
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
        let rows: Vec<Row> = (1..=hours).rev().filter(|i| !(60..108).contains(i)).map(row).collect();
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
        ui.press(Key::Char('['));
        let page = text(&mut ui);
        assert_eq!(ui.past, Some(hour_of(ui.clock) - HOUR));
        assert!(page.contains("docker service"), "{page}");
        // A quarter of one of four threads.
        assert!(page.contains("6.3%") && page.contains("1.0 GB"), "{page}");
        ui.press(Key::Char('2'));
        ui.press(Key::Char('h'));
        let page = text(&mut ui);
        // Seven days, less what lies in the gap.
        assert!(ui.usage().is_done());
        let docker = &ui.usage().apps["service:docker"];
        assert!((docker.threads - docker.secs * 0.25).abs() < docker.secs * 0.01, "{page}");
        ui.press(Key::Char('l'));
        ui.press(Key::Char('l'));
        ui.press(Key::Char('l'));
        text(&mut ui);
        assert_eq!(ui.usage().apps["brave"].secs, ((24 * 70 - 48) * 3600) as f64);
        // In the gap there is nothing, and that is said.
        ui.go(hour_of(ui.clock) - 80 * HOUR);
        ui.press(Key::Char('1'));
        assert!(text(&mut ui).contains("No data"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn works_without_a_history() {
        let mut ui = ui(Store::open("/nonexistent"));
        for key in ['1', '2', '3', 'l', 'k', '[', 'p', '{', 'H', 'g', 'g', ']'] {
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
        (ui.metric, ui.range) = (NET, RANGES.len() - 1);
        ui.go(ts - 3 * HOUR);
        assert!(text(&mut ui).contains("not measured"));
        ui.act(Act::Open("brave".into()));
        assert!(text(&mut ui).contains("Not measured"));
        ui.go(ts - 2 * HOUR);
        let page = text(&mut ui);
        for part in ["10.6 MB in, 3.5 MB out, 50% measured", "203.0.113.7, tcp port 443", "5.1 MB"] {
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
            let (before, all) = (ui.view, pages::draw(&ui).panes());
            assert!(all.len() > 1);
            for pane in all.iter().skip(1).chain([&0]) {
                ui.press(Key::Tab);
                assert_eq!((ui.focus, ui.view == before), (*pane, true));
            }
            ui.press(Key::BackTab);
            assert_eq!(ui.focus, *all.last().unwrap());
            ui.press(Key::Esc);
            assert!(ui.focus == 0 && ui.view == before);
        }
        // An hour back in the week, from the present.
        ui.press(Key::Char('1'));
        ui.prepare();
        while !text(&mut ui).lines().last().is_some_and(|_| ui.focus == 4) {
            ui.press(Key::Tab);
        }
        let hour = time::local(ui.at()).hour;
        ui.press(if hour > 0 { Key::Char('h') } else { Key::Char('k') });
        assert_eq!(ui.past, None);
        ui.press(Key::Enter);
        assert_eq!(ui.past, Some(ui.at()));
        assert!(ui.at() < hour_of(ui.clock) && ui.focus == 4);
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
        assert!(page.contains("Findings") && page.contains("Off"), "{page}");
        std::fs::create_dir_all(dir.join("guard")).unwrap();
        let lines = format!("{}\tStartup\told one\n{ts}\tPrograms\tnew one\n", ts - HOUR);
        std::fs::write(dir.join("guard/findings"), lines).unwrap();
        std::fs::write(dir.join("guard/status"), "Programs\tonly yours\n").unwrap();
        ui.history.recording = true;
        ui.alerts.refresh(&dir);
        let page = text(&mut ui);
        assert!(page.contains("4 Alerts 2") && page.contains("only yours"), "{page}");
        assert!(page.find("new one") < page.find("old one"), "{page}");
        ui.press(Key::Char('j'));
        ui.press(Key::Enter);
        assert!(ui.view == View::Now && ui.past == Some(ts - HOUR));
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
        assert_eq!(ui.open.as_deref().map(|a| a.contains("dock")), Some(true));
        ui.press(Key::Esc);
        for c in ":yesterday 9".chars() {
            ui.press(Key::Char(c));
        }
        ui.press(Key::Enter);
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
        let chars: Vec<char> = "jkhlgGHL1234[]{}ptsm/:?, aoné9".chars().collect();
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
