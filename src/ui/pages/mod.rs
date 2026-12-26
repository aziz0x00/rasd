//! Draws the pages. Nothing here changes anything: a frame only depends on the state.

mod alerts;
mod cause;
mod file;
mod history;
mod home;
mod over;
mod process;
mod sites;
mod ways;

pub use home::{LOW, has_map};
pub use over::{help_hidden, wrap};

pub use process::{has_room, parts};

use super::canvas::{Canvas, cut, len};
use super::data::{NET, spread};
use super::term::Key;
use super::theme::{Rgb, mix};
use super::shell::{self, Part};
use super::{Act, BY_SWAP, DAYS, METRICS, Mode, Open, RANGES, Ui, VIEWS, View, when};
use crate::row::App;
use crate::units::{bytes, kib};

/// A part of the screen: left, top, width and the row after the last.
#[derive(Clone, Copy)]
struct Area {
    x: i32,
    y: i32,
    w: i32,
    end: i32,
}

impl Area {
    fn tall(&self) -> i32 {
        self.end - self.y
    }

    fn down(mut self, rows: i32) -> Self {
        self.y += rows;
        self
    }

    /// Splits off `w` columns on the right, with a gap.
    fn split(mut self, w: i32) -> (Self, Self) {
        self.w -= w + 3;
        (self, Area { x: self.x + self.w + 3, w, ..self })
    }
}

pub fn draw(ui: &Ui) -> Canvas {
    let (w, h) = ui.size;
    let mut c = Canvas::new(w, h, ui.theme);
    c.since = ui.config.motion.then(|| ui.spot.1.elapsed().as_secs_f64());
    if w < 44 || h < 12 {
        c.put(0, 0, &cut("Window too small", w), ui.theme.text);
        return c;
    }
    header(ui, &mut c);
    let area = Area { x: 2, y: 3, w: w - 4, end: h - 3 };
    match (ui.open.last(), ui.view) {
        (Some(Open::App(app)), _) => process::app(ui, &mut c, area, app),
        (Some(Open::Process(pid, start, name)), _) => process::one(ui, &mut c, area, *pid, *start, name),
        (Some(Open::Address(addr)), _) => process::address(ui, &mut c, area, *addr),
        (Some(Open::File(_)), _) => file::draw(ui, &mut c, area),
        (Some(Open::Cause(_)), _) => cause::draw(ui, &mut c, area),
        (_, View::Home) => home::draw(ui, &mut c, area),
        (_, View::Processes) => process::all(ui, &mut c, area),
        (_, View::History) => history::draw(ui, &mut c, area),
        (_, View::Ways) => ways::draw(ui, &mut c, area),
        (_, View::Alerts) => alerts::draw(ui, &mut c, area),
    }
    c.lit = false;
    footer(ui, &mut c, h - 2);
    c.lift();
    c.settle();
    if ui.mode != Mode::Page && ui.mode != Mode::Filter {
        // Nothing moves behind a box.
        c.next = None;
    }
    over::draw(ui, &mut c);
    c.settle();
    c
}

// ---------- numbers ----------

/// Percent of the whole computer. Next to nothing is nothing.
fn pct(v: f64) -> String {
    match v {
        v if v >= 9.95 => format!("{v:.0}%"),
        v if v >= 0.05 => format!("{v:.1}%"),
        _ => String::new(),
    }
}

/// The same where it stands alone, and a blank would say too little.
fn whole(v: f64) -> String {
    if v < 9.95 { format!("{v:.1}%") } else { format!("{v:.0}%") }
}

fn held(v: f64) -> String {
    if v >= 1.0 { kib(v as u64) } else { String::new() }
}

/// Bytes per second. Less than one kilobyte is nothing, as something always trickles.
fn rate(v: f64) -> String {
    match v {
        v if v.is_nan() => "n/a".into(),
        v if v >= 1024.0 => bytes(v as u64) + "/s",
        _ => String::new(),
    }
}

/// Bytes over a time that is long past.
fn moved(v: f64) -> String {
    match v {
        v if v.is_nan() => "n/a".into(),
        v if v >= 1024.0 => bytes(v as u64),
        _ => String::new(),
    }
}

fn amount(metric: usize, v: f64) -> String {
    match metric {
        0 => pct(v),
        1 | BY_SWAP => held(v),
        _ => moved(v),
    }
}

/// Time of one processor thread.
fn busy(secs: f64) -> String {
    match secs {
        s if s >= 36_000.0 => format!("{:.0} h", s / 3600.0),
        s if s >= 3600.0 => format!("{:.1} h", s / 3600.0),
        s if s >= 60.0 => format!("{:.0} min", s / 60.0),
        s => format!("{s:.0} s"),
    }
}

/// `docker` and `service` for `service:docker`, and no kind for a plain app.
pub fn split_name(app: &str) -> (&str, &str) {
    match app.split_once(':') {
        Some((kind @ ("container" | "service"), name)) if !name.is_empty() => (name, kind),
        _ => (app, ""),
    }
}

fn highest(values: impl Iterator<Item = f64>) -> f64 {
    values.filter(|v| !v.is_nan()).fold(0.0, f64::max)
}

// ---------- the frame around every page ----------

fn header(ui: &Ui, c: &mut Canvas) {
    let t = ui.theme;
    let mut x = c.bold(2, 1, "rasd", t.strong) + 1;
    c.hit(1, 0, x - 1, 3, Act::Name);
    let (new, serious) = ui.alerts.news();
    for (i, (view, name)) in VIEWS.iter().enumerate() {
        let on = *view == ui.view;
        // Narrow windows only name the page that is open.
        let name = if on || c.w >= 60 { name } else { "" };
        let new = if *view == View::Alerts && new > 0 { new.min(99).to_string() } else { String::new() };
        let w = 3 + [len(name), len(&new)].iter().map(|n| n + (*n > 0) as i32).sum::<i32>();
        if on {
            c.fill(x, 1, w, 1, t.pick);
        }
        let color = if on { t.strong } else { t.dim };
        let end = if on {
            c.bold(x + 1, 1, &format!("{} {name}", i + 1), color)
        } else {
            c.put(x + 1, 1, &format!("{} {name}", i + 1), color)
        };
        c.bold(end + !name.is_empty() as i32, 1, &new, if serious { t.warn } else { t.strong });
        c.hit(x, 0, w, 3, Act::Press(Key::Char((b'1' + i as u8) as char)));
        x += w + 1;
    }
    let time = history::title(ui);
    if x + len(&time) + 2 < c.w {
        c.right_bold(c.w - 2, 1, &time, t.past);
    }
}

fn footer(ui: &Ui, c: &mut Canvas, y: i32) {
    let t = ui.theme;
    if ui.mode == Mode::Filter {
        hints(c, c.w - 2, y, &[("↑↓", "move"), ("enter", "keep"), ("esc", "clear")]);
        return;
    }
    let mut from = 2;
    if ui.in_tasks() && !ui.tags.is_empty() {
        from = c.bold(from, y, &format!("{} tagged", ui.tags.len()), t.res[0]) + 3;
    }
    if let Some((text, _)) = &ui.toast {
        from = c.put(from, y, &cut(text, c.w - 2 - from), t.past) + 3;
    } else if ui.is_new() {
        c.fill(from, y, 12, 1, t.mark());
        c.hit(from, y - 1, 12, 3, Act::Press(Key::Char('S')));
        from = c.bold(from + 1, y, "rasd setup", t.back) + 2;
        if c.w >= 110 {
            from = c.put(from, y, "or S for history and alerts", t.dim) + 3;
        }
    } else if ui.guard_old {
        c.hit(from, y - 1, 24, 3, Act::Press(Key::Char('S')));
        from = c.put(from, y, "Guard out of date", t.warn) + 1;
        from = c.bold(from, y, "S", t.text) + 3;
    } else if !ui.history.recording {
        // Who didn't want it doesn't have to be warned.
        from = c.put(from, y, "Not recording", if ui.config.setup == "skipped" { t.faint } else { t.warn }) + 3;
    }
    let mut keys: Vec<(&str, &str, Key)> = Vec::new();
    let mut key = |name, what, press| keys.push((name, what, press));
    let section = ui.sections() > 1;
    if !ui.filter.is_empty() {
        key("esc", "clear", Key::Esc);
    } else if ui.in_tasks() && !ui.tags.is_empty() {
        key("esc", "untag", Key::Esc);
    } else if !ui.open.is_empty() || ui.focus > 0 || ui.wider.is_some() || ui.past.is_some() || ui.origin.is_some() {
        key("esc", "back", Key::Esc);
    }
    let period = ["day", "week", "month", "year", ""][ui.range];
    match (ui.open.last(), ui.view) {
        (Some(Open::App(_)), _) => {
            key("j k", "move", Key::Char('j'));
            if ui.focus < 2 {
                key("enter", "open", Key::Enter);
            }
            key("tab", "section", Key::Tab);
            key("- +", "period", Key::Char('-'));
            if !period.is_empty() {
                key("[ ]", period, Key::Char('['));
            }
            if ui.focus == 0 {
                key("space", "tag", Key::Char(' '));
                key("x", "signal", Key::Char('x'));
                key("n", "priority", Key::Char('n'));
                key("p", if ui.still { "resume" } else { "pause" }, Key::Char('p'));
            }
        }
        (Some(Open::Address(_) | Open::Cause(_)), _) => {
            key("j k", "move", Key::Char('j'));
            key("enter", "open", Key::Enter);
            if let Some(Open::Address(addr)) = ui.open.last()
                && ui.history.names.all_of(*addr).nth(1).is_some()
            {
                key("a", if ui.named == Some(*addr) { "fewer names" } else { "all names" }, Key::Char('a'));
            }
        }
        (Some(Open::File(_)), _) => {
            key("j k", "move", Key::Char('j'));
            if ui.file.as_ref().is_some_and(|f| f.folder && !f.lines.is_empty()) {
                key("enter", "open", Key::Enter);
            }
        }
        (Some(Open::Process(..)), _) => {
            key("j k", "move", Key::Char('j'));
            let shown = ui.inside.as_ref().is_some_and(|i| i.shown.is_some());
            let what = match ui.focus {
                0 => (ui.kin() != ui.process()).then_some("open"),
                super::FILES => ui.files().get(ui.file_row()).and_then(|f| f.open.as_ref()).map(|_| "open"),
                super::ENVIRONMENT if ui.vars().is_empty() => None,
                super::ENVIRONMENT => Some(if shown { "hide" } else { "show" }),
                _ => (ui.in_links() && !ui.links.is_empty()).then_some("open"),
            };
            if let Some(what) = what {
                key("enter", what, Key::Enter);
            }
            if ui.focus > 0 {
                key("h l", "switch", Key::Char('l'));
            }
            key("tab", "section", Key::Tab);
            if !ui.chosen().is_empty() {
                key("x", "signal", Key::Char('x'));
                key("n", "priority", Key::Char('n'));
            }
        }
        (_, View::Home) if ui.in_map() => {
            key("hjkl", "hour", Key::Char('l'));
            key("enter", "open", Key::Enter);
            key("tab", "section", Key::Tab);
        }
        (_, View::Home) if ui.focus > 0 => {
            key("j k", "move", Key::Char('j'));
            key("enter", "sort", Key::Enter);
            key("tab", "section", Key::Tab);
        }
        (_, View::Home) | (_, View::Processes) => {
            key("j k", "move", Key::Char('j'));
            let tree = ui.tree && ui.view == View::Processes && ui.filter.is_empty();
            key("h l", if tree { "fold" } else { "sort" }, Key::Char('l'));
            key("enter", "open", Key::Enter);
            if section {
                key("tab", "section", Key::Tab);
            }
            if ui.view == View::Processes {
                key("t", if tree { "list" } else { "tree" }, Key::Char('t'));
                key("space", "tag", Key::Char(' '));
                key("x", "signal", Key::Char('x'));
                key("/", "filter", Key::Char('/'));
                key("n", "priority", Key::Char('n'));
                key("p", if ui.still { "resume" } else { "pause" }, Key::Char('p'));
            } else {
                key("/", "filter", Key::Char('/'));
            }
        }
        (_, View::History) => {
            if ui.focus > 0 {
                key("j k", "move", Key::Char('j'));
                key("h l", "sort", Key::Char('l'));
                key("enter", "open", Key::Enter);
                key("tab", "chart", Key::Tab);
            } else {
                let (keys, unit) = [("h l", "hour"), ("hjkl", "hour"), ("h l", "day"), ("hjkl", "day"), ("h l", "month")][ui.range];
                key(keys, unit, Key::Char('l'));
                if ui.range != DAYS {
                    key("enter", "open", Key::Enter);
                }
                key("tab", "apps", Key::Tab);
            }
            key("- +", "period", Key::Char('-'));
            if !period.is_empty() {
                key("[ ]", period, Key::Char('['));
            }
        }
        (_, View::Ways) => {
            key("j k", "move", Key::Char('j'));
            key("enter", "open", Key::Enter);
            key("tab", "section", Key::Tab);
        }
        (_, View::Alerts) => {
            if ui.alert_rows() > 0 {
                key("j k", "move", Key::Char('j'));
                key("enter", "open", Key::Enter);
            }
            if let Some(i) = ui.alert_at(ui.alert).filter(|i| *i < ui.alerts.all.len()) {
                if ui.alerts.all[i].held.is_some() {
                    key("c", "let it go on", Key::Char('c'));
                    key("E", "end it", Key::Char('E'));
                }
                key("x", if ui.alerts.all[i].cleared { "restore" } else { "clear" }, Key::Char('x'));
            }
            if ui.alerts.open() > 0 {
                key("X", if ui.filter.is_empty() { "clear all" } else { "clear these" }, Key::Char('X'));
            }
        }
    }
    key(":", "go", Key::Char(':'));
    key("?", "keys", Key::Char('?'));
    let width = |keys: &[(&str, &str, Key)]| keys.iter().map(|k| len(k.0) + len(k.1) + 4).sum::<i32>() - 3;
    while width(&keys) > c.w - 2 - from && keys.len() > 1 {
        // The way out and the help are the last to go.
        keys.remove(if keys.len() > 2 { keys.len() - 2 } else { 0 });
    }
    if width(&keys) > c.w - 2 - from {
        return;
    }
    let mut x = c.w - 2 - width(&keys);
    for (key, what, press) in keys {
        c.hit(x - 1, y - 1, len(key) + len(what) + 3, 3, Act::Press(press));
        x = c.bold(x, y, key, t.text) + 1;
        x = c.put(x, y, what, t.dim) + 3;
    }
}

/// Keys with what they do, up to column `x`.
fn hints(c: &mut Canvas, x: i32, y: i32, keys: &[(&str, &str)]) {
    let t = c.t;
    let mut x = x - keys.iter().map(|k| len(k.0) + len(k.1) + 4).sum::<i32>() + 3;
    for (key, what) in keys {
        x = c.bold(x, y, key, t.strong) + 1;
        x = c.put(x, y, what, t.dim) + 3;
    }
}

/// What can be typed after `/` for a section.
fn hint(ui: &Ui, section: usize) -> &'static str {
    match (ui.open.last(), ui.view) {
        (Some(Open::App(_)), _) if section == super::LINKS => "name, address, :port",
        (Some(Open::App(_)), _) | (None, View::Processes) => "name, PID, @user, :port",
        (Some(Open::Process(..)), _) => match section {
            super::LINKS => "name, address, :port",
            super::THREADS => "name, ID",
            super::FILES => "path, kind",
            super::ENVIRONMENT => "name",
            _ => "name, PID",
        },
        (Some(Open::Address(_)), _) => "app, :port",
        (Some(Open::File(_)), _) => "text",
        (_, View::Ways) if section == 0 => ":port, app, address, reach",
        (_, View::Ways) => "app, name, address, :port",
        (_, View::Alerts) => "name, reason, command",
        _ => "name",
    }
}

/// The line over a list. With a filter, a search field takes the place of the note, followed by how
/// many rows it leaves. Returns whether there is one.
fn title(ui: &Ui, c: &mut Canvas, a: Area, section: usize, name: &str, note: &str, (shown, all): (usize, usize)) -> bool {
    let t = ui.theme;
    let typing = ui.mode == Mode::Filter && ui.sifted().is_some_and(|s| s.0 == section);
    if !typing && ui.sieve(section).is_none() {
        c.section(a.x, a.y, a.w, name, note);
        return false;
    }
    c.wipe(a.x, a.y, a.w, 1, t.back);
    let count = format!("{shown} of {all}");
    let x = c.bold(a.x, a.y, name, if c.lit || typing { t.res[0] } else { t.strong }) + 2;
    // While typing the field is wide, so that it is easy to find. Afterwards it closes around the
    // words, with a cross that clears it.
    let text = if typing { &ui.input } else { &ui.filter };
    let most = (a.x + a.w - x - len(&count) - 3).max(8);
    let w = (len(text) + if typing { 5 } else { 7 }).max(if typing { FIELD } else { 0 }).min(most);
    c.fill(x, a.y, w, 1, if typing { t.pick } else { t.band });
    let at = c.bold(x + 1, a.y, "/", t.res[0]) + 1;
    if typing {
        field(ui, c, at, a.y, x + w - 1 - at, hint(ui, section));
    } else {
        c.bold(at, a.y, &cut(text, x + w - 4 - at), t.strong);
        c.put(x + w - 2, a.y, "×", t.dim);
        c.hit(x + w - 3, a.y, 3, 1, Act::Press(Key::Esc));
    }
    let end = c.put(x + w + 2, a.y, &count, if shown == 0 { t.past } else { t.dim }) + 1;
    c.put(end, a.y, &"─".repeat((a.x + a.w - end).max(0) as usize), t.rule);
    true
}
/// How wide the search field is while typing.
const FIELD: i32 = 32;

/// In place of the rows, when the filter leaves none.
fn unmatched(ui: &Ui, c: &mut Canvas, x: i32, y: i32, w: i32) {
    let t = ui.theme;
    let end = c.put(x, y, &cut("No matches for ", w), t.dim);
    let end = c.bold(end, y, &cut(&ui.filter, x + w - end), t.strong) + 3;
    if x + w - end >= 9 {
        hints(c, end + 9, y, &[("esc", "clear")]);
        c.hit(end, y, 9, 1, Act::Press(Key::Esc));
    }
}

/// Marks in the rows of a list what its filter looks for, between two columns.
fn mark(ui: &Ui, c: &mut Canvas, a: Area, section: usize) {
    if let Some(f) = ui.sieve(section) {
        let color = mix(ui.theme.back, ui.theme.res[0], 0.35);
        c.mark(a.x, a.y, a.w, a.tall(), &f.marks(), color);
    }
}

/// Text being typed, with a cursor.
fn field(ui: &Ui, c: &mut Canvas, x: i32, y: i32, w: i32, hint: &str) {
    // The end matters most while typing.
    let skip = (len(&ui.input) - w + 2).max(0) as usize;
    let text: String = ui.input.chars().skip(skip).collect();
    let end = c.bold(x, y, &text, ui.theme.strong);
    c.put(end, y, "█", ui.theme.res[0]);
    if text.is_empty() {
        c.put(end + 2, y, &cut(hint, w - 3), ui.theme.faint);
    }
}

// ---------- pieces that several pages share ----------

fn tabs(ui: &Ui, c: &mut Canvas, x: i32, y: i32) {
    let (t, mut x) = (c.t, x);
    for (i, name) in RANGES.iter().enumerate() {
        let w = len(name) + 2;
        if i == ui.range {
            c.fill(x, y, w, 1, t.pick);
            c.bold(x + 1, y, name, t.strong);
        } else {
            c.put(x + 1, y, name, t.dim);
        }
        c.hit(x, y, w, 1, Act::Range(i));
        x += w + 1;
    }
}
/// How wide the tabs are.
const TABS: i32 = 33;

/// Behind the selected row of a list, which is fainter while another section has the keys.
fn picked(ui: &Ui, focus: usize) -> Rgb {
    if ui.focus == focus { ui.theme.pick } else { ui.theme.panel }
}

/// The first row to show so that the selected one is in view.
fn scrolled(all: usize, tall: i32, at: usize) -> usize {
    (at as i32 - tall / 2).min(all as i32 - tall).max(0) as usize
}

/// Fades the ends of a list that goes on there, but never the selected row. `a` is where its rows
/// are.
fn edges(c: &mut Canvas, a: Area, all: usize, from: usize, at: usize) {
    let (above, below, picked) = (from > 0, (all.saturating_sub(from) as i32) > a.tall(), a.y + at as i32 - from as i32);
    for (on, y, left) in [(above, a.y, 0.35), (above, a.y + 1, 0.7), (below, a.end - 1, 0.35), (below, a.end - 2, 0.7)] {
        // In a short list, one row at each end is enough.
        if on && y != picked && (a.tall() >= 8 || left < 0.5 && a.tall() > 2) {
            (a.x - 1..a.x + a.w + 1).for_each(|x| c.soften(x, y, left, true));
        }
    }
}

/// What to say when there is nothing to show.
fn nothing(ui: &Ui, c: &mut Canvas, x: i32, y: i32, w: i32) {
    if !ui.filter.is_empty() {
        return unmatched(ui, c, x, y, w);
    }
    let text = if ui.view != View::History {
        LOADING
    } else if ui.history.first().is_none() {
        if ui.history.recording { "No history yet" } else { "No history. Turn it on with rasd setup, or S" }
    } else if ui.range != DAYS && !ui.usage().is_done() {
        LOADING
    } else {
        "No data"
    };
    c.put(x, y, &cut(text, w), ui.theme.dim);
}

const LOADING: &str = "Loading";

/// The heading of a column that can be sorted by. `x` is where it ends.
fn heading(c: &mut Canvas, x: i32, y: i32, name: &str, on: Option<bool>, act: Act) {
    let t = c.t;
    match on {
        Some(reverse) => {
            c.right_bold(x, y, name, t.strong);
            c.bold(x, y, if reverse { "▴" } else { "▾" }, t.strong);
        }
        None => c.right(x, y, name, t.dim),
    }
    c.hit(x - len(name), y, len(name) + 1, 1, act);
}

/// The apps, one for each row, with what they use. The heading is in the first row.
fn apps(ui: &Ui, c: &mut Canvas, a: Area, focus: usize) {
    let t = ui.theme;
    // The right edges of the numbers. A narrow window keeps the column that is sorted by.
    let last = a.x + a.w - 1;
    let shown = if ui.sort == BY_SWAP { 1 } else { ui.sort };
    let columns: Vec<(usize, i32)> = match a.w {
        57.. => vec![(0, last - 34), (1, last - 23), (2, last - 11), (NET, last)],
        50..57 => vec![(0, last - 23), (1, last - 12), (shown.max(2), last)],
        _ => vec![(0, last - 11), (shown.max(1), last)],
    };
    let names = columns[0].1 - 7 - a.x;
    for &(k, x) in &columns {
        let name = if k == 1 && ui.sort == BY_SWAP { "swap" } else { METRICS[k] };
        heading(c, x, a.y, name, (k == shown).then_some(ui.reverse), Act::Sort(if name == "swap" { BY_SWAP } else { k }));
    }
    if ui.list.is_empty() {
        return nothing(ui, c, a.x, a.y + 1, a.w);
    }
    let area = a;
    let bad = (ui.view == View::Home).then(|| ui.culprit(ui.meter)).flatten();
    let bad = bad.filter(|_| ui.level(ui.meter) > super::Level::Fine).map(|b| b.0.clone());
    let tall = a.tall() - 1;
    let from = scrolled(ui.list.len(), tall, ui.cursor);
    for (i, (app, u)) in ui.list.iter().enumerate().skip(from).take(tall.max(0) as usize) {
        let y = a.y + 1 + (i - from) as i32;
        let on = i == ui.cursor;
        if on {
            c.fill(a.x - 1, y, a.w + 1, 1, picked(ui, focus));
        }
        let (name, kind) = split_name(app);
        let end = if on { c.slide(a.x, y, names, name, t.name) } else { c.bold(a.x, y, &cut(name, names), t.name) };
        if names - (end - a.x) > len(kind) {
            c.put(end + 1, y, kind, t.faint);
        }
        for &(k, x) in &columns {
            let text = match k {
                0 => pct(u[0]),
                1 if ui.sort == BY_SWAP => held(ui.live.swaps.get(app).copied().unwrap_or(0.0)),
                1 => held(u[1]),
                _ if ui.view == View::Home => rate(u[k]),
                _ => moved(u[k]),
            };
            let guilty = k == 1 && bad.as_ref() == Some(app);
            let color = match () {
                _ if guilty && ui.level(ui.meter) == super::Level::Bad => t.warn,
                _ if guilty => t.past,
                _ if text == "n/a" => t.faint,
                _ if ui.sort == BY_SWAP && k == 1 => t.strong,
                _ if on || k == shown => t.strong,
                _ => t.dim,
            };
            if on || guilty { c.right_bold(x, y, &text, color) } else { c.right(x, y, &text, color) }
        }
        c.hit(a.x - 1, y, a.w + 1, 1, Act::Select(app.clone()));
    }
    edges(c, a.down(1), ui.list.len(), from, ui.cursor);
    mark(ui, c, Area { y: area.y + 1, w: names, ..area }, focus);
}

/// The colors of the parts of a command. In a list they are fainter, so that names stand out.
fn command_ink(ui: &Ui, text: &str, script: bool, program: bool, faint: bool) -> Vec<Rgb> {
    let t = ui.theme;
    let ink = |part| match part {
        Part::Plain => t.text,
        Part::Folder => t.faint,
        Part::Program => t.name,
        Part::Flag => t.res[0],
        Part::Path => t.res[1],
        Part::Url => t.res[NET],
        Part::Quoted => t.res[2],
        Part::Joint => t.strong,
    };
    let soft = |color| if faint { mix(color, t.dim, 0.5) } else { color };
    shell::parts(text, script, program).into_iter().map(|p| soft(ink(p))).collect()
}

/// A command over several lines, of which `lines` are what [`over::wrap`] made of `text`.
fn command_lines(c: &mut Canvas, x: i32, y: i32, text: &str, ink: &[Rgb], lines: &[String]) {
    c.paragraph(x, y, text, lines);
    let all: Vec<char> = text.chars().collect();
    let mut at = 0;
    for (line, y) in lines.iter().zip(y..) {
        let colored = line.chars().map(|c| {
            // Only spaces are left out where a line ends.
            while all.get(at).is_some_and(|a| *a != c && *a == ' ') {
                at += 1;
            }
            at += 1;
            (c, ink.get(at - 1).copied().unwrap_or_default())
        });
        c.write(x, y, colored.collect::<Vec<_>>().into_iter(), false);
    }
}

/// Behind values in a heat map. It is easier on the eye than the full color, and small values stay
/// visible next to a large one.
fn warmth(ui: &Ui, k: usize, v: f64, high: f64) -> Rgb {
    let t = ui.theme;
    t.heat(Some((v / high.max(1e-9)).max(0.0).sqrt()), mix(t.back, tint(ui, k), 0.9))
}

/// The color of processor, memory, disk or network.
fn tint(ui: &Ui, k: usize) -> Rgb {
    ui.theme.res[if k == BY_SWAP { 1 } else { k }]
}

/// One row of a heat map: values from left to right, over the width of `a`.
fn strip(ui: &Ui, c: &mut Canvas, a: Area, k: usize, values: &[Option<f64>], high: f64) {
    for (i, v) in spread(values, a.w.max(0) as usize).into_iter().enumerate() {
        if let Some(v) = v {
            c.fill(a.x + i as i32, a.y, 1, 1, warmth(ui, k, v, high));
        }
    }
}

/// Between which shares of all there is a value gets close to its limit. A disk gets a last warning
/// late, as most are full.
const MEM_HIGH: (f64, f64) = (0.8, 0.97);
const DISK_HIGH: (f64, f64) = (0.85, 0.98);
/// Degrees. Most processors slow down between 95 and 105.
const HOT: (f64, f64) = (75.0, 95.0);

/// How dark a graph is filled, so that it doesn't outshine the numbers.
fn fill_color(ui: &Ui, color: Rgb) -> Rgb {
    mix(ui.theme.back, color, if color == ui.theme.res[0] { 0.75 } else { 0.55 })
}

fn day_name(ts: i64) -> &'static str {
    when::weekday(crate::time::local(ts).weekday)
}
