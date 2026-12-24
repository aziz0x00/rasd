//! Draws the pages. Nothing here changes anything: a frame only depends on the state.

mod alerts;
mod history;
mod home;
mod over;
mod process;

pub use home::LOW;
pub use over::help_hidden;

use super::canvas::{Canvas, cut, len};
use super::data::{NET, spread};
use super::term::Key;
use super::theme::{Rgb, mix};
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
    if w < 44 || h < 12 {
        c.put(0, 0, &cut("Window too small", w), ui.theme.text);
        return c;
    }
    header(ui, &mut c);
    let area = Area { x: 2, y: 3, w: w - 4, end: h - 3 };
    match (ui.open.last(), ui.view) {
        (Some(Open::App(app)), _) => process::app(ui, &mut c, area, app),
        (Some(Open::Process(pid, start, name)), _) => process::one(ui, &mut c, area, *pid, *start, name),
        (_, View::Home) => home::draw(ui, &mut c, area),
        (_, View::Processes) => process::all(ui, &mut c, area),
        (_, View::History) => history::draw(ui, &mut c, area),
        (_, View::Alerts) => alerts::draw(ui, &mut c, area),
    }
    c.lit = false;
    footer(ui, &mut c, h - 2);
    c.lift();
    over::draw(ui, &mut c);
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
fn split_name(app: &str) -> (&str, &str) {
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
        c.hit(x, 0, w, 3, Act::View(i));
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
        c.bold(2, y, "/", t.res[0]);
        let what = if ui.in_apps() { "name" } else { "name, user, PID" };
        field(ui, c, 4, y, c.w - 32, what);
        c.right(c.w - 2, y, "enter apply   esc clear", t.faint);
        return;
    }
    let mut from = 2;
    if let Some((text, _)) = &ui.toast {
        from = c.put(2, y, &cut(text, c.w - 4), t.past) + 3;
    } else if !ui.history.recording {
        from = c.put(2, y, "Not recording", t.warn) + 3;
    } else if !ui.filter.is_empty() {
        from = c.put(2, y, &cut(&format!("/{}", ui.filter), c.w / 3), t.res[0]) + 3;
    }
    let mut keys: Vec<(&str, &str, Key)> = Vec::new();
    let mut key = |name, what, press| keys.push((name, what, press));
    let section = ui.sections() > 1;
    if !ui.filter.is_empty() {
        key("esc", "clear", Key::Esc);
    } else if !ui.open.is_empty() || ui.focus > 0 || ui.wider.is_some() || ui.past.is_some() {
        key("esc", "back", Key::Esc);
    }
    let period = ["day", "week", "month", "year", ""][ui.range];
    match (ui.open.last(), ui.view) {
        (Some(Open::App(_)), _) => {
            key("j k", "move", Key::Char('j'));
            if ui.focus == 0 {
                key("enter", "open", Key::Enter);
            }
            key("tab", "section", Key::Tab);
            key("- +", "period", Key::Char('-'));
            if !period.is_empty() {
                key("[ ]", period, Key::Char('['));
            }
            if ui.focus == 0 {
                key("x", "end", Key::Char('x'));
            }
        }
        (Some(Open::Process(..)), _) => {
            key("j k", "move", Key::Char('j'));
            if ui.endable().is_some() {
                key("x", "end", Key::Char('x'));
            }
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
                key("x", "end", Key::Char('x'));
            }
            key("/", "filter", Key::Char('/'));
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
        (_, View::Alerts) => {
            if ui.alert_rows() > 0 {
                key("j k", "move", Key::Char('j'));
                key("enter", "open", Key::Enter);
            }
            if let Some(i) = ui.alert_at(ui.alert).filter(|i| *i < ui.alerts.all.len()) {
                key("x", if ui.alerts.all[i].cleared { "restore" } else { "clear" }, Key::Char('x'));
            }
            if ui.alerts.open() > 0 {
                key("X", "clear all", Key::Char('X'));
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

/// What to say when there is nothing to show.
fn nothing(ui: &Ui, c: &mut Canvas, x: i32, y: i32, w: i32) {
    let text = if !ui.filter.is_empty() {
        "No matches"
    } else if ui.view != View::History {
        LOADING
    } else if ui.history.first().is_none() {
        "No history"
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
        62.. => vec![(0, last - 34), (1, last - 23), (2, last - 11), (NET, last)],
        50..62 => vec![(0, last - 23), (1, last - 12), (shown.max(2), last)],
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
        let name = cut(name, names);
        let end = if on { c.bold(a.x, y, &name, t.strong) } else { c.put(a.x, y, &name, t.text) };
        if names - len(&name) > len(kind) {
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
                _ if on || k == shown => t.strong,
                _ => t.dim,
            };
            if on || guilty { c.right_bold(x, y, &text, color) } else { c.right(x, y, &text, color) }
        }
        c.hit(a.x - 1, y, a.w + 1, 1, Act::Select(app.clone()));
    }
}

/// Behind values in a heat map. It is easier on the eye than the full color, and small values stay
/// visible next to a large one.
fn warmth(ui: &Ui, v: f64, high: f64) -> Rgb {
    let t = ui.theme;
    t.heat(Some((v / high.max(1e-9)).max(0.0).sqrt()), mix(t.back, t.res[0], 0.9))
}

/// One row of a heat map: values from left to right, over `w` columns.
fn strip(ui: &Ui, c: &mut Canvas, x: i32, y: i32, w: i32, values: &[Option<f64>], high: f64) {
    for (i, v) in spread(values, w.max(0) as usize).into_iter().enumerate() {
        if let Some(v) = v {
            c.fill(x + i as i32, y, 1, 1, warmth(ui, v, high));
        }
    }
}

/// How dark a graph is filled, so that it doesn't outshine the numbers.
fn fill_color(ui: &Ui, color: Rgb) -> Rgb {
    mix(ui.theme.back, color, if color == ui.theme.res[0] { 0.75 } else { 0.55 })
}

fn day_name(ts: i64) -> &'static str {
    when::weekday(crate::time::local(ts).weekday)
}
