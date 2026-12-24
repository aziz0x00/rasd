//! Draws the pages. Nothing here changes anything: a frame only depends on the state.

use super::canvas::{Canvas, Hit, cut, len};
use super::config::{self, HEAT, METERS, PANELS, SWITCHES, TIMELINE};
use super::data::{DAY, HOUR, Hour, NET, Use, app_uses, hour_of, midnight, share, spread};
use super::term::Key;
use super::theme::{Rgb, mix};
use super::{Act, METRICS, Mode, RANGES, Ui, VIEWS, View, when};
use crate::row::*;
use crate::time;
use crate::units::{bytes, kib, peer};

// The sections that Tab goes through, in this order. Those of one page differ.
const PERIOD: usize = 1;
const RESOURCE: usize = 2;
const PREVIEW: usize = 3;
const WEEK: usize = 4;
const PEAKS: usize = 5;
const CHANGE: usize = 6;
const DAY_PEAKS: usize = 1;
const DAY_HOURS: usize = 2;
const DAY_APPS: usize = 3;
const ALL_TIME: usize = 9;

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
    // Low windows need the rows for the list.
    let timeline = h >= 28 && ui.config.on[TIMELINE] && ui.history.first().is_some();
    let area = Area { x: 2, y: 3, w: w - 4, end: h - if timeline { 7 } else { 3 } };
    match (&ui.open, ui.view) {
        (Some(app), _) => app_page(ui, &mut c, area, app),
        (_, View::Now) => now_page(ui, &mut c, area),
        (_, View::Usage) => usage_page(ui, &mut c, area),
        (_, View::History) => history_page(ui, &mut c, area),
        (_, View::Alerts) => alerts_page(ui, &mut c, area),
    }
    if timeline {
        c.pane = ALL_TIME;
        self::timeline(ui, &mut c, h - 6);
    }
    c.pane = 0;
    let at = spot(ui, &c);
    if let Some(at) = &at {
        c.point(at);
    }
    footer(ui, &mut c, h - 2, at);
    c.lift();
    overlay(ui, &mut c);
    c
}

/// What Enter would choose in the section that has the keys, unless that is the main one.
pub fn spot(ui: &Ui, c: &Canvas) -> Option<Hit> {
    let all = || c.hits(ui.focus).filter(|_| ui.focus > 0);
    let current = |k: &&Hit| match k.act {
        Act::At(ts) => ts == ui.at(),
        Act::Range(i) => i == ui.range,
        Act::Sort(i) => i == ui.metric,
        _ => false,
    };
    match ui.spot {
        Some((x, y)) => all().min_by_key(|k| (k.y - y).abs() * 1000 + (k.x - x).abs()),
        None => all().find(current).or_else(|| all().next()),
    }
    .cloned()
}

/// The next place in a direction. Sideways stays in the row, while up and down may shift a little.
pub fn beside(c: &Canvas, from: &Hit, (dx, dy): (i32, i32)) -> Option<Hit> {
    let all = c.hits(from.pane).filter(|k| {
        if dx != 0 { k.y == from.y && (k.x - from.x) * dx > 0 } else { (k.y - from.y) * dy > 0 }
    });
    all.min_by_key(|k| (k.y - from.y).abs() * 1000 + (k.x - from.x).abs()).cloned()
}

// ---------- numbers ----------

fn pct(v: f64) -> String {
    if v >= 9.95 { format!("{v:.0}%") } else { format!("{v:.1}%") }
}

/// Bytes per second, or bytes when a whole hour is shown.
fn moved(ui: &Ui, v: f64) -> String {
    match v as u64 {
        _ if v.is_nan() => "not measured".into(),
        0..1024 => "·".into(),
        v if ui.past.is_some() => bytes(v),
        v => bytes(v) + "/s",
    }
}

/// The same where it stands alone, and a dot would say too little.
fn rate(ui: &Ui, v: f64) -> String {
    match moved(ui, v) {
        s if s != "·" => s,
        _ if ui.past.is_some() => "0 B".into(),
        _ => "0 B/s".into(),
    }
}

/// Memory, which kernel threads have none of.
fn held(v: f64) -> String {
    if v >= 1.0 { kib(v as u64) } else { "·".into() }
}

fn hours(secs: f64) -> String {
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
    values.fold(0.0, f64::max)
}

// ---------- the frame around every page ----------

fn header(ui: &Ui, c: &mut Canvas) {
    let t = ui.theme;
    let mut x = c.bold(2, 1, "rasd", t.strong) + 2;
    for (i, (view, name)) in VIEWS.iter().enumerate() {
        let on = *view == ui.view;
        // Narrow windows only name the page that is open.
        let name = if on || c.w >= 76 { name } else { "" };
        let new = if *view == View::Alerts { ui.alerts.since(ui.clock - DAY) } else { 0 };
        let new = if new > 0 { new.min(99).to_string() } else { String::new() };
        let w = 3 + [len(name), len(&new)].iter().map(|n| n + (*n > 0) as i32).sum::<i32>();
        if on {
            c.fill(x, 1, w, 1, t.pick);
        }
        c.put(x + 1, 1, &(i + 1).to_string(), t.faint);
        let end = if on { c.bold(x + 3, 1, name, t.strong) } else { c.put(x + 3, 1, name, t.dim) };
        c.bold(end + !name.is_empty() as i32, 1, &new, t.warn);
        c.hit(x, 0, w, 3, Act::View(i));
        x += w + 1;
    }
    if let Some(at) = ui.past {
        let text = [when::full(at), format!("{} {}", when::day(at), when::clock(at)), when::clock(at)]
            .into_iter()
            .map(|s| format!(" {s} "))
            .find(|s| x + len(s) + 2 < c.w)
            .unwrap_or_default();
        c.fill(c.w - 2 - len(&text), 1, len(&text), 1, t.past);
        c.right_bold(c.w - 2, 1, &text, t.back);
    }
}

fn footer(ui: &Ui, c: &mut Canvas, y: i32, at: Option<Hit>) {
    let t = ui.theme;
    if ui.mode == Mode::Filter {
        c.bold(2, y, "/", t.res[0]);
        field(ui, c, 4, y, c.w - 32, "app");
        c.right(c.w - 2, y, "enter apply   esc clear", t.faint);
        return;
    }
    let mut from = 2;
    if let Some((text, _)) = &ui.toast {
        from = c.put(2, y, &cut(text, c.w - 4), t.past) + 3;
    } else if let Some(Hit { act: Act::At(ts), .. }) = at {
        from = c.put(2, y, &when::full(ts), t.text) + 3;
    } else if !ui.history.recording {
        from = c.put(2, y, "Not recording", t.warn) + 3;
    }
    let history = ui.view == View::History && ui.open.is_none();
    let mut keys: Vec<(&str, &str, Key)> = Vec::new();
    if at.is_some() {
        keys.extend([
            ("esc", "back", Key::Esc), ("hjkl", "move", Key::Char('j')), ("enter", "open", Key::Enter),
            ("tab", "section", Key::Tab),
        ]);
    } else if ui.open.is_some() {
        keys.extend([("esc", "back", Key::Esc), ("j k", "app", Key::Char('j')), ("h l", "time", Key::Char('l')), ("tab", "section", Key::Tab)]);
    } else {
        if !ui.filter.is_empty() {
            keys.push(("esc", "clear", Key::Esc));
        } else if ui.past.is_some() {
            keys.push(("esc", "now", Key::Esc));
        }
        match ui.view {
            View::History => keys.extend([
                ("hjkl", "day", Key::Char('k')), ("[ ]", "hour", Key::Char('[')),
                ("H L", "year", Key::Char('H')), ("enter", "open", Key::Enter), ("tab", "section", Key::Tab),
            ]),
            View::Alerts => keys.extend([("j k", "move", Key::Char('j')), ("enter", "open", Key::Enter), ("tab", "section", Key::Tab)]),
            view => {
                keys.extend([("j k", "move", Key::Char('j')), ("enter", "open", Key::Enter), ("tab", "section", Key::Tab)]);
                keys.push(("s", METRICS[(ui.metric + 1) % METRICS.len()], Key::Char('s')));
                if view == View::Usage {
                    keys.push(("h l", "time", Key::Char('l')));
                } else {
                    keys.push(("[ ]", "time", Key::Char('[')));
                }
                keys.push(("/", "filter", Key::Char('/')));
            }
        }
    }
    let least = if history { 1 } else { 2 };
    keys.extend([(":", "go", Key::Char(':')), ("?", "help", Key::Char('?'))]);
    let width = |keys: &[(&str, &str, Key)]| keys.iter().map(|k| len(k.0) + len(k.1) + 4).sum::<i32>() - 3;
    while width(&keys) > c.w - 2 - from && keys.len() > least {
        // The way out and the help are the last to go.
        keys.remove(keys.len() - if keys.len() > 2 { 3.min(keys.len() - 1) } else { 2 });
    }
    if width(&keys) > c.w - 2 - from {
        return;
    }
    let mut x = c.w - 2 - width(&keys);
    for (key, what, press) in keys {
        c.hit(x - 1, y - 1, len(key) + len(what) + 3, 3, Act::Press(press));
        x = c.put(x, y, key, t.text) + 1;
        x = c.put(x, y, what, t.faint) + 3;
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

/// All recorded time in one line: the past years, this year, this month and today.
fn timeline(ui: &Ui, c: &mut Canvas, y: i32) {
    let t = ui.theme;
    let Some(first) = ui.history.first() else { return };
    let now = hour_of(ui.clock);
    let today = time::local(now);
    let mut parts: Vec<(String, i64, i64, i32)> = Vec::new();
    let start = time::local(first).year;
    // Names need some room, so only the last years get a part of their own.
    let years = ((c.w - 60) / 10).clamp(1, 8) as i64;
    let from = start.max(today.year - years);
    if from > start {
        parts.push((format!("{start}–{}", from - 1), first, time::at(from, 1, 1, 0), 14));
    }
    for year in from..today.year {
        parts.push((year.to_string(), time::at(year, 1, 1, 0), time::at(year + 1, 1, 1, 0), 16));
    }
    let month = time::at(today.year, today.month, 1, 0);
    parts.push((today.year.to_string(), time::at(today.year, 1, 1, 0), month, 22));
    parts.push((when::month(today.month).into(), month, midnight(now, 0), 20));
    // Parts from before the record would be empty.
    parts.retain(|p| p.2 > first && p.2 > p.1);
    parts.iter_mut().for_each(|p| p.1 = p.1.max(first));
    parts.push(("Today".into(), midnight(now, 0), midnight(now, 1), 24));

    let all: i32 = parts.iter().map(|p| p.3).sum();
    let (left, w) = (2, c.w - 4);
    let (mut x, mut share) = (left, 0);
    let mut me = left;
    let mut names = Vec::new();
    for (name, from, to, weight) in parts {
        share += weight;
        let end = left + w * share / all;
        let n = (end - x) as i64;
        let place = |i: i64| from + (to - from) * i / n.max(1);
        let values: Vec<Option<f64>> = (0..n)
            .map(|i| {
                // An hour can cover several columns, so each looks from the hour it is in.
                let hours = ui.history.hours.range(hour_of(place(i))..place(i + 1).max(hour_of(place(i)) + 1));
                let (sum, secs) = hours.fold((0.0, 0.0), |(sum, secs), (_, h)| {
                    (sum + h.uses[0] * h.secs as f64, secs + h.secs as f64)
                });
                (secs > 0.0).then(|| sum / secs)
            })
            .collect();
        let high = highest(values.iter().flatten().copied()).max(1.0);
        let low = values.iter().flatten().copied().fold(high, f64::min) * 0.8;
        for (i, v) in values.iter().enumerate() {
            let (at, x) = (place(i as i64), x + i as i32);
            let on = (at..place(i as i64 + 1)).contains(&ui.at()) || hour_of(at) == ui.at();
            if on {
                me = x;
                let color = if ui.past.is_some() { t.past } else { t.strong };
                c.put(x, y, "█", color);
                c.put(x, y + 1, "█", color);
            } else {
                let color = mix(t.back, t.res[0], if at < ui.at() { 0.65 } else { 0.3 });
                match v {
                    Some(v) => c.column(x, y, 1, 2, (3.0 + 12.0 * (v - low) / (high - low).max(1.0)) / 16.0, color),
                    None => drop(c.put(x, y + 1, "▁", t.rule)),
                }
            }
            if at <= ui.clock {
                c.hit(x, y, 1, 3, Act::At(at.max(first)));
            }
        }
        names.push((x, cut(&name, n as i32 - 1)));
        x = end;
    }
    let text = match ui.past {
        Some(at) => format!(" {} {} ", when::clock(at), when::day(at)),
        None => " now ".into(),
    };
    let x = (me - len(&text) / 2).clamp(left, c.w - 1 - len(&text));
    for (at, name) in names {
        // The chosen moment is worth more than a name that it would cut in two.
        if at + len(&name) <= x || at >= x + len(&text) {
            c.put(at, y + 2, &name, t.faint);
        }
    }
    c.bold(x, y + 2, &text, if ui.past.is_some() { t.past } else { t.strong });
}

// ---------- pieces that several pages share ----------

fn tabs(ui: &Ui, c: &mut Canvas, x: i32, y: i32) {
    let (t, mut x, on) = (c.t, x, ui.range);
    let pane = std::mem::replace(&mut c.pane, PERIOD);
    for (i, name) in RANGES.iter().enumerate() {
        let name = if i == 0 && ui.past.is_some() { "Day" } else { name };
        let w = len(name) + 2;
        if i == on {
            c.fill(x, y, w, 1, t.pick);
            c.bold(x + 1, y, name, t.strong);
        } else {
            c.put(x + 1, y, name, t.dim);
        }
        c.hit(x, y, w, 1, Act::Range(i));
        x += w + 1;
    }
    c.pane = pane;
}

/// Seven days down and the hours across. `values` start with the first hour of the first day.
/// Returns the width used.
fn week(ui: &Ui, c: &mut Canvas, a: Area, values: &[Option<f64>], at: Option<i64>, color: Rgb) -> i32 {
    let t = ui.theme;
    let each = ((a.w - 4) / 24).clamp(1, 4);
    let high = highest(values.iter().flatten().copied()).max(1e-9);
    let slots = at.map(when::week);
    for (i, v) in values.iter().enumerate() {
        let (day, hour) = (i as i32 / 24, i as i32 % 24);
        let y = a.y + day;
        if y >= a.end {
            break;
        }
        if hour == 0 {
            let name = slots.as_ref().map_or(day as i64, |s| time::local(s[i]).weekday);
            c.put(a.x, y, when::weekday(name), t.faint);
        }
        let x = a.x + 4 + hour * each;
        let ts = slots.as_ref().map(|s| s[i]);
        if ts.is_some() && ts == at {
            mark(ui, c, x, y, each);
        } else {
            c.heat(x, y, (0..each).map(|_| v.map(|v| v / high)), color);
        }
        if let Some(ts) = ts.filter(|_| v.is_some()) {
            c.hit(x, y, each, 1, Act::At(ts));
        }
    }
    each * 24 + 4
}

/// The hours under a week.
fn week_hours(c: &mut Canvas, a: Area) {
    let each = ((a.w - 4) / 24).clamp(1, 4);
    for h in (0..24).step_by(6) {
        c.put(a.x + 4 + h * each, a.y, &format!("{h:02}"), c.t.faint);
    }
}

/// The chosen square of a heat map. It has a sign too, so that it doesn't depend on color alone.
fn mark(ui: &Ui, c: &mut Canvas, x: i32, y: i32, w: i32) {
    let t = ui.theme;
    c.fill(x, y, w, 1, if ui.past.is_some() { t.past } else { t.strong });
    c.bold(x + (w - 1) / 2, y, "•", t.back);
}

/// One number for each hour of the week around the chosen moment.
fn week_of(ui: &Ui, get: impl Fn(i64) -> Option<f64>) -> Vec<Option<f64>> {
    when::week(ui.at()).into_iter().map(|ts| if ts > ui.at() { None } else { get(ts) }).collect()
}

/// Behind the selected row of the main list, which is fainter while another section has the keys.
fn picked(ui: &Ui) -> Rgb {
    if ui.focus == 0 { ui.theme.pick } else { ui.theme.panel }
}

/// The first row to show so that the selected one is in view.
fn scrolled(all: i32, tall: i32, at: i32) -> i32 {
    (at - tall / 2).min(all - tall).max(0)
}

/// What to say when there is nothing to show.
fn nothing(ui: &Ui, c: &mut Canvas, x: i32, y: i32, w: i32) {
    let text = if !ui.filter.is_empty() {
        "No matches"
    } else if ui.view == View::Usage && ui.metric == NET && ui.usage().net_share() == 0.0 {
        "Not measured"
    } else if ui.past.is_none() && ui.view == View::Now {
        LOADING
    } else if ui.history.first().is_none() {
        "No history"
    } else {
        "No data"
    };
    c.put(x, y, &cut(text, w), ui.theme.dim);
}

const LOADING: &str = "Loading";

// ---------- now ----------

fn hour(ui: &Ui, ts: i64) -> Option<&Hour> {
    ui.history.hours.get(&ts)
}

fn now_page(ui: &Ui, c: &mut Canvas, mut a: Area) {
    if ui.config.on[METERS] && a.tall() >= 12 {
        a = a.down(meters(ui, c, a) + 1);
    }
    if ui.list.is_empty() {
        return nothing(ui, c, a.x + 1, a.y + 1, a.w);
    }
    let mut left = a;
    if a.w >= 112 {
        let side;
        (left, side) = a.split((a.w * 3 / 10).clamp(42, 60));
        if let Some(app) = &ui.selected {
            c.pane = PREVIEW;
            preview(ui, c, side, app);
            c.pane = 0;
        }
    }
    // The panels only use what the list leaves, once it has a fair share.
    let low = 9;
    let need = (ui.list.len() as i32 + 1).min(left.tall() * 3 / 5);
    if ui.config.on[PANELS] && left.tall() - need > low && ui.history.first().is_some() {
        panels(ui, c, Area { y: left.end - low + 1, ..left });
        c.pane = 0;
        left.end -= low;
    }
    app_list(ui, c, left);
}

/// The four charts on top. Returns the rows used.
fn meters(ui: &Ui, c: &mut Canvas, a: Area) -> i32 {
    let t = ui.theme;
    let four = a.w >= 72;
    let each = if four { (a.w - 12) / 4 } else { (a.w - 4) / 2 };
    let tall = match c.h {
        46.. if four => 5,
        32.. if four => 3,
        _ if four => 2,
        _ => 1,
    };
    // Processor, memory, disk and network, each as dots from left to right.
    let dots = each * 2;
    type Values = [f64; 4];
    let (series, now): (Vec<Option<Values>>, Option<(Values, f64)>) = match ui.past {
        Some(at) => {
            let values = |h: &Hour| h.uses;
            let series = (0..dots)
                .map(|i| hour(ui, at - (dots - 1 - i) as i64 * 24 / dots as i64 * HOUR).map(values))
                .collect();
            (series, hour(ui, at).map(|h| (values(h), h.mem_total)))
        }
        None => {
            let values = |secs: u32, sys: &[u64; SYS_COLS]| {
                let per = |a, b| (sys[a] + sys[b]) as f64 / secs.max(1) as f64;
                [share(sys[CPU], sys[CPUS]), sys[MEM] as f64, per(READ, WRITE), per(NET_RX, NET_TX)]
            };
            let mut series = vec![None; dots as usize];
            let last = ui.live.trail.back().map_or(0, |r| r.0 + r.1 as i64);
            for (ts, secs, sys) in &ui.live.trail {
                for s in 0..*secs as i64 {
                    let i = dots as i64 - (last - ts - s);
                    if (0..dots as i64).contains(&i) {
                        series[i as usize] = Some(values(*secs, sys));
                    }
                }
            }
            (series, ui.live.now.as_ref().map(|r| (values(r.secs, &r.sys), r.sys[MEM_TOTAL] as f64)))
        }
    };
    for (i, name) in ["Processor", "Memory", "Disk", "Network"].into_iter().enumerate() {
        let k = i as i32;
        let (x, y) = match four {
            true => (a.x + k * (a.w - each) / 3, a.y),
            false => (a.x + k % 2 * (a.w - each), a.y + k / 2 * (tall + 1)),
        };
        let Some((values, total)) = now else {
            c.put(x, y, name, t.dim);
            continue;
        };
        let text = match i {
            0 => pct(values[0]),
            1 if each > 26 => format!("{} of {}", kib(values[1] as u64), kib(total as u64)),
            1 => kib(values[1] as u64),
            _ => rate(ui, values[i]),
        };
        let fits = len(name) + len(&text) < each;
        c.put(x, y, if fits { name } else { ["CPU", "Mem", "Disk", "Net"][i] }, t.dim);
        c.right_bold(x + each, y, &text, t.res[i]);
        let get = |dot: i32| series[dot as usize].map(|v| v[i]);
        let top = match i {
            0 => 100.0,
            1 => total.max(1.0),
            // These have no upper limit, so they are drawn against their own highest.
            _ => highest((0..dots).filter_map(get)).max(102_400.0),
        };
        c.area(x, y + 1, each, tall, |dot| get(dot).map(|v| v / top), t.res[i]);
    }
    if four { tall + 1 } else { 2 * (tall + 1) }
}

/// The apps, one for each row, with what they use and their last 24 hours.
fn app_list(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let strip = match a.w {
        _ if !ui.config.on[HEAT] => 0,
        ..64 => 0,
        64..100 => 12,
        _ => 24,
    };
    let bars = if a.w >= 110 { 12 } else if a.w >= 84 { 8 } else { 0 };
    let heat_x = a.x + a.w - 1 - strip;
    // The right edges of the numbers.
    let last = if strip > 0 { heat_x - 2 } else { a.x + a.w - 1 };
    // Network use has a column if there is something to show or if it was asked for. In a narrow
    // window it takes the place of disk use.
    let known = ui.list.first().is_some_and(|r| !r.1[NET].is_nan());
    let net = if known { 11 } else { 13 };
    let room = last - a.x - 27 - if bars > 0 { 2 * (bars + 1) } else { 0 };
    let both = (known || ui.metric == NET) && room >= net + 16;
    let (disk, third) = if both { (last - net, 2) } else { (last, if ui.metric == NET { NET } else { 2 }) };
    let mem = disk - if third == NET { net } else { 11 };
    let cpu = mem - 9 - if bars > 0 { bars + 1 } else { 0 };
    let names = cpu - 7 - if bars > 0 { bars + 1 } else { 0 } - a.x - 1;

    let title = if ui.filter.is_empty() { "App".into() } else { format!("“{}”", ui.filter) };
    c.put(a.x + 1, a.y, &cut(&title, names), t.faint);
    let columns = [(0, cpu), (1, mem), (third, disk), (NET, last)];
    let columns = &columns[..if both { 4 } else { 3 }];
    for &(k, x) in columns {
        let name = METRICS[k];
        if k == ui.metric { c.right_bold(x, a.y, name, t.res[k]) } else { c.right(x, a.y, name, t.faint) }
        c.hit(x - len(name), a.y, len(name), 1, Act::Sort(k));
    }
    if strip > 0 {
        c.put(heat_x, a.y, "24 hours", t.faint);
    }
    let tall = a.tall() - 1;
    let from = scrolled(ui.list.len() as i32, tall, ui.cursor as i32);
    let most = |k: usize| highest(ui.list.iter().map(|r| r.1[k])).max(1e-9);
    let (most_cpu, most_mem) = (most(0).max(16.0), most(1));
    for (i, (app, u)) in ui.list.iter().enumerate().skip(from as usize).take(tall.max(0) as usize) {
        let y = a.y + 1 + i as i32 - from;
        let on = i == ui.cursor;
        let mut track = t.rule;
        if on {
            let pick = picked(ui);
            c.fill(a.x, y, a.w - if strip > 0 { strip + 1 } else { 0 }, 1, pick);
            track = mix(pick, t.text, 0.16);
        }
        let (name, kind) = split_name(app);
        let name = cut(name, names);
        let end = if on { c.bold(a.x + 1, y, &name, t.strong) } else { c.put(a.x + 1, y, &name, t.text) };
        if names - len(&name) > len(kind) {
            c.put(end + 1, y, kind, t.faint);
        }
        if bars > 0 {
            c.bar(cpu - 6 - bars, y, bars, u[0] / most_cpu, t.res[0], track);
            c.bar(mem - 9 - bars, y, bars, u[1] / most_mem, t.res[1], track);
        }
        c.right(cpu, y, &pct(u[0]), t.text);
        c.right(mem, y, &held(u[1]), if u[1] >= 1.0 { t.text } else { t.rule });
        for &(k, x) in &columns[2..] {
            let text = moved(ui, u[k]);
            let quiet = if u[k].is_nan() { t.faint } else { t.rule };
            c.right(x, y, &text, if u[k] >= 1024.0 { t.text } else { quiet });
        }
        if strip > 0 {
            let day: Vec<Option<f64>> = (0..24)
                .map(|h| known_use(ui, app, ui.at() - (23 - h) * HOUR, ui.metric))
                .collect();
            let high = highest(day.iter().flatten().copied()).max(1e-9);
            let day = spread(&day, strip as usize);
            c.heat(heat_x, y, day.into_iter().map(|v| v.map(|v| v / high)), t.res[ui.metric]);
        }
        c.hit(a.x, y, a.w, 1, Act::Select(app.clone()));
    }
    c.scrollbar(a.x + a.w, a.y + 1, tall, ui.list.len() as i32, from);
}

/// What an app used in an hour, if that was recorded.
fn known_use(ui: &Ui, app: &App, ts: i64, k: usize) -> Option<f64> {
    ui.history.around.app(app, ts).map(|u| u[k]).filter(|v| !v.is_nan())
}

/// The selected app, next to the list.
fn preview(ui: &Ui, c: &mut Canvas, a: Area, app: &App) {
    let t = ui.theme;
    c.wipe(a.x, a.y, a.w, a.tall(), t.panel);
    let mut p = Area { x: a.x + 2, y: a.y + 1, w: a.w - 4, end: a.end - 1 };
    let (name, kind) = split_name(app);
    c.bold(p.x, p.y, &cut(name, p.w - 15), t.strong);
    let note = match ui.live.processes {
        _ if ui.past.is_some() || !ui.live.knows_processes() => kind.into(),
        1 => "1 process".into(),
        n => format!("{n} processes"),
    };
    c.right(p.x + p.w, p.y, &note, t.faint);
    p = p.down(2);
    let k = ui.metric;
    if p.tall() >= 12 {
        let values = week_of(ui, |ts| known_use(ui, app, ts, k));
        let used = week(ui, c, p, &values, Some(ui.at()), t.res[k]);
        let most = values.iter().enumerate().filter_map(|(i, v)| Some((i, (*v)?)));
        let most = most.max_by(|a, b| a.1.total_cmp(&b.1)).filter(|m| m.1 > 0.0);
        if let Some((i, v)) = most.filter(|_| p.w - used >= 9) {
            let ts = when::week(ui.at())[i];
            let x = p.x + used + 2;
            c.put(x, p.y, "Peak", t.faint);
            c.put(x, p.y + 1, &format!("{} {:02}", when::weekday(time::local(ts).weekday), time::local(ts).hour), t.text);
            c.put(x, p.y + 2, &amount(k, v), t.res[k]);
        }
        p = p.down(8);
    }
    let row = ui.past.and_then(|at| ui.history.around.row(at));
    if let Some((row, cols)) = row.and_then(|r| Some((r, r.apps.iter().find(|x| x.0 == *app)?.1))) {
        c.section(p.x, p.y, p.w, "Hour", "");
        let mut high = cols;
        (high[CPU], high[MEM]) = (cols[CPU_PEAK], cols[MEM_PEAK]);
        let high = app_uses(row, &high);
        let facts = [
            ("Processor", format!("{} peak", pct(high[0]))),
            ("Memory", format!("{} peak", kib(high[1] as u64))),
            ("Read", bytes(cols[READ])),
            ("Written", bytes(cols[WRITE])),
            ("Network", match row.sys[NET_SECS] {
                0 => "not measured".into(),
                _ => format!("{} in, {} out", bytes(cols[NET_RX]), bytes(cols[NET_TX])),
            }),
        ];
        return facts_list(c, p.down(1), &facts);
    }
    programs(ui, c, p);
}

fn amount(metric: usize, v: f64) -> String {
    match metric {
        0 => pct(v),
        1 => held(v),
        _ => bytes(v as u64),
    }
}

fn facts_list(c: &mut Canvas, a: Area, facts: &[(&str, String)]) {
    let t = c.t;
    for ((name, value), y) in facts.iter().zip(a.y..a.end) {
        c.put(a.x, y, name, t.dim);
        c.put(a.x + 12, y, &cut(value, a.w - 12), t.text);
    }
}

/// The programs that an app consists of right now.
fn programs(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    if a.tall() < 2 {
        return;
    }
    c.section(a.x, a.y, a.w, "Processes", "");
    if ui.past.is_some() {
        c.put(a.x, a.y + 1, &cut("Live only", a.w), t.dim);
        return;
    }
    let (all, tall) = (ui.live.programs.len() as i32, a.tall() - 1);
    // The last row says how many are left out.
    let shown = if all > tall { tall - 1 } else { all };
    for (p, y) in ui.live.programs.iter().zip(a.y + 1..a.y + 1 + shown) {
        let name = if p.count > 1 { format!("{} ×{}", p.name, p.count) } else { p.name.clone() };
        c.put(a.x, y, &cut(&name, a.w - 17), t.text);
        c.right(a.x + a.w - 9, y, &pct(p.cpu), t.dim);
        c.right(a.x + a.w, y, &held(p.mem), t.dim);
    }
    if all > shown {
        c.put(a.x, a.y + 1 + shown, &format!("+{}", all - shown), t.faint);
    } else if all == 0 {
        c.put(a.x, a.y + 1, if ui.live.knows_processes() { "None" } else { LOADING }, t.dim);
    }
}

/// What stands out around the chosen moment, below the list.
fn panels(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let n = if a.w >= 100 { 3 } else if a.w >= 64 { 2 } else { 1 };
    let each = (a.w - 3 * (n - 1)) / n;
    let place = |i: i32| Area { x: a.x + i * (each + 3), w: each, ..a };

    let p = place(0);
    c.pane = WEEK;
    c.section(p.x, p.y, p.w, "Week", "processor");
    let values = week_of(ui, |ts| hour(ui, ts).map(|h| h.uses[0]));
    week(ui, c, p.down(1), &values, Some(ui.at()), t.res[0]);

    if n >= 2 {
        let p = place(1);
        c.pane = PEAKS;
        c.section(p.x, p.y, p.w, "Peaks", "24 hours");
        let hours = ui.history.hours.range(ui.at() - 23 * HOUR..=ui.at());
        let mut peaks: Vec<_> = hours.map(|(ts, h)| (*ts, h)).collect();
        peaks.sort_by(|a, b| b.1.peak.total_cmp(&a.1.peak));
        for ((ts, h), y) in peaks.into_iter().zip(p.y + 1..p.end) {
            c.put(p.x, y, &when::clock(h.peak_ts), t.dim);
            let app = h.peak_app.as_deref().map_or("–", |a| split_name(a).0);
            c.put(p.x + 7, y, &cut(app, p.w - 12), t.text);
            c.right(p.x + p.w, y, &pct(h.peak), t.res[0]);
            c.hit(p.x, y, p.w, 1, Act::At(ts));
        }
    }
    if n >= 3 {
        let p = place(2);
        c.pane = CHANGE;
        c.section(p.x, p.y, p.w, "Change", "vs 7 days");
        if ui.history.around.rows.len() < 24 {
            c.put(p.x, p.y + 1, &cut("Needs 24 hours of history", p.w), t.dim);
            return;
        }
        let mut names: Vec<&App> = ui.list.iter().map(|r| &r.0).chain(ui.history.around.names()).collect();
        names.sort();
        names.dedup();
        let used = |app: &App| ui.list.iter().find(|r| r.0 == *app).map_or(0.0, |r| r.1[0]);
        let mut off: Vec<_> = names.iter().map(|a| (*a, used(a) - ui.history.around.usual(a))).collect();
        off.retain(|o| o.1.abs() >= 0.5 && ui.matches(o.0));
        off.sort_by(|a, b| b.1.abs().total_cmp(&a.1.abs()));
        if off.is_empty() {
            c.put(p.x, p.y + 1, &cut("None", p.w), t.dim);
        }
        for ((app, d), y) in off.into_iter().zip(p.y + 1..p.end) {
            c.put(p.x, y, &cut(split_name(app).0, p.w - 8), t.text);
            let sign = if d > 0.0 { "+" } else { "−" };
            c.right(p.x + p.w, y, &format!("{sign}{}", pct(d.abs())), if d > 0.0 { t.res[0] } else { t.dim });
            c.hit(p.x, y, p.w, 1, Act::Open(app.clone()));
        }
    }
}

// ---------- one app ----------

/// Averages over the parts of a stretch. Processor and disk use count the time in which nothing
/// was recorded as zero.
fn strip(ui: &Ui, u: &Use, k: usize) -> Vec<Option<f64>> {
    let measured = seconds(ui, u, k);
    let usage = ui.usage();
    if u.strip.is_empty() {
        return vec![None; usage.strip_secs.len()];
    }
    let part = (usage.to - usage.from) as f64 / usage.strip_secs.len() as f64;
    let over = |secs: f64| if k == 1 { secs } else { part };
    let one = |(sum, secs): (&[f64; 4], &[f64; 2])| {
        (secs[measured] > 0.0).then(|| sum[k] / over(secs[measured]))
    };
    u.strip.iter().zip(&usage.strip_secs).map(one).collect()
}

/// Which of the seconds in [`Usage`] count. The network use of the whole computer is always known,
/// but not that of an app.
///
/// [`Usage`]: super::data::Usage
fn seconds(ui: &Ui, u: &Use, k: usize) -> usize {
    (k == NET && !std::ptr::eq(u, &ui.usage().all)) as usize
}

/// The same against its highest, over `n` places.
fn strip_heat(ui: &Ui, u: &Use, k: usize, n: i32) -> Vec<Option<f64>> {
    let values = spread(&strip(ui, u, k), n.max(0) as usize);
    let high = highest(values.iter().flatten().copied()).max(1e-9);
    values.into_iter().map(|v| v.map(|v| v / high)).collect()
}

/// How much of each hour of a usual week went to an app, in the stretch being shown.
fn usual_week(ui: &Ui, u: &Use, k: usize) -> Vec<Option<f64>> {
    let secs = &ui.usage().week_secs;
    let i = seconds(ui, u, k);
    u.week.iter().zip(secs).map(|(sum, secs)| (secs[i] > 0.0).then(|| sum[k] / secs[i])).collect()
}

/// Where the stretch being shown ends.
fn end_text(ui: &Ui) -> String {
    ui.past.map_or("now".into(), when::day)
}

fn span_text(ui: &Ui) -> String {
    let from = ui.usage().from;
    format!("{} {} – {}", when::day(from), time::local(from).year, end_text(ui))
}

fn app_page(ui: &Ui, c: &mut Canvas, mut a: Area, app: &App) {
    let t = ui.theme;
    let (name, kind) = split_name(app);
    let usage = ui.usage();
    let used = ui.list.iter().find(|r| r.0 == *app).map(|r| r.1).filter(|_| ui.view != View::Usage);
    let state = match ui.live.processes {
        _ if ui.past.is_some() || !ui.live.knows_processes() => String::new(),
        0 => "not running".into(),
        1 => "1 process".into(),
        n => format!("{n} processes"),
    };
    c.lead(a.x, a.y, a.w, name, format!("{kind}  {state}").trim(), t.strong);
    a = a.down(2);
    tabs(ui, c, a.x - 1, a.y);
    if a.w >= 76 {
        c.right(a.x + a.w, a.y, &span_text(ui), t.faint);
    }
    a = a.down(2);
    let empty = Use::default();
    let u = usage.apps.get(app).unwrap_or(&empty);

    // Four charts side by side, or only the chosen one.
    c.pane = RESOURCE;
    let tall = if a.tall() >= 28 { 5 } else { 3 };
    let wide = a.w >= 96;
    let each = if wide { (a.w - 12) / 4 } else { a.w };
    for k in (0..4).filter(|k| wide || *k == ui.metric) {
        let x = if wide { a.x + k as i32 * (a.w - each) / 3 } else { a.x };
        let title = ["Processor", "Memory", "Disk", "Network"][k];
        c.put(x, a.y, title, t.dim);
        if let Some(used) = used {
            if used[k].is_nan() {
                c.right(x + each, a.y, "not measured", t.faint);
            } else {
                let text = if k >= 2 { rate(ui, used[k]) } else { amount(k, used[k]) };
                c.right_bold(x + each, a.y, &text, t.res[k]);
            }
        }
        let dots = strip_heat(ui, u, k, each * 2);
        c.area(x, a.y + 1, each, tall, |i| dots.get(i as usize).copied().flatten().map(|v| v * 0.95), t.res[k]);
        c.hit(x, a.y, each, tall + 1, Act::Sort(k));
    }
    c.pane = 0;
    a = a.down(tall + 2);

    let facts = [
        ("Active", format!("{} of {} hours", u.hours, usage.all.hours)),
        ("Processor", format!("{}, {} peak", hours(u.threads), pct(u.cpu_peak))),
        ("Memory", format!("{} average, {} peak", kib((u.sum[1] / u.secs.max(1.0)) as u64), kib(u.mem_peak as u64))),
        ("Disk", format!("{} read, {} written", bytes(u.read as u64), bytes(u.written as u64))),
        ("Network", match usage.net_share() {
            0.0 => "not measured".into(),
            share => {
                let part = if share < 0.98 { format!(", {:.0}% measured", share * 100.0) } else { String::new() };
                format!("{} in, {} out{part}", bytes(u.received as u64), bytes(u.sent as u64))
            }
        }),
    ];
    let known = u.secs > 0.0;
    let no_record = if usage.is_done() { "No data" } else { LOADING };
    let values = usual_week(ui, u, ui.metric);
    let two = a.w >= 84;
    let half = if two { (a.w - 3) / 2 } else { a.w };
    let (left, right) = if two { a.split(half) } else { (a, a) };
    if left.tall() >= 2 {
        c.section(left.x, left.y, left.w, "Total", "");
        if known {
            facts_list(c, left.down(1), &facts);
        } else {
            c.put(left.x, left.y + 1, no_record, t.dim);
        }
    }
    let left = left.down(7);
    if left.tall() >= 9 && known && two {
        c.section(left.x, left.y, left.w, "Week", "average");
        week(ui, c, left.down(1), &values, None, t.res[ui.metric]);
        week_hours(c, left.down(8));
    }
    let below = if two { right } else { left };
    // Who it talks to gets the lower half, or more if there are only a few programs.
    let upper = (ui.live.programs.len() as i32 + 1).clamp(2, (below.tall() / 2).max(2));
    let upper = if ui.past.is_some() { 2 } else { upper };
    programs(ui, c, Area { end: below.end.min(below.y + upper), ..below });
    talks(ui, c, below.down(upper + 1), app);
}

/// Who an app talked to in the stretch being shown.
fn talks(ui: &Ui, c: &mut Canvas, a: Area, app: &App) {
    let t = ui.theme;
    if a.tall() < 2 {
        return;
    }
    let wide = a.w >= 46;
    c.section(a.x, a.y, a.w, "Connections", if wide { "        in         out" } else { "total" });
    let peers = ui.history.talks.by_app.get(app).map_or(&[][..], |p| p);
    if peers.is_empty() {
        let text = match ui.usage() {
            _ if ui.history.is_listening() => LOADING,
            u if u.net_share() == 0.0 => "Not measured",
            _ => "None",
        };
        c.put(a.x, a.y + 1, &cut(text, a.w), t.dim);
        return;
    }
    let (all, tall) = (peers.len() as i32, a.tall() - 1);
    let shown = if all > tall { tall - 1 } else { all };
    for ((p, b), y) in peers.iter().zip(a.y + 1..a.y + 1 + shown) {
        c.put(a.x, y, &cut(&peer(p), a.w - if wide { 24 } else { 11 }), t.text);
        if wide {
            c.right(a.x + a.w - 12, y, &bytes(b[0]), t.dim);
            c.right(a.x + a.w, y, &bytes(b[1]), t.dim);
        } else {
            c.right(a.x + a.w, y, &bytes(b[0].saturating_add(b[1])), t.dim);
        }
    }
    if all > shown {
        c.put(a.x, a.y + 1 + shown, &format!("+{}", all - shown), t.faint);
    }
}

// ---------- usage ----------

fn usage_page(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    let (k, usage) = (ui.metric, ui.usage());
    tabs(ui, c, a.x - 1, a.y);
    if a.w >= 72 {
        let mut x = a.x + a.w;
        c.pane = RESOURCE;
        for (i, name) in METRICS.iter().enumerate().rev() {
            if i == k { c.right_bold(x, a.y, name, t.res[i]) } else { c.right(x, a.y, name, t.faint) }
            c.hit(x - len(name), a.y, len(name), 1, Act::Sort(i));
            x -= len(name) + 3;
        }
        c.pane = 0;
    }
    a = a.down(2);

    let tall = if a.tall() >= 28 { 5 } else { 3 };
    let parts = strip(ui, &usage.all, k);
    let length = usage.to - usage.from;
    let days = (length + DAY / 2) / DAY;
    // Up to 25 hours, when the clocks change.
    let one_day = length <= 25 * HOUR;
    // A bar for each hour of a day, or for each day of a month, as long as they fit.
    let bars = match days {
        _ if one_day => parts.len() as i32,
        ..9 => (length / (6 * HOUR)) as i32,
        9..=60 => days as i32,
        _ => a.w / 2,
    };
    let bars = bars.min(a.w / 2).clamp(1, parts.len().max(1) as i32);
    let each = (a.w / bars).min(8);
    let values = spread(&parts, bars as usize);
    let high = highest(values.iter().flatten().copied()).max(1e-9);
    for (i, v) in values.iter().enumerate() {
        let x = a.x + i as i32 * each;
        match v {
            Some(v) => c.column(x, a.y, (each - 1).min(5), tall, v / high, mix(t.back, t.res[k], 0.85)),
            None => drop(c.put(x, a.y + tall - 1, &"▁".repeat((each - 1).min(5) as usize), t.rule)),
        }
    }
    a = a.down(tall);
    if one_day {
        let mut last = -1;
        for i in 0..bars {
            let hour = time::local(usage.from + i as i64 * length / bars as i64).hour;
            if hour / 6 != last {
                last = hour / 6;
                c.put(a.x + i * each, a.y, &format!("{hour:02}"), t.faint);
            }
        }
    } else {
        c.put(a.x, a.y, &when::day(usage.from), t.faint);
        c.right(a.x + bars * each - 1, a.y, &end_text(ui), t.faint);
    }
    a = a.down(2);
    if ui.list.is_empty() {
        if usage.is_done() {
            nothing(ui, c, a.x, a.y, a.w);
        } else {
            c.put(a.x, a.y, LOADING, t.dim);
        }
        return;
    }

    // The usual week of the selected app goes below the list, if both fit.
    if a.tall() >= 20 && a.w >= 60 {
        let mut p = Area { y: a.end - 9, ..a };
        a.end -= 10;
        if a.w >= 100 {
            let right;
            (p, right) = p.split((a.w - 3) / 2);
            c.section(right.x, right.y, right.w, "Computer", "average week");
            week(ui, c, right.down(1), &usual_week(ui, &usage.all, k), None, t.res[k]);
            week_hours(c, right.down(8));
        }
        if let Some((app, u)) = ui.selected.as_ref().and_then(|s| Some((s, usage.apps.get(s)?))) {
            c.section(p.x, p.y, p.w, &cut(split_name(app).0, p.w - 16), "average week");
            week(ui, c, p.down(1), &usual_week(ui, u, k), None, t.res[k]);
            week_hours(c, p.down(8));
        }
    }
    let heat = if a.w >= 72 { a.w * 2 / 5 } else { 0 };
    let names = 22.min(a.w / 3);
    let bar_x = a.x + names + 1;
    let bar_w = a.w - names - 12 - if heat > 0 { heat + 2 } else { 0 };
    let title = if ui.filter.is_empty() { "App".into() } else { format!("“{}”", ui.filter) };
    c.put(a.x + 1, a.y, &cut(&title, names), t.faint);
    let unit = match (["processor time", "average", "total", "total"][k], usage.net_share()) {
        (unit, share) if k == NET && share < 0.98 && bar_w >= 32 => {
            format!("{unit}, {:.0}% measured", share * 100.0)
        }
        (unit, _) => unit.into(),
    };
    c.right(bar_x + bar_w + 10, a.y, &unit, t.faint);
    if heat > 0 {
        c.put(a.x + a.w - heat, a.y, if usage.is_done() { "timeline" } else { "loading" }, t.faint);
    }
    a = a.down(1);
    let from = scrolled(ui.list.len() as i32, a.tall(), ui.cursor as i32);
    let most = highest(ui.list.iter().map(|r| r.1[k])).max(1e-9);
    for ((i, (app, used)), y) in ui.list.iter().enumerate().skip(from as usize).zip(a.y..a.end) {
        let on = i == ui.cursor;
        if on {
            c.fill(a.x, y, bar_w + names + 12, 1, picked(ui));
        }
        let name = cut(split_name(app).0, names - 1);
        if on { c.bold(a.x + 1, y, &name, t.strong) } else { c.put(a.x + 1, y, &name, t.text) };
        let color = if on { t.res[k] } else { mix(t.back, t.res[k], 0.75) };
        let track = if on { mix(picked(ui), t.text, 0.16) } else { t.panel };
        c.bar(bar_x, y, bar_w, used[k] / most, color, track);
        let text = if k == 0 { hours(used[0]) } else { amount(k, used[k]) };
        c.right(bar_x + bar_w + 10, y, &text, if on { t.strong } else { t.dim });
        if let Some(u) = usage.apps.get(app).filter(|_| heat > 0) {
            c.heat(a.x + a.w - heat, y, strip_heat(ui, u, k, heat).into_iter(), t.res[k]);
        }
        c.hit(a.x, y, a.w, 1, Act::Select(app.clone()));
    }
    c.scrollbar(a.x + a.w, a.y, a.tall(), ui.list.len() as i32, from);
}

// ---------- history ----------

fn history_page(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    if ui.history.first().is_none() {
        return nothing(ui, c, a.x, a.y, a.w);
    }
    calendar(ui, c, a);
    a = a.down(9);
    if a.tall() < 5 {
        return;
    }

    let tall = if a.tall() >= 20 { 4 } else { 2 };
    let day = when::hours_of_day(ui.at());
    c.pane = DAY_HOURS;
    let each = (a.w / day.len() as i32).clamp(1, 6);
    c.section(a.x, a.y, each * day.len() as i32 - (each > 1) as i32, &when::day(ui.at()), "processor");
    for (i, ts) in day.iter().enumerate() {
        let (x, h) = (a.x + i as i32 * each, time::local(*ts).hour);
        let on = *ts == ui.at();
        let w = (each - 1).max(1);
        if on {
            c.fill(x, a.y + 1, w, tall + 1, t.pick);
        }
        if let Some(hour) = hour(ui, *ts) {
            let color = match (on, ui.past) {
                (true, Some(_)) => t.past,
                (true, None) => t.strong,
                _ => mix(t.back, t.res[0], 0.8),
            };
            c.column(x, a.y + 1, w, tall, hour.uses[0] / 100.0, color);
        }
        if each > 2 || h % 6 == 0 {
            let text = format!("{h:02}");
            let y = a.y + 1 + tall;
            if on { c.bold(x, y, &text, t.strong) } else { c.put(x, y, &text, t.faint) };
        }
        c.hit(x, a.y + 1, each, tall + 1, Act::At(*ts));
    }
    a = a.down(tall + 3);
    c.pane = 0;
    if a.tall() < 2 {
        return;
    }

    if a.w >= 104 && a.tall() >= 8 {
        let side;
        (a, side) = a.split(52);
        c.pane = WEEK;
        c.section(side.x, side.y, side.w, "Week", "processor");
        let values = week_of(ui, |ts| hour(ui, ts).map(|h| h.uses[0]));
        week(ui, c, side.down(1), &values, Some(ui.at()), t.res[0]);
    }
    c.pane = DAY_APPS;
    c.section(a.x, a.y, a.w, "Apps", "processor   memory       disk");
    if ui.list.is_empty() {
        return nothing(ui, c, a.x, a.y + 1, a.w);
    }
    let most = highest(ui.list.iter().map(|r| r.1[0])).max(16.0);
    for ((app, u), y) in ui.list.iter().zip(a.y + 1..a.end) {
        let bar = a.w - 24 - 34;
        c.put(a.x, y, &cut(split_name(app).0, if bar > 4 { 22 } else { a.w - 32 }), t.text);
        if bar > 4 {
            c.bar(a.x + 24, y, bar, u[0] / most, t.res[0], t.rule);
        }
        c.right(a.x + a.w - 20, y, &pct(u[0]), t.text);
        c.right(a.x + a.w - 11, y, &held(u[1]), t.dim);
        c.right(a.x + a.w, y, &moved(ui, u[2]), t.dim);
        c.hit(a.x, y, a.w, 1, Act::Open(app.clone()));
    }
}

/// The year of the chosen moment, a week in each column.
fn calendar(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let at = time::local(ui.at());
    let january = time::local(time::at(at.year, 1, 1, 12));
    let days: Vec<i64> = (0..366)
        .map(|d| time::at(at.year, 1, 1 + d, 0))
        .take_while(|ts| time::local(*ts + DAY / 2).year == at.year)
        .collect();
    let today = midnight(ui.at(), 0);
    let column = |d: usize| (d as i64 + january.weekday) as i32 / 7;
    let me = days.iter().position(|d| *d == today).map_or(0, column);
    let cell = if a.w >= 5 + 54 * 2 { 2 } else { 1 };
    let shown = ((a.w - 5) / cell).min(54);
    let skip = (me - shown + 4).clamp(0, 54 - shown);

    // Most days look alike, so the colors cover the range in which they usually are.
    let load = |ts: &i64| ui.history.days.get(ts).copied();
    let mut loads: Vec<f64> = days.iter().filter_map(load).collect();
    loads.sort_by(f64::total_cmp);
    let rank = |p: f64| loads.get((loads.len() as f64 * p) as usize).copied().unwrap_or(0.0);
    let (low, high) = (rank(0.04) * 0.9, rank(0.97).max(1e-9));

    c.bold(a.x, a.y, &at.year.to_string(), t.strong);
    for (row, name) in [(1, 0), (3, 2), (5, 4), (7, 6)] {
        c.put(a.x, a.y + row, when::weekday(name), t.faint);
    }
    let mut free = 0;
    for (d, ts) in days.iter().enumerate() {
        let (col, row) = (column(d) - skip, (d as i64 + january.weekday) as i32 % 7);
        if !(0..shown).contains(&col) {
            continue;
        }
        let (x, y) = (a.x + 5 + col * cell, a.y + 1 + row);
        let date = time::local(*ts + DAY / 2);
        if date.day == 1 && x >= free && x + 3 <= a.x + a.w {
            free = c.put(x, a.y, when::month(date.month), t.faint) + 1;
        }
        if *ts == today {
            mark(ui, c, x, y, cell);
        } else {
            let v = load(ts).map(|v| ((v - low) / (high - low).max(1e-9)).clamp(0.03, 1.0));
            c.heat(x, y, (0..cell).map(|_| v), t.res[0]);
        }
        if *ts <= ui.clock {
            let same_hour = hour_of(time::at(date.year, date.month, date.day, at.hour) + at.minute * 60);
            c.hit(x, y, cell, 1, Act::At(same_hour));
        }
    }
    let x = a.x + 5 + 54 * cell + 2;
    if a.x + a.w - x >= 22 {
        c.pane = DAY_PEAKS;
        c.put(x, a.y, "Peaks", t.dim);
        if a.x + a.w - x >= 30 {
            c.right(a.x + a.w, a.y, "processor time", t.faint);
        }
        let mut busy: Vec<(i64, f64)> = days.iter().filter_map(|d| Some((*d, load(d)?))).collect();
        busy.sort_by(|a, b| b.1.total_cmp(&a.1));
        for ((ts, v), y) in busy.into_iter().zip(a.y + 1..a.y + 6) {
            c.put(x, y, &when::day(ts), t.text);
            c.right(a.x + a.w, y, &hours(v), t.dim);
            let from = hour_of(ts + HOUR - 1);
            let hours = ui.history.hours.range(from..from + DAY);
            if let Some((ts, _)) = hours.max_by(|a, b| a.1.uses[0].total_cmp(&b.1.uses[0])) {
                c.hit(x, y, a.x + a.w - x, 1, Act::At(*ts));
            }
        }
        let end = c.put(x, a.y + 7, "low ", t.faint);
        c.heat(end, a.y + 7, (0..10).map(|i| Some(((i / 2) as f64 / 4.0).max(0.01))), t.res[0]);
        c.put(end + 11, a.y + 7, "high", t.faint);
        c.pane = 0;
    }
}

// ---------- alerts ----------

/// Breaks text into lines of at most `w` columns, between words where that is possible.
fn wrap(text: &str, w: i32) -> Vec<String> {
    let w = w.max(1) as usize;
    let mut lines = vec![String::new()];
    let mut used = 0;
    for word in text.split(' ') {
        let n = word.chars().count();
        if used > 0 && used + 1 + n > w {
            lines.push(String::new());
            used = 0;
        }
        for (i, c) in word.chars().enumerate() {
            if used == w {
                lines.push(String::new());
                used = 0;
            }
            if i == 0 && used > 0 {
                lines.last_mut().unwrap().push(' ');
                used += 1;
            }
            lines.last_mut().unwrap().push(c);
            used += 1;
        }
    }
    lines
}

fn alerts_page(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let found = &ui.alerts.found;
    let watching = ui.history.recording && !ui.alerts.checks.is_empty();
    // The checks stand next to the findings, or below them, so that an empty list isn't taken for a
    // clean system.
    let side = a.w >= 100;
    let (mut left, mut right) = if side { a.split((a.w * 2 / 5).min(60)) } else { (a, a) };
    if !side {
        left.end = if found.is_empty() { a.y + 3 } else { a.y + a.tall() / 2 };
        right.y = left.end;
    }
    c.section(left.x, left.y, left.w - 1, "Findings", &found.len().to_string());
    if found.is_empty() {
        c.put(left.x, left.y + 1, "None", t.dim);
    }
    left = left.down(1);
    let from = scrolled(found.len() as i32, left.tall() - !side as i32, ui.alert as i32);
    for ((i, f), y) in found.iter().enumerate().skip(from as usize).zip(left.y..left.end - !side as i32) {
        let on = i == ui.alert;
        if on {
            c.fill(left.x, y, left.w - 1, 1, picked(ui));
        }
        let recent = f.ts >= ui.clock - DAY;
        let end = c.put(left.x + 1, y, &format!("{} {}", when::day(f.ts), when::clock(f.ts)), if recent { t.warn } else { t.dim });
        let x = end.max(left.x + 17) + 2;
        c.put(x, y, &cut(&f.text, left.x + left.w - 2 - x), if on { t.strong } else { t.text });
        c.hit(left.x, y, left.w, 1, Act::Alert(i));
    }
    c.scrollbar(left.x + left.w - 1, left.y, left.tall() - !side as i32, found.len() as i32, from);

    if let Some(f) = found.get(ui.alert) {
        c.section(right.x, right.y, right.w, &f.check, &when::full(f.ts));
        right = right.down(1);
        for line in wrap(&f.text, right.w) {
            if right.tall() > 0 {
                c.put(right.x, right.y, &line, t.text);
            }
            right = right.down(1);
        }
        right = right.down(1);
    }
    if right.tall() < 2 {
        return;
    }
    c.section(right.x, right.y, right.w, "Checks", "");
    right = right.down(1);
    if !watching {
        c.put(right.x, right.y, if ui.history.recording { "Off" } else { "Off: not recording" }, t.warn);
        return;
    }
    for (i, (check, reach)) in ui.alerts.checks.iter().enumerate() {
        let lines = wrap(reach, right.w - 2);
        if right.tall() < lines.len() as i32 + 1 {
            c.put(right.x, right.end - 1, &format!("+{}", ui.alerts.checks.len() - i), t.faint);
            return;
        }
        c.put(right.x, right.y, check, t.dim);
        for (line, y) in lines.iter().zip(right.y + 1..) {
            c.put(right.x + 2, y, line, t.text);
        }
        right = right.down(lines.len() as i32 + 1);
    }
}

// ---------- what opens over a page ----------

const KEYS: [(&str, &[(&str, &str)]); 3] = [
    ("Move", &[
        ("j k", "down, up"),
        ("l enter", "open"),
        ("h esc", "back"),
        ("gg G", "first, last"),
        ("^d ^u", "jump down, up"),
        ("1-4", "page"),
        ("tab", "next section"),
        ("h l", "period (Usage, app)"),
    ]),
    ("Time", &[
        ("[ ]", "hour"),
        ("{ }", "day"),
        ("t", "date, like “fri 21”"),
        ("p", "previous peak"),
        ("esc", "now"),
        ("hjkl H L", "day, week, year (History)"),
    ]),
    ("Find", &[
        ("/", "filter"),
        (":", "app, page, time, theme"),
        ("s", "resource"),
        (",", "settings"),
        ("q", "quit"),
    ]),
];

/// Opens a box in the middle, and returns what is inside its border.
fn window(c: &mut Canvas, w: i32, h: i32) -> Area {
    let (w, h) = (w.min(c.w - 4), h.min(c.h - 2));
    let (x, y) = ((c.w - w) / 2, (c.h - h) / 2);
    c.wipe(x, y, w, h, c.t.band);
    c.hit(x, y, w, h, Act::Nothing);
    Area { x: x + 3, y: y + 1, w: w - 6, end: y + h - 1 }
}

/// Whether the help fits in two columns, whether there is room for blank lines, and its height.
fn help_size((w, h): (i32, i32)) -> (bool, bool, i32) {
    let two = w >= 110 && h >= 22;
    let rows = |i: usize| KEYS[i].1.len() as i32 + 2;
    let tall = rows(0) + rows(2) + if two { 0 } else { rows(1) };
    (two, tall + 5 < h, tall)
}

/// How many lines of the help don't fit, and can be scrolled to.
pub fn help_hidden(size: (i32, i32)) -> usize {
    let (two, spaced, tall) = help_size(size);
    // Without blank lines there is one row less for each of the three parts.
    let (lines, room) = (tall - 3, size.1 - 2 - 3);
    if two || spaced { 0 } else { (lines - room).max(0) as usize }
}

fn overlay(ui: &Ui, c: &mut Canvas) {
    let t = ui.theme;
    match ui.mode {
        Mode::Page | Mode::Filter => return,
        // Settings change the page behind them, so it stays visible.
        Mode::Settings => {}
        _ => c.fade(),
    }
    match ui.mode {
        Mode::Help => {
            let (two, spaced, tall) = help_size((c.w, c.h));
            let a = window(c, if two { 106 } else { 64 }, tall + 4);
            let hidden = help_hidden((c.w, c.h));
            c.bold(a.x, a.y, "Keys", t.strong);
            c.right(a.x + a.w, a.y, if hidden > 0 { "j k scroll   esc close" } else { "esc close" }, t.faint);
            let top = a.y + 1 + spaced as i32;
            let (mut x, mut y) = (a.x, top - ui.pick.min(hidden) as i32);
            let visible = |y: i32| (top..a.end).contains(&y);
            for i in [0, 2, 1] {
                if two && i == 1 {
                    (x, y) = (a.x + a.w / 2 + 6, a.y + 2);
                }
                if visible(y) {
                    c.bold(x, y, KEYS[i].0, t.res[0]);
                }
                for (key, what) in KEYS[i].1 {
                    y += 1;
                    if visible(y) {
                        c.bold(x, y, key, t.strong);
                        c.put(x + 11, y, &cut(what, a.x + a.w - x - 11), t.dim);
                    }
                }
                y += 1 + spaced as i32;
            }
            if two {
                c.put(a.x + a.w / 2 + 6, a.end - 1, "100% = the whole computer", t.faint);
            }
        }
        Mode::Go => {
            let places = ui.places();
            let tall = (c.h - 8).min(12);
            let a = window(c, 66, tall + 4);
            field(ui, c, a.x, a.y, a.w, "app, page, time, theme");
            if places.is_empty() {
                c.put(a.x, a.y + 2, "No matches", t.dim);
            }
            let from = scrolled(places.len() as i32, tall, ui.pick as i32);
            for (i, (name, kind, act)) in places.into_iter().enumerate().skip(from as usize).take(tall as usize) {
                let y = a.y + 2 + i as i32 - from;
                let name = cut(&name, a.w - 10);
                if i == ui.pick {
                    c.fill(a.x - 1, y, a.w + 2, 1, t.pick);
                    c.bold(a.x, y, &name, t.strong);
                } else {
                    c.put(a.x, y, &name, t.text);
                }
                c.right(a.x + a.w, y, kind, t.faint);
                c.hit(a.x - 1, y, a.w + 2, 1, Act::Go(Box::new(act)));
            }
        }
        Mode::Time => {
            let a = window(c, 66, 6);
            c.bold(a.x, a.y, "Time", t.strong);
            c.right(a.x + a.w, a.y, "enter open   esc close", t.faint);
            field(ui, c, a.x, a.y + 2, a.w, "last fri 21     14 nov 2025 9pm     3 days ago");
            if !ui.input.is_empty() {
                match when::parse(&ui.input, ui.clock) {
                    Some(ts) if ts == hour_of(ui.clock) => c.bold(a.x, a.y + 3, "Now", t.past),
                    Some(ts) => c.bold(a.x, a.y + 3, &when::full(ts), t.past),
                    None => c.put(a.x, a.y + 3, "Invalid", t.faint),
                };
            }
        }
        Mode::Settings => {
            let a = window(c, 58, SWITCHES.len() as i32 + 7);
            c.bold(a.x, a.y, "Settings", t.strong);
            c.right(a.x + a.w, a.y, "h l change   esc close", t.faint);
            let theme = ("theme", format!("\"{}\"", ui.config.theme), "");
            let switches = SWITCHES.iter().zip(ui.config.on).map(|(s, on)| (s.0, on.to_string(), s.1));
            for (i, (name, value, note)) in std::iter::once(theme).chain(switches).enumerate() {
                let y = a.y + 2 + i as i32;
                if i == ui.pick {
                    c.fill(a.x - 1, y, a.w + 2, 1, t.pick);
                    c.bold(a.x, y, name, t.strong);
                } else {
                    c.put(a.x, y, name, t.text);
                }
                c.put(a.x + 10, y, &format!("= {value}"), if value == "false" { t.dim } else { t.res[0] });
                c.put(a.x + 20, y, &cut(note, a.w - 20), t.faint);
                c.hit(a.x - 1, y, a.w + 2, 1, Act::Setting(i));
            }
            if let Some(path) = config::path() {
                c.put(a.x, a.end - 1, &cut(&path.display().to_string(), a.w), t.faint);
            }
        }
        Mode::Page | Mode::Filter => {}
    }
    c.lift();
}
