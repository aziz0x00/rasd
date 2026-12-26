//! The past: a chart of a day, a week or more, and which apps were behind it.

use super::*;
use crate::time;
use crate::ui::data::{DAY, HOUR, Usage, Uses, hour_of, midnight};
use crate::ui::{ALL, MONTH, WEEK, YEAR};

/// The time being looked at, for the top of the screen.
pub fn title(ui: &Ui) -> String {
    let in_app = ui.app().is_some();
    if ui.process().is_some() || ui.page() != Some(View::History) && !(in_app && ui.past.is_some()) {
        return String::new();
    }
    let s = ui.stretch();
    let date = |ts: i64| format!("{} {}", when::day(ts), time::local(ts).year);
    let last = s.to - HOUR;
    let at = time::local(ui.at());
    match ui.range {
        DAYS if in_app => date(ui.at()),
        DAYS => when::full(ui.at()),
        MONTH if !in_app => format!("{} {}", when::month(at.month), at.year),
        YEAR if !in_app => at.year.to_string(),
        ALL => format!("{} to {}", time::local(ui.history.first().unwrap_or(ui.clock)).year, time::local(ui.clock).year),
        _ => format!("{} to {}", when::day(s.from), date(last)),
    }
}

pub fn draw(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    let k = ui.sort.min(NET);
    tabs(ui, c, a.x - 1, a.y);
    let what = METRICS[k];
    if a.w > TABS + len(what) + 26 {
        if matches!(ui.range, WEEK | YEAR) {
            let mut x = a.x + a.w - 5 - 10;
            c.right(x - 7, a.y, &format!("{what}   "), t.dim);
            c.put(x - 7, a.y, "less", t.faint);
            x -= 2;
            for i in 0..5 {
                c.fill(x + i * 2, a.y, 2, 1, warmth(ui, k, [0.0, 0.03, 0.15, 0.4, 1.0][i as usize], 1.0));
            }
            c.put(x + 11, a.y, "more", t.faint);
        } else {
            c.right(a.x + a.w, a.y, what, t.dim);
        }
    }
    a = a.down(2);
    if ui.history.first().is_none() {
        return nothing(ui, c, a.x, a.y, a.w);
    }
    let used = match ui.range {
        WEEK => week(ui, c, a, k),
        YEAR => year(ui, c, a, k),
        _ => bars(ui, c, a, k),
    };
    a = a.down(used + 1);
    if a.tall() < 3 {
        return;
    }
    let mut left = a;
    if a.w >= 96 {
        let right;
        (left, right) = a.split(a.w - 68);
        c.region(left.x, left.y, left.w, left.tall());
        c.region(right.x, right.y, right.w, right.tall());
        parts(ui, c, right, k);
    }
    c.lit = ui.focus == 1;
    let ink = if ui.focus == 1 { t.res[0] } else { t.strong };
    apps(ui, c, left, 1);
    let end = c.bold(a.x, a.y, "Apps", ink);
    c.hit(a.x, a.y, end - a.x, 1, Act::Focus(1));
    if ui.sieve(1).is_some() || ui.mode == Mode::Filter {
        c.wipe(a.x, a.y, 4, 1, t.back);
        super::title(ui, c, Area { y: a.y - 1, ..left }, 1, "Apps", "", (ui.list.len(), ui.all_apps));
    }
}

/// Behind the squares of the whole computer. Without small apps next to large ones, an even scale
/// tells busy days apart better.
fn plain(ui: &Ui, k: usize, v: f64, high: f64) -> Rgb {
    warmth(ui, k, v * v / high.max(1e-9), high)
}

/// The value of one bar or square.
fn value(u: Option<Uses>, k: usize) -> Option<f64> {
    u.map(|u| u[k]).filter(|v| !v.is_nan())
}

/// Bars for the hours of a day, the days of a month, or months. Returns the rows used.
fn bars(ui: &Ui, c: &mut Canvas, a: Area, k: usize) -> i32 {
    let t = ui.theme;
    let s = ui.stretch();
    let ends = s.marks.iter().skip(1).copied().chain([s.to]);
    let mut all: Vec<(i64, i64)> = s.marks.iter().copied().zip(ends).collect();
    let label = 7;
    // Many years of months are more than fit, and the last ones matter most.
    all.drain(..all.len().saturating_sub((a.w - label) as usize));
    let n = all.len().max(1) as i32;
    let each = ((a.w - label) / n).clamp(1, 8);
    let tall = (a.tall() / 3).clamp(3, 12);
    let values: Vec<Option<f64>> = all.iter().map(|(from, to)| value(ui.history.over(*from, *to), k)).collect();
    let most = highest(values.iter().flatten().copied());
    let top = match k {
        0 if most > 50.0 => 100.0,
        // Most days are quiet, and would look all the same next to 100%.
        0 => [5.0, 10.0, 20.0, 50.0].into_iter().find(|v| *v >= most).unwrap_or(100.0),
        1 => ui.live.machine.mem_total.max(1) as f64,
        _ => most.max(1.0),
    };
    let name = |v: f64| if k == 0 { format!("{v:.0}%") } else { amount(k, v) };
    let text = name(top);
    c.put(a.x, a.y, &cut(&text, label + 3), t.dim);
    if tall >= 6 && k == 0 {
        let half = if top == 5.0 { "2.5%".into() } else { name(top / 2.0) };
        c.put(a.x, a.y + tall / 2, &half, t.dim);
    }
    let shift = (len(&text) + 1 - label).max(0);
    let x0 = a.x + label + if shift + label + each * n <= a.w { shift } else { 0 };
    let w = if each > 2 { each - 1 } else { each };
    let mut free = 0;
    for (i, ((from, to), v)) in all.iter().zip(&values).enumerate() {
        let x = x0 + i as i32 * each;
        let on = (*from..*to).contains(&ui.at()) || (ui.range == DAYS && hour_of(*from) == ui.at());
        match v {
            Some(v) => c.column(x, a.y, w, tall, v / top, |p| {
                if on { t.past } else { t.rise(fill_color(ui, tint(ui, k)), p) }
            }),
            None => drop(c.put(x, a.y + tall - 1, &"▁".repeat(w as usize), t.rule)),
        }
        let date = time::local(from + if ui.range == DAYS { HOUR / 2 } else { DAY / 2 });
        let (text, whole) = match ui.range {
            DAYS => (format!("{:02}", date.hour), date.hour % 6 == 0),
            MONTH => (format!("{:>2}", date.day), date.day % 5 == 1),
            _ if date.month == 1 || i == 0 => (date.year.to_string(), true),
            _ => (when::month(date.month).into(), date.month % 3 == 1),
        };
        // Without room for all names, those that divide the time evenly stay.
        let fits = each >= if ui.range == ALL { 5 } else { 3 };
        if on || (fits || whole) && x >= free {
            let color = if on { t.past } else { t.dim };
            free = 1 + if on { c.bold(x, a.y + tall, &text, color) } else { c.put(x, a.y + tall, &text, color) };
        }
        if *from <= ui.clock {
            // In a long bar, the hour of the day stays the same.
            let ts = if ui.range == DAYS { *from } else { from + (time::local(ui.at()).hour * HOUR).min(to - from - HOUR) };
            c.hit(x, a.y, each, tall + 1, Act::At(if on { ui.at() } else { ts }));
        }
    }
    tall + 1
}

/// Seven days down, and the hours across.
fn week(ui: &Ui, c: &mut Canvas, a: Area, k: usize) -> i32 {
    let t = ui.theme;
    let s = ui.stretch();
    let tall = if a.tall() >= 28 { 2 } else { 1 };
    let label = 8;
    let each = ((a.w - label) / 24).clamp(1, 6);
    let at = |day: i64, hour: i64| {
        let d = time::local(midnight(s.from, day) + DAY / 2);
        hour_of(time::at(d.year, d.month, d.day, hour) + HOUR - 1)
    };
    let of = |ts: i64| value(ui.history.over(ts, ts + HOUR).filter(|_| ts <= ui.clock), k);
    let high = highest((0..7 * 24).filter_map(|i| of(at(i / 24, i % 24))));
    for day in 0..7 {
        let y = a.y + day as i32 * tall;
        let date = time::local(midnight(s.from, day) + DAY / 2);
        c.put(a.x, y, &format!("{} {}", when::weekday(day), date.day), t.dim);
        for hour in 0..24 {
            let (x, ts) = (a.x + label + hour as i32 * each, at(day, hour));
            let v = of(ts);
            let color = if ts == ui.at() { t.strong } else { v.map_or(t.panel, |v| plain(ui, k, v, high)) };
            c.fill(x, y, each, tall, color);
            if ts <= ui.clock {
                c.hit(x, y, each, tall, Act::At(ts));
            }
        }
    }
    for hour in (0..24).step_by(if each >= 2 { 3 } else { 6 }) {
        c.put(a.x + label + hour * each, a.y + 7 * tall, &format!("{hour:02}"), t.dim);
    }
    7 * tall + 1
}

/// A calendar, with a week in each column.
fn year(ui: &Ui, c: &mut Canvas, a: Area, k: usize) -> i32 {
    let t = ui.theme;
    let s = ui.stretch();
    let year = time::local(ui.at()).year;
    let first = time::local(s.from + DAY / 2).weekday;
    let label = 5;
    let days: Vec<i64> = (0..366).map(|d| time::at(year, 1, 1 + d, 0)).take_while(|ts| *ts < s.to).collect();
    let today = midnight(ui.at(), 0);
    let column = |d: usize| (d as i64 + first) as i32 / 7;
    let me = days.iter().position(|d| *d == today).map_or(0, column);
    let cell = if a.w >= label + 54 * 2 { 2 } else { 1 };
    let shown = ((a.w - label) / cell).min(54);
    let skip = (me - shown + 4).clamp(0, 54 - shown);
    let end = |d: usize| days.get(d + 1).copied().unwrap_or(s.to);
    let values: Vec<Option<f64>> =
        days.iter().enumerate().map(|(d, ts)| value(ui.history.over(*ts, end(d)), k)).collect();
    // One day that stands out must not make all others look the same.
    let mut sorted: Vec<f64> = values.iter().flatten().copied().collect();
    sorted.sort_by(f64::total_cmp);
    let high = sorted.get((sorted.len() as f64 * 0.97) as usize).copied().unwrap_or(0.0);
    for (row, name) in [(0, 0), (2, 2), (4, 4), (6, 6)] {
        c.put(a.x, a.y + 1 + row, when::weekday(name), t.dim);
    }
    let mut free = 0;
    for (d, ts) in days.iter().enumerate() {
        let (col, row) = (column(d) - skip, (d as i64 + first) as i32 % 7);
        if !(0..shown).contains(&col) {
            continue;
        }
        let (x, y) = (a.x + label + col * cell, a.y + 1 + row);
        let date = time::local(*ts + DAY / 2);
        if date.day == 1 && x >= free && x + 3 <= a.x + a.w {
            free = c.put(x, a.y, when::month(date.month), t.dim) + 1;
        }
        let color = if *ts == today { t.strong } else { values[d].map_or(t.panel, |v| plain(ui, k, v, high)) };
        c.fill(x, y, cell, 1, color);
        if *ts <= ui.clock {
            let same_hour = hour_of(time::at(date.year, date.month, date.day, time::local(ui.at()).hour) + HOUR - 1);
            c.hit(x, y, cell, 1, Act::At(if *ts == today { ui.at() } else { same_hour }));
        }
    }
    8
}

/// When each app in the list was used, over the time that is shown.
fn parts(ui: &Ui, c: &mut Canvas, a: Area, k: usize) {
    let t = ui.theme;
    let usage = ui.usage();
    let n = usage.time.marks.len().max(1) as i32;
    // Parts of the same width where they fit, and a week in days.
    let w = if ui.range == WEEK { a.w / 7 * 7 } else if n <= a.w { a.w / n * n } else { a.w };
    let place = |i: i32| a.x + i * w / n;
    let mut free = a.x;
    for (i, ts) in usage.time.marks.iter().enumerate() {
        let date = time::local(ts + if ui.range <= WEEK { HOUR / 2 } else { DAY / 2 });
        let text = match ui.range {
            DAYS if date.hour % 6 == 0 => format!("{:02}:00", date.hour),
            WEEK if date.hour == 0 => day_name(ts + HOUR).into(),
            MONTH if date.day % 5 == 1 => date.day.to_string(),
            YEAR => when::month(date.month).into(),
            ALL if date.month == 1 || i == 0 => date.year.to_string(),
            _ => continue,
        };
        let x = place(i as i32);
        if x >= free && x + len(&text) <= a.x + a.w {
            free = c.put(x, a.y, &text, t.dim) + 1;
        }
    }
    let tall = a.tall() - 1;
    let from = scrolled(ui.list.len(), tall, ui.cursor);
    let shown = || ui.list.iter().skip(from).take(tall.max(0) as usize);
    let rows: Vec<Vec<Option<f64>>> = shown().map(|(app, _)| over_time(usage, app, k)).collect();
    let high = highest(rows.iter().flatten().flatten().copied());
    for (row, y) in rows.iter().zip(a.y + 1..) {
        strip(ui, c, Area { y, w, ..a }, k, row, high);
        let app = &ui.list[from + (y - a.y - 1) as usize].0;
        for (i, ts) in usage.time.marks.iter().enumerate().filter(|m| *m.1 <= ui.clock) {
            let (x, end) = (place(i as i32), place(i as i32 + 1));
            c.hit(x, y, (end - x).max(1), 1, Act::Moment(app.clone(), *ts));
        }
        if ui.range == WEEK {
            // A gap between the days.
            for day in 1..7 {
                c.fill(place(day * 24) - 1, y, 1, 1, t.back);
            }
        }
    }
    edges(c, a.down(1), ui.list.len(), from, ui.cursor);
}

/// What an app used in each part of the time. Memory counts only while it ran.
fn over_time(usage: &Usage, app: &App, k: usize) -> Vec<Option<f64>> {
    let u = usage.apps.get(app);
    let secs = |s: &[f64; 2]| if k == NET { s[1] } else { s[0] };
    let part = |(i, s): (usize, &[f64; 2])| {
        let used = u.and_then(|u| u.strip.get(i)).map_or(0.0, |u| f64::from(u[k]));
        (secs(s) > 0.0).then(|| used / secs(s))
    };
    usage.strip_secs.iter().enumerate().map(part).collect()
}

