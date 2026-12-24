//! The first page: how the computer is doing right now, and which apps are behind it.

use super::*;
use crate::disks::Space;
use crate::row::{CPU, CPUS, MEM, NET_RX, NET_TX, READ, SYS_COLS, WRITE};
use crate::time;
use crate::ui::data::{DAY, HOUR, TRAIL, hour_of, share};
use crate::ui::{Level, Meter};
use crate::units::part;

/// Lower windows only have the list of apps.
pub const LOW: i32 = 20;
/// A graph of disk or network use always reaches at least this many bytes per second, so that next
/// to nothing doesn't look like a lot.
const LEAST: f64 = 1048576.0;
/// Columns of the cores, with the gap before them.
const CORES: i32 = 28;

pub fn draw(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    let wide = c.w >= 106 && c.h >= 24;
    if c.h >= LOW {
        let rows = ui.meters();
        // Taller windows give some of their rows to the graph.
        let tall = (rows.len() as i32).max(6) + ((c.h - 36) / 6).clamp(0, 6);
        let left = if wide { 45 } else { 40.min(a.w) };
        meters(ui, c, Area { y: a.y + 1, w: left, ..a }, &rows);
        let x = a.x + left + 4;
        let w = a.x + a.w - x - if wide { CORES } else { 0 };
        if w >= 20 {
            graph(ui, c, Area { x, y: a.y, w, end: a.y + 1 + tall }, !wide);
        }
        if wide {
            cores(ui, c, Area { x: a.x + a.w - CORES + 5, w: CORES - 5, end: a.y + 1 + tall, ..a });
        }
        a = a.down(tall + 2);
    }
    if a.w < 113 {
        let heading = c.bold(a.x, a.y, "Apps", if ui.focus == 0 && c.h >= LOW { t.res[0] } else { t.strong });
        c.hit(a.x, a.y, heading - a.x, 1, Act::Focus(0));
        return apps(ui, c, a, 0);
    }
    let each = ((a.w - 66) / 24).clamp(2, 4);
    let (left, right) = a.split(each * 24);
    c.lit = ui.focus == 0;
    c.section(left.x, left.y, left.w, "Apps", "");
    c.lit = false;
    apps(ui, c, left.down(1), 0);
    day(ui, c, right, each);
}

fn color(ui: &Ui, level: Level) -> Option<Rgb> {
    match level {
        Level::Fine => None,
        Level::Warn => Some(ui.theme.past),
        Level::Bad => Some(ui.theme.warn),
    }
}

/// `/`, or the last part of a longer place.
fn short_place(s: &Space) -> &str {
    match s.place.rsplit('/').next() {
        Some("") | None => "/",
        Some(name) if s.place.len() <= name.len() + 1 => &s.place,
        Some(name) => name,
    }
}

fn name(ui: &Ui, m: Meter) -> String {
    match m {
        Meter::Cpu => "CPU".into(),
        Meter::Memory => "Memory".into(),
        Meter::Swap => "Swap".into(),
        Meter::Disk => "Disk".into(),
        Meter::Network => "Network".into(),
        Meter::Space(i) => match ui.live.spaces.get(i) {
            Some(s) if ui.live.spaces.len() > 1 => format!("Storage {}", short_place(s)),
            _ => "Storage".into(),
        },
    }
}

/// Both directions together, per second.
fn both(secs: u32, sys: &[u64; SYS_COLS], m: Meter) -> f64 {
    let (a, b) = if m == Meter::Disk { (READ, WRITE) } else { (NET_RX, NET_TX) };
    (sys[a] + sys[b]) as f64 / secs.max(1) as f64
}

/// The most in one second of the last minutes.
fn peak(ui: &Ui, m: Meter) -> f64 {
    highest(ui.live.trail.iter().map(|(_, secs, sys)| both(*secs, sys, m)))
}

fn meters(ui: &Ui, c: &mut Canvas, a: Area, rows: &[Meter]) {
    let t = ui.theme;
    let machine = &ui.live.machine;
    let names: Vec<String> = rows.iter().map(|m| cut(&name(ui, *m), 16)).collect();
    let label = names.iter().map(|n| len(n)).max().unwrap_or(0).max(8) + 2;
    let values = 16;
    let bar = a.w - label - values;
    for (i, (m, name)) in rows.iter().zip(&names).enumerate() {
        let y = a.y + i as i32;
        let on = *m == ui.meter;
        let bad = color(ui, ui.level(*m));
        if on {
            if ui.focus == 1 {
                c.fill(a.x - 1, y, a.w + 2, 1, t.pick);
            }
            c.put(a.x - 2, y, "▸", bad.unwrap_or(if ui.focus == 1 { t.res[0] } else { t.dim }));
        }
        let shown = if bad.is_some() { format!("{name} !") } else { name.clone() };
        let ink = bad.unwrap_or(if on { t.strong } else { t.dim });
        if on { c.bold(a.x, y, &shown, ink) } else { c.put(a.x, y, &shown, ink) };
        let (text, full) = match *m {
            Meter::Cpu => {
                let v = ui.live.now.as_ref().map(|r| share(r.sys[CPU], r.sys[CPUS]));
                (v.map_or(String::new(), whole), v.map(|v| v / 100.0))
            }
            Meter::Memory => {
                (part(machine.mem_used, machine.mem_total), Some(machine.mem_used as f64 / machine.mem_total.max(1) as f64))
            }
            Meter::Swap => {
                (part(machine.swap_used, machine.swap_total), Some(machine.swap_used as f64 / machine.swap_total.max(1) as f64))
            }
            Meter::Space(i) => match ui.live.spaces.get(i) {
                Some(s) => (bytes(s.free) + " free", Some(s.share())),
                None => (String::new(), None),
            },
            Meter::Disk if !ui.live.hanging.is_empty() => {
                let secs = highest(ui.live.hanging.iter().map(|h| h.secs));
                (format!("no answer {secs:.0} s"), None)
            }
            Meter::Disk | Meter::Network => {
                let now = ui.live.now.as_ref().map(|r| both(r.secs, &r.sys, *m));
                (now.map_or(String::new(), |v| bytes(v as u64) + "/s"), None)
            }
        };
        match full {
            Some(v) => c.bar(a.x + label, y, bar, v, bad.unwrap_or(t.res[0]), t.rule),
            None if matches!(m, Meter::Disk | Meter::Network) && bad.is_none() && a.w >= 45 => {
                let peak = bytes(peak(ui, *m) as u64);
                c.put(a.x + label, y, &cut(&format!("peak {peak}/s"), a.w - label - len(&text) - 1), t.faint);
            }
            None => {}
        }
        c.right_bold(a.x + a.w, y, &text, bad.unwrap_or(t.strong));
        c.hit(a.x - 2, y, a.w + 3, 1, Act::Meter(*m));
    }
}

/// The chosen row over the last five minutes, or a day for storage.
fn graph(ui: &Ui, c: &mut Canvas, a: Area, with_heat: bool) {
    let t = ui.theme;
    let m = ui.meter;
    let machine = &ui.live.machine;
    let moving = matches!(m, Meter::Disk | Meter::Network);
    let top = match m {
        Meter::Cpu => 100.0,
        Meter::Memory => machine.mem_total.max(1) as f64,
        Meter::Swap => machine.swap_total.max(1) as f64,
        Meter::Space(_) => 1.0,
        _ => peak(ui, m).max(LEAST),
    };
    let mut sums = vec![(0.0, 0.0f64); a.w as usize];
    // Each column stands for a fixed piece of time, so that the shape moves along without changing.
    let mut add = |ago: f64, secs: f64, v: f64| {
        let column = a.w as f64 - 1.0 - ago;
        if let Some(s) = sums.get_mut(column as usize).filter(|_| column >= 0.0) {
            // An average would hide the peak that the graph is scaled to.
            *s = if moving { (f64::max(s.0, v), 1.0) } else { (s.0 + v * secs, s.1 + secs) };
        }
    };
    if let Meter::Space(i) = m {
        let place = ui.live.spaces.get(i).map_or("", |s| &s.place);
        let column = |ts: i64| ts as f64 * a.w as f64 / DAY as f64;
        let now = column(ui.clock).floor();
        let mut shares: Vec<(i64, f64)> =
            ui.room.1.iter().filter(|r| r.1.place == place).map(|r| (r.0, r.1.share())).collect();
        shares.extend(ui.live.spaces.get(i).map(|s| (ui.clock, s.share())));
        // It is noted every ten minutes, and stays the same in between as far as anyone knows.
        for pair in shares.windows(2).filter(|p| p[1].0 - p[0].0 <= HOUR) {
            for at in column(pair[0].0).floor() as i64..column(pair[1].0).floor() as i64 {
                add(now - at as f64, 1.0, pair[0].1);
            }
        }
        shares.last().into_iter().for_each(|l| add(0.0, 1.0, l.1));
    } else {
        let column = |ts: i64| (ts as f64 * a.w as f64 / TRAIL as f64).floor();
        let now = ui.live.trail.back().map_or(0, |r| r.0 + r.1 as i64 - 1);
        let mut second = |ts: i64, secs: u32, v: f64| {
            // A gap from a time asleep is one long second, and says little about each of them.
            (0..(secs as i64).min(5)).for_each(|s| add(column(now) - column(ts + s), 1.0, v));
        };
        if m == Meter::Swap {
            ui.swap_trail().for_each(|(ts, secs, v)| second(ts, secs, v));
        } else {
            for (ts, secs, sys) in &ui.live.trail {
                second(*ts, *secs, match m {
                    Meter::Cpu => share(sys[CPU], sys[CPUS]),
                    Meter::Memory => sys[MEM] as f64,
                    _ => both(*secs, sys, m),
                });
            }
        }
    }
    let bad = color(ui, ui.level(m));
    let hot = with_heat && m == Meter::Cpu;
    let mut note = if matches!(m, Meter::Space(_)) { "24 h".to_string() } else { "5 min".into() };
    if moving {
        note = format!("peak {}/s   {note}", bytes(peak(ui, m) as u64));
    } else if let Some(heat) = machine.temperature.filter(|_| hot) {
        note = format!("{heat:.0}°C{}   {note}", if machine.slowed { " slowed" } else { "" });
    }
    let title = name(ui, m);
    c.section(a.x, a.y, a.w, &title, &note);
    if let Some((bad, (app, v))) = bad.and_then(|b| Some((b, ui.culprit(m)?))) {
        let text = format!("{} {}", cut(split_name(app).0, a.w / 3), held(v));
        let x = a.x + a.w - len(&note) - 3;
        if x - len(&text) > a.x + len(&title) + 2 {
            c.right_bold(x, a.y, &text, bad);
            c.put(x - len(&text) - 1, a.y, " ", t.rule);
            c.put(x, a.y, "   ", t.rule);
        }
    }
    let color = fill_color(ui, bad.unwrap_or(t.res[0]));
    c.graph(a.x, a.y + 1, a.w, a.tall() - 1, |i| {
        let (sum, secs) = sums[i as usize];
        (secs > 0.0).then(|| sum / secs / top)
    }, color);
}

/// How busy each processor thread is, and how hot they are.
fn cores(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let machine = &ui.live.machine;
    let n = machine.cores.len();
    let heat = machine.temperature.map_or(String::new(), |h| format!("{h:.0}°C"));
    let title = if n > 12 { format!("Cores {n}") } else { "Cores".into() };
    let note = if machine.slowed { format!("{heat} slowed").trim().to_string() } else { heat };
    c.section(a.x, a.y, a.w, &title, &note);
    if machine.slowed {
        c.right_bold(a.x + a.w, a.y, &note, t.past);
    }
    let stuck = |core: u32| ui.live.stuck.iter().any(|s| s.0 == core);
    let tall = a.tall() - 2;
    // Up to 12 with gaps, then in groups of four, and beyond 32 each bar is the busiest of a few.
    let per = n.div_ceil(32).max(1);
    let bars: Vec<(f64, bool)> = machine
        .cores
        .chunks(per)
        .map(|some| (highest(some.iter().map(|x| x.1)), some.iter().any(|x| stuck(x.0))))
        .collect();
    let rows = if bars.len() > 16 { 2 } else { 1 };
    let each = if rows == 2 { (tall - 1) / 2 } else { tall };
    let gap = if n <= 12 { a.w / n.max(1) as i32 } else { 2 }.clamp(2, 4);
    for (i, (v, is_stuck)) in bars.into_iter().enumerate() {
        let (i, row) = (i as i32 % 16, i as i32 / 16);
        let x = a.x + if n <= 12 { i * gap } else { i + i / 4 * 2 };
        let y = a.y + 1 + row * (each + 1);
        let w = if n <= 12 { gap - 1 } else { 1 };
        c.fill(x, y, w, each, t.panel);
        c.column(x, y, w, each, v, if is_stuck { t.past } else { t.res[0] });
    }
    if let Some((core, app)) = ui.live.stuck.first() {
        let end = c.bold(a.x, a.end - 1, &(core + 1).to_string(), t.past);
        let app = app.as_deref().map_or("", |a| split_name(a).0);
        c.put(end + 1, a.end - 1, &cut(app, a.x + a.w - end - 1), t.text);
    }
}

/// What each app in the list used over the last day.
fn day(ui: &Ui, c: &mut Canvas, a: Area, each: i32) {
    let t = ui.theme;
    let k = if ui.sort == BY_SWAP { 1 } else { ui.sort };
    c.section(a.x, a.y, a.w, &format!("{} by app", ["CPU", "Memory", "Disk", "Network"][k]), "24 h");
    let now = hour_of(ui.clock);
    let hours: Vec<i64> = (0..24).map(|i| now - (23 - i) * HOUR).collect();
    let place = |i: usize| a.x + i as i32 * each;
    let mut free = a.x;
    for (i, ts) in hours.iter().enumerate() {
        // A few time zones are off by half an hour.
        let hour = time::local(*ts + HOUR / 2).hour;
        if (hour % 6 == 0 || i == 0 && hour % 6 < 4) && place(i) >= free && place(i) + 5 < a.x + a.w - 4 {
            free = c.put(place(i), a.y + 1, &format!("{hour:02}:00"), t.dim) + 1;
        }
    }
    c.right(a.x + a.w, a.y + 1, "now", t.dim);
    let known: Vec<bool> = hours.iter().map(|ts| ui.history.around.row(*ts).is_some()).collect();
    let tall = a.tall() - 2;
    let from = scrolled(ui.list.len(), tall, ui.cursor);
    let shown = ui.list.iter().skip(from).take(tall.max(0) as usize);
    let rows: Vec<Vec<Option<f64>>> = shown
        .map(|(app, _)| hours.iter().map(|ts| Some(ui.history.around.app(app, *ts)?[k])).collect())
        .collect();
    let high = highest(rows.iter().flatten().flatten().copied());
    for (row, y) in rows.iter().zip(a.y + 2..) {
        for (i, v) in row.iter().enumerate() {
            if let Some(v) = v.filter(|v| !v.is_nan()) {
                c.fill(place(i), y, each, 1, warmth(ui, v, high));
            }
        }
    }
    // Between two times that were recorded, the computer was asleep or off.
    let mut i = known.iter().position(|k| *k).unwrap_or(24);
    while let Some(start) = (i..24).find(|i| !known[*i]) {
        let Some(end) = (start..24).find(|i| known[*i]) else { break };
        if (end - start) as i32 * each >= 8 && !rows.is_empty() {
            let middle = (place(start) + place(end) - 6) / 2;
            c.put(middle, a.y + 2, "asleep", t.dim);
        }
        i = end;
    }
}
