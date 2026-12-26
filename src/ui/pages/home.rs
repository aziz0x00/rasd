//! The first page: how the computer is doing right now, and which apps are behind it.

use super::*;
use crate::disks::Space;
use crate::sensors::State;
use crate::row::{CPU, CPUS, MEM, NET_RX, NET_TX, READ, SYS_COLS, WRITE};
use crate::time;
use crate::ui::data::{DAY, HOUR, TRAIL, Task, hour_of, midnight, share};
use crate::ui::{Level, Meter};
use crate::units::part;

/// Lower windows only have the list of apps.
pub const LOW: i32 = 20;
/// From this height on, the parts of a bar are named below it.
const SPLIT: i32 = 30;
/// A graph of disk or network use always reaches at least this many bytes per second, so that next
/// to nothing doesn't look like a lot.
const LEAST: f64 = 1048576.0;
/// The least width of the list of apps next to something else.
const APPS: i32 = 57;
/// Columns before the first hour of the week.
const LABEL: i32 = 4;
/// Columns on the left and right in the card of the selected app.
const PAD: i32 = 2;
/// Columns of the cores.
const CORES: i32 = 24;

/// Where things are on the page, which depends on the size of the window.
struct Plan {
    /// Rows of the graphs, if there are two, with their heading and the parts below.
    graphs: i32,
    /// Whether the rest of the computer is next to the graphs, and not below them.
    beside: bool,
    /// Rows above the apps, with the empty one between.
    top: i32,
    /// Columns for each hour of the selected app's week, or none without room for it.
    week: i32,
}

fn plan(ui: &Ui) -> Plan {
    let (w, h) = (ui.size.0 - 4, ui.size.1 - 6);
    let week = match w - APPS - 3 - LABEL - 2 * PAD {
        w if w >= 72 + 75 => 3,
        48.. => 2,
        24.. => 1,
        _ => 0,
    };
    let rows = ui.meters();
    let (others, facts) = (others(ui).len() as i32, facts(ui).len() as i32);
    let more = ((h - 30) / 6).clamp(0, 6);
    let (graphs, beside, top) = if ui.size.1 < LOW {
        (0, false, 0)
    } else if w >= 108 && h >= 18 {
        let graphs = (others + facts + 1).max(7 + (h >= 26) as i32) + more;
        (graphs, true, graphs + 1)
    } else if w >= 72 && ui.size.1 >= SPLIT {
        let graphs = 6 + (h >= 30) as i32 * 2 + more;
        (graphs, false, graphs + 1 + others.max(facts) + 1)
    } else {
        let split = ui.size.1 >= SPLIT;
        let kinds = rows.iter().filter(|m| split && !kinds(ui, **m).is_empty()).count() as i32;
        (0, false, (rows.len() as i32 + kinds).max(6) + 2)
    };
    // A heading, seven days and the hours.
    Plan { graphs, beside, top, week: if h - top >= 10 { week } else { 0 } }
}

/// The rows without a graph. Memory is one of them while another one has its place, so that it can
/// always be seen.
fn others(ui: &Ui) -> Vec<Meter> {
    ui.meters().split_off(if matches!(ui.meter, Meter::Cpu | Meter::Memory) { 2 } else { 1 })
}

/// Whether there is room for the week of the selected app.
pub fn has_map(ui: &Ui) -> bool {
    plan(ui).week > 0
}

pub fn draw(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    let plan = plan(ui);
    if plan.graphs > 0 {
        let rows = others(ui);
        // The first graph stays, and the second follows the choice.
        let second = if ui.meter == Meter::Cpu { Meter::Memory } else { ui.meter };
        let top = Area { end: a.y + plan.graphs, ..a };
        let others = if plan.beside { (a.w * 3 / 10).clamp(34, 56) } else { 0 };
        let both = if plan.beside { a.w - others - 6 } else { a.w - 3 };
        let first = both * 4 / 7;
        panel(ui, c, Area { w: first, ..top }, Meter::Cpu);
        panel(ui, c, Area { x: a.x + first + 3, w: both - first, ..top }, second);
        if plan.beside {
            let right = Area { x: a.x + a.w - others, w: others, ..top };
            c.section(right.x, right.y, right.w, "Machine", "");
            meters(ui, c, right.down(1), &rows, false);
            machine(ui, c, right.down(1 + rows.len() as i32));
        } else {
            let half = (a.w - 3) / 2;
            let below = a.down(plan.graphs + 1);
            meters(ui, c, Area { w: half, ..below }, &rows, false);
            machine(ui, c, Area { x: a.x + half + 3, w: a.w - half - 3, ..below });
        }
    } else if plan.top > 0 {
        let left = 40.min(a.w);
        meters(ui, c, Area { y: a.y + 1, w: left, ..a }, &ui.meters(), c.h >= SPLIT);
        let x = a.x + left + 4;
        if a.x + a.w - x >= 20 {
            let heat = ui.live.machine.temperature.filter(|_| ui.meter == Meter::Cpu);
            let area = Area { x, w: a.x + a.w - x, end: a.y + plan.top - 1, ..a };
            graph(ui, c, area, area.w, ui.meter, heat);
        }
    }
    a = a.down(plan.top);
    let mut left = a;
    if plan.week > 0 {
        let w = LABEL + 24 * plan.week + 2 * PAD;
        let each = ((a.w - APPS - w - 6) / 24).min(3);
        let right;
        (left, right) = a.split(w);
        card(ui, c, right, plan.week);
        if each >= 2 {
            let right;
            (left, right) = left.split(24 * each);
            day(ui, c, right, each);
        }
    }
    c.lit = ui.focus == 0 && c.h >= LOW;
    if c.lit || plan.week > 0 || ui.sieve(0).is_some() || ui.mode == Mode::Filter {
        title(ui, c, left, 0, "Apps", "", (ui.list.len(), ui.all_apps));
    } else {
        c.bold(left.x, left.y, "Apps", t.strong);
    }
    c.hit(left.x, left.y, 4, 1, Act::Focus(0));
    c.lit = false;
    apps(ui, c, left.down(1), 0);
}

/// One of the graphs, with what the total is made of below it, and the cores next to the first.
fn panel(ui: &Ui, c: &mut Canvas, a: Area, m: Meter) {
    let t = ui.theme;
    if ui.focus == 1 && ui.meter == m {
        c.lit = true;
    }
    let kinds = kinds(ui, m);
    let mut left = a;
    if m == Meter::Cpu {
        left.w -= CORES + 2;
        cores(ui, c, Area { x: a.x + a.w - CORES, y: a.y + 1, w: CORES, end: a.end });
    }
    left.end -= 2 * !kinds.is_empty() as i32;
    graph(ui, c, left, a.w, m, None);
    c.lit = false;
    if !kinds.is_empty() {
        c.parts(a.x, left.end, left.w, kinds.iter().map(|k| (k.1, k.2)), t.rule);
        legend(c, a.x, left.end + 1, left.w, &kinds);
    }
    c.hit(a.x, a.y, a.w, a.tall(), Act::Meter(m));
}

/// What else the sensors tell: a name, a value, a share of what is possible, and
/// the color of the value. What this computer doesn't tell is left out.
fn facts(ui: &Ui) -> Vec<(&'static str, String, Option<f64>, Rgb)> {
    let (t, m) = (ui.theme, &ui.live.machine);
    let mut all = Vec::new();
    if let Some(heat) = m.temperature {
        let slowed = if m.slowed { "slowed " } else { "" };
        all.push(("Temperature", format!("{slowed}{heat:.0}°C"), None, if m.slowed { t.warn } else { t.hot(t.strong, heat, HOT) }));
    }
    all.extend(m.gpu.map(|v| ("GPU", whole(v * 100.0), Some(v), t.strong)));
    if let Some(b) = m.battery {
        let (state, rate, until) = match b.state {
            State::Draining => ("on battery", "Power", "left"),
            State::Charging => ("charging", "Charge rate", "to go"),
            State::Plugged => ("plugged in", "", ""),
        };
        all.push(("Battery", format!("{:.0}% {state}", b.level * 100.0), Some(b.level), t.strong));
        all.extend(b.watts.map(|w| {
            let time = b.hours.map(|h| format!(" · {} {until}", span(h))).unwrap_or_default();
            (rate, format!("{w:.1} W{time}"), None, t.strong)
        }));
    }
    all.extend(m.fan.map(|f| ("Fan", format!("{f} rpm"), None, t.strong)));
    all
}

fn span(hours: f64) -> String {
    let minutes = (hours * 60.0).round() as u64;
    match minutes / 60 {
        0 => format!("{minutes}m"),
        h => format!("{h}h {:02}m", minutes % 60),
    }
}

fn machine(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    for ((name, value, share, color), y) in facts(ui).into_iter().zip(a.y..a.end) {
        c.put(a.x, y, name, t.dim);
        if let Some(v) = share {
            c.bar(a.x + 10, y, a.w - 26, v, |p| t.rise(t.res[0], p), t.rule);
        }
        c.right_bold(a.x + a.w, y, &value, color);
    }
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

/// Which of the numbers of an app a row is about.
fn metric(m: Meter) -> usize {
    match m {
        Meter::Cpu => 0,
        Meter::Memory | Meter::Swap => 1,
        Meter::Disk | Meter::Space(_) => 2,
        Meter::Network => NET,
    }
}

/// When a row is close to what there is of it.
fn limit(m: Meter) -> (f64, f64) {
    match m {
        Meter::Memory | Meter::Swap => MEM_HIGH,
        Meter::Space(_) => DISK_HIGH,
        // Being busy is what a processor is for, and nobody knows the most of the others.
        Meter::Cpu | Meter::Disk | Meter::Network => (f64::MAX, f64::INFINITY),
    }
}

/// How full a row is now, from 0 to 1.
fn full(ui: &Ui, m: Meter) -> f64 {
    let machine = &ui.live.machine;
    let of = |v: u64, all: u64| v as f64 / all.max(1) as f64;
    match m {
        Meter::Cpu => ui.live.now.as_ref().map_or(0.0, |r| share(r.sys[CPU], r.sys[CPUS]) / 100.0),
        Meter::Memory => of(machine.mem_used, machine.mem_total),
        Meter::Swap => of(machine.swap_used, machine.swap_total),
        Meter::Space(i) => ui.live.spaces.get(i).map_or(0.0, |s| s.share()),
        Meter::Disk | Meter::Network => 0.0,
    }
}

/// What a row is made of: names, shares of the whole, and colors. What can be given back at once is
/// paler. Yellow and red are left out, as they mean trouble.
fn kinds(ui: &Ui, m: Meter) -> Vec<(&'static str, f64, Rgb)> {
    let (t, machine) = (ui.theme, &ui.live.machine);
    let own = tint(ui, metric(m));
    let main = color(ui, ui.level(m)).unwrap_or(own);
    let pale = |v: f64| mix(t.back, own, v);
    let of = |v: u64, all: u64| v as f64 / all.max(1) as f64;
    match m {
        Meter::Cpu => {
            let [low, normal, kernel, guests] = machine.cpu;
            vec![("low", low, pale(0.5)), ("normal", normal, main), ("kernel", kernel, t.res[2]), ("virtual", guests, t.res[1])]
        }
        Meter::Memory => {
            let [used, shared, compressed, buffers, cache] = machine.mem_parts.map(|v| of(v, machine.mem_total));
            vec![
                ("used", used, main), ("shared", shared, t.res[2]), ("compressed", compressed, t.res[0]),
                ("buffers", buffers, pale(0.75)), ("cache", cache, pale(0.5)),
            ]
        }
        Meter::Swap => {
            let cached = machine.swap_cached.min(machine.swap_used);
            let of = |v| of(v, machine.swap_total);
            vec![("used", of(machine.swap_used - cached), main), ("cache", of(cached), pale(0.5))]
        }
        _ => Vec::new(),
    }
}

/// The parts of a bar with their percentages. Without room for all, the smallest are left out.
fn legend(c: &mut Canvas, x: i32, y: i32, w: i32, kinds: &[(&str, f64, Rgb)]) {
    let mut all: Vec<(&str, String, f64, Rgb)> = kinds
        .iter()
        .filter(|k| k.1 >= 0.005)
        .map(|k| (k.0, format!("{:.0}%", k.1 * 100.0), k.1, k.2))
        .collect();
    while all.iter().map(|k| len(k.0) + len(&k.1) + 3).sum::<i32>() - 2 > w {
        let Some(least) = (0..all.len()).min_by(|a, b| all[*a].2.total_cmp(&all[*b].2)) else { return };
        all.remove(least);
    }
    let mut x = x;
    for (name, share, _, color) in all {
        x = c.put(x, y, name, color) + 1;
        x = c.put(x, y, &share, c.t.dim) + 2;
    }
}

/// How many of the cores are in use, and the same in percent.
fn in_use(ui: &Ui, v: f64) -> String {
    format!("{:.1}/{:.0}   {}", v / 100.0 * ui.cpus(), ui.cpus(), whole(v))
}

fn meters(ui: &Ui, c: &mut Canvas, a: Area, rows: &[Meter], split: bool) {
    let t = ui.theme;
    let machine = &ui.live.machine;
    let names: Vec<String> = rows.iter().map(|m| cut(&name(ui, *m), 16)).collect();
    let label = names.iter().map(|n| len(n)).max().unwrap_or(0).max(8) + 2;
    let values = 16;
    let bar = a.w - label - values;
    let mut next = a.y;
    for (m, name) in rows.iter().zip(&names) {
        let kinds = kinds(ui, *m);
        let y = next;
        next += 1 + (split && !kinds.is_empty()) as i32;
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
                (v.map_or(String::new(), |v| in_use(ui, v)), v.map(|v| v / 100.0))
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
            Some(_) if !kinds.is_empty() => {
                c.parts(a.x + label, y, bar, kinds.iter().map(|k| (k.1, k.2)), t.rule);
                if split {
                    legend(c, a.x + label, y + 1, a.w - label, &kinds);
                }
            }
            Some(v) => {
                let own = bad.unwrap_or(tint(ui, metric(*m)));
                c.bar(a.x + label, y, bar, v, |p| t.rise(own, p), t.rule);
            }
            None if matches!(m, Meter::Disk | Meter::Network) && bad.is_none() && a.w >= 45 => {
                let peak = bytes(peak(ui, *m) as u64);
                c.put(a.x + label, y, &cut(&format!("peak {peak}/s"), a.w - label - len(&text) - 1), t.faint);
            }
            None => {}
        }
        let ink = full.map_or(t.strong, |v| t.hot(t.strong, v, limit(*m)));
        c.right_bold(a.x + a.w, y, &text, bad.unwrap_or(ink));
        c.hit(a.x - 2, y, a.w + 3, next - y, Act::Meter(*m));
    }
}

/// A row over the last five minutes, or a day for storage, with a heading `over` columns wide.
fn graph(ui: &Ui, c: &mut Canvas, a: Area, over: i32, m: Meter, heat: Option<f64>) {
    let t = ui.theme;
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
            // A look that came late covers all the seconds since the one before it.
            (0..(secs as i64).min(TRAIL as i64)).for_each(|s| add(column(now) - column(ts + s), 1.0, v));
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
    let time = if matches!(m, Meter::Space(_)) { "24 h" } else { "5 min" };
    let value = match m {
        Meter::Cpu => {
            let v = ui.live.now.as_ref().map(|r| share(r.sys[CPU], r.sys[CPUS]));
            v.map_or(String::new(), |v| in_use(ui, v).replace("   ", " cores   "))
        }
        Meter::Memory => part(machine.mem_used, machine.mem_total),
        Meter::Swap => part(machine.swap_used, machine.swap_total),
        Meter::Space(i) => ui.live.spaces.get(i).map_or(String::new(), |s| bytes(s.free) + " free"),
        _ => format!("peak {}/s", bytes(peak(ui, m) as u64)),
    };
    let time = heat.map_or(time.into(), |h| format!("{h:.0}°C{}", if machine.slowed { " slowed" } else { "" }));
    let long = format!("{time}   {value}");
    let note = if len(&long) + len(&name(ui, m)) + 6 < over { long } else { value.clone() };
    let title = name(ui, m) + if bad.is_some() { " !" } else { "" };
    c.section(a.x, a.y, over, &title, &note);
    if let Some(bad) = bad {
        c.bold(a.x, a.y, &title, bad);
    }
    if len(&value) < over - len(&title) - 4 {
        let ink = t.hot(t.strong, full(ui, m), limit(m));
        c.right_bold(a.x + over, a.y, &value, bad.unwrap_or(ink));
    }
    if let Some((bad, (app, v))) = bad.and_then(|b| Some((b, ui.culprit(m)?))) {
        let text = format!("{} {}", cut(split_name(app).0, a.w / 3), held(v));
        let x = a.x + over - len(&note) - 3;
        if x - len(&text) > a.x + len(&title) + 2 {
            c.right_bold(x, a.y, &text, bad);
            c.put(x - len(&text) - 1, a.y, " ", t.rule);
            c.put(x, a.y, "   ", t.rule);
        }
    }
    let color = fill_color(ui, bad.unwrap_or(tint(ui, metric(m))));
    c.graph(a.x, a.y + 1, a.w, a.tall() - 1, |i| {
        let (sum, secs) = sums[i as usize];
        (secs > 0.0).then(|| sum / secs / top)
    }, |p| t.rise(color, p));
}

/// How busy each processor thread is.
fn cores(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let machine = &ui.live.machine;
    let n = machine.cores.len();
    let stuck = |core: u32| ui.live.stuck.iter().any(|s| s.0 == core);
    // As tall as the graph, with the rest for the text.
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
        let y = a.y + row * (each + 1);
        let w = if n <= 12 { gap - 1 } else { 1 };
        c.fill(x, y, w, each, t.panel);
        c.column(x, y, w, each, v, |p| if is_stuck { t.past } else { t.rise(t.res[0], p) });
    }
    if let Some((core, app)) = ui.live.stuck.first() {
        let end = c.bold(a.x, a.end - 1, &(core + 1).to_string(), t.past);
        let app = app.as_deref().map_or("", |a| split_name(a).0);
        c.put(end + 1, a.end - 1, &cut(app, a.x + a.w - end - 1), t.text);
    } else {
        c.put(a.x, a.end - 1, "cores", t.dim);
    }
}

/// What each app in the list used over the last day.
fn day(ui: &Ui, c: &mut Canvas, a: Area, each: i32) {
    let t = ui.theme;
    let k = if ui.sort == BY_SWAP { 1 } else { ui.sort };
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
    let picked = hours.iter().position(|ts| ui.in_map() && *ts == ui.map_hour());
    for (n, (row, y)) in rows.iter().zip(a.y + 2..).enumerate() {
        let app = &ui.list[from + n].0;
        for (i, v) in row.iter().enumerate() {
            if let Some(v) = v.filter(|v| !v.is_nan()) {
                c.fill(place(i), y, each, 1, warmth(ui, k, v, high));
                c.hit(place(i), y, each, 1, Act::Moment(app.clone(), hours[i]));
            }
        }
        if let Some(i) = picked.filter(|_| from + n == ui.cursor) {
            c.fill(place(i), y, each, 1, t.strong);
        }
    }
    c.section(a.x, a.y, a.w, &format!("{} by app", ["CPU", "Memory", "Disk", "Network"][k]), "24 h");
    edges(c, a.down(2), ui.list.len(), from, ui.cursor);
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

/// The selected app: each hour of its last seven days, its processes, and who it talked to.
fn card(ui: &Ui, c: &mut Canvas, mut a: Area, each: i32) {
    let t = ui.theme;
    // One block, set apart by a shade of the terminal's own background.
    let back = t.band;
    // A filter that leaves no app leaves nothing to show about one.
    let Some(app) = ui.selected.as_ref().filter(|_| !ui.list.is_empty()) else { return };
    c.wipe(a.x, a.y, a.w, a.tall(), back);
    // Without much height, the hours need the empty rows.
    let gap = (a.tall() >= 13) as i32;
    a = Area { x: a.x + PAD, y: a.y + gap, w: a.w - 2 * PAD, end: a.end - gap };
    let k = if ui.sort == BY_SWAP { 1 } else { ui.sort };
    let what = ["CPU", "memory", "disk", "network"][k];
    let now = hour_of(ui.clock);
    let days: Vec<i64> = (-6..=0).map(|d| midnight(now, d)).collect();
    // Days are not always 24 hours long, so each hour is asked where it belongs.
    let hours: Vec<(i64, i32, i32, Option<f64>)> = (0..)
        .map(|i| days[0] + i * HOUR)
        .take_while(|ts| *ts <= now)
        .map(|ts| {
            let row = days.iter().rposition(|d| hour_of(*d) <= ts).unwrap_or(0) as i32;
            let v = ui.history.around.app(app, ts).map(|u| u[k]).filter(|v| !v.is_nan());
            (ts, row, time::local(ts + HOUR / 2).hour as i32, v)
        })
        .collect();
    let most = hours.iter().filter_map(|h| Some((h.0, h.3?))).max_by(|a, b| a.1.total_cmp(&b.1));
    let high = most.map_or(0.0, |m| m.1);
    let said = |v: f64| if amount(k, v).is_empty() { "0".into() } else { amount(k, v) };
    let at = |ts: i64| format!("{} {}", when::weekday(time::local(ts + HOUR / 2).weekday), when::clock(ts));
    let note = if ui.in_map() {
        let v = hours.iter().find(|h| h.0 == ui.map_hour()).and_then(|h| h.3);
        format!("{}  {}", at(ui.map_hour()), v.map_or("no data".into(), said))
    } else {
        most.filter(|m| !amount(k, m.1).is_empty()).map_or("7 days".into(), |m| format!("{what} peak {}  {}", at(m.0), said(m.1)))
    };
    let name = split_name(app).0;
    let note = if len(&note) + len(name) + 5 < a.w { note } else { note.replace(&format!("{what} peak "), "") };
    let title = cut(name, a.w - len(&note) - 4);
    c.bold(a.x, a.y, &title, if ui.in_map() { t.res[0] } else { t.name });
    c.right(a.x + a.w, a.y, &note, t.dim);
    c.hit(a.x, a.y, len(&title), 1, Act::Open(app.clone()));
    a = a.down(1 + gap);
    for (d, ts) in days.iter().enumerate() {
        c.put(a.x, a.y + d as i32, when::weekday(time::local(*ts + DAY / 2).weekday), t.dim);
        c.fill(a.x + LABEL, a.y + d as i32, 24 * each, 1, t.panel);
    }
    for (ts, row, hour, v) in hours {
        let (x, y) = (a.x + LABEL + hour * each, a.y + row);
        if let Some(v) = v {
            c.fill(x, y, each, 1, warmth(ui, k, v, high));
        }
        if ui.in_map() && ts == ui.map_hour() {
            c.fill(x, y, each, 1, t.strong);
        }
        c.hit(x, y, each, 1, Act::Moment(app.clone(), ts));
    }
    for hour in (0..24).step_by(6) {
        c.put(a.x + LABEL + hour * each, a.y + 7, &format!("{hour:02}"), t.dim);
    }
    a = a.down(9);
    let mut tasks: Vec<&Task> = ui.live.tasks.iter().filter(|t| t.app == *app).collect();
    // As shown, so that next to nothing doesn't come before a lot of memory.
    let cpu = |t: &Task| if k == 1 { 0.0 } else { (t.cpu * 10.0).round() };
    tasks.sort_by(|a, b| cpu(b).total_cmp(&cpu(a)).then(b.mem.total_cmp(&a.mem)));
    let empty = Vec::new();
    let peers = ui.history.talks.by_app.get(app).unwrap_or(&empty);
    // Both get their half, and what the other one doesn't need.
    let (rows, talks) = (tasks.len().max(1) as i32, peers.len() as i32);
    let room = a.tall() - 1 - 2 * (talks > 0) as i32;
    if room < 1 + (talks > 0) as i32 {
        return;
    }
    let first = rows.min((room - talks).max((room + 1) / 2));
    let count = |shown: i32, all: usize| if shown < all as i32 { format!("{shown}/{all}") } else { all.to_string() };
    c.section(a.x, a.y, a.w, "Processes", &count(first, tasks.len()));
    for (task, y) in tasks.iter().zip(a.y + 1..a.y + 1 + first) {
        let end = c.put(a.x, y, &cut(&task.name, a.w - 16), t.text);
        if a.w >= 44 && a.x + a.w - 16 - end >= 9 {
            c.put(end + 1, y, &task.pid.to_string(), t.faint);
        }
        c.right(a.x + a.w - 8, y, &pct(task.cpu), t.dim);
        c.right(a.x + a.w, y, &held(task.mem), t.dim);
        c.hit(a.x, y, a.w, 1, Act::Process(task.pid));
    }
    if tasks.is_empty() {
        c.put(a.x, a.y + 1, "Not running", t.dim);
    }
    a = a.down(first + 2);
    let last = talks.min(a.tall() - 1);
    if last < 1 {
        return;
    }
    c.section(a.x, a.y, a.w, "Connections", &count(last, peers.len()));
    for ((peer, sums), y) in peers.iter().zip(a.y + 1..a.y + 1 + last) {
        let address = ui.history.names.of(peer.addr).map_or_else(|| process::parts(peer).0, str::to_string);
        c.put(a.x, y, &cut(&address, a.w - 9), t.text);
        c.right(a.x + a.w, y, &moved((sums[0] + sums[1]) as f64), t.dim);
        if !peer.addr.is_unspecified() {
            c.hit(a.x, y, a.w, 1, Act::Address(peer.addr));
        }
    }
}
