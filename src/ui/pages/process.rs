//! Every process, those of one app, and one of them.

use super::*;
use crate::net::counters::Peer;
use crate::procfs;
use crate::row::{MEM, NET_SECS};
use crate::time;
use crate::ui::data::{HOUR, Task, Use};
use crate::ui::tasks::{self, Column};
use crate::ui::{ALL, ENVIRONMENT, FILES, LINKS, Link, THREADS};
use std::net::IpAddr;

/// The section with what an app used.
const USAGE: usize = 2;

/// The processes, with a heading for each column. Returns the row after the last.
fn table(ui: &Ui, c: &mut Canvas, a: Area) -> i32 {
    let t = ui.theme;
    let tree = ui.lines.iter().any(|l| l.kids);
    let columns = tasks::columns(a.w);
    let hz = procfs::ticks_per_second();
    let total = ui.live.machine.mem_total.max(1) as f64;
    let mut places = Vec::new();
    let mut x = a.x;
    for col in columns {
        let w = if col == Column::Command { a.x + a.w - x } else { col.width() };
        places.push((col, x, w));
        x += w + 2;
    }
    let sieved = ui.sieve(0).is_some() || ui.mode == Mode::Filter && ui.focus != LINKS;
    if sieved {
        title(ui, c, Area { y: a.y - 1, ..a }, 0, "Processes", "", (ui.lines.len(), ui.all_tasks));
    }
    for &(col, x, w) in &places {
        let on = (col == ui.task_sort && !tree).then_some(ui.task_reverse);
        // Words start at the left, so their arrow goes behind them.
        let end = if col.is_text() { x + len(col.name()) } else { x + w };
        heading(c, end, a.y, col.name(), on, Act::SortTasks(col));
    }
    if ui.still {
        let x = a.x + a.w - 6;
        c.wipe(x - 1, a.y, 7, 1, c.t.back);
        c.bold(x, a.y, "Paused", t.past);
    }
    let tall = (a.tall() - 1).max(0);
    let all = ui.lines.len();
    // The last row says how many there are.
    let shown = if all as i32 > tall { tall - 1 } else { tall }.max(0);
    let from = scrolled(all, shown, ui.row);
    let mut y = a.y + 1;
    for (i, line) in ui.lines.iter().enumerate().skip(from).take(shown as usize) {
        let task = &ui.live.tasks[line.task];
        let on = i == ui.row;
        if on {
            c.fill(a.x - 1, y, a.w + 2, 1, picked(ui, 0));
        }
        for &(col, x, w) in &places {
            let main = matches!(col, Column::Cpu | Column::Memory);
            let color = if on { t.strong } else if main { t.text } else { t.dim };
            if col == Column::Command {
                let fold = match line.kids {
                    _ if line.lead.is_empty() && !line.kids => "",
                    true if line.hidden > 0 => "▸ ",
                    true => "▾ ",
                    false => "─ ",
                };
                let end = c.put(x, y, &cut(&format!("{}{fold}", line.lead), w - 8), t.faint);
                let more = if line.hidden > 0 { format!(" +{}", line.hidden) } else { String::new() };
                let room = x + w - end - len(&more);
                let name = tasks::title(task);
                // The name is what one looks for, so its arguments stay behind it. The kernel's own
                // threads have no command.
                let (name, rest) = name.split_once(' ').unwrap_or((&name, ""));
                let room = room.max(0);
                let mut end = match task.command.is_empty() {
                    true if !on => c.put(end, y, &cut(name, room), t.dim),
                    _ if on && len(name) > room => c.slide(end, y, room, name, t.name),
                    _ => c.bold(end, y, &cut(name, room), t.name),
                };
                let room = x + w - end - len(&more) - 1;
                if !rest.is_empty() && room > 1 {
                    // A shell runs what is in its arguments, which only its name tells.
                    // Only what can be seen is worth the time.
                    let seen = if on { usize::MAX } else { room as usize };
                    let full: String = name.chars().chain([' ']).chain(rest.chars().take(seen)).collect();
                    let ink = command_ink(ui, &full, false, true, !on);
                    let ink = |i: usize| ink.get(i + len_of(name) + 1).copied().unwrap_or(t.dim);
                    end = match on {
                        true => c.slide_in(end + 1, y, room, rest, ink),
                        false => c.write(end + 1, y, cut(rest, room).chars().enumerate().map(|(i, c)| (c, ink(i))), false),
                    };
                }
                c.put(end, y, &more, t.faint);
                continue;
            }
            let text = value(task, col, hz, total);
            let tagged = ui.tags.contains_key(&task.pid);
            if col == Column::Pid && tagged {
                c.bold(a.x - 1, y, "*", t.res[0]);
            }
            let color = match (col, task.stat.state) {
                (Column::Pid, _) if tagged => t.res[0],
                (Column::State, b'R') => t.res[0],
                (Column::State, b'D' | b'Z') => t.past,
                _ => color,
            };
            let x = if col.is_text() { x } else { x + (w - len(&text)).max(0) };
            if on { c.slide(x, y, w, &text, color) } else { c.put(x, y, &cut(&text, w), color) };
        }
        c.hit(a.x - 1, y, a.w + 2, 1, Act::Task(task.pid));
        y += 1;
    }
    for (_, x, w) in places.iter().filter(|p| match p.0 {
        // Ports aren't among the columns, and would only be mistaken for these.
        Column::Pid => ui.sieve(0).is_some_and(|f| f.port().is_none()),
        Column::User | Column::Command => true,
        _ => false,
    }) {
        mark(ui, c, Area { x: *x, y: a.y + 1, w: *w, end: a.y + 1 + shown }, 0);
    }
    edges(c, Area { y: a.y + 1, end: a.y + 1 + shown, ..a }, all, from, ui.row);
    if all == 0 {
        let text = if ui.live.tasks.is_empty() {
            LOADING
        } else if ui.sieve(0).is_none() {
            "Not running"
        } else if ui.holders.as_ref().is_some_and(|h| h.3) {
            "Needs root"
        } else {
            ""
        };
        if text.is_empty() {
            super::unmatched(ui, c, a.x, y, a.w);
        } else {
            c.put(a.x, y, text, t.dim);
        }
        y += 1;
    } else if all as i32 > shown {
        c.right(a.x + a.w, y, &format!("{}/{all}", ui.row + 1), t.faint);
        y += 1;
    }
    // What is below stays where it is while the list gets shorter.
    if sieved { a.end.max(y) } else { y }
}

fn len_of(text: &str) -> usize {
    text.chars().count()
}

fn value(task: &Task, col: Column, hz: u64, total: f64) -> String {
    match col {
        Column::Pid => task.pid.to_string(),
        Column::User => task.user.to_string(),
        // The kernel gives real-time processes the lowest numbers, down to -100.
        Column::Priority => if task.stat.priority <= -100 { "RT".into() } else { task.stat.priority.to_string() },
        Column::Nice => task.stat.nice.to_string(),
        Column::Virtual => if task.stat.size > 0 { bytes(task.stat.size) } else { String::new() },
        Column::Memory => held(task.mem),
        Column::Shared => held(task.shared),
        Column::Swap => held(task.swap),
        Column::Disk => rate(task.disk[0] + task.disk[1]),
        Column::State => format!("{} {}", task.stat.state as char, tasks::state(task.stat.state).1),
        Column::Cpu => pct(task.cpu),
        Column::Share => pct(task.mem * 100.0 / total),
        Column::Time => tasks::clock(task.stat.time, hz),
        Column::Command => String::new(),
    }
}

/// Names and values on one line, as many as fit.
fn facts(c: &mut Canvas, x: i32, y: i32, w: i32, title: &str, parts: &[(String, &str)]) {
    let t = c.t;
    c.bold(x, y, title, t.strong);
    let mut at = x + 8;
    for (value, what) in parts {
        if at + len(value) + 1 + len(what) > x + w {
            break;
        }
        at = c.put(at, y, value, t.text) + 1;
        at = c.put(at, y, what, t.faint) + 1 + 2 * !what.is_empty() as i32;
    }
}

fn up(secs: f64) -> String {
    let (days, hours, minutes) = (secs as u64 / 86_400, secs as u64 / 3600 % 24, secs as u64 / 60 % 60);
    match (days, hours) {
        (0, 0) => format!("{minutes} min"),
        (0, _) => format!("{hours}h {minutes}m"),
        _ => format!("{days}d {hours}h"),
    }
}

pub fn all(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    let m = &ui.live.machine;
    if c.h >= LOW {
        // Each processor thread, next to each other as far as they fit in a few rows.
        let n = m.cores.len() as i32;
        let across = (a.w / 18).max(1);
        // The same number in each row looks calmer.
        let across = (2..=across).rev().find(|k| n % k == 0 && n / k <= 4).unwrap_or(across).min(n.max(1));
        let rows = (n + across - 1) / across;
        let most = if c.h >= 40 { 8 } else { (c.h / 8).min(4) };
        if rows <= most {
            let each = (a.w + 2) / across;
            for (i, (core, v)) in m.cores.iter().enumerate() {
                let (x, y) = (a.x + i as i32 % across * each, a.y + i as i32 / across);
                let is_stuck = ui.live.stuck.iter().any(|s| s.0 == *core);
                let ink = |p| if is_stuck { t.past } else { t.rise(t.res[0], p) };
                let number = (core + 1).to_string();
                c.right(x + 3, y, &number, t.dim);
                c.bar(x + 4, y, each - 12, *v, ink, t.rule);
                c.right(x + each - 3, y, &format!("{:.0}%", v * 100.0), t.text);
            }
            a = a.down(rows + 1);
        }
        let of = |v: u64, what| (kib(v), what);
        let speed = |v: f64, what| (bytes(v as u64) + "/s", what);
        let memory = [of(m.mem_used, "used"), of(m.mem_cached, "cached"), of(m.mem_free, "free")];
        let swap = [of(m.swap_used, "used"), speed(m.swapped[0], "in"), speed(m.swapped[1], "out")];
        let load = m.load.map(|l| (format!("{l:.2}"), ""));
        let tasks = [
            (ui.live.processes().to_string(), ""), (m.running.to_string(), "running"),
            (m.threads.to_string(), "threads"), (up(m.up), "up"),
        ];
        if a.w >= 96 {
            let half = a.x + a.w / 2 + 2;
            facts(c, a.x, a.y, a.w / 2, "Memory", &memory);
            facts(c, a.x, a.y + 1, a.w / 2, "Load", &load);
            facts(c, half, a.y + 1, a.w / 2 - 2, "Tasks", &tasks);
            if m.swap_total > 0 {
                facts(c, half, a.y, a.w / 2 - 2, "Swap", &swap);
            }
            a = a.down(3);
        } else {
            facts(c, a.x, a.y, a.w, "Memory", &memory);
            facts(c, a.x, a.y + 1, a.w, "Tasks", &tasks);
            a = a.down(3);
        }
    }
    table(ui, c, a);
}

pub fn app(ui: &Ui, c: &mut Canvas, mut a: Area, app: &App) {
    let t = ui.theme;
    let (name, kind) = split_name(app);
    let all: Vec<&Task> = ui.live.tasks.iter().filter(|t| t.app == *app).collect();
    let count = match all.len() {
        _ if ui.live.tasks.is_empty() => String::new(),
        0 => "not running".into(),
        1 => "1 process".into(),
        n => format!("{n} processes"),
    };
    let end = c.bold(a.x, a.y, &cut(name, a.w / 3), t.strong) + 2;
    let end = if kind.is_empty() { end } else { c.put(end, a.y, kind, t.faint) + 2 };
    let tabs_x = a.x + a.w - TABS + 1;
    if end + len(&count) < tabs_x {
        c.put(end, a.y, &count, t.dim);
    }
    if end < tabs_x {
        tabs(ui, c, tabs_x, a.y);
    }
    a = a.down(2);

    let usage = ui.usage();
    let empty = Use::default();
    let u = usage.apps.get(app).unwrap_or(&empty);
    let measured = usage.net_share();
    let live = ui.live.now.as_ref().and_then(|r| {
        let cols = r.apps.iter().find(|x| x.0 == *app)?.1;
        let u = crate::ui::data::app_uses(r, &cols);
        let secs = r.secs.max(1) as f64;
        Some([u[0], u[1], u[2] / secs, u[NET] / secs])
    });
    // At a moment in the past, its hour takes the place of the present.
    let live = match ui.past {
        Some(ts) => ui.history.around.app(app, ts).map(|u| [u[0], u[1], u[2] / HOUR as f64, u[NET] / HOUR as f64]),
        None => live,
    };
    let first = ui.past.map_or("now".into(), when::clock);
    let wide = a.w >= 96;
    let map = 53;
    let left = if wide { a.w - map - 5 } else { a.w };
    let (now_x, peak_x, total_x) = (a.x + 26, a.x + 38, a.x + 50);
    for (x, title) in [(now_x, &*first), (peak_x, "peak"), (total_x, "total")] {
        c.right(x, a.y, title, t.dim);
    }
    let swap: f64 = if ui.past.is_none() { all.iter().map(|t| t.swap).sum() } else { 0.0 };
    let threads = live.map_or(0.0, |l| l[0]) / 100.0 * ui.cpus();
    let rows: [(&str, usize, [String; 3], String); 4] = [
        ("CPU", 0, [live.map_or(String::new(), |l| whole(l[0])), pct(u.cpu_peak), time_of(u.threads)],
            if threads >= 0.1 { format!("{threads:.1}/{:.0} cores", ui.cpus()) } else { String::new() }),
        ("Memory", 1, [live.map_or(String::new(), |l| held(l[1])), held(u.mem_peak), String::new()],
            if swap >= 1.0 { format!("{} in swap", held(swap)) } else { String::new() }),
        ("Disk", 2, [live.map_or(String::new(), |l| rate(l[2])), String::new(), moved(u.read + u.written)],
            pair(u.read, "read", u.written, "written")),
        ("Network", NET, [live.map_or(String::new(), |l| rate(l[NET])), String::new(), match measured {
            0.0 => "n/a".into(),
            _ => moved(u.received + u.sent),
        }], if measured > 0.0 && measured < 0.98 {
            format!("{:.0}% measured", measured * 100.0)
        } else {
            pair(u.received, "in", u.sent, "out")
        }),
    ];
    let metric = ui.sort.min(NET);
    for (i, (name, k, values, note)) in rows.iter().enumerate() {
        let y = a.y + 1 + i as i32;
        let on = *k == metric;
        if on {
            if ui.focus == USAGE {
                c.fill(a.x - 1, y, left.min(a.w) + 1, 1, t.pick);
            }
            c.put(a.x - 2, y, "▸", if ui.focus == USAGE { t.res[0] } else { t.dim });
            c.bold(a.x, y, name, t.strong);
        } else {
            c.put(a.x, y, name, t.dim);
        }
        for (i, x) in [now_x, peak_x, total_x].into_iter().enumerate() {
            let text = &values[i];
            if i == 0 { c.right_bold(x, y, text, t.strong) } else { c.right(x, y, text, t.text) }
        }
        // In narrow windows the totals are enough.
        let room = a.x + left - total_x - 3;
        if len(note) <= room {
            c.put(total_x + 3, y, note, t.faint);
        }
        c.hit(a.x - 2, y, left.min(a.w) + 2, 1, Act::Sort(*k));
        if on {
            c.hit(a.x - 2, y, left.min(a.w) + 2, 1, Act::Focus(USAGE));
        }
    }
    if wide && a.tall() >= 20 {
        c.lit = ui.focus == USAGE;
        week(ui, c, Area { x: a.x + a.w - map, w: map, ..a }, u, metric);
        c.lit = false;
    }
    a = a.down(usage_rows(a));
    // The processes get what the connections leave, and at least half.
    let below = (ui.all_links.len() as i32).max(1) + 2;
    let need = ui.all_tasks as i32 + 2;
    let below = below.min((a.tall() / 2).max(a.tall() - need));
    let room = if a.tall() >= 9 { a.end - below } else { a.end };
    let end = table(ui, c, Area { end: room, ..a });
    if a.tall() >= 9 {
        c.lit = ui.focus == LINKS;
        let n = if ui.links.is_empty() { String::new() } else { ui.links.len().to_string() };
        title(ui, c, Area { y: end + 1, ..a }, LINKS, "Connections", &n, (ui.links.len(), ui.all_links.len()));
        c.lit = false;
        connections(ui, c, Area { y: end + 2, ..a });
    }
}

fn time_of(secs: f64) -> String {
    if secs >= 1.0 { busy(secs) } else { String::new() }
}

fn pair(a: f64, first: &str, b: f64, second: &str) -> String {
    match (moved(a), moved(b)) {
        (a, b) if a.is_empty() && b.is_empty() => String::new(),
        (a, b) if b.is_empty() => format!("{a} {first}"),
        (a, b) if a.is_empty() => format!("{b} {second}"),
        (a, b) => format!("{a} {first}, {b} {second}"),
    }
}

/// How much an app used in each hour of the week, on average over the time that is shown.
fn week(ui: &Ui, c: &mut Canvas, a: Area, u: &Use, k: usize) {
    let t = ui.theme;
    let usage = ui.usage();
    let period = match ui.past {
        None => ["today", "7 days", "30 days", "365 days", "all"][ui.range].to_string(),
        Some(_) if ui.range == ALL => "all".into(),
        Some(_) => String::new(),
    };
    let what = ["CPU", "memory", "disk", "network"][k];
    c.section(a.x, a.y, a.w, "Hours", format!("{what}   {period}").trim());
    // Hours in which network use wasn't counted say nothing about an app.
    let which = (k == NET) as usize;
    let of = |i: usize| {
        let secs = usage.week_secs.get(i).map_or(0.0, |s| s[which]);
        (secs > 0.0).then(|| u.week.get(i).map_or(0.0, |w| f64::from(w[k])) / secs)
    };
    let high = highest((0..7 * 24).filter_map(of));
    for day in 0..7 {
        let y = a.y + 1 + day as i32;
        c.put(a.x, y, when::weekday(day as i64), t.dim);
        for hour in 0..24 {
            let color = of(day * 24 + hour).map_or(t.panel, |v| warmth(ui, k, v, high));
            c.fill(a.x + 5 + hour as i32 * 2, y, 2, 1, color);
        }
    }
    if let Some(ts) = ui.past.filter(|_| ui.range == super::DAYS) {
        let at = time::local(ts + HOUR / 2);
        c.fill(a.x + 5 + at.hour as i32 * 2, a.y + 1 + at.weekday as i32, 2, 1, t.strong);
    }
    for hour in (0..24).step_by(6) {
        c.put(a.x + 5 + hour * 2, a.y + 8, &format!("{hour:02}"), t.dim);
    }
}

/// Whether the connections fit on the page of an app.
pub fn has_room(size: (i32, i32)) -> bool {
    let a = Area { x: 2, y: 3, w: size.0 - 4, end: size.1 - 3 }.down(2);
    a.down(usage_rows(a)).tall() >= 9
}

fn usage_rows(a: Area) -> i32 {
    if a.w >= 96 && a.tall() >= 20 { 10 } else { 6 }
}

fn fact_rows(a: Area) -> i32 {
    if a.w >= 72 { 8 } else { 13 }
}

/// Who an app talked to in the stretch being shown, or a process since that is counted.
fn connections(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    if a.tall() < 1 {
        return;
    }
    let (sent, received) = (a.x + a.w.min(78), a.x + a.w.min(78) - 13);
    if ui.links.is_empty() {
        let live = ui.live.now.as_ref().is_some_and(|r| r.sys[NET_SECS] > 0);
        if !ui.all_links.is_empty() {
            return super::unmatched(ui, c, a.x, a.y, a.w);
        }
        let text = match ui.app() {
            Some(_) if ui.history.is_listening() => LOADING,
            Some(_) if ui.usage().net_share() == 0.0 => "Not measured",
            None if !live => "Not measured",
            _ => "None",
        };
        c.put(a.x, a.y, text, t.dim);
        return;
    }
    // Next to each other if there is room, and otherwise the name instead of the address.
    let names = &ui.history.names;
    if a.w >= 104 && ui.links.iter().any(|l| names.of(l.peer.addr).is_some()) {
        let sent = a.x + a.w.min(124);
        return links(ui, c, a, |c, l, y, on| {
            let ((address, kind), name) = (parts(&l.peer), names.of(l.peer.addr).unwrap_or_default());
            let (kind_x, w) = (sent - 40, sent - 42 - a.x - 19);
            if on {
                c.slide(a.x, y, 17, &address, if name.is_empty() { t.name } else { t.strong });
                c.slide(a.x + 19, y, w, name, t.name);
            } else {
                c.put(a.x, y, &cut(&address, 17), if name.is_empty() { t.name } else { t.dim });
                c.bold(a.x + 19, y, &cut(name, w), t.name);
            }
            c.put(kind_x, y, &cut(&kind, 15), t.dim);
            traffic(c, y, [sent - 13, sent], l.bytes);
        });
    }
    links(ui, c, a, |c, l, y, on| {
        let (address, kind) = parts(&l.peer);
        let address = names.of(l.peer.addr).map_or(address, str::to_string);
        // An address of the new kind can take 39 columns.
        let w = (received - a.x - 24).max(16);
        let end = if on { c.slide(a.x, y, w, &address, t.name) } else { c.put(a.x, y, &cut(&address, w), t.name) };
        let kind_x = (a.x + 18).max(end + 2);
        c.put(kind_x, y, &cut(&kind, received - 10 - kind_x), t.dim);
        traffic(c, y, [received, sent], l.bytes);
    });
}

/// The rows of a list of connections, around the selected one.
pub fn links(ui: &Ui, c: &mut Canvas, a: Area, row: impl Fn(&mut Canvas, &Link, i32, bool)) {
    let focus = if matches!(ui.open.last(), Some(Open::Address(_))) { 0 } else { LINKS };
    let from = scrolled(ui.links.len(), a.tall(), ui.link);
    for ((i, l), y) in ui.links.iter().enumerate().skip(from).zip(a.y..a.end) {
        let on = i == ui.link && ui.focus == focus;
        if on {
            c.fill(a.x - 1, y, a.w + 1, 1, c.t.pick);
        }
        c.hit(a.x - 1, y, a.w + 1, 1, Act::Link(i));
        row(c, l, y, on);
    }
    // Not the bytes, as nothing looks for those.
    mark(ui, c, Area { w: (a.w - 26).max(0), ..a }, focus);
    edges(c, a, ui.links.len(), from, if ui.focus == focus { ui.link } else { usize::MAX });
    c.scrollbar(a.x + a.w, a.y, a.tall(), ui.links.len() as i32, from as i32);
}

pub fn traffic(c: &mut Canvas, y: i32, places: [i32; 2], amounts: [u64; 2]) {
    for ((x, v), what) in places.into_iter().zip(amounts).zip(["in", "out"]) {
        if v > 0 {
            c.right(x - 4, y, &bytes(v), c.t.text);
            c.put(x - 3, y, what, c.t.faint);
        }
    }
}

/// Everything that is known about an address.
pub fn address(ui: &Ui, c: &mut Canvas, mut a: Area, addr: IpAddr) {
    let t = ui.theme;
    let end = c.bold(a.x, a.y, &cut(&addr.to_string(), a.w), t.strong) + 2;
    c.put(end, a.y, &cut(place(addr), a.x + a.w - end), t.dim);
    a = a.down(2);
    let sum = |i: usize| ui.all_links.iter().fold(0u64, |s, l| s.saturating_add(l.bytes[i]));
    let hour = |ts: Option<i64>| ts.map_or(String::new(), |ts| format!("{} {}", when::day(ts), when::clock(ts)));
    let alerts = ui.alerts.all.iter().filter(|f| f.fact("Address").is_some_and(|text| mentions(text, addr))).count();
    let names: Vec<&str> = ui.history.names.all_of(addr).collect();
    let rows = sites::rows(&names, ui.named == Some(addr), a.w - 10);
    // Room is kept for the other facts.
    let shown = rows.len().min((a.tall() - 6).max(1) as usize);
    c.put(a.x, a.y, if names.len() > 1 { "Names" } else { "Name" }, t.dim);
    if names.is_empty() {
        c.bold(a.x + 10, a.y, "unknown", t.strong);
    }
    for (i, ((name, more), y)) in rows.iter().take(shown).zip(a.y..).enumerate() {
        if i + 1 == shown && shown < rows.len() {
            c.put(a.x + 10, y, &format!("and {} lines more", rows.len() - i), t.faint);
        } else if name.is_empty() {
            c.put(a.x + 10, y, more, t.faint);
        } else {
            let end = c.put_cut(a.x + 10, y, a.w - 10, name, t.strong) + 2;
            c.bold(a.x + 10, y, &cut(name, a.w - 10), t.strong);
            c.put(end, y, &cut(more, a.x + a.w - end), t.dim);
        }
    }
    a = a.down(shown.max(1) as i32);
    let facts = [
        ("Received", bytes(sum(0))),
        ("Sent", bytes(sum(1))),
        ("First", hour(ui.all_links.iter().filter_map(|l| Some(l.seen?.0)).min())),
        ("Last", hour(ui.all_links.iter().filter_map(|l| Some(l.seen?.1)).max())),
        ("Alerts", if alerts > 0 { alerts.to_string() } else { "none".into() }),
    ];
    for ((name, value), y) in facts.iter().zip(a.y..a.end) {
        c.put(a.x, y, name, t.dim);
        c.bold(a.x + 10, y, &cut(value, a.w - 10), if *name == "Alerts" && alerts > 0 { t.warn } else { t.strong });
    }
    a = a.down(facts.len() as i32 + 1);
    if a.tall() < 2 {
        return;
    }
    c.lit = true;
    title(ui, c, a, 0, "Apps", "", (ui.links.len(), ui.all_links.len()));
    c.lit = false;
    a = a.down(1);
    if ui.links.is_empty() {
        if !ui.all_links.is_empty() {
            return super::unmatched(ui, c, a.x, a.y, a.w);
        }
        let none = if ui.history.contacts(addr).is_none() { LOADING } else { "None" };
        c.put(a.x, a.y, none, t.dim);
        return;
    }
    let sent = a.x + a.w.min(78);
    let names = (a.w - 52).clamp(8, 26);
    links(ui, c, a, |c, l, y, on| {
        let (name, _) = split_name(&l.app);
        if on { c.slide(a.x, y, names, name, t.name) } else { c.bold(a.x, y, &cut(name, names), t.name) };
        let (x, (_, kind)) = (a.x + names + 2, parts(&l.peer));
        c.put(x, y, &cut(format!("{kind} {}", service(l.peer.port)).trim(), sent - 23 - x), t.dim);
        traffic(c, y, [sent - 13, sent], l.bytes);
        if a.w >= 98 {
            c.put(sent + 3, y, &hour(l.seen.map(|s| s.1)), t.dim);
        }
    });
}

/// Whether a text has this address in it, and not only one that starts the same.
fn mentions(text: &str, addr: IpAddr) -> bool {
    text.split([' ', ',', ']', '[']).any(|w| {
        w.parse() == Ok(addr) || w.parse().is_ok_and(|s: std::net::SocketAddr| s.ip() == addr)
    })
}

/// Where an address is, as far as it tells by itself.
fn place(addr: IpAddr) -> &'static str {
    let local = match addr {
        IpAddr::V4(a) => a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => a.is_unique_local() || a.is_unicast_link_local(),
    };
    match () {
        _ if addr.is_loopback() => "this computer",
        _ if addr.is_multicast() || addr == IpAddr::from([255; 4]) => "broadcast",
        _ if local => "local network",
        _ => "internet",
    }
}

/// What a port is usually for.
fn service(port: u16) -> &'static str {
    match port {
        22 => "ssh",
        25 | 465 | 587 => "mail",
        53 => "dns",
        80 => "http",
        123 => "time",
        443 => "https",
        853 => "dns over tls",
        993 => "imap",
        3478 => "stun",
        5228 => "google push",
        _ => "",
    }
}

pub fn parts(p: &Peer) -> (String, String) {
    let kind = if p.udp { "udp" } else { "tcp" };
    if *p == crate::net::log::OTHERS {
        ("everyone else".into(), String::new())
    } else if p.incoming {
        (p.addr.to_string(), format!("incoming {}", p.port))
    } else if p.addr.is_unspecified() {
        ("unknown".into(), kind.into())
    } else {
        (p.addr.to_string(), format!("{kind} {}", p.port))
    }
}

pub fn one(ui: &Ui, c: &mut Canvas, mut a: Area, pid: i32, start: u64, name: &str) {
    let t = ui.theme;
    let task = ui.live.tasks.iter().find(|t| t.pid == pid && t.stat.start == start);
    let mut x = a.x;
    if let Some(task) = task {
        let (app, _) = split_name(&task.app);
        let on = c.put(x, a.y, &cut(app, a.w / 3), t.dim);
        c.hit(x, a.y, on - x, 1, Act::Open(task.app.clone()));
        x = c.put(on + 1, a.y, "›", t.faint) + 1;
    }
    let end = c.bold(x, a.y, &cut(name, a.w / 3), t.strong) + 2;
    c.put(end, a.y, &pid.to_string(), t.dim);
    a = a.down(2);
    let Some(task) = task else {
        c.put(a.x, a.y, if ui.live.tasks.is_empty() { LOADING } else { "Ended" }, t.dim);
        return;
    };
    let hz = procfs::ticks_per_second();
    let total = ui.live.machine.mem_total.max(1) as f64;
    let s = &task.stat;
    let started = ui.clock - (ui.live.machine.up - start as f64 / hz as f64).max(0.0) as i64;
    let parent = ui.live.find(task.parent).map_or(String::new(), |p| p.1);
    let speed = |v: f64| if v.is_nan() { "n/a".into() } else { bytes(v as u64) + "/s" };
    let cores = task.cpu / 100.0 * ui.cpus();
    let size = |v: f64| kib(v as u64);
    let left = [
        ("CPU", whole(task.cpu), format!("{cores:.2}/{:.0} cores", ui.cpus())),
        ("Memory", size(task.mem), whole(task.mem * 100.0 / total)),
        ("Virtual", bytes(s.size), String::new()),
        ("Read", speed(task.disk[0]), String::new()),
        ("Written", speed(task.disk[1]), String::new()),
    ];
    let right = [
        ("State", (s.state as char).to_string(), tasks::state(s.state).2.to_string()),
        ("User", task.user.to_string(), String::new()),
        ("Parent", if task.parent > 0 { task.parent.to_string() } else { "none".into() }, parent),
        ("Priority", s.priority.to_string(), String::new()),
        ("Nice", s.nice.to_string(), String::new()),
        ("Time", tasks::clock(s.time, hz), String::new()),
        ("Started", format!("{} {}", when::day(started), when::clock(started)), String::new()),
    ];
    let half = if a.w >= 72 { 40 } else { a.w };
    let list = |c: &mut Canvas, x: i32, y: i32, w: i32, all: &[(&str, String, String)]| {
        for ((name, value, note), y) in all.iter().zip(y..a.end) {
            c.put(x, y, name, t.dim);
            if *name == "Parent" {
                c.hit(x, y, w, 1, Act::Process(task.parent));
            }
            let end = c.bold(x + 10, y, &cut(value, w - 10), t.strong);
            c.put(end + 2, y, &cut(note, x + w - end - 2), t.faint);
        }
    };
    list(c, a.x, a.y, half - 2, &left);
    if a.w >= 72 {
        list(c, a.x + half, a.y, 30, &right);
    } else {
        list(c, a.x, a.y + left.len() as i32, half, &right);
    }
    let graph_w = a.w - 40 - 34;
    if graph_w >= 20 {
        let x = a.x + a.w - graph_w;
        let trail = ui.live.trails.get(&pid).map(|t| &t.1);
        let values = trail.map_or(Vec::new(), |t| t.iter().map(|v| *v as f64).collect());
        let high = highest(values.iter().copied());
        // Up to one busy thread, or more if it uses more.
        let top = high.max(100.0 / ui.cpus());
        c.section(x, a.y, graph_w, "CPU", &format!("peak {}   2 min", whole(high)));
        let each = tasks_per_column(graph_w);
        let at = |i: i32| {
            let end = values.len() as f64 - (graph_w - 1 - i) as f64 * each;
            let from = (end - each).max(0.0).floor() as usize;
            let some = values.get(from..(end.ceil().max(0.0) as usize).min(values.len()))?;
            (!some.is_empty()).then(|| some.iter().sum::<f64>() / some.len() as f64 / top)
        };
        c.graph(x, a.y + 1, graph_w, 6, at, |p| t.rise(fill_color(ui, t.res[0]), p));
    }
    // The full width, as the path can be long. Its end names the unit, and dragging over a cut one
    // copies all of it.
    let y = a.y + fact_rows(a) - 1;
    if y < a.end && !task.cgroup.is_empty() {
        c.put(a.x, y, "cgroup", t.dim);
        c.put_end(a.x + 10, y, a.w - 10, &task.cgroup, t.strong);
    }
    a = a.down(fact_rows(a) + 1);
    if task.mem > 0.0 && a.tall() >= 3 {
        a = a.down(memory(ui, c, a, task));
    }
    if a.tall() < 3 {
        return;
    }
    c.section(a.x, a.y, a.w, "Command", "");
    let command = if task.command.is_empty() { "None: a part of the kernel" } else { &task.command };
    let lines = over::wrap(command, a.w);
    let most = (a.tall() / 3).max(1) as usize;
    let ink = command_ink(ui, command, false, !task.command.is_empty(), false);
    command_lines(c, a.x, a.y + 1, command, &ink, &lines[..lines.len().min(most)]);
    if lines.len() > most {
        c.put(a.x + a.w - 1, a.y + most as i32, "…", t.text);
    }
    a = a.down(lines.len().min(most) as i32 + 2);
    if a.tall() < 2 {
        return;
    }
    // The family stands next to what belongs to the process, or is one of several to choose from.
    let side = a.w >= 96;
    let shown = if side || ui.focus > 0 { ui.tab() } else { 0 };
    let mut right = a;
    if side {
        let (left, other) = a.split(a.w * 62 / 100);
        c.region(left.x, left.y, left.w, left.tall());
        c.region(other.x, other.y, other.w, other.tall());
        right = other;
        let kids = ui.family.iter().filter(|l| ui.live.tasks[l.task].parent == pid).count();
        c.lit = ui.focus == 0;
        let below = if kids > 0 { format!("{kids} below") } else { String::new() };
        title(ui, c, left, 0, "Tree", &below, (ui.family.len(), ui.all_family));
        c.lit = false;
        c.hit(left.x, left.y, 4, 1, Act::Focus(0));
        family(ui, c, left.down(1), pid);
    }
    let count = |n: Option<usize>| n.map(|n| n.to_string()).unwrap_or_default();
    let inside = ui.inside.as_ref();
    let all = [
        ("Tree", String::new()),
        ("Connections", count(Some(ui.all_links.len()))),
        ("Threads", count(Some(ui.live.threads.len()))),
        ("Files", count(inside.and_then(|i| i.count))),
        ("Environment", count(inside.and_then(|i| i.names.as_ref().ok()).map(Vec::len))),
    ];
    let all_names = all.each_ref().map(|a| a.0);
    let mut x = right.x;
    let all: Vec<_> = all.into_iter().enumerate().skip(side as usize).collect();
    let full: i32 = all.iter().map(|(_, (name, n))| len(name) + len(n) + 3).sum();
    for (i, (name, n)) in &all {
        let on = *i == shown;
        let color = if on && ui.focus == *i { t.res[0] } else if on { t.strong } else { t.dim };
        let start = x;
        x = if on { c.bold(x, right.y, name, color) } else { c.put(x, right.y, name, color) };
        if full <= right.w && !n.is_empty() {
            x = c.put(x + 1, right.y, n, t.faint);
        }
        c.hit(start - 1, right.y, x - start + 2, 1, Act::Focus(*i));
        x += 2;
    }
    c.put(x - 1, right.y, &"─".repeat((right.x + right.w - x + 1).max(0) as usize), t.rule);
    if ui.sieve(shown).is_some() || ui.mode == Mode::Filter && ui.focus == shown {
        let n = match shown {
            0 => (ui.family.len(), ui.all_family),
            LINKS => (ui.links.len(), ui.all_links.len()),
            FILES => (ui.file_rows().len(), ui.files().len()),
            ENVIRONMENT => (ui.var_rows().len(), ui.vars().len()),
            _ => (ui.thread_rows().len(), ui.live.threads.len()),
        };
        c.lit = ui.focus == shown;
        title(ui, c, right, shown, all_names[shown], "", n);
        c.lit = false;
    }
    right = right.down(1);
    match shown {
        0 => family(ui, c, right, pid),
        LINKS => connections(ui, c, right),
        FILES => files(ui, c, right),
        ENVIRONMENT => environment(ui, c, right),
        _ => threads(ui, c, right),
    }
}

/// What a process has in memory, as one bar split by who else has it, the parts named below it,
/// and how that changed. Returns the rows it took, with a blank one after it.
fn memory(ui: &Ui, c: &mut Canvas, a: Area, task: &Task) -> i32 {
    let t = ui.theme;
    // Without the right to look closely, it is only known what is backed by files or shared.
    let (split, names, root) = match ui.inside.as_ref().and_then(|i| i.split) {
        Some(split) => (split.map(|v| v as f64), ["own", "shared", "swapped"], ""),
        None => (
            [(task.mem - task.shared).max(0.0), task.shared, task.swap],
            ["data", "files", "swapped"],
            "own needs root",
        ),
    };
    if split.iter().sum::<f64>() <= 0.0 {
        return 0;
    }
    c.section(a.x, a.y, a.w, "Memory", &change(ui, task));
    // The colors of the memory bar on Home.
    let colors = [t.res[1], t.res[2], t.res[0]];
    let mut y = a.y + 1;
    // A short window must leave room for what is below.
    if a.tall() >= 14 {
        let mut x = a.x;
        for (w, color) in cells(split, a.w).into_iter().zip(colors) {
            x = c.put(x, y, &"━".repeat(w as usize), color);
        }
        y += 1;
    }
    let mut x = a.x;
    for ((v, name), color) in split.into_iter().zip(names).zip(colors) {
        let value = if v >= 1.0 { kib(v as u64) } else { "none".into() };
        if x > a.x && x + len(name) + len(&value) + 1 > a.x + a.w {
            (x, y) = (a.x, y + 1);
        }
        x = c.put(x, y, name, color) + 1;
        x = c.put(x, y, &value, t.dim) + 2;
    }
    if !root.is_empty() {
        if x + len(root) > a.x + a.w {
            (x, y) = (a.x, y + 1);
        }
        c.put(x, y, root, t.faint);
    }
    y - a.y + 2
}

/// How many of `w` columns each part gets. One that isn't empty gets at least one, or it could not
/// be seen.
fn cells(parts: [f64; 3], w: i32) -> [i32; 3] {
    let all: f64 = parts.iter().sum();
    let mut cells = parts.map(|v| if v >= 1.0 { ((v / all * w as f64).round() as i32).max(1) } else { 0 });
    // The largest makes up for the rounding.
    let largest = (0..3).max_by(|a, b| parts[*a].total_cmp(&parts[*b])).unwrap_or(0);
    cells[largest] += w - cells.iter().sum::<i32>();
    cells
}

/// How what is in memory changed. History is kept by app, so an app with more processes is named.
fn change(ui: &Ui, task: &Task) -> String {
    let before = ui.inside.as_ref().and_then(|i| i.before);
    let now = ui.live.now.as_ref().and_then(|r| r.apps.iter().find(|a| a.0 == task.app));
    let (Some((then, had)), Some(now)) = (before, now) else { return String::new() };
    let words = changed(now.1[MEM] as i64 - had as i64, ui.clock - then);
    let others = ui.live.tasks.iter().filter(|t| t.app == task.app).count() > 1;
    match others {
        true if !words.is_empty() => format!("all of {} {words}", split_name(&task.app).0),
        _ => words,
    }
}

/// A change in KiB over some seconds, in words. Nothing if the time is too short to tell.
fn changed(by: i64, secs: i64) -> String {
    let time = match secs / 60 {
        m if m < 2 => return String::new(),
        m if m >= 55 => "the last hour".into(),
        m => format!("{m} min"),
    };
    match by {
        by if by.abs() < 1024 => format!("steady in {time}"),
        by => format!("{} {} in {time}", if by > 0 { "up" } else { "down" }, kib(by.unsigned_abs())),
    }
}

/// Rows of a list with the selected one marked, each drawn by `row`.
fn rows(ui: &Ui, c: &mut Canvas, a: Area, shown: &[usize], at: usize, section: usize, row: impl Fn(&mut Canvas, usize, i32, bool)) {
    if shown.is_empty() {
        if ui.sieve(section).is_some() {
            return super::unmatched(ui, c, a.x, a.y, a.w);
        }
        c.put(a.x, a.y, "None", ui.theme.dim);
        return;
    }
    let (all, place) = (shown.len(), shown.iter().position(|i| *i == at).unwrap_or(0));
    let from = scrolled(all, a.tall(), place);
    for (&i, y) in shown[from..].iter().zip(a.y..a.end) {
        let on = i == at && ui.focus == section;
        if on {
            c.fill(a.x - 1, y, a.w + 2, 1, ui.theme.pick);
        }
        row(c, i, y, on);
    }
    mark(ui, c, a, section);
    edges(c, a, all, from, if ui.focus == section { place } else { usize::MAX });
}

fn family(ui: &Ui, c: &mut Canvas, a: Area, pid: i32) {
    let t = ui.theme;
    let of = |i: usize| &ui.live.tasks[ui.family[i].task];
    let at = (0..ui.family.len()).position(|i| Some(of(i).pid) == ui.kin()).unwrap_or(0);
    rows(ui, c, a, &(0..ui.family.len()).collect::<Vec<_>>(), at, 0, |c, i, y, on| {
        let (line, task) = (&ui.family[i], of(i));
        // A long line of parents must leave room for names.
        let deep = (len(&line.lead) - a.w / 2).max(0) as usize;
        let lead: String = line.lead.chars().skip(deep).collect();
        let x = c.put(a.x, y, &lead, t.faint);
        let x = if lead.is_empty() { x } else { x + 1 };
        let more = if line.hidden > 0 { format!(" +{}", line.hidden) } else { String::new() };
        let number = task.pid.to_string();
        let room = (a.x + a.w - x - len(&number) - len(&more) - 9).max(1);
        // The open process itself.
        let own = task.pid == pid;
        let color = if own { t.strong } else { t.name };
        let end = match () {
            _ if on => c.slide(x, y, room, &task.name, color),
            _ if own => c.bold(x, y, &cut(&task.name, room), color),
            _ => c.put(x, y, &cut(&task.name, room), color),
        };
        let end = c.put(end + 1, y, &number, if own { t.text } else { t.dim });
        c.put(end, y, &more, t.faint);
        c.right(a.x + a.w, y, &pct(task.cpu), t.text);
        c.hit(a.x - 1, y, a.w + 2, 1, Act::Kin(task.pid));
    });
}

fn threads(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    rows(ui, c, a, &ui.thread_rows(), ui.scroll, THREADS, |c, i, y, on| {
        let (tid, name, cpu) = &ui.live.threads[i];
        c.right(a.x + 8, y, &tid.to_string(), t.dim);
        c.put(a.x + 11, y, &cut(name, 18), if on { t.strong } else { t.text });
        c.right(a.x + 37, y, &pct(*cpu), t.text);
    });
}

fn files(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    if let Some(Err(why)) = ui.inside.as_ref().map(|i| &i.files) {
        c.put(a.x, a.y, why, t.dim);
        return;
    }
    let all = ui.files();
    rows(ui, c, a, &ui.file_rows(), ui.file_row(), FILES, |c, i, y, on| {
        let f = &all[i];
        if let Some(fd) = f.fd {
            c.right(a.x + 4, y, &fd.to_string(), t.dim);
        }
        c.put(a.x + 6, y, f.mode, t.dim);
        c.put(a.x + 9, y, f.kind, if f.kind == "deleted" { t.past } else { t.dim });
        let (x, w) = (a.x + 18, a.w - 18);
        let color = if f.open.is_some() { t.res[1] } else { t.dim };
        if on {
            c.slide(x, y, w, &f.path, color);
        } else {
            // The end of a path says more than its start.
            c.put_end(x, y, w, &f.path, color);
        }
        c.hit(a.x - 1, y, a.w + 2, 1, Act::Held(f.fd));
    });
}

fn environment(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let Some(inside) = &ui.inside else { return };
    let (all, why) = match &inside.names {
        Ok(all) => (&all[..], "None"),
        Err(why) => (&[][..], *why),
    };
    if all.is_empty() {
        c.put(a.x, a.y, why, t.dim);
        return;
    }
    let names = all.iter().map(|n| len(n)).max().unwrap_or(0).min(a.w / 2);
    rows(ui, c, a, &ui.var_rows(), ui.var, ENVIRONMENT, |c, i, y, on| {
        let (x, w) = (a.x + names + 2, a.w - names - 2);
        let name = cut(&all[i], names);
        if on { c.bold(a.x, y, &name, t.res[0]) } else { c.put(a.x, y, &name, t.res[0]) };
        // Values can be passwords, so only the one that was asked for is on the screen.
        match &inside.shown {
            Some((at, value)) if *at == i && value.is_empty() => c.put(x, y, "empty", t.dim),
            Some((at, value)) if *at == i => c.slide(x, y, w, value, t.strong),
            _ => c.put(x, y, "***", t.faint),
        };
        c.hit(a.x - 1, y, a.w + 2, 1, Act::Var(i));
    });
}

/// Seconds that each column of the graph of a process stands for.
fn tasks_per_column(w: i32) -> f64 {
    crate::ui::data::TASK_TRAIL as f64 / w.max(1) as f64
}

#[cfg(test)]
mod tests {
    #[test]
    fn fills_the_bar() {
        let of = super::cells;
        assert_eq!(of([500.0, 250.0, 250.0], 40), [20, 10, 10]);
        assert_eq!(of([1000.0, 1.0, 0.0], 40), [39, 1, 0]);
        assert_eq!(of([10.0, 10.0, 10.0], 40).iter().sum::<i32>(), 40);
    }

    #[test]
    fn tells_a_change() {
        let of = super::changed;
        assert_eq!(of(150 << 10, 3600), "up 150 MB in the last hour");
        assert_eq!(of(-(2 << 10), 35 * 60), "down 2.0 MB in 35 min");
        assert_eq!((of(100, 600), of(150 << 10, 90)), ("steady in 10 min".into(), String::new()));
    }
}
