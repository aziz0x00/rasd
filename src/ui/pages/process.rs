//! Every process, those of one app, and one of them.

use super::*;
use crate::net::counters::Peer;
use crate::procfs;
use crate::ui::data::{Task, Use};
use crate::ui::tasks::{self, Column};
use crate::ui::ALL;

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
    for &(col, x, w) in &places {
        let on = (col == ui.task_sort && !tree).then_some(ui.task_reverse);
        // Words start at the left, so their arrow goes behind them.
        let end = if col.is_text() { x + len(col.name()) } else { x + w };
        heading(c, end, a.y, col.name(), on, Act::SortTasks(col));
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
            let main = matches!(col, Column::Cpu | Column::Memory | Column::Command);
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
                let name = cut(&tasks::title(task), room);
                // The kernel's own threads have no command.
                let color = if task.command.is_empty() && !on { t.dim } else { color };
                let end = if on { c.bold(end, y, &name, color) } else { c.put(end, y, &name, color) };
                c.put(end, y, &more, t.faint);
                continue;
            }
            let text = value(task, col, hz, total);
            let color = match (col, task.stat.state) {
                (Column::State, b'R') => t.res[0],
                (Column::State, b'D') => t.past,
                _ => color,
            };
            let text = cut(&text, w);
            let x = if col.is_text() { x } else { x + w - len(&text) };
            if on { c.bold(x, y, &text, color) } else { c.put(x, y, &text, color) };
        }
        c.hit(a.x - 1, y, a.w + 2, 1, Act::Task(task.pid));
        y += 1;
    }
    if all == 0 {
        let text = if ui.live.tasks.is_empty() {
            LOADING
        } else if ui.filter.is_empty() {
            "Not running"
        } else {
            "No matches"
        };
        c.put(a.x, y, text, t.dim);
        y += 1;
    } else if all as i32 > shown {
        c.right(a.x + a.w, y, &format!("{} of {all}", ui.row + 1), t.faint);
        y += 1;
    }
    y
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
        Column::State => tasks::state(task.stat.state).1.into(),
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
                let color = if is_stuck { t.past } else { t.res[0] };
                let number = (core + 1).to_string();
                c.right(x + 3, y, &number, t.dim);
                c.bar(x + 4, y, each - 12, *v, color, t.rule);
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
    let wide = a.w >= 96;
    let map = 53;
    let left = if wide { a.w - map - 5 } else { a.w };
    let (now_x, peak_x, total_x) = (a.x + 26, a.x + 38, a.x + 50);
    for (x, title) in [(now_x, "now"), (peak_x, "peak"), (total_x, "total")] {
        c.right(x, a.y, title, t.dim);
    }
    let swap: f64 = all.iter().map(|t| t.swap).sum();
    let threads = live.map_or(0.0, |l| l[0]) / 100.0 * ui.cpus();
    let rows: [(&str, usize, [String; 3], String); 4] = [
        ("CPU", 0, [live.map_or(String::new(), |l| whole(l[0])), pct(u.cpu_peak), time_of(u.threads)],
            if threads >= 0.1 { format!("{threads:.1} of {:.0} cores", ui.cpus()) } else { String::new() }),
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
            if ui.focus == 1 {
                c.fill(a.x - 1, y, left.min(a.w) + 1, 1, t.pick);
            }
            c.put(a.x - 2, y, "▸", if ui.focus == 1 { t.res[0] } else { t.dim });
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
            c.hit(a.x - 2, y, left.min(a.w) + 2, 1, Act::Focus(1));
        }
    }
    if wide && a.tall() >= 20 {
        c.lit = ui.focus == 1;
        week(ui, c, Area { x: a.x + a.w - map, w: map, ..a }, u, metric);
        c.lit = false;
        a = a.down(10);
    } else {
        a = a.down(6);
    }
    let peers = ui.history.talks.by_app.get(app).map_or(&[][..], |p| p);
    // The processes get what the connections leave, and at least half.
    let below = (peers.len() as i32).max(1) + 2;
    let need = ui.lines.len() as i32 + 2;
    let below = below.min((a.tall() / 2).max(a.tall() - need));
    let room = if a.tall() >= 9 { a.end - below } else { a.end };
    let end = table(ui, c, Area { end: room, ..a });
    if a.tall() >= 9 {
        connections(ui, c, Area { y: end + 1, ..a }, peers);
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
        (secs > 0.0).then(|| u.week.get(i).map_or(0.0, |w| w[k]) / secs)
    };
    let high = highest((0..7 * 24).filter_map(of));
    for day in 0..7 {
        let y = a.y + 1 + day as i32;
        c.put(a.x, y, when::weekday(day as i64), t.dim);
        for hour in 0..24 {
            let color = of(day * 24 + hour).map_or(t.panel, |v| warmth(ui, v, high));
            c.fill(a.x + 5 + hour as i32 * 2, y, 2, 1, color);
        }
    }
    for hour in (0..24).step_by(6) {
        c.put(a.x + 5 + hour * 2, a.y + 8, &format!("{hour:02}"), t.dim);
    }
}

/// Who an app talked to in the stretch being shown.
fn connections(ui: &Ui, c: &mut Canvas, a: Area, peers: &[(Peer, [u64; 2])]) {
    let t = ui.theme;
    if a.tall() < 2 {
        return;
    }
    let (sent, received) = (a.x + a.w.min(78), a.x + a.w.min(78) - 13);
    c.section(a.x, a.y, a.w, "Connections", &if peers.is_empty() { String::new() } else { peers.len().to_string() });
    if peers.is_empty() {
        let text = match ui.usage() {
            _ if ui.history.is_listening() => LOADING,
            u if u.net_share() == 0.0 => "Not measured",
            _ => "None",
        };
        c.put(a.x, a.y + 1, text, t.dim);
        return;
    }
    let tall = (a.tall() - 1) as usize;
    let shown = if peers.len() > tall { tall - 1 } else { peers.len() };
    for ((p, b), y) in peers.iter().zip(a.y + 1..a.y + 1 + shown as i32) {
        let (address, kind) = parts(p);
        // An address of the new kind can take 39 columns.
        let end = c.put(a.x, y, &cut(&address, (received - a.x - 24).max(16)), t.text);
        let kind_x = (a.x + 18).max(end + 2);
        c.put(kind_x, y, &cut(&kind, received - 10 - kind_x), t.dim);
        for (x, v, what) in [(received, b[0], "in"), (sent, b[1], "out")] {
            if v > 0 {
                c.right(x - 4, y, &bytes(v), t.text);
                c.put(x - 3, y, what, t.faint);
            }
        }
    }
    if peers.len() > shown {
        c.put(a.x, a.y + 1 + shown as i32, &format!("+{}", peers.len() - shown), t.faint);
    }
}

fn parts(p: &Peer) -> (String, String) {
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
    let threads = task.cpu / 100.0 * ui.cpus();
    let size = |v: f64| kib(v as u64);
    let left = [
        ("CPU", whole(task.cpu), format!("{threads:.2} of {:.0} cores", ui.cpus())),
        ("Memory", size(task.mem), whole(task.mem * 100.0 / total)),
        ("Swap", size(task.swap), String::new()),
        ("Shared", size(task.shared), String::new()),
        ("Virtual", bytes(s.size), String::new()),
        ("Read", speed(task.disk[0]), String::new()),
        ("Written", speed(task.disk[1]), String::new()),
    ];
    let right = [
        ("State", tasks::state(s.state).1.to_string(), String::new()),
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
            let end = c.bold(x + 10, y, &cut(value, w - 10), t.strong);
            c.put(end + 2, y, &cut(note, x + w - end - 2), t.faint);
        }
    };
    list(c, a.x, a.y, half - 2, &left);
    if a.w >= 72 {
        list(c, a.x + half, a.y, 30, &right);
    } else {
        list(c, a.x, a.y + 7, half, &right);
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
        c.graph(x, a.y + 1, graph_w, 6, at, fill_color(ui, t.res[0]));
    }
    a = a.down(if a.w >= 72 { 8 } else { 15 });
    if a.tall() < 3 {
        return;
    }
    c.section(a.x, a.y, a.w, "Command", "");
    let command = if task.command.is_empty() { "None: a part of the kernel" } else { &task.command };
    let lines = over::wrap(command, a.w);
    let most = (a.tall() / 3).max(1) as usize;
    for (i, line) in lines.iter().take(most).enumerate() {
        let more = i + 1 == most && lines.len() > most;
        let line = if more { cut(&format!("{line}{}", " ".repeat(a.w as usize)), a.w) } else { line.clone() };
        c.put(a.x, a.y + 1 + i as i32, &line, t.text);
    }
    a = a.down(lines.len().min(most) as i32 + 2);
    if a.tall() < 2 {
        return;
    }
    c.section(a.x, a.y, a.w, "Threads", &ui.live.threads.len().to_string());
    let tall = a.tall() - 1;
    let from = scrolled(ui.live.threads.len(), tall, ui.scroll);
    for ((i, (tid, name, cpu)), y) in ui.live.threads.iter().enumerate().skip(from).zip(a.y + 1..a.end) {
        let on = i == ui.scroll;
        if on {
            c.fill(a.x - 1, y, a.w + 2, 1, t.pick);
        }
        c.right(a.x + 8, y, &tid.to_string(), t.dim);
        c.put(a.x + 11, y, &cut(name, 18), if on { t.strong } else { t.text });
        c.right(a.x + 37, y, &pct(*cpu), t.text);
    }
}

/// Seconds that each column of the graph of a process stands for.
fn tasks_per_column(w: i32) -> f64 {
    crate::ui::data::TASK_TRAIL as f64 / w.max(1) as f64
}
