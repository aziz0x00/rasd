//! What opens over a page: the keys, the box that goes anywhere, the settings, and the question
//! before a process is ended.

use super::*;
use crate::ui::config;
use crate::ui::tasks::SIGNALS;
use crate::ui::{NICE, inside};

const KEYS: [(&str, &[(&str, &str)]); 7] = [
    ("Everywhere", &[
        ("1 to 5", "page, again: back"),
        ("tab", "next section"),
        ("h j k l", "move"),
        ("enter", "in"),
        ("esc", "out"),
        ("^o ^i", "back, forth"),
        (":", "go to anything"),
        (",", "settings"),
        ("S", "setup"),
        ("q", "quit"),
    ]),
    ("Time", &[("[ ]", "earlier, later"), ("- +", "longer, shorter")]),
    ("Mouse", &[("click", "select, then open"), ("wheel", "move"), ("drag", "copy text")]),
    ("Lists", &[
        ("h l", "sort column"),
        ("r", "reverse"),
        ("g G", "first, last"),
        ("^d ^u", "half page"),
        ("/", "filter"),
    ]),
    ("Processes", &[
        ("space", "tag"),
        ("x", "signal"),
        ("n", "priority"),
        ("p", "pause"),
        ("t", "tree"),
        ("h l", "fold, unfold"),
        ("/ @", "one user"),
    ]),
    ("Process", &[("tab", "tree, or the rest"), ("h l", "switch the rest")]),
    ("Alerts", &[("x", "clear"), ("X", "clear all"), ("c", "let a paused one go on"), ("E", "end a paused one")]),
];
/// How many of them go into the first of two columns.
const FIRST: usize = 3;

/// Breaks text into lines of at most `w` columns, between words where that is possible.
pub fn wrap(text: &str, w: i32) -> Vec<String> {
    let w = w.max(2);
    let mut lines = vec![String::new()];
    let mut used = 0;
    for word in text.split(' ') {
        if used > 0 && used + 1 + len(word) > w {
            lines.push(String::new());
            used = 0;
        } else if used > 0 {
            lines.last_mut().unwrap().push(' ');
            used += 1;
        }
        for c in word.chars() {
            let wide = len(c.encode_utf8(&mut [0; 4]));
            if used + wide > w {
                lines.push(String::new());
                used = 0;
            }
            lines.last_mut().unwrap().push(c);
            used += wide;
        }
    }
    lines
}

/// Opens a box in the middle, and returns what is inside its border.
fn window(c: &mut Canvas, w: i32, h: i32) -> Area {
    let (w, h) = (w.min(c.w - 4), h.min(c.h - 2));
    let (x, y) = ((c.w - w) / 2, (c.h - h) / 2);
    c.wipe(x, y, w, h, c.t.band);
    c.hit(x, y, w, h, Act::Nothing);
    c.region(x + 1, y, w - 2, h);
    Area { x: x + 3, y: y + 1, w: w - 6, end: y + h - 1 }
}

/// Whether the help fits in two columns, and its height.
fn help_size((w, _): (i32, i32)) -> (bool, i32) {
    let two = w >= 76;
    let rows = |some: &[(&str, &[(&str, &str)])]| some.iter().map(|k| k.1.len() as i32 + 2).sum::<i32>() - 1;
    (two, if two { rows(&KEYS[..FIRST]).max(rows(&KEYS[FIRST..])) } else { rows(&KEYS) })
}

/// How many lines of the help don't fit, and can be scrolled to.
pub fn help_hidden(size: (i32, i32)) -> usize {
    (help_size(size).1 - (size.1 - 2 - 4)).max(0) as usize
}

/// Which processes a box is about. The names of several get a line of their own.
fn about(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = c.t;
    if let [(pid, _, name)] = &ui.targets[..] {
        let end = c.bold(a.x, a.y, &cut(name, a.w - 32), t.strong);
        c.put(end + 1, a.y, &pid.to_string(), t.dim);
        return;
    }
    c.bold(a.x, a.y, &format!("{} processes", ui.targets.len()), t.strong);
    let mut names: Vec<(&str, usize)> = Vec::new();
    for (_, _, name) in &ui.targets {
        match names.iter_mut().find(|n| n.0 == name) {
            Some(n) => n.1 += 1,
            None => names.push((name, 1)),
        }
    }
    let names: Vec<String> = names.iter().map(|(n, k)| if *k > 1 { format!("{n} ×{k}") } else { n.to_string() }).collect();
    c.put(a.x, a.y + 1, &cut(&names.join(", "), a.w), t.name);
}

/// A row in a box that something can be chosen from.
fn choice(ui: &Ui, c: &mut Canvas, a: Area, i: usize, name: &str) {
    let (t, y) = (c.t, a.y + 2 + i as i32);
    if i == ui.pick {
        c.fill(a.x - 1, y, a.w + 2, 1, t.pick);
        c.bold(a.x, y, name, t.strong);
    } else {
        c.put(a.x, y, name, t.text);
    }
}

pub fn draw(ui: &Ui, c: &mut Canvas) {
    let t = ui.theme;
    match ui.mode {
        Mode::Page | Mode::Filter => return,
        // Settings change the page behind them, so it stays visible.
        Mode::Settings => {}
        _ => c.fade(),
    }
    match ui.mode {
        Mode::Help => {
            let (two, tall) = help_size(ui.size);
            let a = window(c, if two { 72 } else { 44 }, tall + 4);
            let hidden = help_hidden(ui.size);
            c.bold(a.x, a.y, "Keys", t.strong);
            let keys = [("j k", "scroll"), ("esc", "close")];
            hints(c, a.x + a.w, a.y, &keys[(hidden == 0) as usize..]);
            let top = a.y + 2;
            let start = top - ui.pick.min(hidden) as i32;
            let (mut x, mut y) = (a.x, start);
            for (i, (title, keys)) in KEYS.iter().enumerate() {
                if two && i == FIRST {
                    (x, y) = (a.x + a.w / 2 + 2, start);
                }
                let mut line = |c: &mut Canvas, key: &str, what: &str| {
                    if (top..a.end).contains(&y) {
                        if what.is_empty() {
                            c.bold(x, y, key, t.strong);
                        } else {
                            c.bold(x, y, key, t.res[0]);
                            c.put(x + 11, y, &cut(what, a.x + a.w - x - 11), t.text);
                        }
                    }
                    y += 1;
                };
                line(c, title, "");
                keys.iter().for_each(|(key, what)| line(c, key, what));
                y += 1;
            }
        }
        Mode::Go => {
            let places = ui.places();
            let tall = (c.h - 8).min(12);
            let a = window(c, 66, tall + 4);
            field(ui, c, a.x, a.y, a.w, "app, PID, page, time like “fri 21”");
            if places.is_empty() {
                c.put(a.x, a.y + 2, "No matches", t.dim);
            }
            let from = scrolled(places.len(), tall, ui.pick);
            edges(c, Area { y: a.y + 2, end: a.y + 2 + tall, ..a }, places.len(), from, ui.pick);
            for (i, (name, kind, act)) in places.into_iter().enumerate().skip(from).take(tall as usize) {
                let y = a.y + 2 + (i - from) as i32;
                let (name, kind) = match split_name(&name) {
                    (name, of) if kind == "app" && !of.is_empty() => (name, of),
                    _ => (&*name, kind),
                };
                choice(ui, c, Area { y: y - 2 - i as i32, ..a }, i, &cut(name, a.w - 12));
                c.right(a.x + a.w, y, kind, t.faint);
                c.hit(a.x - 1, y, a.w + 2, 1, Act::Go(Box::new(act)));
            }
        }
        Mode::End => {
            let tall = (c.h - 6).clamp(1, SIGNALS.len() as i32);
            let a = window(c, 50, tall + 4);
            about(ui, c, a);
            let from = scrolled(SIGNALS.len(), tall, ui.pick);
            for (i, (name, number, what)) in SIGNALS.iter().enumerate().skip(from).take(tall as usize) {
                let row = Area { y: a.y - from as i32, ..a };
                let y = row.y + 2 + i as i32;
                choice(ui, c, row, i, &format!("{number:>2}  {name}"));
                // A program can't clean up after these, as it never hears of them.
                let uncatchable = matches!(*number, libc::SIGKILL | libc::SIGSTOP);
                if uncatchable {
                    c.bold(a.x + 4, y, name, t.warn);
                }
                c.put(a.x + 16, y, what, if uncatchable { t.warn } else { t.dim });
                c.hit(a.x - 1, y, a.w + 2, 1, Act::Signal(i));
            }
            edges(c, Area { y: a.y + 2, end: a.y + 2 + tall, ..a }, SIGNALS.len(), from, ui.pick);
            hints(c, a.x + a.w, a.y, &[("enter", "send"), ("esc", "cancel")]);
        }
        Mode::Nice => {
            let a = window(c, 50, 10);
            about(ui, c, a);
            hints(c, a.x + a.w, a.y, &[("enter", "set"), ("esc", "cancel")]);
            let nice = NICE.start + ui.pick as i32;
            let now: Vec<i32> = ui.nices().collect();
            let (least, most) = (now.iter().copied().min().unwrap_or(0), now.iter().copied().max().unwrap_or(0));
            // A lower value is a higher priority, so it is up.
            let (x, y) = (a.x + a.w / 2 - 4, a.y + 4);
            for (y, arrow, what, key, end) in [(y - 1, "▲", "higher", Key::Up, NICE.start), (y + 1, "▼", "lower", Key::Down, NICE.end - 1)] {
                let (color, dim) = if nice == end { (t.faint, t.faint) } else { (t.res[0], t.dim) };
                c.bold(x, y, arrow, color);
                c.put(x + 4, y, what, dim);
                c.hit(x - 3, y, 14, 1, Act::Press(key));
            }
            c.right_bold(x + 1, y, &nice.to_string(), t.strong);
            let now = match () {
                _ if now.is_empty() => "ended".into(),
                _ if least != most => format!("now {least} to {most}"),
                _ if least == nice => "now".into(),
                _ => format!("now {least}"),
            };
            c.put(x + 4, y, &now, t.dim);
            let what = match nice {
                ..0 => "Runs before others",
                0 => "Normal",
                _ => "Gives way to others",
            };
            let root = if inside::may_nice(least)(nice) { "" } else { ", needs root" };
            let from = a.x + (a.w - len(what) - len(root)) / 2;
            let end = c.put(from, a.y + 7, what, t.text);
            c.put(end, a.y + 7, root, t.past);
        }
        Mode::Settings => {
            let values = ui.config.values();
            let a = window(c, 58, values.len() as i32 + 6);
            c.bold(a.x, a.y, "Settings", t.strong);
            hints(c, a.x + a.w, a.y, &[("h l", "change"), ("esc", "close")]);
            for (i, ((name, value), (_, note))) in values.iter().zip(config::NAMES).enumerate() {
                let y = a.y + 2 + i as i32;
                choice(ui, c, a, i, name);
                c.put(a.x + 10, y, &format!("= {value}"), if value == "false" { t.dim } else { t.res[0] });
                c.right(a.x + a.w, y, note, t.faint);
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
