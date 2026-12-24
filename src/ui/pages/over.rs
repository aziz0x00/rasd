//! What opens over a page: the keys, the box that goes anywhere, the settings, and the question
//! before a process is ended.

use super::*;
use crate::ui::config;
use crate::ui::tasks::SIGNALS;

const KEYS: [(&str, &[(&str, &str)]); 6] = [
    ("Everywhere", &[
        ("1 2 3 4", "page"),
        ("tab", "next section"),
        ("h j k l", "move"),
        ("enter", "in"),
        ("esc", "out"),
        (":", "go to anything"),
        (",", "settings"),
        ("q", "quit"),
    ]),
    ("Time", &[("[ ]", "earlier, later"), ("- +", "longer, shorter")]),
    ("Mouse", &[("click", "select, then open"), ("wheel", "move")]),
    ("Lists", &[
        ("h l", "sort column"),
        ("r", "reverse"),
        ("g G", "first, last"),
        ("^d ^u", "half page"),
        ("/", "filter"),
    ]),
    ("Processes", &[("t", "tree"), ("h l", "fold, unfold"), ("x", "end")]),
    ("Alerts", &[("x", "clear"), ("X", "clear all")]),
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
            c.right(a.x + a.w, a.y, if hidden > 0 { "j k scroll   esc close" } else { "esc close" }, t.faint);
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
            let Some((pid, _, name)) = &ui.ending else { return };
            let a = window(c, 46, SIGNALS.len() as i32 + 4);
            let end = c.bold(a.x, a.y, &cut(name, a.w - 22), t.strong);
            c.put(end + 1, a.y, &pid.to_string(), t.dim);
            for (i, (name, _, what)) in SIGNALS.iter().enumerate() {
                choice(ui, c, a, i, name);
                c.put(a.x + 11, a.y + 2 + i as i32, what, t.dim);
                c.hit(a.x - 1, a.y + 2 + i as i32, a.w + 2, 1, Act::Signal(i));
            }
            c.right(a.x + a.w, a.y, "enter   esc cancel", t.faint);
        }
        Mode::Settings => {
            let values = ui.config.values();
            let a = window(c, 58, values.len() as i32 + 6);
            c.bold(a.x, a.y, "Settings", t.strong);
            c.right(a.x + a.w, a.y, "h l change   esc close", t.faint);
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
