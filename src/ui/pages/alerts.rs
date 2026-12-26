//! What the guard found.

use super::*;
use crate::verdict::Verdict;

pub fn draw(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let alerts = &ui.alerts;
    let watching = ui.history.recording && !alerts.checks.is_empty();
    // What is known about one stands next to the list, or below it.
    let side = a.w >= 100;
    let list = ui.alert_list();
    let rows = list.len();
    let (mut left, mut right) = if side { a.split(44.max(a.w * 38 / 100)) } else { (a, a) };
    if !side {
        left.end = a.y + (rows as i32 + 2).clamp(3, a.tall() / 2);
        right.y = left.end;
    }
    // Column heads, as on the page of processes. A name of an alert is no title for a section.
    let names = ((left.w - 23) * 2 / 5).clamp(8, 26);
    if ui.sieve(0).is_some() || ui.mode == Mode::Filter {
        let n = list.iter().flatten().filter(|i| !alerts.all[**i].cleared).count();
        title(ui, c, Area { y: left.y - 1, ..left }, 0, "Alerts", "", (n, alerts.open()));
    }
    c.put(left.x + 2, left.y, "time", t.dim);
    c.put(left.x + 20, left.y, "name", t.dim);
    // What an agent decided has a column of its own, once one looked.
    let decided = list.iter().flatten().any(|i| alerts.all[*i].looked.as_ref().is_some_and(|l| l.1.verdict.is_some()));
    let verdicts = if decided { 14 } else { 0 };
    if decided {
        c.put(left.x + 22 + names, left.y, "verdict", t.dim);
    }
    c.put(left.x + 22 + names + verdicts, left.y, "reason", t.dim);
    left = left.down(1);
    if rows == 0 && ui.sieve(0).is_some() {
        super::unmatched(ui, c, left.x, left.y, left.w);
    } else if rows == 0 {
        let text = if !ui.history.recording { "Nothing is watched. Turn it on with rasd setup, or S" } else { "None" };
        c.put(left.x, left.y, &cut(text, left.w), t.dim);
    }
    let tall = left.tall() - !side as i32;
    let from = scrolled(rows, tall, ui.alert);
    for (row, y) in (from..rows).zip(left.y..left.y + tall) {
        let on = row == ui.alert;
        if on {
            c.fill(left.x - 1, y, left.w + 1, 1, t.pick);
        }
        c.hit(left.x - 1, y, left.w + 1, 1, Act::Alert(row));
        let Some(i) = list[row] else {
            let n = if ui.sieve(0).is_some() { String::new() } else { format!("{} ", alerts.all.len() - alerts.open()) };
            c.put(left.x, y, if ui.cleared { "▾" } else { "▸" }, t.faint);
            c.put(left.x + 2, y, &format!("{n}cleared"), if on { t.strong } else { t.dim });
            continue;
        };
        let f = &alerts.all[i];
        let is_new = alerts.is_new(f);
        if is_new {
            c.put(left.x, y, "•", if f.serious { t.warn } else { t.strong });
        }
        let x = c.put(left.x + 2, y, &format!("{} {}", when::day(f.ts), when::clock(f.ts)), t.dim);
        let x = x.max(left.x + 18) + 2;
        let color = match () {
            _ if f.serious && !f.cleared => t.warn,
            _ if f.cleared && !on => t.dim,
            _ => t.name,
        };
        match () {
            _ if on => c.slide(x, y, names, &f.name, color),
            _ if !f.cleared => c.bold(x, y, &cut(&f.name, names), color),
            _ => c.put(x, y, &cut(&f.name, names), color),
        };
        let x = x + names + 2;
        if let Some(v) = f.looked.as_ref().and_then(|l| l.1.verdict) {
            let color = verdict_color(&t, v, f.cleared, on);
            match v == Verdict::Remains && !f.cleared {
                true => c.bold(x, y, v.text(), color),
                false => c.put(x, y, v.text(), color),
            };
        }
        let x = x + verdicts;
        let color = if f.serious && !f.cleared { t.warn } else if on || is_new { t.text } else { t.dim };
        let w = (left.x + left.w - x).max(0);
        if on { c.slide(x, y, w, &f.reason, color) } else { c.put(x, y, &cut(&f.reason, w), color) };
    }
    mark(ui, c, Area { x: left.x + 20, w: left.w - 20, end: left.y + tall, ..left }, 0);
    edges(c, Area { end: left.y + tall, ..left }, rows, from, ui.alert);
    c.scrollbar(left.x + left.w, left.y, tall, rows as i32, from as i32);

    let label = 15;
    if let Some(f) = ui.alert_at(ui.alert).and_then(|i| alerts.all.get(i)) {
        c.bold(right.x, right.y, &cut(&f.name, right.w), if f.serious && !f.cleared { t.warn } else { t.strong });
        right = right.down(1);
        let cause = f.cause_text().map(|c| ("Cause", c));
        let time = [Some(("Time", when::full(f.ts))), cause];
        let gone = if matches!(f.place(), Some(Err(_))) { vec![("State", "deleted".to_string())] } else { Vec::new() };
        for (name, value) in time.iter().flatten().chain(&f.facts).chain(&gone) {
            if *name == "Command" && right.tall() > 0 {
                let mut lines = over::wrap(value, right.w - label);
                lines.truncate(right.tall() as usize);
                c.put(right.x, right.y, name, t.dim);
                command_lines(c, right.x + label, right.y, value, &command_ink(ui, value, true, true, false), &lines);
                right = right.down(lines.len() as i32);
                continue;
            }
            for (i, line) in over::wrap(value, right.w - label).into_iter().enumerate() {
                if right.tall() > 0 {
                    c.put(right.x, right.y, if i == 0 { name } else { "" }, t.dim);
                    c.put(right.x + label, right.y, &line, t.text);
                    right = right.down(1);
                }
            }
        }
        if let Some((n, l)) = &f.looked {
            right = right.down(1);
            if let Some(v) = l.verdict
                && right.tall() > 0 {
                    c.put(right.x, right.y, "Verdict", t.dim);
                    c.bold(right.x + label, right.y, v.text(), verdict_color(&t, v, f.cleared, true));
                    right = right.down(1);
                }
            for line in over::wrap(&l.note, right.w - label) {
                if right.tall() > 0 && !l.note.is_empty() {
                    c.put(right.x + label, right.y, &line, t.text);
                    right = right.down(1);
                }
            }
            let talk = format!("rasd talk {n}");
            for (name, value) in [("Session", &l.session), ("Talk to it", &talk)] {
                if l.session.is_empty() {
                    break;
                }
                for (i, line) in over::wrap(value, right.w - label).into_iter().enumerate() {
                    if right.tall() > 0 {
                        c.put(right.x, right.y, if i == 0 { name } else { "" }, t.dim);
                        c.put(right.x + label, right.y, &line, t.text);
                        right = right.down(1);
                    }
                }
            }
        }
        right = right.down(1);
    }
    // Silence must not be taken for a clean system, so what doesn't work is said, and only that.
    let off = ("Checks".to_string(), if ui.history.recording { "off" } else { "off: not recording" }.to_string());
    let stopped: Vec<_> = if watching { alerts.stopped().collect() } else { vec![&off] };
    let wanted = ui.history.recording || ui.config.setup == "done" || rows > 0;
    if stopped.is_empty() || right.tall() < 2 || !wanted {
        return;
    }
    c.bold(right.x, right.y, "Stopped", t.strong);
    right = right.down(1);
    for (check, why) in stopped {
        for (i, line) in over::wrap(why, right.w - label).into_iter().enumerate() {
            if right.tall() > 0 {
                c.put(right.x, right.y, if i == 0 { check } else { "" }, t.dim);
                c.put(right.x + label, right.y, &line, t.warn);
                right = right.down(1);
            }
        }
    }
}

/// Only a risk that is still there stands out.
fn verdict_color(t: &crate::ui::Theme, v: Verdict, cleared: bool, on: bool) -> Rgb {
    match v {
        Verdict::Remains if !cleared => t.warn,
        Verdict::Unsure if !cleared => t.text,
        _ if on => t.text,
        _ => t.dim,
    }
}
