//! What the guard found, and what it looks at.

use super::*;

pub fn draw(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    let alerts = &ui.alerts;
    let watching = ui.history.recording && !alerts.checks.is_empty();
    // The checks stand next to the alerts, or below them, so that an empty list isn't taken for a
    // clean system.
    let side = a.w >= 100;
    let rows = ui.alert_rows();
    let (mut left, mut right) = if side { a.split(44.max(a.w * 38 / 100)) } else { (a, a) };
    if !side {
        left.end = a.y + (rows as i32 + 2).clamp(3, a.tall() / 2);
        right.y = left.end;
    }
    let (new, _) = alerts.news();
    c.section(left.x, left.y, left.w, "Alerts", &if new > 0 { format!("{new} new") } else { String::new() });
    left = left.down(1);
    if rows == 0 {
        c.put(left.x, left.y, "None", t.dim);
    }
    let tall = left.tall() - !side as i32;
    let from = scrolled(rows, tall, ui.alert);
    let names = ((left.w - 23) * 2 / 5).clamp(8, 26);
    for (row, y) in (from..rows).zip(left.y..left.y + tall) {
        let on = row == ui.alert;
        if on {
            c.fill(left.x - 1, y, left.w + 1, 1, t.pick);
        }
        c.hit(left.x - 1, y, left.w + 1, 1, Act::Alert(row));
        let Some(i) = ui.alert_at(row) else {
            let n = alerts.all.len() - alerts.open();
            c.put(left.x, y, if ui.cleared { "▾" } else { "▸" }, t.faint);
            c.put(left.x + 2, y, &format!("{n} cleared"), if on { t.strong } else { t.dim });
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
            _ if on || is_new => t.strong,
            _ if f.cleared => t.dim,
            _ => t.text,
        };
        let name = cut(&f.name, names);
        if on || is_new { c.bold(x, y, &name, color) } else { c.put(x, y, &name, color) };
        let x = x + names + 2;
        let color = if f.serious && !f.cleared { t.warn } else if on || is_new { t.text } else { t.dim };
        c.put(x, y, &cut(&f.reason, left.x + left.w - x), color);
    }
    c.scrollbar(left.x + left.w, left.y, tall, rows as i32, from as i32);

    let label = 15;
    if let Some(f) = ui.alert_at(ui.alert).and_then(|i| alerts.all.get(i)) {
        c.section(right.x, right.y, right.w, &cut(&f.name, right.w / 2), &when::full(f.ts));
        right = right.down(1);
        for (name, value) in &f.facts {
            for (i, line) in over::wrap(value, right.w - label).into_iter().enumerate() {
                if right.tall() > 0 {
                    c.put(right.x, right.y, if i == 0 { name } else { "" }, t.dim);
                    c.put(right.x + label, right.y, &line, t.text);
                    right = right.down(1);
                }
            }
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
    for (i, (check, reach)) in alerts.checks.iter().enumerate() {
        let short = if len(check) < label { check } else { check.split(' ').next().unwrap_or(check) };
        let lines = over::wrap(reach, right.w - label);
        if right.tall() < lines.len() as i32 {
            c.put(right.x, right.end - 1, &format!("+{}", alerts.checks.len() - i), t.faint);
            return;
        }
        c.put(right.x, right.y, short, t.dim);
        for line in lines {
            c.put(right.x + label, right.y, &line, t.text);
            right = right.down(1);
        }
    }
}

