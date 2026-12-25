//! What was saved about a process that ended, for the alert that it caused.

use super::*;

pub fn draw(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    let Some((alert, cause)) = ui.alert_open() else {
        c.put(a.x, a.y, "Not kept any longer", t.dim);
        return;
    };
    let x = c.bold(a.x, a.y, &cut(&cause.name, a.w - 12), t.strong) + 2;
    c.put(x, a.y, &cause.pid.to_string(), t.dim);
    a = a.down(2);
    let runs = cause.runs();
    let second = |ts: i64| format!("{}:{:02}", when::full(ts), crate::time::local(ts).second);
    let ended = cause.ended.map(second);
    let facts = [
        ("Alert", Some(alert.reason.clone()), if alert.serious { t.warn } else { t.text }),
        ("State", Some(if runs { "running" } else { "ended" }.into()), t.text),
        ("Started", Some(second(cause.started)), t.text),
        ("Ended", ended.or((!runs).then(|| "not known".into())), t.text),
        ("User", cause.uid.map(crate::ui::file::user), t.text),
        ("App", cause.app.as_ref().map(|a| split_name(a).0.to_string()), t.text),
    ];
    for (name, value, color) in facts {
        if let Some(value) = value.filter(|_| a.tall() > 0) {
            c.put(a.x, a.y, name, t.dim);
            c.put(a.x + 13, a.y, &cut(&value, a.w - 13), color);
            a = a.down(1);
        }
    }
    a = a.down(1);
    if a.tall() < 2 {
        return;
    }
    // Both lists are one for the keys, with a title over each.
    let kin = ui.leads.iter().filter(|l| l.kin).count();
    let height = ui.leads.len() + 3;
    // The title of the second one takes up two lines more.
    let at = ui.line + if ui.line >= kin { 3 } else { 1 };
    let from = scrolled(height, a.tall(), at);
    let line = |i: usize| i + if i >= kin { 3 } else { 1 };
    let place = |i: usize| a.y + i as i32 - from as i32;
    for (i, name) in [(0, "Tree"), (kin + 2, "Related")] {
        if (a.y..a.end).contains(&place(i)) {
            c.section(a.x, place(i), a.w, name, "");
        }
    }
    for (i, l) in ui.leads.iter().enumerate() {
        let y = place(line(i));
        if !(a.y..a.end).contains(&y) {
            continue;
        }
        let on = i == ui.line;
        if on {
            c.fill(a.x - 1, y, a.w + 1, 1, t.pick);
        }
        c.hit(a.x - 1, y, a.w + 1, 1, Act::Line(i));
        let x = if l.kin { c.put(a.x, y, &l.label, t.faint) } else { c.put(a.x, y, &l.label, t.dim).max(a.x + 13) };
        let room = (a.x + a.w - x - len(l.note) - 2).max(1);
        let color = match () {
            _ if l.go.is_none() => t.dim,
            _ if l.kin => t.name,
            _ => t.text,
        };
        let end = if on { c.slide(x, y, room, &l.text, if l.go.is_none() { t.text } else { color }) } else { c.put(x, y, &cut(&l.text, room), color) };
        c.put(end + 2, y, l.note, t.faint);
    }
    edges(c, a, height, from, at);
    c.scrollbar(a.x + a.w, a.y, a.tall(), height as i32, from as i32);
}
