//! What a file or a folder holds, for an alert that is about one.

use super::*;

pub fn draw(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    let Some(file) = &ui.file else { return };
    let path = file.path.display().to_string();
    let mut lines = over::wrap(&path, a.w);
    lines.truncate(3);
    c.paragraph(a.x, a.y, &path, &lines);
    for line in &lines {
        c.bold(a.x, a.y, line, t.strong);
        a = a.down(1);
    }
    a = a.down(1);
    for (name, value) in &file.facts {
        if a.tall() > 0 {
            c.put(a.x, a.y, name, t.dim);
            c.put_cut(a.x + 10, a.y, a.w - 10, value, t.text);
            a = a.down(1);
        }
    }
    a = a.down(1);
    if a.tall() < 2 {
        return;
    }
    let n = file.lines.len();
    let rows = ui.line_rows();
    c.lit = true;
    title(ui, c, a, 0, file.title, &if n > 0 { format!("{}/{n}", ui.line + 1) } else { String::new() }, (rows.len(), n));
    c.lit = false;
    a = a.down(1);
    if n == 0 {
        c.put(a.x, a.y, file.empty, t.dim);
        return;
    }
    if rows.is_empty() {
        super::unmatched(ui, c, a.x, a.y, a.w);
        return;
    }
    let at = rows.iter().position(|r| *r == ui.line).unwrap_or(0);
    let from = scrolled(rows.len(), a.tall(), at);
    let gutter = if file.folder { 0 } else { len(&n.to_string()) + 2 };
    for (&i, y) in rows.iter().skip(from).zip(a.y..a.end) {
        let line = &file.lines[i];
        let on = i == ui.line;
        if on {
            c.fill(a.x - 1, y, a.w + 1, 1, t.pick);
        }
        c.hit(a.x - 1, y, a.w + 1, 1, Act::Line(i));
        if gutter > 0 {
            c.right(a.x + gutter - 2, y, &(i + 1).to_string(), t.faint);
        }
        let (x, w) = (a.x + gutter, a.w - gutter);
        if on { c.slide(x, y, w, line, t.strong) } else { c.put_cut(x, y, w, line, t.text) };
    }
    mark(ui, c, Area { x: a.x + gutter, w: a.w - gutter, ..a }, 0);
    edges(c, a, rows.len(), from, at);
    c.scrollbar(a.x + a.w, a.y, a.tall(), rows.len() as i32, from as i32);
}
