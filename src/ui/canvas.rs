//! A grid of character cells, and the shapes that every page is made of.

use super::Act;
use super::theme::{Rgb, Theme, mix};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    /// The character, or [`REST`] behind one that is two cells wide.
    pub c: char,
    pub f: Rgb,
    pub b: Rgb,
    pub bold: bool,
}

/// What a click does on a part of the screen.
struct Hit {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    act: Act,
}

pub struct Canvas {
    pub w: i32,
    pub h: i32,
    pub cells: Vec<Cell>,
    pub t: Theme,
    /// Whether the section being drawn has the keys, which its heading shows.
    pub lit: bool,
    hits: Vec<Hit>,
}

/// The right half of a wide character.
pub const REST: char = '\0';

const EIGHTHS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

impl Canvas {
    pub fn new(w: i32, h: i32, t: Theme) -> Self {
        let blank = Cell { c: ' ', f: t.text, b: t.back, bold: false };
        Canvas { w, h, cells: vec![blank; (w * h) as usize], t, lit: false, hits: Vec::new() }
    }

    fn cell(&mut self, x: i32, y: i32) -> Option<&mut Cell> {
        let inside = (0..self.w).contains(&x) && (0..self.h).contains(&y);
        inside.then(|| &mut self.cells[(y * self.w + x) as usize])
    }

    /// Writes text and returns the column after it. The background stays.
    pub fn put(&mut self, mut x: i32, y: i32, text: &str, color: Rgb) -> i32 {
        for c in text.chars() {
            let mut c = safe(c);
            let w = cells(c);
            if w == 2 && !(0..self.w - 1).contains(&x) {
                c = ' ';
            }
            self.split(x, y);
            self.split(x + w, y);
            for (x, c) in (x..x + w).zip([c, if c == ' ' { ' ' } else { REST }]) {
                if let Some(cell) = self.cell(x, y) {
                    (cell.c, cell.f, cell.bold) = (c, color, false);
                }
            }
            x += w;
        }
        x
    }

    /// Clears a wide character that starts before column `x` and ends in it, so that no half of
    /// one is left when either side is drawn over.
    fn split(&mut self, x: i32, y: i32) {
        if self.cell(x, y).is_some_and(|c| c.c == REST) {
            for x in [x - 1, x] {
                if let Some(cell) = self.cell(x, y) {
                    cell.c = ' ';
                }
            }
        }
    }

    pub fn bold(&mut self, x: i32, y: i32, text: &str, color: Rgb) -> i32 {
        let end = self.put(x, y, text, color);
        for x in x..end {
            if let Some(cell) = self.cell(x, y) {
                cell.bold = true;
            }
        }
        end
    }

    /// Writes text that ends before column `x`.
    pub fn right(&mut self, x: i32, y: i32, text: &str, color: Rgb) {
        self.put(x - len(text), y, text, color);
    }

    pub fn right_bold(&mut self, x: i32, y: i32, text: &str, color: Rgb) {
        self.bold(x - len(text), y, text, color);
    }

    pub fn fill(&mut self, x: i32, y: i32, w: i32, h: i32, color: Rgb) {
        for y in y..y + h {
            for x in x..x + w {
                if let Some(cell) = self.cell(x, y) {
                    cell.b = color;
                }
            }
        }
    }

    /// Clears a part of the screen for something else.
    pub fn wipe(&mut self, x: i32, y: i32, w: i32, h: i32, color: Rgb) {
        self.fill(x, y, w, h, color);
        for y in y..y + h {
            self.split(x, y);
            self.split(x + w, y);
            for x in x..x + w {
                if let Some(cell) = self.cell(x, y) {
                    (cell.c, cell.bold) = (' ', false);
                }
            }
        }
        self.hits.retain(|k| k.x + k.w <= x || k.x >= x + w || k.y + k.h <= y || k.y >= y + h);
    }

    /// Fades everything drawn so far, and makes it stop taking clicks.
    pub fn fade(&mut self) {
        let back = self.t.back;
        for cell in &mut self.cells {
            (cell.f, cell.b) = (mix(back, cell.f, 0.45), mix(back, cell.b, 0.5));
        }
        self.hits.clear();
    }

    /// Turns `from` into this frame, where `p` runs from 0 to 1. What both have doesn't change.
    pub fn blend(&mut self, from: &[Cell], p: f64) {
        for (to, from) in self.cells.iter_mut().zip(from) {
            if to != from {
                let back = mix(from.b, to.b, p);
                let start = if from.c == to.c { from.f } else { back };
                (to.f, to.b) = (mix(start, to.f, p), back);
            }
        }
    }

    pub fn hit(&mut self, x: i32, y: i32, w: i32, h: i32, act: Act) {
        self.hits.push(Hit { x, y, w, h, act });
    }

    pub fn into_hit(self, x: i32, y: i32) -> Option<Act> {
        let inside = |k: &Hit| (k.x..k.x + k.w).contains(&x) && (k.y..k.y + k.h).contains(&y);
        self.hits.into_iter().rev().find(inside).map(|k| k.act)
    }

    /// Makes sure that every word can be read on what is behind it.
    pub fn lift(&mut self) {
        let mut known: HashMap<(Rgb, Rgb), Rgb> = HashMap::new();
        let t = self.t;
        for cell in &mut self.cells {
            // Shapes are not words, and are meant to be faint.
            let shape = matches!(cell.c, ' ' | '─' | '━' | '╸' | '\u{2580}'..='\u{259f}' | '\u{2800}'..='\u{28ff}');
            if !shape && cell.f != t.rule {
                cell.f = *known.entry((cell.f, cell.b)).or_insert_with(|| t.readable(cell.f, cell.b));
            }
        }
    }

    pub fn bar(&mut self, x: i32, y: i32, w: i32, v: f64, color: Rgb, track: Rgb) {
        let halves = if v > 0.0 { ((v.min(1.0) * w as f64 * 2.0).round() as i32).max(1) } else { 0 };
        for i in 0..w {
            self.put(x + i, y, "━", if i < halves / 2 { color } else { track });
        }
        if halves % 2 == 1 {
            // Half a line, and the rest of the cell stays empty.
            self.put(x + halves / 2, y, "╸", color);
        }
    }

    /// A filled curve on a faint background, with one value from 0 to 1 for each column.
    pub fn graph(&mut self, x: i32, y: i32, w: i32, h: i32, get: impl Fn(i32) -> Option<f64>, color: Rgb) {
        self.wipe(x, y, w, h, self.t.panel);
        for i in 0..w {
            // Even next to nothing leaves a line, which tells it from a time without a record.
            if let Some(v) = get(i) {
                self.column(x + i, y, 1, h, v.clamp(1e-3, 1.0), color);
            }
        }
    }

    /// One upright bar, `w` wide and up to `h` tall.
    pub fn column(&mut self, x: i32, y: i32, w: i32, h: i32, v: f64, color: Rgb) {
        let tall = if v > 0.0 { ((v * h as f64 * 8.0).round() as i32).clamp(1, h * 8) } else { 0 };
        for row in 0..h {
            let part = (tall - row * 8).clamp(0, 8) as usize;
            if part > 0 {
                let text = String::from(EIGHTHS[part]).repeat(w as usize);
                self.put(x, y + h - 1 - row, &text, color);
            }
        }
    }

    /// A heading, a line, and a note at the end if there is room.
    pub fn section(&mut self, x: i32, y: i32, w: i32, name: &str, note: &str) {
        let color = if self.lit { self.t.res[0] } else { self.t.strong };
        let start = self.bold(x, y, &cut(name, w), color) + 1;
        let note = if len(note) < w - len(name) - 4 { note } else { "" };
        let end = x + w - if note.is_empty() { 0 } else { len(note) + 1 };
        if end > start {
            self.put(start, y, &"─".repeat((end - start) as usize), self.t.rule);
        }
        self.right(x + w, y, note, self.t.faint);
    }

    pub fn scrollbar(&mut self, x: i32, y: i32, tall: i32, all: i32, from: i32) {
        if all > tall && tall > 0 {
            let size = (tall * tall / all).max(1);
            let start = (tall - size) * from / (all - tall);
            for i in 0..tall {
                let on = (start..start + size).contains(&i);
                self.put(x, y + i, "▐", if on { self.t.faint } else { self.t.panel });
            }
        }
    }
}

/// How many columns text takes.
pub fn len(text: &str) -> i32 {
    text.chars().map(|c| cells(safe(c))).sum()
}

/// Shortens text to `w` columns.
pub fn cut(text: &str, w: i32) -> String {
    match w {
        w if len(text) <= w => text.into(),
        ..2 => String::new(),
        w => {
            let mut left = w - 1;
            let fits = text.chars().take_while(|&c| {
                left -= cells(safe(c));
                left >= 0
            });
            fits.chain(['…']).collect()
        }
    }
}

/// Program names can hold anything. What isn't as wide as expected would shift the line, and marks
/// that change the direction of text could disguise a name. So this lists what is known to take one
/// cell, which is most alphabets without combining marks and the shapes that the pages draw, and
/// with [`cells`] what is known to take two.
fn safe(c: char) -> char {
    let plain = matches!(c,
        ' '..='~' | '\u{a1}'..='\u{ac}' | '\u{ae}'..='\u{2ff}' | '\u{370}'..='\u{482}'
        | '\u{48a}'..='\u{556}' | '\u{561}'..='\u{587}' | '\u{5d0}'..='\u{5ea}'
        | '\u{60c}' | '\u{61b}' | '\u{61f}'..='\u{64a}' | '\u{660}'..='\u{66f}'
        | '\u{671}'..='\u{6d5}' | '\u{6ee}'..='\u{6ff}' | '\u{10d0}'..='\u{10ff}'
        | '\u{1e00}'..='\u{1fff}' | '\u{2010}'..='\u{2027}' | '\u{2030}'..='\u{205e}'
        | '\u{2070}'..='\u{209c}' | '\u{20a0}'..='\u{20bf}' | '\u{2100}'..='\u{2319}'
        | '\u{2500}'..='\u{25fc}' | '\u{2800}'..='\u{28ff}');
    if plain || cells(c) == 2 { c } else { '?' }
}

/// The columns of a character that [`safe`] lets through: two for Chinese, Japanese and Korean.
fn cells(c: char) -> i32 {
    let wide = matches!(c,
        '\u{1100}'..='\u{115f}' | '\u{3001}'..='\u{3029}' | '\u{3030}'..='\u{303e}'
        | '\u{3041}'..='\u{3096}' | '\u{309b}'..='\u{30ff}' | '\u{3105}'..='\u{312f}'
        | '\u{3131}'..='\u{3163}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}'
        | '\u{ac00}'..='\u{d7a3}' | '\u{f900}'..='\u{faff}' | '\u{ff01}'..='\u{ff60}'
        | '\u{20000}'..='\u{2ffff}');
    1 + wide as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fades() {
        let t = Theme::named("rasd", None).unwrap();
        let page = |text: &str| {
            let mut c = Canvas::new(4, 1, t);
            c.put(0, 0, text, t.strong);
            c
        };
        let (old, new) = (page("ab"), page("ac"));
        let at = |p| {
            let mut c = page("ac");
            c.blend(&old.cells, p);
            c.cells
        };
        assert!(at(1.0) == new.cells);
        let cells = at(0.0);
        // What stays doesn't flicker, and what is new comes out of the background.
        assert!(cells[0] == new.cells[0] && cells[1].c == 'c' && cells[1].f == t.back);
    }

    #[test]
    fn replaces_what_would_shift_a_line() {
        let clean = |s: &str| s.chars().map(safe).collect::<String>();
        assert_eq!(clean("Žluťoučký ёж ×3 …•━▐⣿"), "Žluťoučký ёж ×3 …•━▐⣿");
        assert_eq!(clean("a⚡b\u{231a}c\u{17b4}d\u{202e}e本f\u{301}\n"), "a?b?c?d?e本f??");
        assert_eq!(clean("مراقب صور"), "مراقب صور");
    }

    #[test]
    fn fits_wide_characters() {
        let t = Theme::named("rasd", None).unwrap();
        let row = |c: &Canvas| c.cells.iter().map(|c| if c.c == REST { '_' } else { c.c }).collect::<String>();
        assert_eq!((len("a本語"), cut("日本語", 6), cut("日本語", 5), cut("日本語", 4)), (5, "日本語".into(), "日本…".into(), "日…".into()));
        let mut c = Canvas::new(6, 1, t);
        assert_eq!(c.put(0, 0, "a日本", t.text), 5);
        assert_eq!(row(&c), "a日_本_ ");
        // Drawing over one half takes the other half with it.
        c.put(2, 0, "b", t.text);
        assert_eq!(row(&c), "a b本_ ");
        c.put(3, 0, "c", t.text);
        assert_eq!(row(&c), "a bc  ");
        // Half of one never sticks out.
        c.put(5, 0, "日", t.text);
        c.put(-1, 0, "日", t.text);
        assert_eq!(row(&c), "  bc  ");
        c.put(1, 0, "日本", t.text);
        c.wipe(2, 0, 2, 1, t.back);
        assert_eq!(row(&c), "      ");
    }
}
