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

/// What a click does on a part of the screen, or Enter in the section that it belongs to.
#[derive(Clone)]
pub struct Hit {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub act: Act,
    /// The section, where 0 is the main list of a page.
    pub pane: usize,
}

pub struct Canvas {
    pub w: i32,
    pub h: i32,
    pub cells: Vec<Cell>,
    pub t: Theme,
    /// The section that is being drawn.
    pub pane: usize,
    hits: Vec<Hit>,
    /// The headings of sections: which one, where, and how long.
    titles: Vec<(usize, i32, i32, i32)>,
}

/// The right half of a wide character.
pub const REST: char = '\0';

const EIGHTHS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

impl Canvas {
    pub fn new(w: i32, h: i32, t: Theme) -> Self {
        let blank = Cell { c: ' ', f: t.text, b: t.back, bold: false };
        Canvas { w, h, cells: vec![blank; (w * h) as usize], t, pane: 0, hits: Vec::new(), titles: Vec::new() }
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
        self.hits.push(Hit { x, y, w, h, act, pane: self.pane });
    }

    pub fn hits(&self, pane: usize) -> impl Iterator<Item = &Hit> {
        self.hits.iter().filter(move |k| k.pane == pane)
    }

    /// The sections that have something to choose, in order. The main one always counts.
    pub fn panes(&self) -> Vec<usize> {
        let mut all: Vec<usize> = self.hits.iter().map(|k| k.pane).chain([0]).collect();
        all.sort();
        all.dedup();
        all
    }

    /// Shows which section has the keys, and where in it.
    pub fn point(&mut self, at: &Hit) {
        let t = self.t;
        for (_, x, y, w) in self.titles.clone().into_iter().filter(|k| k.0 == at.pane) {
            for x in x..x + w {
                if let Some(cell) = self.cell(x, y) {
                    cell.f = t.res[0];
                }
            }
        }
        let places = || (at.y..at.y + at.h).flat_map(|y| (at.x..at.x + at.w).map(move |x| (x, y)));
        if places().any(|(x, y)| self.cell(x, y).is_some_and(|c| c.c.is_alphanumeric())) && at.w > 1 {
            self.fill(at.x, at.y, at.w, at.h, t.pick);
        } else {
            // A square of a heat map, or a column of the timeline over its name.
            for y in at.y..at.y + (at.h - 1).max(1) {
                self.fill(at.x, y, at.w, 1, t.text);
                self.bold(at.x, y, &" ".repeat(at.w as usize), t.back);
            }
            self.bold(at.x + (at.w - 1) / 2, at.y, "○", t.back);
        }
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

    /// A row of squares, one for each value.
    pub fn heat(&mut self, x: i32, y: i32, values: impl Iterator<Item = Option<f64>>, color: Rgb) {
        for (i, v) in values.enumerate() {
            self.put(x + i as i32, y, "█", self.t.heat(v, color));
        }
    }

    /// A filled curve in dots, two for each column and four for each row. `get` takes the dot.
    pub fn area(&mut self, x: i32, y: i32, w: i32, h: i32, get: impl Fn(i32) -> Option<f64>, color: Rgb) {
        const DOTS: [[u32; 4]; 2] = [[64, 4, 2, 1], [128, 32, 16, 8]];
        for i in 0..w {
            let tall = [0, 1].map(|k| match get(i * 2 + k) {
                Some(v) => ((v * h as f64 * 4.0).round() as i32).clamp(1, h * 4),
                None => 0,
            });
            for row in 0..h {
                let mut bits = 0;
                for (dots, tall) in DOTS.iter().zip(tall) {
                    for (q, dot) in dots.iter().enumerate() {
                        if tall > row * 4 + q as i32 {
                            bits |= dot;
                        }
                    }
                }
                if let Some(c) = char::from_u32(0x2800 + bits).filter(|_| bits > 0) {
                    let up = row as f64 / (h - 1).max(1) as f64;
                    let color = mix(self.t.back, color, 0.5 + 0.5 * up);
                    self.put(x + i, y + h - 1 - row, c.encode_utf8(&mut [0; 4]), color);
                }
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
        let start = self.bold(x, y, &cut(name, w), self.t.strong) + 1;
        self.titles.push((self.pane, x, y, start - 1 - x));
        let note = if len(note) < w - len(name) - 4 { note } else { "" };
        let end = x + w - if note.is_empty() { 0 } else { len(note) + 1 };
        if end > start {
            self.put(start, y, &"─".repeat((end - start) as usize), self.t.rule);
        }
        self.right(x + w, y, note, self.t.faint);
    }

    /// A bold start and a quieter rest, on one line.
    pub fn lead(&mut self, x: i32, y: i32, w: i32, first: &str, rest: &str, color: Rgb) {
        let end = self.bold(x, y, &cut(first, w), color);
        self.put(end + 1, y, &cut(rest, x + w - end - 1), self.t.dim);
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
