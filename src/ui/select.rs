//! Dragging over text copies it. The terminal can't do that itself while it reports the mouse.

use super::canvas::{Canvas, REST, len};
use super::term::Key;
use std::time::{Duration, Instant};

/// How long what was copied stays marked.
const MARKED: Duration = Duration::from_millis(700);

#[derive(Default)]
pub struct Select {
    held: Option<Held>,
}

struct Held {
    /// The frame that was on the screen when the button went down. It stays until the drag ends.
    frame: Canvas,
    from: (i32, i32),
    to: (i32, i32),
    dragged: bool,
    released: Option<Instant>,
}

pub enum Mouse {
    Nothing,
    /// A button went down and up in one place, on this frame.
    Click(i32, i32, Box<Canvas>),
    Copy(String),
    /// Not the mouse's business.
    Key(Key),
}

impl Select {
    /// Takes what the mouse does. The frame on the screen is taken from `shown` when a button
    /// goes down.
    pub fn take(&mut self, key: Key, shown: &mut Option<Canvas>) -> Mouse {
        match key {
            Key::Press(x, y) => {
                let frame = self.held.take().map(|h| h.frame).or_else(|| shown.take());
                self.held = frame.map(|frame| Held { frame, from: (x, y), to: (x, y), dragged: false, released: None });
            }
            Key::Drag(x, y) => {
                if let Some(h) = self.held.as_mut().filter(|h| h.released.is_none()) {
                    h.to = (x, y);
                    h.dragged |= h.to != h.from;
                }
            }
            Key::Release(x, y) => {
                let Some(mut h) = self.held.take_if(|h| h.released.is_none()) else { return Mouse::Nothing };
                if !h.dragged && h.from == (x, y) {
                    return Mouse::Click(x, y, Box::new(h.frame));
                }
                (h.to, h.dragged, h.released) = ((x, y), true, Some(Instant::now()));
                let text = h.frame.selected(h.from, h.to).0;
                self.held = Some(h);
                return if text.is_empty() { Mouse::Nothing } else { Mouse::Copy(text) };
            }
            key => {
                self.held = None;
                return Mouse::Key(key);
            }
        }
        Mouse::Nothing
    }

    /// What to show instead of the page while text is being selected.
    pub fn frame(&mut self, size: (i32, i32)) -> Option<Canvas> {
        self.held.take_if(|h| (h.frame.w, h.frame.h) != size || h.released.is_some_and(|t| t.elapsed() >= MARKED));
        let h = self.held.as_ref().filter(|h| h.dragged)?;
        let mut c = h.frame.clone();
        for i in h.frame.selected(h.from, h.to).1 {
            (c.cells[i].f, c.cells[i].b) = (c.t.back, c.t.strong);
        }
        Some(c)
    }

    /// Shortens a wait, so that the mark goes away in time.
    pub fn wait(&self, wait: Duration) -> Duration {
        let left = self.held.as_ref().and_then(|h| h.released).map(|t| MARKED.saturating_sub(t.elapsed()));
        left.map_or(wait, |left| wait.min(left))
    }
}

/// Text on one row whose cells don't tell all of it.
#[derive(Clone)]
pub struct Source {
    pub x: i32,
    pub y: i32,
    /// The columns it takes on the screen.
    pub w: i32,
    pub text: String,
    /// Which end was cut off, where it didn't fit.
    pub cut: Option<Cut>,
    /// What stands between this and the row above, for the further lines of wrapped text.
    pub joined: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    Start,
    End,
}

impl Canvas {
    /// The text from one cell to another, read like lines of a page, and the cells to mark. It
    /// stays within the column in which it started.
    pub fn selected(&self, from: (i32, i32), to: (i32, i32)) -> (String, Vec<usize>) {
        let inside = |r: &&(i32, i32, i32, i32)| (r.0..r.0 + r.2).contains(&from.0) && (r.1..r.1 + r.3).contains(&from.1);
        let (x, y, w, h) = self.regions.iter().rev().find(inside).copied().unwrap_or((0, 0, self.w, self.h));
        let clamp = |p: (i32, i32)| (p.1.clamp(y, y + h - 1), p.0.clamp(x, x + w - 1));
        let (mut a, mut b) = (clamp(from), clamp(to));
        // Above or below the column is its start or its end, not the same place a few rows over.
        if to.1 < y {
            b.1 = x;
        } else if to.1 >= y + h {
            b.1 = x + w - 1;
        }
        if b < a {
            std::mem::swap(&mut a, &mut b);
        }
        let (mut text, mut marked) = (String::new(), Vec::new());
        for row in a.0..=b.0 {
            let lo = if row == a.0 { a.1 } else { x };
            let hi = if row == b.0 { b.1 } else { x + w - 1 };
            let (line, joined, first, last) = self.row(row, lo, hi, x + w);
            if row > a.0 {
                text.push_str(joined.unwrap_or("\n"));
            }
            text.push_str(line.trim_end());
            marked.extend((first..=last).map(|x| (row * self.w + x) as usize));
        }
        (text.trim_matches('\n').to_string(), marked)
    }

    /// What one row has between two columns, how it goes with the row above, and the first and
    /// the last column that are part of it.
    fn row(&self, y: i32, mut lo: i32, hi: i32, end: i32) -> (String, Option<&'static str>, i32, i32) {
        let at = |x: i32| &self.cells[(y * self.w + x) as usize];
        let sources: Vec<&Source> = self.sources.iter().filter(|s| s.y == y && s.x < end).collect();
        // A further line of wrapped text starts where the text does, and not under its label.
        let joined = sources.iter().find(|s| s.joined.is_some() && lo <= s.x && hi >= s.x);
        if let Some(s) = joined {
            lo = s.x;
        }
        if at(lo).c == REST && lo > 0 {
            lo -= 1;
        }
        let mut line = String::new();
        let (mut x, mut last) = (lo, lo - 1);
        while x <= hi {
            if let Some(s) = sources.iter().find(|s| (s.x..s.x + s.w).contains(&x)) {
                let (begins, ends) = (x == s.x, hi >= s.x + s.w - 1);
                // With a cut at the start, the first column is the mark for it, and the text
                // behind it is the end of the whole.
                let shift = if s.cut == Some(Cut::Start) { len(&s.text) - s.w } else { 0 };
                let from = if begins { 0 } else { x - s.x + shift };
                let to = if ends && s.cut.is_some() { i32::MAX } else { hi.min(s.x + s.w - 1) - s.x + shift };
                let mut col = 0;
                for c in s.text.chars() {
                    if col >= from && col <= to {
                        line.push(plain(c));
                    }
                    col += len(c.encode_utf8(&mut [0; 4]));
                }
                x = s.x + s.w;
                last = x.min(hi + 1) - 1;
                continue;
            }
            let c = at(x).c;
            if c != REST {
                line.push(c);
            }
            if c != ' ' {
                last = x;
            }
            x += 1;
        }
        (line, joined.and_then(|s| s.joined), lo, last)
    }
}

/// Names and commands can hold anything, and what is pasted into a shell must not run or
/// disguise itself.
fn plain(c: char) -> char {
    let hidden = c.is_control() || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    if hidden { ' ' } else { c }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::theme::Theme;

    /// A list on the left, and a label with wrapped text on the right.
    fn page() -> Canvas {
        let t = Theme::named("rasd", None).unwrap();
        let mut c = Canvas::new(30, 4, t);
        c.region(0, 0, 10, 4);
        c.region(12, 0, 18, 4);
        c.put(0, 0, "one", t.text);
        c.put(0, 1, "two", t.text);
        c.put(12, 0, "Cause", t.dim);
        c.paragraph(18, 0, "runs a script of it", &["runs a".into(), "script of".into(), "it".into()]);
        for (y, line) in ["runs a", "script of", "it"].iter().enumerate() {
            c.put(18, y as i32, line, t.text);
        }
        c
    }

    #[test]
    fn selects_within_a_column() {
        let c = page();
        let text = |from, to| c.selected(from, to).0;
        assert_eq!(text((0, 0), (25, 1)), "one\ntwo");
        assert_eq!(text((1, 1), (0, 0)), "one\ntw");
        // Wrapped text is one line again, without the space under its label.
        assert_eq!(text((18, 0), (29, 2)), "runs a script of it");
        assert_eq!(text((23, 0), (21, 1)), "a scri");
        assert_eq!(text((12, 0), (19, 1)), "Cause runs a sc");
        // Past the column is its end.
        assert_eq!(text((18, 1), (3, 9)), "script of it");
        assert_eq!(c.selected((0, 0), (2, 0)).1, [0, 1, 2]);
    }

    #[test]
    fn copies_all_of_what_was_cut() {
        let t = Theme::named("rasd", None).unwrap();
        let mut c = Canvas::new(20, 2, t);
        c.put_cut(0, 0, 8, "/usr/bin/python3\n", t.text);
        c.put_end(0, 1, 8, "/home/me/.bashrc", t.text);
        assert_eq!(c.selected((0, 0), (19, 0)).0, "/usr/bin/python3");
        assert_eq!(c.selected((5, 0), (19, 0)).0, "bin/python3");
        assert_eq!(c.selected((0, 0), (3, 0)).0, "/usr");
        assert_eq!(c.selected((0, 1), (7, 1)).0, "/home/me/.bashrc");
        assert_eq!(c.selected((0, 1), (3, 1)).0, "/home/me/.ba");
        assert_eq!(c.selected((4, 1), (7, 1)).0, "shrc");
    }

    #[test]
    fn tells_a_click_from_a_drag() {
        let mut s = Select::default();
        let mut shown = Some(page());
        assert!(matches!(s.take(Key::Press(1, 0), &mut shown), Mouse::Nothing));
        assert!(matches!(s.take(Key::Release(1, 0), &mut shown), Mouse::Click(1, 0, _)));
        let mut shown = Some(page());
        s.take(Key::Press(0, 0), &mut shown);
        s.take(Key::Drag(2, 0), &mut shown);
        assert!(s.frame((30, 4)).is_some_and(|c| c.cells[0].b == c.t.strong));
        assert!(matches!(s.take(Key::Release(2, 0), &mut shown), Mouse::Copy(t) if t == "one"));
        assert!(matches!(s.take(Key::Char('j'), &mut shown), Mouse::Key(Key::Char('j'))));
        assert!(s.frame((30, 4)).is_none());
    }
}
