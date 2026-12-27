use super::Act;
use super::select::{Cut, Source};
use super::theme::{Rgb, Theme, mix};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub c: char,
    pub f: Rgb,
    pub b: Rgb,
    pub bold: bool,
}

#[derive(Clone)]
struct Hit {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    act: Act,
}

#[derive(Clone)]
pub struct Canvas {
    pub w: i32,
    pub h: i32,
    pub cells: Vec<Cell>,
    pub t: Theme,
    pub lit: bool,
    hits: Vec<Hit>,
    pub regions: Vec<(i32, i32, i32, i32)>,
    pub sources: Vec<Source>,
    pub since: Option<f64>,
    pub next: Option<f64>,
    soft: Vec<(usize, f64, bool)>,
}

const STEP: f64 = 0.12;
const REST_SECS: f64 = 1.5;
const GAP: i32 = 4;

pub const REST: char = '\0';

const EIGHTHS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

impl Canvas {
    pub fn new(w: i32, h: i32, t: Theme) -> Self {
        let blank = Cell { c: ' ', f: t.text, b: t.back, bold: false };
        Canvas { w, h, cells: vec![blank; (w * h) as usize], t, lit: false, hits: Vec::new(), regions: Vec::new(), sources: Vec::new(), since: None, next: None, soft: Vec::new() }
    }

    pub fn cell(&mut self, x: i32, y: i32) -> Option<&mut Cell> {
        let inside = (0..self.w).contains(&x) && (0..self.h).contains(&y);
        inside.then(|| &mut self.cells[(y * self.w + x) as usize])
    }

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

    pub fn region(&mut self, x: i32, y: i32, w: i32, h: i32) {
        if w > 0 && h > 0 {
            self.regions.push((x, y, w, h));
        }
    }

    pub fn paragraph(&mut self, x: i32, y: i32, text: &str, lines: &[String]) {
        let mut rest = text;
        let mut joined = None;
        for (line, y) in lines.iter().zip(y..) {
            self.sources.push(Source { x, y, w: len(line), text: line.clone(), cut: None, joined });
            rest = rest.get(line.len()..).unwrap_or_default();
            joined = Some(if rest.starts_with(' ') { " " } else { "" });
            rest = rest.strip_prefix(' ').unwrap_or(rest);
        }
    }

    pub fn put_cut(&mut self, x: i32, y: i32, w: i32, text: &str, color: Rgb) -> i32 {
        let end = self.put(x, y, &cut(text, w), color);
        if len(text) > w {
            self.sources.push(Source { x, y, w: end - x, text: text.into(), cut: Some(Cut::End), joined: None });
        }
        end
    }

    pub fn put_end(&mut self, x: i32, y: i32, w: i32, text: &str, color: Rgb) -> i32 {
        let over = len(text) - w;
        if over <= 0 {
            return self.put(x, y, text, color);
        }
        let end: String = text.chars().skip(over as usize + 1).collect();
        let end = self.put(x, y, &format!("…{end}"), color);
        self.sources.push(Source { x, y, w: end - x, text: text.into(), cut: Some(Cut::Start), joined: None });
        end
    }

    pub fn slide(&mut self, x: i32, y: i32, w: i32, text: &str, color: Rgb) -> i32 {
        self.slide_in(x, y, w, text, |_| color)
    }

    pub fn slide_in(&mut self, x: i32, y: i32, w: i32, text: &str, ink: impl Fn(usize) -> Rgb) -> i32 {
        let all = len(text) + GAP;
        if len(text) <= w {
            return self.write(x, y, text.chars().enumerate().map(|(i, c)| (c, ink(i))), true);
        } else if w < 2 {
            return x;
        }
        let mut shift = 0;
        if let Some(since) = self.since {
            let time = since.max(0.0) % (REST_SECS + all as f64 * STEP) - REST_SECS;
            shift = (time.max(0.0) / STEP) as i32;
            let next = if time < 0.0 { STEP - time } else { (shift + 1) as f64 * STEP - time };
            self.next = Some(self.next.map_or(next, |n| n.min(next)));
        }
        let (mut at, mut out) = (-shift, Vec::new());
        let gap = (0..GAP).map(|_| (0, ' '));
        for (i, c) in text.chars().enumerate().chain(gap).chain(text.chars().enumerate()) {
            let wide = cells(safe(c));
            match at {
                _ if at + wide > w => break,
                0.. => out.push((c, ink(i))),
                _ if at + wide > 0 => out.push((' ', ink(i))),
                _ => {}
            }
            at += wide;
        }
        self.write(x, y, out.into_iter(), true);
        self.sources.push(Source { x, y, w, text: text.into(), cut: Some(Cut::End), joined: None });
        let ends = [(w - 1, 0.2), (w - 2, 0.45), (w - 3, 0.75), (0, 0.3), (1, 0.65)];
        for (i, left) in ends.into_iter().take(if shift > 0 { 5 } else { 3 }) {
            self.soften(x + i, y, left, false);
        }
        x + w
    }

    pub fn write(&mut self, x: i32, y: i32, all: impl Iterator<Item = (char, Rgb)>, bold: bool) -> i32 {
        let all: Vec<(char, Rgb)> = all.collect();
        let mut x = x;
        for some in all.chunk_by(|a, b| a.1 == b.1) {
            let text: String = some.iter().map(|c| c.0).collect();
            x = if bold { self.bold(x, y, &text, some[0].1) } else { self.put(x, y, &text, some[0].1) };
        }
        x
    }

    pub fn mark(&mut self, x: i32, y: i32, w: i32, h: i32, texts: &[(&str, bool)], color: Rgb) {
        let texts: Vec<(Vec<char>, bool)> = texts.iter().map(|w| (w.0.chars().collect(), w.1)).collect();
        for y in y..y + h {
            let row: Vec<char> = (x..x + w)
                .map(|x| self.cell(x, y).map_or(' ', |c| c.c.to_lowercase().next().unwrap_or(' ')))
                .collect();
            for (word, first) in texts.iter().filter(|w| !w.0.is_empty()) {
                let found = row.windows(word.len()).enumerate().filter(|(_, some)| some == word);
                for (i, _) in found.filter(|(i, _)| !first || *i == 0 || row[i - 1] == ' ') {
                    for x in x + i as i32..x + (i + word.len()) as i32 {
                        if let Some(cell) = self.cell(x, y) {
                            (cell.b, cell.bold) = (color, true);
                        }
                    }
                }
            }
        }
    }

    pub fn soften(&mut self, x: i32, y: i32, left: f64, behind: bool) {
        if (0..self.w).contains(&x) && (0..self.h).contains(&y) {
            self.soft.push(((y * self.w + x) as usize, left, behind));
        }
    }

    pub fn settle(&mut self) {
        let back = self.t.back;
        for (i, left, behind) in std::mem::take(&mut self.soft) {
            let cell = &mut self.cells[i];
            let back = if cell.b == self.t.band { cell.b } else { back };
            cell.f = mix(if behind { back } else { cell.b }, cell.f, left);
            if behind {
                cell.b = mix(back, cell.b, left);
            }
        }
    }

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
        self.sources.retain(|s| s.x + s.w <= x || s.x >= x + w || s.y < y || s.y >= y + h);
    }

    pub fn fade(&mut self) {
        let back = self.t.back;
        for cell in &mut self.cells {
            (cell.f, cell.b) = (mix(back, cell.f, 0.45), mix(back, cell.b, 0.5));
        }
        self.hits.clear();
        self.regions.clear();
        self.sources.clear();
    }

    pub fn blend(&mut self, from: &[Cell], p: f64) {
        for (to, from) in self.cells.iter_mut().zip(from) {
            if to != from {
                let start = if from.c == to.c { from.f } else { from.b };
                (to.f, to.b) = (mix(start, to.f, p), mix(from.b, to.b, p));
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

    pub fn lift(&mut self) {
        let mut known: HashMap<(Rgb, Rgb), Rgb> = HashMap::new();
        let t = self.t;
        for cell in &mut self.cells {
            let shape = matches!(cell.c, ' ' | '─' | '━' | '╸' | '\u{2580}'..='\u{259f}' | '\u{2800}'..='\u{28ff}');
            if !shape && cell.f != t.rule {
                cell.f = *known.entry((cell.f, cell.b)).or_insert_with(|| t.readable(cell.f, cell.b));
            }
        }
    }

    pub fn bar(&mut self, x: i32, y: i32, w: i32, v: f64, ink: impl Fn(f64) -> Rgb, track: Rgb) {
        let halves = if v > 0.0 { ((v.min(1.0) * w as f64 * 2.0).round() as i32).max(1) } else { 0 };
        for i in 0..w {
            let at = (i + 1) as f64 / w as f64;
            self.put(x + i, y, "━", if i < halves / 2 { ink(at.min(v)) } else { track });
        }
        if halves % 2 == 1 {
            self.put(x + halves / 2, y, "╸", ink(v));
        }
    }

    pub fn parts(&mut self, x: i32, y: i32, w: i32, parts: impl Iterator<Item = (f64, Rgb)>, track: Rgb) {
        self.bar(x, y, w, 0.0, |_| track, track);
        let (mut sum, mut at) = (0.0, 0);
        for (v, color) in parts {
            sum += v;
            let end = ((sum.min(1.0) * w as f64).round() as i32).max(at);
            self.put(x + at, y, &"━".repeat((end - at) as usize), color);
            at = end;
        }
    }

    pub fn graph(&mut self, x: i32, y: i32, w: i32, h: i32, get: impl Fn(i32) -> Option<f64>, ink: impl Fn(f64) -> Rgb) {
        self.wipe(x, y, w, h, self.t.panel);
        for i in 0..w {
            match get(i) {
                Some(v) => self.column(x + i, y, 1, h, v.clamp(1e-3, 1.0), &ink),
                None => drop(self.put(x + i, y + h - 1, "·", self.t.faint)),
            }
        }
    }

    pub fn column(&mut self, x: i32, y: i32, w: i32, h: i32, v: f64, ink: impl Fn(f64) -> Rgb) {
        let tall = if v > 0.0 { ((v * h as f64 * 8.0).round() as i32).clamp(1, h * 8) } else { 0 };
        for row in 0..h {
            let part = (tall - row * 8).clamp(0, 8) as usize;
            let y = y + h - 1 - row;
            let color = |quarter: i32| ink(((row * 4 + quarter) as f64 / (h * 4) as f64).min(v));
            if part == 8 {
                self.put(x, y, &"▀".repeat(w as usize), color(3));
                for x in x..x + w {
                    if let Some(cell) = self.cell(x, y) {
                        cell.b = color(1);
                    }
                }
            } else if part > 0 {
                self.put(x, y, &String::from(EIGHTHS[part]).repeat(w as usize), color(if part > 4 { 2 } else { 1 }));
            }
        }
    }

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

pub fn len(text: &str) -> i32 {
    text.chars().map(|c| cells(safe(c))).sum()
}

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

fn safe(c: char) -> char {
    let plain = matches!(c,
        ' '..='~' | '\u{a1}'..='\u{ac}' | '\u{ae}'..='\u{2ff}' | '\u{370}'..='\u{482}'
        | '\u{48a}'..='\u{556}' | '\u{561}'..='\u{587}' | '\u{5d0}'..='\u{5ea}'
        | '\u{60c}' | '\u{61b}' | '\u{61f}'..='\u{64a}' | '\u{660}'..='\u{66f}'
        | '\u{671}'..='\u{6d5}' | '\u{6ee}'..='\u{6ff}' | '\u{10d0}'..='\u{10ff}'
        | '\u{1e00}'..='\u{1fff}' | '\u{2010}'..='\u{2027}' | '\u{2030}'..='\u{205e}'
        | '\u{2070}'..='\u{209c}' | '\u{20a0}'..='\u{20bf}' | '\u{2100}'..='\u{2319}'
        | '\u{2500}'..='\u{25fc}' | '\u{23ce}' | '\u{2713}' | '\u{2726}' | '\u{2800}'..='\u{28ff}');
    if plain || cells(c) == 2 { c } else { '?' }
}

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
        let t = Theme::named("terminal", None).unwrap();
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
        assert!(cells[0] == new.cells[0] && cells[1].c == 'c' && cells[1].f == t.back);
        let mut c = Canvas::new(1, 1, t);
        c.cells[0] = Cell { c: '▀', f: t.strong, b: t.strong, ..c.cells[0] };
        let empty = Canvas::new(1, 1, t);
        c.blend(&empty.cells, 0.5);
        assert!(c.cells[0].f == c.cells[0].b && c.cells[0].f != t.strong);
    }

    #[test]
    fn slides_what_does_not_fit() {
        let t = Theme::named("terminal", None).unwrap();
        let at = |text: &str, since| {
            let mut c = Canvas::new(5, 1, t);
            c.since = since;
            let end = c.slide(0, 0, 4, text, t.strong);
            c.settle();
            let row = c.cells.iter().map(|c| if c.c == REST { '_' } else { c.c }).collect::<String>();
            (row, end, c.next.is_some(), c.cells[3].f == t.strong, c.cells[0].f == t.strong)
        };
        assert_eq!(at("abcd", Some(9.0)), ("abcd ".into(), 4, false, true, true));
        assert_eq!(at("abcdef", None), ("abcd ".into(), 4, false, false, true));
        assert_eq!(at("abcdef", Some(1.0)), ("abcd ".into(), 4, true, false, true));
        assert_eq!(at("abcdef", Some(REST_SECS + 2.5 * STEP)), ("cdef ".into(), 4, true, false, false));
        assert_eq!(at("abcdef", Some(REST_SECS + 9.5 * STEP)).0, " abc ");
        assert_eq!(at("abcdef", Some(REST_SECS + 10.5 * STEP)).0, "abcd ");
        assert_eq!(at("日本語", Some(REST_SECS + 1.5 * STEP)).0, " 本_  ");
    }

    #[test]
    fn replaces_what_would_shift_a_line() {
        let clean = |s: &str| s.chars().map(safe).collect::<String>();
        assert_eq!(clean("Žluťoučký ёж ×3 …•━▐⣿"), "Žluťoučký ёж ×3 …•━▐⣿");
        assert_eq!(clean("a⚡b\u{231a}c\u{17b4}d\u{202e}e本f\u{301}\n"), "a?b?c?d?e本f??");
        assert_eq!(clean("مراقب صور"), "مراقب صور");
        assert_eq!(clean("✓ ⏎ ✦"), "✓ ⏎ ✦");
    }

    #[test]
    fn fits_wide_characters() {
        let t = Theme::named("terminal", None).unwrap();
        let row = |c: &Canvas| c.cells.iter().map(|c| if c.c == REST { '_' } else { c.c }).collect::<String>();
        assert_eq!((len("a本語"), cut("日本語", 6), cut("日本語", 5), cut("日本語", 4)), (5, "日本語".into(), "日本…".into(), "日…".into()));
        let mut c = Canvas::new(6, 1, t);
        assert_eq!(c.put(0, 0, "a日本", t.text), 5);
        assert_eq!(row(&c), "a日_本_ ");
        c.put(2, 0, "b", t.text);
        assert_eq!(row(&c), "a b本_ ");
        c.put(3, 0, "c", t.text);
        assert_eq!(row(&c), "a bc  ");
        c.put(5, 0, "日", t.text);
        c.put(-1, 0, "日", t.text);
        assert_eq!(row(&c), "  bc  ");
        c.put(1, 0, "日本", t.text);
        c.wipe(2, 0, 2, 1, t.back);
        assert_eq!(row(&c), "      ");
    }
}
