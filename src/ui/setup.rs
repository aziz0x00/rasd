//! The screen of `rasd setup`. It asks about one part at a time, shows what was chosen, and only then
//! does it. What there is to set up is in `crate::setup`.

use super::canvas::{Canvas, cut, len};
use super::config::{self, Config};
use super::pages::wrap;
use super::shell::{self, Part as Word};
use super::term::{Key, Term};
use super::theme::{Rgb, Theme};
use super::{Act, FADE, FRAME};
use crate::setup::{self, Part, Place, State};
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// From here on, the list of parts is next to the open one.
const WIDE: i32 = 84;
const LIST: i32 = 28;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Page {
    Part(usize),
    /// What was chosen, before it is done.
    Choices,
    /// What came of it.
    Results,
    /// The question whether to be reminded, when nothing was set up.
    Leave,
}

const NO_PROGRAMS: &str = "the programs weren't installed";

/// What became of a part: whether it was to be on, and why it failed if it did.
type Done = (usize, bool, Result<(), String>);

struct Screen {
    place: Place,
    parts: Vec<Part>,
    /// Whether each one is to be on. Empty until that is answered.
    wishes: Vec<Option<bool>>,
    page: Page,
    /// Which answer has the keys, or which row where there are rows.
    pick: usize,
    /// Goes back to the choices after one answer.
    single: bool,
    done: Vec<Done>,
    /// What is being done right now.
    busy: Option<usize>,
    /// Which of the installed agents is offered.
    agent: usize,
    config: Config,
    /// Where that is kept.
    path: Option<PathBuf>,
    /// Whether Rasd was open before, and is behind this.
    inside: bool,
}

/// Goes through the setup. Returns whether to open Rasd afterwards.
pub fn alone() -> io::Result<bool> {
    let place = Place::find().map_err(io::Error::other)?;
    let path = config::path();
    let mut config = path.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).map(|t| Config::parse(&t).0).unwrap_or_default();
    let mut term = Term::open()?;
    term.hear()?;
    let theme = Theme::named(config.theme, term.own).or(Theme::named(config.theme, None)).expect("a listed theme is missing");
    show(&mut term, place, theme, &mut config, false)
}

/// The same with a terminal that is in use already. Returns whether it was finished.
pub fn show(term: &mut Term, place: Place, theme: Theme, config: &mut Config, inside: bool) -> io::Result<bool> {
    let mut s = Screen::new(place, config.clone(), inside);
    let mut before = s.page;
    let mut fade: Option<(Instant, Vec<super::canvas::Cell>)> = None;
    let finished = loop {
        if term.stopped() {
            break false;
        }
        term.resume()?;
        let mut canvas = s.draw(term.size(), theme);
        if before != s.page {
            before = s.page;
            fade = (s.config.motion && term.true_color).then(|| (Instant::now(), term.shown.clone()));
        }
        fade = fade.filter(|f| f.0.elapsed() < FADE && f.1.len() == canvas.cells.len());
        if let Some((start, from)) = &fade {
            let left = 1.0 - (start.elapsed() + FRAME).as_secs_f64() / FADE.as_secs_f64();
            canvas.blend(from, 1.0 - left.max(0.0).powi(2));
        }
        term.draw(&canvas)?;
        let wait = if fade.is_some() { FRAME } else { Duration::from_secs(60) };
        let mut canvas = Some(canvas);
        let mut end = None;
        for key in term.read(wait)? {
            let key = match key {
                Key::Ctrl('z') => {
                    term.suspend()?;
                    continue;
                }
                Key::Ctrl('l') => {
                    term.forget();
                    continue;
                }
                // After one click, the picture is out of date until it is drawn again.
                Key::Click(x, y) => match canvas.take().and_then(|c| c.into_hit(x, y)) {
                    Some(Act::Press(key)) => key,
                    Some(Act::Setting(i)) => {
                        s.open(i);
                        continue;
                    }
                    _ => continue,
                },
                key => key,
            };
            match s.press(key) {
                Next::Stay => {}
                Next::Work => s.work(term, theme)?,
                Next::End(finished) => {
                    end = Some(finished);
                    break;
                }
            }
        }
        if let Some(finished) = end {
            break finished;
        }
    };
    config.setup = s.config.setup;
    Ok(finished)
}

#[derive(PartialEq, Eq, Debug)]
enum Next {
    Stay,
    Work,
    /// Leaves the setup, and tells whether it was finished.
    End(bool),
}

impl Screen {
    fn new(place: Place, config: Config, inside: bool) -> Self {
        let parts = place.parts();
        Self::with(place, parts, config, config::path(), inside)
    }

    fn with(place: Place, parts: Vec<Part>, config: Config, path: Option<PathBuf>, inside: bool) -> Self {
        let wishes = vec![None; parts.len()];
        let mut s = Screen { place, parts, wishes, page: Page::Choices, pick: 0, single: false, done: Vec::new(), busy: None, agent: 0, config, path, inside };
        // Who comes back sees how things are, and picks what to change.
        let new = s.parts.iter().all(|p| p.state != State::On) && s.config.setup != "done";
        match s.next(0).filter(|_| new) {
            Some(i) => s.ask(i),
            None => s.choices(),
        }
        s
    }

    /// Why a part can't be chosen now.
    fn blocked(&self, i: usize) -> Option<&str> {
        let p = &self.parts[i];
        match &p.state {
            State::Fixed(why) | State::Missing(why) => Some(why),
            State::Off if p.runs && self.wishes[0] != Some(true) && !self.parts[0].is_on() && !self.place.is_installed() => Some("It needs the programs to be installed first"),
            _ => None,
        }
    }

    /// The first part from `from` on that there is something to ask about.
    fn next(&self, from: usize) -> Option<usize> {
        // Whether the programs will be there is answered on the way.
        (from..self.parts.len()).find(|i| self.blocked(*i).is_none() || self.wishes[0].is_none() && self.parts[*i].can_change())
    }

    fn ask(&mut self, i: usize) {
        let p = &self.parts[i];
        let usual = self.wishes[i].unwrap_or(p.is_on() || p.usual);
        (self.page, self.pick) = (Page::Part(i), !usual as usize);
    }

    fn choices(&mut self) {
        // The button is what comes after the rows.
        (self.page, self.pick, self.single) = (Page::Choices, self.parts.len(), true);
    }

    /// Opens a part from a list.
    fn open(&mut self, i: usize) {
        if i < self.parts.len() && self.page != Page::Results && self.busy.is_none() {
            self.ask(i);
        }
    }

    /// What will change.
    fn changes(&self) -> Vec<(usize, bool)> {
        let wish = |i: usize| self.wishes[i].filter(|on| self.blocked(i).is_none() && *on != self.parts[i].is_on());
        let all: Vec<(usize, bool)> = (0..self.parts.len()).filter_map(|i| Some((i, wish(i)?))).collect();
        let ids: Vec<(&str, bool)> = all.iter().map(|c| (self.parts[c.0].id, c.1)).collect();
        all.into_iter().filter(|c| !(c.1 && setup::covered(self.parts[c.0].id, ids.iter().copied()))).collect()
    }

    /// Whether a part has more than one agent to offer.
    fn others(&self, i: usize) -> bool {
        self.parts[i].id == "agent" && self.blocked(i).is_none() && self.place.agent_count() > 1
    }

    fn needs_root(&self) -> bool {
        self.changes().iter().any(|c| self.parts[c.0].root)
    }

    fn answer(&mut self, i: usize, on: bool) {
        if self.blocked(i).is_none() {
            self.wishes[i] = Some(on);
        }
        match self.next(i + 1).filter(|_| !self.single) {
            Some(i) => self.ask(i),
            None => self.choices(),
        }
    }

    /// Whether Rasd would go on pointing here.
    fn is_open(&self) -> bool {
        self.config.setup.is_empty() && self.parts.iter().any(|p| p.id == "recorder" && p.state == State::Off)
    }

    fn leave(&mut self) -> Next {
        if !self.is_open() {
            return Next::End(false);
        }
        (self.page, self.pick) = (Page::Leave, 0);
        Next::Stay
    }

    fn remember(&mut self, how: &'static str) {
        self.config.setup = how;
        if let Some(path) = self.path.clone() {
            // It only means that the hint comes back.
            let _ = self.config.save(&path, "setup");
        }
    }

    fn press(&mut self, key: Key) -> Next {
        let down = matches!(key, Key::Char('j') | Key::Down | Key::Wheel(1));
        let up = matches!(key, Key::Char('k') | Key::Up | Key::Wheel(_));
        let side = matches!(key, Key::Char('h' | 'l') | Key::Left | Key::Right | Key::Tab | Key::BackTab);
        if key == Key::Ctrl('c') {
            return Next::End(false);
        }
        match self.page {
            Page::Part(i) => {
                let blocked = self.blocked(i).is_some();
                match key {
                    Key::Char('y' | 'Y') if !blocked => self.answer(i, true),
                    Key::Char('n' | 'N') if !blocked => self.answer(i, false),
                    Key::Enter => self.answer(i, self.pick == 0),
                    Key::Char('o') if self.others(i) => {
                        self.agent = (self.agent + 1) % self.place.agent_count();
                        self.parts[i] = self.place.agent(self.agent);
                        self.wishes[i] = None;
                        self.ask(i);
                    }
                    _ if side => self.pick = 1 - self.pick,
                    Key::Esc | Key::Backspace if self.single => self.choices(),
                    Key::Esc | Key::Backspace => match (0..i).rev().find(|i| self.blocked(*i).is_none()) {
                        Some(i) => self.ask(i),
                        None => return self.leave(),
                    },
                    _ if down && i + 1 < self.parts.len() => self.ask(i + 1),
                    _ if up && i > 0 => self.ask(i - 1),
                    Key::Char('q') => return self.leave(),
                    _ => {}
                }
            }
            Page::Choices => match key {
                _ if down => self.pick = (self.pick + 1).min(self.parts.len()),
                _ if up => self.pick = self.pick.saturating_sub(1),
                Key::Enter if self.pick < self.parts.len() => self.ask(self.pick),
                Key::Char('a') | Key::Enter if !self.changes().is_empty() => return Next::Work,
                Key::Enter => {
                    let on = self.parts.iter().any(|p| p.id == "recorder" && p.is_on());
                    self.remember(if on { "done" } else { "skipped" });
                    return Next::End(true);
                }
                Key::Char(' ') if self.pick < self.parts.len() && self.blocked(self.pick).is_none() => {
                    let now = self.wishes[self.pick].unwrap_or(self.parts[self.pick].is_on());
                    self.wishes[self.pick] = Some(!now);
                }
                Key::Esc | Key::Backspace | Key::Char('q') => return self.leave(),
                _ => {}
            },
            Page::Results => match key {
                Key::Enter => return Next::End(true),
                Key::Char('q') | Key::Esc => return Next::End(false),
                Key::Char('b') | Key::Backspace => {
                    self.done.clear();
                    self.choices();
                }
                _ => {}
            },
            Page::Leave => match key {
                _ if side || up || down => self.pick = 1 - self.pick,
                Key::Enter => {
                    if self.pick == 1 {
                        self.remember("skipped");
                    }
                    return Next::End(false);
                }
                Key::Esc | Key::Backspace => match self.next(0) {
                    Some(i) if !self.single => self.ask(i),
                    _ => self.choices(),
                },
                Key::Char('q') => return Next::End(false),
                _ => {}
            },
        }
        Next::Stay
    }

    /// Does what was chosen. The programs come first, as the rest builds on them, and the guard last:
    /// what is there when it starts counts as known.
    fn work(&mut self, term: &mut Term, theme: Theme) -> io::Result<()> {
        let (root, own): (Vec<_>, Vec<_>) = self.changes().into_iter().partition(|c| self.parts[c.0].root);
        let (first, last): (Vec<_>, Vec<_>) = own.into_iter().partition(|c| c.0 == 0);
        self.done.clear();
        self.page = Page::Results;
        self.work_alone(first, term, theme)?;
        let (root, off): (Vec<_>, Vec<_>) = root.into_iter().partition(|c| !self.lacks(c.0));
        self.done.extend(off.into_iter().map(|(i, on)| (i, on, Err(NO_PROGRAMS.into()))));
        let jobs: Vec<(&str, &[setup::Work])> = root.iter().map(|(i, on)| (self.parts[*i].id, self.parts[*i].work(*on))).collect();
        if !jobs.is_empty() {
            let names: Vec<&str> = root.iter().map(|c| self.parts[c.0].name).collect();
            let done = term.aside(|| {
                println!("\nRasd needs root once, for: {}.\n", names.join(", "));
                setup::work_as_root(&jobs)
            })?;
            self.done.extend(root.iter().zip(done).map(|((i, on), done)| (*i, *on, done)));
        }
        self.work_alone(last, term, theme)?;
        self.done.sort_by_key(|d| d.0);
        self.busy = None;
        self.parts = self.place.parts();
        self.agent = 0;
        self.wishes = vec![None; self.parts.len()];
        let on = self.parts.iter().any(|p| p.id == "recorder" && p.is_on());
        let failed = self.done.iter().any(|d| self.parts[d.0].id == "recorder" && d.2.is_err());
        if !failed {
            self.remember(if on { "done" } else { "skipped" });
        }
        Ok(())
    }

    /// Whether a part can't work because the programs weren't installed just now.
    fn lacks(&self, i: usize) -> bool {
        self.parts[i].runs && self.done.iter().any(|d| d.0 == 0 && d.2.is_err())
    }

    /// Does what needs no root.
    fn work_alone(&mut self, all: Vec<(usize, bool)>, term: &mut Term, theme: Theme) -> io::Result<()> {
        for (i, on) in all {
            self.busy = Some(i);
            term.draw(&self.draw(term.size(), theme))?;
            let done = if self.lacks(i) { Err(NO_PROGRAMS.into()) } else { setup::work(self.parts[i].work(on)) };
            self.done.push((i, on, done));
        }
        Ok(())
    }

    // ---------- drawing ----------

    fn draw(&self, (w, h): (i32, i32), t: Theme) -> Canvas {
        let mut c = Canvas::new(w, h, t);
        if w < 44 || h < 16 {
            c.put(0, 0, &cut("Window too small", w), t.text);
            return c;
        }
        let x = c.bold(2, 1, "rasd", t.strong) + 1;
        c.fill(x, 1, 7, 1, t.pick);
        c.bold(x + 1, 1, "Setup", t.strong);
        match self.page {
            Page::Part(i) => {
                c.right(w - 2, 1, &format!("{} of {}", i + 1, self.parts.len()), t.dim);
                let x = if w >= WIDE { LIST + 5 } else { 2 };
                if w >= WIDE {
                    self.list(&mut c, i);
                }
                self.part(&mut c, i, x, (w - x - 2).min(84), h - 4);
            }
            Page::Choices => self.overview(&mut c),
            Page::Results => self.results(&mut c),
            Page::Leave => self.question(&mut c),
        }
        self.footer(&mut c);
        c.lift();
        c
    }

    /// How a part is, or will be, in a word.
    fn word(&self, i: usize, t: &Theme) -> (&'static str, Rgb) {
        let p = &self.parts[i];
        match (self.wishes[i], &p.state) {
            (_, State::Missing(_)) => ("n/a", t.faint),
            (_, State::Fixed(_)) => (is_on(p), t.name),
            (Some(true), State::Off) if self.blocked(i).is_none() => ("yes", t.res[0]),
            (Some(false), State::On) => ("turn off", t.past),
            (_, State::On) => ("on", t.name),
            (Some(false), _) => ("no", t.dim),
            _ => ("", t.dim),
        }
    }

    fn list(&self, c: &mut Canvas, open: usize) {
        let t = c.t;
        for (i, p) in self.parts.iter().enumerate() {
            let y = 4 + i as i32 * 2;
            let on = i == open;
            if on {
                c.fill(1, y, LIST + 2, 1, t.pick);
            }
            let color = if on { t.strong } else if self.blocked(i).is_some() { t.faint } else { t.text };
            c.put(2, y, &(i + 1).to_string(), if on { t.strong } else { t.faint });
            if on { c.bold(4, y, p.name, color) } else { c.put(4, y, p.name, color) };
            let (word, color) = self.word(i, &t);
            c.right(LIST + 2, y, word, color);
            c.hit(1, y, LIST + 2, 1, Act::Setting(i));
        }
    }

    fn part(&self, c: &mut Canvas, i: usize, x: i32, w: i32, end: i32) {
        let (t, p) = (c.t, &self.parts[i]);
        // A usual window of 24 rows has to show every command too.
        let low = c.h < 30;
        let mut y = if low { 3 } else { 4 };
        c.bold(x, y, &cut(p.question, w), t.strong);
        y += 2;
        for line in wrap(p.what, w) {
            c.put(x, y, &line, t.text);
            y += 1;
        }
        y += !low as i32;
        let root = if p.root { "yes, for this part" } else { "no" };
        for (name, text) in [("Takes", p.needs.join(", ")), ("Root", root.into()), ("Without", p.without.into())] {
            c.put(x, y, name, t.dim);
            for line in wrap(&text, w - 10) {
                c.put(x + 10, y, &line, if name == "Root" && p.root { t.past } else { t.text });
                y += 1;
            }
        }
        y += 1;
        // They stay where they are from part to part.
        let buttons = if low { end } else { (end - 1).min(25) };
        if let Some(why) = self.blocked(i) {
            for line in wrap(&format!("{why}."), w) {
                c.put(x, y, &line, t.past);
                y += 1;
            }
            button(c, x, buttons, "Continue", true, Key::Enter);
            return;
        }
        let note = if p.root { "as root" } else { "" };
        c.section(x, y, w, if p.is_on() { "If no, this runs" } else { "If yes, this runs" }, note);
        y += 1;
        'all: for work in p.work(!p.is_on()) {
            let text = work.text();
            let ink = ink(&t, &text);
            let mut at = 0;
            for (n, line) in wrap(&text, w - 2).into_iter().enumerate() {
                if y >= buttons - 1 {
                    // What was cut is in the summary of the docs, but it shouldn't look complete.
                    c.put(x, y - 1, &" ".repeat(w as usize), t.dim);
                    c.put(x, y - 1, "More in a taller window", t.dim);
                    break 'all;
                }
                let all: Vec<char> = text.chars().collect();
                let colored: Vec<(char, Rgb)> = line
                    .chars()
                    .map(|c| {
                        // Only spaces are left out where a line ends.
                        while all.get(at).is_some_and(|a| *a != c && *a == ' ') {
                            at += 1;
                        }
                        at += 1;
                        (c, ink.get(at - 1).copied().unwrap_or(t.text))
                    })
                    .collect();
                c.write(x + if n > 0 { 2 } else { 0 }, y, colored.into_iter(), false);
                y += 1;
            }
        }
        let (yes, no) = if p.is_on() { ("Yes, keep it on", "No, turn it off") } else { ("Yes", "No") };
        let next = button(c, x, buttons, yes, self.pick == 0, Key::Char('y'));
        let next = button(c, next, buttons, no, self.pick == 1, Key::Char('n'));
        if self.others(i) {
            button(c, next, buttons, "o  Another agent", false, Key::Char('o'));
        }
    }

    fn overview(&self, c: &mut Canvas) {
        let t = c.t;
        let w = (c.w - 4).min(92);
        let changes = self.changes();
        c.bold(2, 4, if changes.is_empty() { "This is how Rasd is set up" } else { "Ready when you are" }, t.strong);
        for (i, p) in self.parts.iter().enumerate() {
            let y = 6 + i as i32;
            if self.pick == i {
                c.fill(1, y, w + 2, 1, t.pick);
            }
            if self.pick == i { c.bold(2, y, p.name, t.strong) } else { c.put(2, y, p.name, t.text) };
            let (word, color) = match (changes.iter().find(|c| c.0 == i), p.is_on()) {
                (Some((_, true)), _) => (match p.id {
                    "programs" => "installs",
                    "scan" => "scans",
                    _ => "turns on",
                }, t.res[0]),
                (Some((_, false)), _) => ("turns off", t.past),
                (None, true) => (is_on(p), t.name),
                (None, false) if matches!(p.state, State::Missing(_)) => ("n/a", t.faint),
                (None, false) if p.id == "scan" => ("not yet", t.dim),
                (None, false) => ("off", t.dim),
            };
            c.bold(24, y, word, color);
            let why = match (&p.state, changes.iter().any(|c| c.0 == i) && p.root) {
                (State::Missing(why), _) => why.clone(),
                (_, true) => format!("as root: {}", p.gives),
                _ => p.gives.to_string(),
            };
            c.put(36, y, &cut(&why, w - 34), t.dim);
            c.hit(1, y, w + 2, 1, Act::Setting(i));
        }
        let mut y = 7 + self.parts.len() as i32;
        let text = match (changes.is_empty(), self.needs_root()) {
            (true, _) => "Nothing will change. Open a part to change it.",
            (false, false) => "None of this needs root.",
            (false, true) => "It asks for your password once. Nothing has been changed so far.",
        };
        for line in wrap(text, w) {
            c.put(2, y, &line, t.dim);
            y += 1;
        }
        let name = if changes.is_empty() { "Done" } else { "Do it" };
        button(c, 2, y + 1, name, self.pick == self.parts.len(), if changes.is_empty() { Key::Enter } else { Key::Char('a') });
    }

    fn results(&self, c: &mut Canvas) {
        let t = c.t;
        let w = (c.w - 4).min(92);
        let failed = self.done.iter().filter(|d| d.2.is_err()).count();
        let title = match (self.busy, failed) {
            (Some(_), _) => "One moment",
            (None, 0) => "Rasd is set up",
            _ => "Not everything worked",
        };
        c.bold(2, 4, title, t.strong);
        let mut y = 6;
        // What failed comes first, as a short window may cut the end.
        let mut order: Vec<usize> = (0..self.parts.len()).collect();
        order.sort_by_key(|i| !self.done.iter().any(|d| d.0 == *i && d.2.is_err()));
        for (i, p) in order.iter().map(|i| (*i, &self.parts[*i])) {
            c.put(2, y, p.name, t.text);
            let done = self.done.iter().find(|d| d.0 == i);
            let (word, color) = match done {
                Some((_, _, Err(_))) => ("failed", t.warn),
                _ if self.busy == Some(i) => ("working", t.past),
                Some((_, true, _)) if p.id == "scan" && !p.is_on() => ("scanning", t.past),
                Some((_, true, _)) => (is_on(p), t.name),
                Some((_, false, _)) => ("off", t.dim),
                None if self.busy.is_some() && self.changes().iter().any(|c| c.0 == i) => ("waiting", t.dim),
                None if p.is_on() => (is_on(p), t.name),
                None if p.id == "scan" => ("not yet", t.dim),
                None => ("off", t.dim),
            };
            c.bold(24, y, word, color);
            if word == "scanning" {
                c.put(36, y, &cut("goes on by itself; rasd audit last shows the result", w - 34), t.dim);
            }
            if let Some((_, _, Err(why))) = done {
                let said = wrap(&setup::explain(p.id, why), w - 34).into_iter().map(|l| (l, t.text));
                for (line, color) in said.chain(wrap(why, w - 34).into_iter().map(|l| (l, t.dim))) {
                    c.put(36, y, &line, color);
                    y += 1;
                }
                y -= 1;
            }
            y += 1;
        }
        if self.busy.is_some() {
            return;
        }
        y += 1;
        if let Some(hint) = self.place.path_hint() {
            c.put(2, y, "Your shell doesn't find rasd yet. Add this to its settings:", t.text);
            c.bold(4, y + 1, &cut(&hint, w - 2), t.res[0]);
            y += 3;
        }
        y = y.min(c.h - 6);
        c.fill(0, y, c.w, 3, t.back);
        c.put(2, y, "Run rasd setup again to change any of it.", t.dim);
        button(c, 2, y + 2, if self.inside { "Back to Rasd" } else { "Open Rasd" }, true, Key::Enter);
    }

    fn question(&self, c: &mut Canvas) {
        let t = c.t;
        c.bold(2, 4, "Leave the setup?", t.strong);
        let text = "Nothing was changed. Rasd works without it, as a monitor of what happens now. A small hint at the bottom \
                    left can remind you that there is more.";
        let mut y = 6;
        for line in wrap(text, (c.w - 4).min(76)) {
            c.put(2, y, &line, t.text);
            y += 1;
        }
        // A click on either has to do the same as the keys, so they are drawn as rows.
        for (i, name) in ["Remind me", "Don't remind me"].into_iter().enumerate() {
            y += 1;
            let on = self.pick == i;
            if on {
                c.fill(1, y, 20, 1, t.pick);
                c.bold(2, y, name, t.strong);
                c.hit(1, y, 20, 1, Act::Press(Key::Enter));
            } else {
                c.put(2, y, name, t.dim);
                c.hit(1, y, 20, 1, Act::Press(Key::Tab));
            }
        }
    }

    fn footer(&self, c: &mut Canvas) {
        let t = c.t;
        let keys: &[(&str, &str, Key)] = match self.page {
            _ if self.busy.is_some() => &[],
            Page::Part(i) if self.blocked(i).is_some() => &[("enter", "continue", Key::Enter), ("esc", "back", Key::Esc), ("q", "leave", Key::Char('q'))],
            Page::Part(_) => &[
                ("y", "yes", Key::Char('y')), ("n", "no", Key::Char('n')), ("enter", "choose", Key::Enter),
                ("esc", "back", Key::Esc), ("q", "leave", Key::Char('q')),
            ],
            Page::Choices => &[
                ("j k", "move", Key::Char('j')), ("space", "switch", Key::Char(' ')), ("enter", "open", Key::Enter), ("q", "leave", Key::Char('q')),
            ],
            Page::Results if self.inside => &[("enter", "back to Rasd", Key::Enter), ("b", "change", Key::Char('b'))],
            Page::Results => &[("enter", "open Rasd", Key::Enter), ("b", "change", Key::Char('b')), ("q", "quit", Key::Char('q'))],
            Page::Leave => &[("enter", "choose", Key::Enter), ("esc", "back", Key::Esc)],
        };
        let mut x = c.w + 1 - keys.iter().map(|k| len(k.0) + len(k.1) + 4).sum::<i32>();
        let y = c.h - 2;
        for (key, what, press) in keys {
            c.hit(x - 1, y - 1, len(key) + len(what) + 3, 3, Act::Press(*press));
            x = c.bold(x, y, key, t.text) + 1;
            x = c.put(x, y, what, t.dim) + 3;
        }
    }
}

/// What a part is once it is there.
fn is_on(p: &Part) -> &'static str {
    match p.id {
        "programs" => "installed",
        "scan" => "scanned",
        _ => "on",
    }
}

/// Returns where the next one starts.
fn button(c: &mut Canvas, x: i32, y: i32, name: &str, on: bool, key: Key) -> i32 {
    let (t, w) = (c.t, len(name) + 4);
    c.fill(x, y, w, 1, if on { t.mark() } else { t.panel });
    if on { c.bold(x + 2, y, name, t.back) } else { c.put(x + 2, y, name, t.text) };
    c.hit(x, y, w, 1, Act::Press(key));
    x + w + 2
}

fn ink(t: &Theme, text: &str) -> Vec<Rgb> {
    let color = |part| match part {
        Word::Plain => t.text,
        Word::Folder => t.faint,
        Word::Program => t.name,
        Word::Flag => t.res[0],
        Word::Path => t.res[1],
        _ => t.res[2],
    };
    shell::parts(text, false, true).into_iter().map(color).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::Work;

    fn part(id: &'static str, state: State, root: bool, runs: bool, usual: bool) -> Part {
        let work = || vec![Work::Run(vec!["true".into(), id.into()])];
        Part { id, name: id, gives: "", question: "Really?", what: "What it is.", needs: &["little"], without: "Less.", root, runs, usual, state, on: work(), off: work() }
    }

    fn screen(states: [State; 3], setup: &'static str) -> Screen {
        let [a, b, c] = states;
        let parts = vec![
            part("programs", a, false, false, true),
            part("recorder", b, false, true, true),
            part("network", c, true, true, false),
        ];
        Screen::with(Place::made_up(), parts, Config { setup, ..Config::default() }, None, false)
    }

    fn text(s: &Screen, size: (i32, i32)) -> String {
        s.draw(size, Theme::named(Config::default().theme, None).unwrap()).cells.chunks(size.0 as usize).map(|r| r.iter().map(|c| c.c).collect::<String>() + "\n").collect()
    }

    use State::{Off, On};

    #[test]
    fn asks_about_each_part_and_then_shows_the_choices() {
        let mut s = screen([Off, Off, Off], "");
        assert_eq!(s.page, Page::Part(0));
        s.press(Key::Char('y'));
        // Enter takes what is usual.
        s.press(Key::Enter);
        assert_eq!(s.page, Page::Part(2));
        s.press(Key::Esc);
        assert_eq!(s.page, Page::Part(1));
        s.press(Key::Char('y'));
        s.press(Key::Enter);
        assert_eq!((s.page, s.changes()), (Page::Choices, vec![(0, true), (1, true)]));
        assert!(!s.needs_root());
        assert_eq!(s.press(Key::Enter), Next::Work);
    }

    #[test]
    fn nothing_runs_without_the_programs() {
        let mut s = screen([Off, Off, Off], "");
        s.press(Key::Char('n'));
        assert_eq!((s.page, s.changes()), (Page::Choices, vec![]));
        s.pick = 1;
        s.press(Key::Char(' '));
        assert!(s.changes().is_empty());
        s.pick = 3;
        assert_eq!(s.press(Key::Enter), Next::End(true));
        assert_eq!(s.config.setup, "skipped");
    }

    #[test]
    fn can_be_turned_off_again() {
        let mut s = screen([State::Fixed("Installed".into()), On, On], "done");
        assert_eq!(s.page, Page::Choices);
        s.pick = 2;
        s.press(Key::Enter);
        s.press(Key::Char('n'));
        assert_eq!((s.page, s.changes()), (Page::Choices, vec![(2, false)]));
        assert!(s.needs_root());
    }

    #[test]
    fn leaving_asks_once_whether_to_remind() {
        let mut s = screen([Off, Off, Off], "");
        assert_eq!(s.press(Key::Char('q')), Next::Stay);
        s.press(Key::Tab);
        assert_eq!(s.press(Key::Enter), Next::End(false));
        assert_eq!(s.config.setup, "skipped");
        assert_eq!(screen([Off, Off, Off], "skipped").press(Key::Char('q')), Next::End(false));
    }

    #[test]
    fn fits_every_window() {
        let mut s = screen([Off, Off, Off], "");
        let pages = [Page::Part(0), Page::Part(2), Page::Choices, Page::Results, Page::Leave];
        for page in pages {
            s.page = page;
            for w in (1..160).step_by(7) {
                for h in 1..45 {
                    text(&s, (w, h));
                }
            }
            assert!(text(&s, (80, 24)).contains("Setup"));
        }
    }
}
