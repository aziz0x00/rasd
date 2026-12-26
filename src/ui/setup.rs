//! The screen of `rasd setup`. One list of switches, one button for what most people want, and next
//! to them what would really run. Nothing is done before it is asked for. What there is to set up is
//! in `crate::setup`.

use super::canvas::{Canvas, cut, len};
use super::config::{self, Config};
use super::pages::wrap;
use super::select::{Mouse, Select, Source};
use super::shell::{self, Part as Word};
use super::term::{Key, Term};
use super::theme::{Rgb, Theme};
use super::{Act, FADE, FRAME};
use crate::agent::Choice;
use crate::audit::{self, Level, progress};
use crate::setup::{self, Offer, Part, Place, State, Work};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// From here on, what runs is next to the list, and below it in a narrower window.
const WIDE: i32 = 72;
/// The width of the list.
const LIST: i32 = 33;
/// Where the word that says how a part is starts.
const WORD: i32 = 22;

/// The first scan as it goes on by itself, and then what it found.
struct Scan {
    since: SystemTime,
    view: progress::View,
    found: Option<Vec<audit::Row>>,
    /// It said nothing for so long that it must have ended early.
    lost: bool,
    pick: usize,
}

impl Scan {
    fn new(since: SystemTime) -> Self {
        Scan { since, view: Default::default(), found: None, lost: false, pick: 0 }
    }

    fn going(&self) -> bool {
        self.found.is_none() && !self.lost
    }

    /// Reads what the scan says. `dir` is that of the history.
    fn read(&mut self, dir: &Path) {
        let file = dir.join(audit::PROGRESS);
        let written = fs::metadata(&file).and_then(|m| m.modified()).ok().filter(|t| *t >= self.since);
        if written.is_some() {
            self.view = progress::View::parse(&fs::read_to_string(&file).unwrap_or_default());
        }
        let over = written.is_some() && self.view.bar.is_none() && !self.view.lines.is_empty();
        // The results are kept a moment after the last of the list.
        let ts = self.since.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        if over && let Some((_, rows)) = audit::open(dir).filter(|o| o.0 >= ts) {
            self.found = Some(rows);
        }
        let quiet = written.unwrap_or(self.since).elapsed().is_ok_and(|e| e > Duration::from_secs(30));
        self.lost = self.found.is_none() && quiet;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Page {
    Main,
    /// Who looks at alerts, with the marked one.
    Agents(usize),
    /// Whether the agent in this row may act, with yes or no marked.
    Defend(usize, bool),
    /// All that would run, from this line on.
    All(usize),
    /// What came of it.
    Results,
    /// The question whether to be reminded, when nothing was set up.
    Leave,
    /// The question what to do with what was chosen and not applied, with the marked answer.
    Unapplied(usize),
}

/// What the button at the top does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Button {
    Apply,
    Update,
    Recommended,
    Done,
}

/// The answers to [`Page::Unapplied`].
const ANSWERS: [&str; 3] = ["Apply", "Leave without applying", "Stay"];

const NO_PROGRAMS: &str = "the programs weren't installed";

/// What became of a part: whether it was to be on, and why it failed if it did.
type Done = (usize, bool, Result<(), String>);

struct Screen {
    place: Place,
    parts: Vec<Part>,
    /// Whether each one is to be on, where that was asked for.
    wishes: Vec<Option<bool>>,
    offers: Vec<Offer>,
    /// Who was chosen to look at alerts, if not who does now.
    offer: Option<usize>,
    /// The command of your own being typed, and what was wrong with it.
    typing: Option<(String, Option<String>)>,
    page: Page,
    /// The part that has the keys. Without one, the button does.
    pick: Option<usize>,
    /// Whether nothing was set up yet, and the recommended parts are still as they were proposed.
    proposed: bool,
    /// The wishes as they were before the person touched anything.
    preset: Vec<Option<bool>>,
    done: Vec<Done>,
    /// What is being done right now.
    busy: Option<usize>,
    /// The first scan, if this screen started it.
    scan: Option<Scan>,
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
    let mut select = Select::default();
    let finished = loop {
        if term.stopped() {
            break false;
        }
        term.resume()?;
        s.clamp(term.size());
        if let Some(scan) = s.scan.as_mut().filter(|s| s.going())
            && let Some(dir) = crate::store::default_dir()
        {
            scan.read(&dir);
        }
        let going = s.scan.as_ref().is_some_and(Scan::going);
        let mut canvas = s.draw(term.size(), theme);
        // Moving within the box of all commands isn't another page.
        if std::mem::discriminant(&before) != std::mem::discriminant(&s.page) {
            before = s.page;
            fade = (s.config.motion && term.true_color).then(|| (Instant::now(), term.shown.clone()));
        }
        fade = fade.filter(|f| f.0.elapsed() < FADE && f.1.len() == canvas.cells.len());
        if let Some((start, from)) = &fade {
            let left = 1.0 - (start.elapsed() + FRAME).as_secs_f64() / FADE.as_secs_f64();
            canvas.blend(from, 1.0 - left.max(0.0).powi(2));
        }
        let held = select.frame(term.size());
        term.draw(held.as_ref().unwrap_or(&canvas))?;
        let wait = select.wait(match () {
            _ if fade.is_some() => FRAME,
            _ if going => Duration::from_millis(250),
            _ => Duration::from_secs(60),
        });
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
                key => match select.take(key, &mut canvas) {
                    Mouse::Nothing => continue,
                    Mouse::Copy(text) => {
                        term.copy(&text)?;
                        continue;
                    }
                    // After one click, the picture is out of date until it is drawn again.
                    Mouse::Click(x, y, frame) => {
                        canvas = None;
                        match frame.into_hit(x, y) {
                            Some(Act::Press(key)) => key,
                            Some(Act::Setting(i)) => match s.click(i) {
                                Some(key) => key,
                                None => continue,
                            },
                            _ => continue,
                        }
                    }
                    Mouse::Key(key) => key,
                },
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
        let offers = place.offers();
        Self::with(place, parts, offers, config, config::path(), inside)
    }

    fn with(place: Place, parts: Vec<Part>, offers: Vec<Offer>, config: Config, path: Option<PathBuf>, inside: bool) -> Self {
        let wishes = vec![None; parts.len()];
        let mut s = Screen {
            place, parts, wishes, offers, offer: None, typing: None, page: Page::Main, pick: None, proposed: false, preset: Vec::new(), done: Vec::new(), busy: None, scan: None, config, path, inside,
        };
        // The first time, what most people want is chosen already.
        if !s.parts.iter().any(|p| matches!(p.state, State::On | State::Old)) && s.config.setup != "done" {
            for i in 0..s.parts.len() {
                s.wishes[i] = s.recommended(i).then_some(true);
            }
            s.proposed = true;
        }
        s.preset = s.wishes.clone();
        s.home();
        s
    }

    /// Puts the keys where there is something to do.
    fn home(&mut self) {
        self.page = Page::Main;
        self.pick = match self.button() {
            Button::Done => self.rows().first().map(|r| r.1),
            _ => None,
        };
    }

    fn is_agent(&self, i: usize) -> bool {
        self.parts[i].id == "agent"
    }

    /// Why a part can't be chosen.
    fn blocked(&self, i: usize) -> Option<&str> {
        match &self.parts[i].state {
            State::Fixed(why) | State::Missing(why) => Some(why),
            _ => None,
        }
    }

    /// Whether most people want this part, and it is yet to be turned on.
    fn recommended(&self, i: usize) -> bool {
        self.parts[i].usual && !self.is_agent(i) && self.parts[i].state == State::Off
    }

    /// The parts in the order in which they are shown, each under its heading.
    fn rows(&self) -> Vec<(&'static str, usize)> {
        let heading = |i: usize| match () {
            _ if self.is_agent(i) => 2,
            _ if self.parts[i].usual => 0,
            _ => 1,
        };
        let mut all: Vec<usize> = (0..self.parts.len())
            // Once the programs are there, there is nothing to say about them.
            .filter(|i| !(self.parts[*i].id == "programs" && matches!(self.parts[*i].state, State::Fixed(_))))
            .collect();
        all.sort_by_key(|i| heading(*i));
        all.into_iter().map(|i| (["Recommended", "Optional, your call", "Alerts are read by"][heading(i)], i)).collect()
    }

    /// Who will look at alerts.
    fn chosen(&self) -> Option<&Offer> {
        self.offer.and_then(|n| self.offers.get(n)).or_else(|| self.offers.iter().find(|o| o.current))
    }

    /// What turning a part on or off runs.
    fn work_of(&self, i: usize, on: bool) -> &[Work] {
        match self.chosen().filter(|_| self.is_agent(i)) {
            Some(offer) => &offer.work,
            None => self.parts[i].work(on),
        }
    }

    /// What will change.
    fn changes(&self) -> Vec<(usize, bool)> {
        let change = |i: usize| {
            if self.blocked(i).is_some() {
                return None;
            }
            if self.is_agent(i) {
                let offer = self.offer.and_then(|n| self.offers.get(n)).filter(|o| !o.current)?;
                return Some((i, !offer.nobody));
            }
            let (p, on) = (&self.parts[i], self.wishes[i]?);
            (on != p.is_on() || on && p.state == State::Old).then_some((i, on))
        };
        let all: Vec<(usize, bool)> = (0..self.parts.len()).filter_map(change).collect();
        let ids: Vec<(&str, bool)> = all.iter().map(|c| (self.parts[c.0].id, c.1)).collect();
        self.with_programs(all.into_iter().filter(|c| !(c.1 && setup::covered(self.parts[c.0].id, ids.iter().copied()))).collect())
    }

    /// Adds the programs where something builds on them and they are missing or old: it is their
    /// copies that the rest runs, some of them as root.
    fn with_programs(&self, mut changes: Vec<(usize, bool)>) -> Vec<(usize, bool)> {
        let Some(programs) = self.parts.iter().position(|p| p.id == "programs") else { return changes };
        let needed = match self.parts[programs].state {
            State::Old => true,
            State::Off => !self.place.is_installed(),
            _ => false,
        };
        if needed && !changes.iter().any(|c| c.0 == programs) && changes.iter().any(|c| c.1 && self.parts[c.0].runs) {
            changes.insert(0, (programs, true));
        }
        changes
    }

    /// What is out of date and not spoken of yet.
    fn old(&self) -> Vec<usize> {
        (0..self.parts.len()).filter(|i| self.parts[*i].state == State::Old && self.wishes[*i].is_none()).collect()
    }

    /// What is recommended, off, and not spoken of yet.
    fn missing(&self) -> Vec<usize> {
        (0..self.parts.len()).filter(|i| self.recommended(*i) && self.wishes[*i].is_none()).collect()
    }

    /// What applying does: what was chosen, and with it what is out of date, so that one press is all
    /// it takes. Nothing while nothing is chosen.
    fn applied(&self) -> Vec<(usize, bool)> {
        let mut all = self.changes();
        if !all.is_empty() {
            all.extend(self.old().into_iter().filter(|i| !all.iter().any(|c| c.0 == *i)).map(|i| (i, true)).collect::<Vec<_>>());
            all.sort_by_key(|c| c.0);
        }
        self.with_programs(all)
    }

    fn apply(&mut self) -> Next {
        for (i, on) in self.applied() {
            if self.parts[i].state == State::Old {
                self.wishes[i] = Some(on);
            }
        }
        Next::Work
    }

    fn button(&self) -> Button {
        match () {
            _ if !self.changes().is_empty() => Button::Apply,
            _ if !self.old().is_empty() => Button::Update,
            _ if !self.missing().is_empty() => Button::Recommended,
            _ => Button::Done,
        }
    }

    /// What the button would change.
    fn button_changes(&self) -> Vec<(usize, bool)> {
        match self.button() {
            Button::Apply => self.applied(),
            Button::Update => self.with_programs(self.old().into_iter().map(|i| (i, true)).collect()),
            Button::Recommended => self.with_programs(self.missing().into_iter().map(|i| (i, true)).collect()),
            Button::Done => Vec::new(),
        }
    }

    fn needs_root(&self, changes: &[(usize, bool)]) -> bool {
        changes.iter().any(|c| self.parts[c.0].root)
    }

    /// Sets whether a part is to be on. Without the programs, nothing that builds on them is.
    fn wish(&mut self, i: usize, on: Option<bool>) {
        self.wishes[i] = on;
        self.proposed = false;
        let gone = self.parts[i].id == "programs" && on != Some(true) && self.parts[i].state == State::Off && !self.place.is_installed();
        if gone {
            for other in 0..self.parts.len() {
                if self.parts[other].runs && self.wishes[other] == Some(true) {
                    self.wishes[other] = None;
                }
            }
        }
    }

    fn switch(&mut self, i: usize) {
        if self.blocked(i).is_some() {
            return;
        }
        if self.is_agent(i) {
            let at = self.offers.iter().position(|o| Some(&o.name) == self.chosen().map(|c| &c.name));
            self.page = Page::Agents(at.unwrap_or(0));
            return;
        }
        if self.parts[i].id == "programs" {
            // There is nothing to turn off: they are installed or brought up to date, or left.
            let coming = self.changes().iter().any(|c| c.0 == i);
            self.wish(i, (!coming).then_some(true));
            return;
        }
        let next = match (&self.parts[i].state, self.wishes[i]) {
            // Out of date: bring it up to date, turn it off, or leave it.
            (State::Old, None) => Some(true),
            (State::Old, Some(true)) => Some(false),
            (State::Old, _) => None,
            (_, Some(wish)) => (wish == self.parts[i].is_on()).then_some(!wish),
            (_, None) => Some(!self.parts[i].is_on()),
        };
        self.wish(i, next);
    }

    fn press_button(&mut self) -> Next {
        match self.button() {
            Button::Apply => return self.apply(),
            Button::Update | Button::Recommended => {
                for (i, on) in self.button_changes() {
                    self.wish(i, Some(on));
                }
                return Next::Work;
            }
            Button::Done => {}
        }
        let on = self.parts.iter().any(|p| p.id == "recorder" && p.is_on());
        self.remember(if on { "done" } else { "skipped" });
        Next::End(true)
    }

    /// A click on a row picks it, and a second one switches it.
    fn click(&mut self, i: usize) -> Option<Key> {
        match self.page {
            // The button, which comes after the rows.
            Page::Main if i == self.parts.len() => {
                self.pick = None;
                Some(Key::Enter)
            }
            Page::Main if self.pick == Some(i) => Some(Key::Char(' ')),
            Page::Main => {
                self.pick = Some(i);
                None
            }
            Page::Unapplied(_) => {
                self.page = Page::Unapplied(i);
                Some(Key::Enter)
            }
            Page::Defend(n, yes) if i == usize::from(!yes) => {
                self.page = Page::Defend(n, yes);
                Some(Key::Enter)
            }
            Page::Defend(n, yes) => {
                self.page = Page::Defend(n, !yes);
                None
            }
            Page::Agents(n) if n == i => Some(Key::Enter),
            Page::Agents(_) => {
                (self.page, self.typing) = (Page::Agents(i), None);
                None
            }
            _ => None,
        }
    }

    /// Whether Rasd would go on pointing here.
    fn is_open(&self) -> bool {
        self.config.setup.is_empty() && self.parts.iter().any(|p| p.id == "recorder" && p.state == State::Off)
    }

    /// Whether the person chose something that isn't done yet. What was proposed to them isn't.
    fn is_dirty(&self) -> bool {
        !self.changes().is_empty() && (self.wishes != self.preset || self.offer.is_some())
    }

    fn leave(&mut self) -> Next {
        if self.is_dirty() {
            self.page = Page::Unapplied(0);
            return Next::Stay;
        }
        if !self.is_open() {
            return Next::End(false);
        }
        (self.page, self.pick) = (Page::Leave, Some(0));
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
        let back = matches!(key, Key::Esc | Key::Backspace | Key::Char('q'));
        if key == Key::Ctrl('c') {
            // Asked once; a second time means it.
            let asks = matches!(self.page, Page::Main | Page::Agents(_) | Page::Defend(..) | Page::All(_)) && self.is_dirty();
            if !asks {
                return Next::End(false);
            }
            self.page = Page::Unapplied(0);
            return Next::Stay;
        }
        if let Page::Agents(n) = self.page
            && self.typing.is_some() {
                self.type_command(n, key);
                return Next::Stay;
            }
        match self.page {
            Page::Main => {
                // The button comes before the rows.
                let rows: Vec<usize> = self.rows().iter().map(|r| r.1).collect();
                let at = self.pick.and_then(|p| rows.iter().position(|r| *r == p));
                match key {
                    _ if down || key == Key::Tab => self.pick = rows.get(at.map_or(0, |a| a + 1)).copied().or(self.pick),
                    _ if up || key == Key::BackTab => self.pick = at.and_then(|a| a.checked_sub(1)).map(|a| rows[a]),
                    Key::Char(' ') | Key::Enter if self.pick.is_some() => self.switch(self.pick.unwrap_or(0)),
                    Key::Enter => return self.press_button(),
                    Key::Char('a') if !self.changes().is_empty() => return self.apply(),
                    Key::Char('c') => self.page = Page::All(0),
                    _ if back => return self.leave(),
                    _ => {}
                }
            }
            Page::Agents(n) => match key {
                _ if down => self.page = Page::Agents((n + 1).min(self.offers.len().saturating_sub(1))),
                _ if up => self.page = Page::Agents(n.saturating_sub(1)),
                Key::Enter | Key::Char(' ') if self.offers.get(n).is_some_and(|o| o.own.is_some()) => {
                    self.typing = self.offers[n].own.clone().map(|line| (line, None));
                }
                Key::Enter | Key::Char(' ') if self.offers.get(n).is_some_and(|o| setup::names_agent(&o.work)) => {
                    self.page = Page::Defend(n, true);
                }
                Key::Enter | Key::Char(' ') => {
                    self.offer = self.offers.get(n).filter(|o| !o.current).map(|_| n);
                    self.proposed = false;
                    self.page = Page::Main;
                }
                _ if back => self.page = Page::Main,
                _ => {}
            },
            Page::Defend(n, yes) => match key {
                _ if down || up || side || key == Key::Tab => self.page = Page::Defend(n, !yes),
                Key::Enter | Key::Char(' ') => {
                    let offer = &mut self.offers[n];
                    let mut work = offer.work.clone();
                    setup::defending(&mut work, yes);
                    // The one that is set, with the same answer, is no change.
                    offer.current &= work == offer.work;
                    offer.work = work;
                    self.offer = (!offer.current).then_some(n);
                    (self.proposed, self.page) = (false, Page::Main);
                }
                Key::Esc | Key::Backspace => self.page = Page::Agents(n),
                Key::Char('q') => self.page = Page::Main,
                _ => {}
            },
            Page::All(from) => match key {
                _ if down => self.page = Page::All(from + 1),
                _ if up => self.page = Page::All(from.saturating_sub(1)),
                Key::Char('c') | Key::Enter => self.page = Page::Main,
                _ if back => self.page = Page::Main,
                _ => {}
            },
            Page::Results if (down || up) && self.scan.is_some() => {
                if let Some(scan) = &mut self.scan {
                    let most = scan.found.as_ref().map_or(0, |f| f.len().saturating_sub(1));
                    scan.pick = if down { (scan.pick + 1).min(most) } else { scan.pick.saturating_sub(1) };
                }
            }
            Page::Results => match key {
                Key::Enter => return Next::End(true),
                Key::Char('q') | Key::Esc => return Next::End(false),
                Key::Char('b') | Key::Backspace => {
                    self.done.clear();
                    self.scan = None;
                    self.home();
                }
                _ => {}
            },
            Page::Unapplied(n) => match key {
                _ if down || key == Key::Tab => self.page = Page::Unapplied((n + 1) % ANSWERS.len()),
                _ if up || key == Key::BackTab => self.page = Page::Unapplied((n + ANSWERS.len() - 1) % ANSWERS.len()),
                Key::Char('a') => return self.apply(),
                Key::Enter => match n {
                    0 => return self.apply(),
                    1 => return Next::End(false),
                    _ => self.page = Page::Main,
                },
                Key::Esc | Key::Backspace => self.page = Page::Main,
                _ => {}
            },
            Page::Leave => match key {
                _ if side || up || down => self.pick = Some(1 - self.pick.unwrap_or(0).min(1)),
                Key::Enter => {
                    if self.pick == Some(1) {
                        self.remember("skipped");
                    }
                    return Next::End(false);
                }
                Key::Esc | Key::Backspace => self.home(),
                Key::Char('q') => return Next::End(false),
                _ => {}
            },
        }
        Next::Stay
    }

    /// A key while a command of your own is typed, on the row `n` of those to choose from.
    fn type_command(&mut self, n: usize, key: Key) {
        let Some((line, wrong)) = &mut self.typing else { return };
        match key {
            Key::Char(c) => {
                line.push(c);
                *wrong = None;
            }
            Key::Backspace => {
                line.pop();
                *wrong = None;
            }
            Key::Ctrl('u') => line.clear(),
            Key::Esc => self.typing = None,
            Key::Enter => {
                let words: Vec<&str> = line.split_whitespace().collect();
                match Choice::own(&words, &std::env::var("HOME").unwrap_or_default()) {
                    Err(why) => *wrong = Some(why),
                    Ok(choice) => {
                        let (text, offer) = (choice.text(), &mut self.offers[n]);
                        // The one that is set already, unchanged, is no change.
                        offer.current &= offer.own.as_deref() == Some(&*text);
                        (offer.work, offer.own) = (setup::keeping(&choice), Some(text));
                        self.offer = (!offer.current).then_some(n);
                        (self.typing, self.proposed, self.page) = (None, false, Page::Main);
                    }
                }
            }
            _ => {}
        }
    }

    /// Does what was chosen. The programs come first, as the rest builds on them, and the guard last:
    /// what is there when it starts counts as known.
    fn work(&mut self, term: &mut Term, theme: Theme) -> io::Result<()> {
        let covered = (0..self.parts.len()).find(|i| self.is_covered(*i));
        let (root, own): (Vec<_>, Vec<_>) = self.changes().into_iter().partition(|c| self.parts[c.0].root);
        let (first, last): (Vec<_>, Vec<_>) = own.into_iter().partition(|c| self.parts[c.0].id == "programs");
        self.done.clear();
        self.scan = None;
        self.page = Page::Results;
        self.work_alone(first, term, theme)?;
        let (root, off): (Vec<_>, Vec<_>) = root.into_iter().partition(|c| !self.lacks(c.0));
        self.done.extend(off.into_iter().map(|(i, on)| (i, on, Err(NO_PROGRAMS.into()))));
        let jobs: Vec<(&str, &[Work])> = root.iter().map(|(i, on)| (self.parts[*i].id, self.work_of(*i, *on))).collect();
        if !jobs.is_empty() {
            let names: Vec<&str> = root.iter().map(|c| self.parts[c.0].name).collect();
            let done = term.aside(|| {
                println!("\nRasd needs root once, for: {}.\n", names.join(", "));
                setup::work_as_root(&jobs)
            })?;
            self.done.extend(root.iter().zip(done).map(|((i, on), done)| (*i, *on, done)));
        }
        let mut last = last;
        // Without the guard as a service, the recorder that was asked for has to run by itself.
        if self.done.iter().any(|d| self.parts[d.0].id == "steady" && d.2.is_err()) {
            last.extend(covered.map(|i| (i, true)));
        }
        self.work_alone(last, term, theme)?;
        self.done.sort_by_key(|d| d.0);
        self.busy = None;
        self.parts = self.place.parts();
        self.offers = self.place.offers();
        (self.offer, self.proposed) = (None, false);
        self.wishes = vec![None; self.parts.len()];
        let on = self.parts.iter().any(|p| p.id == "recorder" && p.is_on());
        // After a failure, the hint that there is more stays.
        if on || self.done.iter().all(|d| d.2.is_ok()) {
            self.remember(if on { "done" } else { "skipped" });
        }
        Ok(())
    }

    /// Whether a part can't work because the programs weren't installed just now.
    fn lacks(&self, i: usize) -> bool {
        self.parts[i].runs && self.done.iter().any(|d| self.parts[d.0].id == "programs" && d.2.is_err())
    }

    /// Does what needs no root.
    fn work_alone(&mut self, all: Vec<(usize, bool)>, term: &mut Term, theme: Theme) -> io::Result<()> {
        for (i, on) in all {
            self.busy = Some(i);
            term.draw(&self.draw(term.size(), theme))?;
            let since = SystemTime::now();
            let done = if self.lacks(i) { Err(NO_PROGRAMS.into()) } else { setup::work(self.work_of(i, on)) };
            if self.parts[i].id == "scan" && on && done.is_ok() {
                self.scan = Some(Scan::new(since));
            }
            self.done.push((i, on, done));
        }
        Ok(())
    }

    // ---------- drawing ----------

    /// Keeps the box of all commands from going past its end.
    fn clamp(&mut self, (w, h): (i32, i32)) {
        if let Page::All(from) = self.page {
            let most = self.all_lines(w - 6).len().saturating_sub((h - 7).max(1) as usize);
            self.page = Page::All(from.min(most));
        }
    }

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
            Page::Main => self.main(&mut c),
            Page::Agents(n) => {
                self.main(&mut c);
                c.fade();
                self.agents(&mut c, n);
            }
            Page::Defend(n, yes) => {
                self.main(&mut c);
                c.fade();
                self.may_defend(&mut c, n, yes);
            }
            Page::All(from) => self.all(&mut c, from),
            Page::Results => self.results(&mut c),
            Page::Leave => self.question(&mut c),
            Page::Unapplied(n) => self.unapplied(&mut c, n),
        }
        self.footer(&mut c);
        c.lift();
        c
    }

    /// Whether a part is turned on by another one, and runs nothing of its own.
    fn is_covered(&self, i: usize) -> bool {
        let wished = self.wishes[i] == Some(true) && !self.parts[i].is_on();
        wished && setup::covered(self.parts[i].id, self.changes().iter().map(|c| (self.parts[c.0].id, c.1)))
    }

    /// How a part is, or will be, in a few words.
    fn word(&self, i: usize, t: &Theme) -> (String, Rgb) {
        let p = &self.parts[i];
        let change = self.applied().iter().find(|c| c.0 == i).map(|c| c.1);
        // The recorder that the guard which is hard to stop makes needless.
        let change = change.or_else(|| self.wishes[i].filter(|on| *on && !p.is_on() && self.blocked(i).is_none()));
        if self.is_agent(i) {
            let name = self.chosen().map_or("nobody", |o| if o.nobody { "nobody" } else { &o.name });
            let name = if self.chosen().is_some_and(|o| o.own.is_some()) { "command" } else { name };
            let color = if change.is_some() { t.res[0] } else if name == "nobody" { t.dim } else { t.name };
            return match p.state {
                State::Missing(_) => ("– n/a".into(), t.faint),
                _ => (format!("{} ▾", cut(name, 9)), color),
            };
        }
        if self.is_covered(i) {
            return ("● in guard".into(), t.res[0]);
        }
        let (word, color) = match (change, &p.state) {
            (_, State::Missing(_)) => ("– n/a", t.faint),
            (Some(true), State::Old) => ("↑ updates", t.res[0]),
            (Some(true), _) => (match p.id {
                "programs" => "● installs",
                "scan" => "● runs once",
                _ => "● turns on",
            }, t.res[0]),
            (Some(false), _) => ("○ turns off", t.past),
            (None, State::Old) => ("↑ update", t.past),
            (None, State::Off) if p.id == "scan" => ("○ not yet", t.dim),
            (None, State::Off) => ("○ off", t.dim),
            (None, _) if p.id == "scan" => ("✓ scanned", t.name),
            (None, _) => ("● on", t.name),
        };
        (word.into(), color)
    }

    fn main(&self, c: &mut Canvas) {
        let t = c.t;
        let button = self.button();
        let on = self.pick.is_none();
        let changes = self.button_changes().len();
        let parts = if changes == 1 { "part" } else { "parts" };
        let (note, name) = match button {
            Button::Apply if self.proposed => (String::new(), "Turn on recommended".to_string()),
            Button::Apply => {
                let updates = self.old().len();
                let chosen = changes.saturating_sub(updates);
                let update = if updates > 0 { format!(" and update {updates}") } else { String::new() };
                (String::new(), format!("Apply {chosen} change{}{update}", if chosen == 1 { "" } else { "s" }))
            }
            Button::Update => (format!("↑ {changes} {parts} out of date"), "Update".into()),
            Button::Recommended => (format!("{changes} recommended {parts} off"), "Turn on recommended".into()),
            Button::Done => {
                let all = (0..self.parts.len()).all(|i| !self.recommended(i));
                let note = if all { "✓ Everything recommended is on" } else { "" };
                (note.into(), if self.inside { "Back to Rasd" } else { "Open Rasd" }.into())
            }
        };
        let mut x = 2;
        if !note.is_empty() {
            x = c.bold(x, 3, &note, if button == Button::Done { t.name } else { t.past }) + 3;
        }
        if x + len(&name) + 6 > c.w {
            x = 2;
        }
        let name = if on { format!("{name}  ⏎") } else { name };
        self::button(c, x, 3, &name, on, Key::Enter);
        // Enter switches the marked row, so that a click has to say that it means the button.
        c.hit(x, 3, len(&name) + 4, 1, Act::Setting(self.parts.len()));

        // A short window leaves out the gaps, and a shorter one the headings.
        let rows = self.rows();
        let (gaps, headings) = (c.h >= 23, c.h >= 20);
        let mut y = if c.h >= 20 { 5 } else { 4 };
        let mut under = "";
        for (heading, i) in &rows {
            if *heading != under && headings {
                y += (gaps && !under.is_empty()) as i32;
                c.bold(2, y, heading, t.faint);
                y += 1;
            }
            under = heading;
            let p = &self.parts[*i];
            let marked = self.pick == Some(*i);
            if marked {
                c.fill(1, y, LIST + 1, 1, t.pick);
            }
            let color = if marked { t.strong } else if matches!(p.state, State::Missing(_)) { t.faint } else { t.text };
            if marked { c.bold(2, y, p.name, color) } else { c.put(2, y, p.name, color) };
            let (word, color) = self.word(*i, &t);
            if self.applied().iter().any(|c| c.0 == *i) { c.bold(WORD, y, &word, color) } else { c.put(WORD, y, &word, color) };
            c.hit(1, y, LIST + 1, 1, Act::Setting(*i));
            y += 1;
        }

        let status = c.h - 3;
        let pending = self.applied();
        if y < status {
            let text = match (pending.len(), self.needs_root(&pending)) {
                (0, _) => "Nothing to apply.".to_string(),
                (n, root) => format!("{n} change{}{}", if n == 1 { "" } else { "s" }, if root { ", password asked once" } else { "" }),
            };
            if y + 1 < status && c.w >= WIDE {
                c.fill(1, status - 1, c.w - 2, 1, t.back);
                c.put(1, status - 1, &"─".repeat((c.w - 2) as usize), t.rule);
            }
            c.put(2, status, &text, if pending.is_empty() { t.dim } else { t.text });
        }

        if c.w >= WIDE {
            let x = LIST + 4;
            c.region(1, 3, LIST + 1, status - 3);
            c.region(x, 3, c.w - x - 1, status - 3);
            self.detail(c, x, if c.h >= 20 { 5 } else { 4 }, (c.w - x - 2).min(96), status - 1);
        } else if y + 4 < status {
            self.detail(c, 2, y + 1, c.w - 4, status);
        }
    }

    /// What the row with the keys is, and what runs for it, between the rows `y` and `end`.
    fn detail(&self, c: &mut Canvas, x: i32, mut y: i32, w: i32, end: i32) {
        let t = c.t;
        let (title, what, changes) = match self.pick {
            None => {
                let changes = self.button_changes();
                let names: Vec<&str> = changes.iter().map(|c| self.parts[c.0].name).collect();
                ("What the button does".to_string(), format!("{}.", names.join(", ")), changes)
            }
            Some(i) => {
                let p = &self.parts[i];
                let pending = self.applied().into_iter().find(|c| c.0 == i);
                // What a switch would do, if nothing is chosen yet. The agent is chosen in its own box.
                let would = (i, p.state == State::Old || !p.is_on());
                let changes = match () {
                    _ if self.blocked(i).is_some() || self.is_covered(i) => Vec::new(),
                    _ if self.is_agent(i) => pending.into_iter().collect(),
                    _ => vec![pending.unwrap_or(would)],
                };
                (p.name.to_string(), p.what.to_string(), changes)
            }
        };
        c.bold(x, y, &cut(&title, w), t.strong);
        y += if end - y > 10 { 2 } else { 1 };
        let lines = self.command_lines(&changes, w, false);
        // The commands come first where there is room for only a part of both.
        let text = wrap(&what, w);
        let room = (end - y - (lines.len() as i32).min(6) - 1).max(2) as usize;
        for line in text.iter().take(room.min((end - y).max(0) as usize)) {
            c.put(x, y, line, t.text);
            y += 1;
        }
        y += 1;
        if let Some(why) = self.pick.and_then(|i| self.blocked(i)) {
            for line in wrap(&format!("{why}."), w) {
                if y < end {
                    c.put(x, y, &line, t.past);
                    y += 1;
                }
            }
            return;
        }
        if y + 1 >= end {
            return;
        }
        if self.pick.is_some_and(|i| self.is_covered(i)) {
            c.put(x, y, &cut("Hard to stop does this. Nothing else runs.", w), t.dim);
            return;
        }
        if lines.is_empty() {
            c.put(x, y, "enter chooses another", t.dim);
            return;
        }
        let root = self.needs_root(&changes);
        let head = match (self.pick, self.changes().is_empty()) {
            (Some(i), _) if !self.applied().iter().any(|c| c.0 == i) => {
                if changes.first().is_some_and(|c| c.1) { "If switched on, this runs" } else { "If switched off, this runs" }
            }
            _ => "This runs",
        };
        c.section(x, y, w, head, if root { "as root" } else { "" });
        y += 1;
        let room = (end - y).max(0) as usize;
        let shown = if lines.len() > room { room.saturating_sub(1) } else { lines.len() };
        for line in &lines[..shown] {
            line.draw(c, x, y);
            y += 1;
        }
        if shown < lines.len() && y < end {
            c.bold(x, y, "c", t.text);
            c.put(x + 2, y, "shows all of it", t.dim);
            c.hit(x, y, w, 1, Act::Press(Key::Char('c')));
        }
    }

    /// The commands of these changes, broken into lines of `w`. `full` is for the box that shows
    /// all of them: it has the names of the parts, and what each file gets.
    fn command_lines(&self, changes: &[(usize, bool)], w: i32, full: bool) -> Vec<Line> {
        let mut out = Vec::new();
        for &(i, on) in changes {
            let p = &self.parts[i];
            if full {
                out.push(Line { indent: 0, text: format!("{}{}", p.name, if p.root { ", as root" } else { "" }), kind: Kind::Head, joined: None });
            }
            for work in self.work_of(i, on) {
                let (mut text, inside) = work.lines();
                // As a shell takes it, and short enough to read beside the list.
                if !full {
                    text = text.replace(&format!("{}/", self.place.home().display()), "~/");
                }
                out.extend(broken(&text, w - 2, 2, Kind::Command));
                // The settings are a few lines, and they are the change itself.
                if full || self.is_agent(i) {
                    for line in inside {
                        out.extend(broken(&line, w - 2, 0, Kind::Inside).into_iter().map(|l| Line { indent: 2, ..l }));
                    }
                }
            }
        }
        out
    }

    /// What `c` shows: everything that the marked row or the button would run.
    fn all_lines(&self, w: i32) -> Vec<Line> {
        let changes = match self.pick {
            Some(i) if self.blocked(i).is_none() && !self.is_covered(i) => {
                let pending = self.applied().into_iter().find(|c| c.0 == i);
                vec![pending.unwrap_or((i, self.parts[i].state == State::Old || !self.parts[i].is_on()))]
            }
            Some(_) => Vec::new(),
            None => self.button_changes(),
        };
        self.command_lines(&changes, w, true)
    }

    fn all(&self, c: &mut Canvas, from: usize) {
        let t = c.t;
        let w = c.w - 6;
        c.bold(2, 3, "What runs", t.strong);
        let lines = self.all_lines(w);
        if lines.is_empty() {
            c.put(2, 5, "Nothing.", t.dim);
        }
        for (y, line) in (5..c.h - 3).zip(lines.iter().skip(from)) {
            line.draw(c, 2, y);
        }
        if from + ((c.h - 8).max(0) as usize) < lines.len() {
            c.put(2, c.h - 3, "more below", t.dim);
        }
    }

    fn may_defend(&self, c: &mut Canvas, n: usize, yes: bool) {
        let t = c.t;
        let w = 60.min(c.w - 4);
        let inner = w - 6;
        let name = self.offers.get(n).map_or("", |o| &o.name);
        let question = wrap(setup::DEFEND, inner);
        let note = wrap("It never ends a program or deletes a file, and only you can undo what it did. Without this it only says what it would have done.", inner);
        let h = (question.len() + note.len()) as i32 + 8;
        let (x, y) = ((c.w - w) / 2, ((c.h - h) / 2).max(0));
        for row in y..(y + h).min(c.h) {
            c.put(x, row, &" ".repeat(w as usize), t.text);
        }
        c.fill(x, y, w, h, t.band);
        c.bold(x + 3, y + 1, name, t.strong);
        let mut row = y + 3;
        for line in &question {
            c.put(x + 3, row, line, t.text);
            row += 1;
        }
        row += 1;
        for (i, answer) in ["Yes, defend (suggested)", "No, only tell me"].iter().enumerate() {
            let on = (i == 0) == yes;
            if on {
                c.fill(x + 1, row, w - 2, 1, t.pick);
            }
            c.put(x + 3, row, if on { "◉" } else { "○" }, if on { t.res[0] } else { t.faint });
            if on { c.bold(x + 5, row, answer, t.strong) } else { c.put(x + 5, row, answer, t.text) };
            c.hit(x + 1, row, w - 2, 1, Act::Setting(i));
            row += 1;
        }
        row += 1;
        for line in &note {
            c.put(x + 3, row, line, t.dim);
            row += 1;
        }
    }

    fn agents(&self, c: &mut Canvas, marked: usize) {
        let t = c.t;
        let w = 56.min(c.w - 4);
        let inner = w - 6;
        let runs: Vec<Line> = match (self.offers.get(marked), self.parts.iter().position(|p| p.id == "agent")) {
            (Some(offer), Some(_)) => offer
                .work
                .iter()
                .flat_map(|work| {
                    let (text, inside) = work.lines();
                    let mut all = broken(&text, inner, 0, Kind::Command);
                    all.extend(inside.iter().flat_map(|l| broken(l, inner - 2, 0, Kind::Inside)).map(|l| Line { indent: 2, ..l }));
                    all
                })
                .collect(),
            _ => Vec::new(),
        };
        // What matters about a command of your own, before it is chosen.
        let own = self.offers.get(marked).is_some_and(|o| o.own.is_some());
        let typed = self.typing.as_ref().map(|(line, wrong)| {
            let tail: String = line.chars().skip(line.chars().count().saturating_sub((inner - 3).max(1) as usize)).collect();
            (tail, wrong.as_deref().map_or_else(Vec::new, |w| wrap(w, inner)))
        });
        let typed_rows = typed.as_ref().map_or(0, |t| 3 + t.1.len() as i32);
        // What is being typed, or else what is set.
        let line = self.typing.as_ref().map(|t| &t.0).or_else(|| self.offers.get(marked)?.own.as_ref());
        let words: Vec<&str> = line.map_or_else(Vec::new, |l| l.split_whitespace().collect());
        let open = own && Choice::own(&words, &std::env::var("HOME").unwrap_or_default()).is_ok_and(|c| c.changeable());
        let note = if open {
            [
                "It runs as you, and can read your files.",
                "Each alert comes on its standard input.",
                "Safer where only root writes: /usr/local/bin.",
            ]
            .as_slice()
        } else if own {
            ["It runs as you, and can read your files.", "Each alert comes on its standard input."].as_slice()
        } else {
            ["The alert goes to the company behind its model."].as_slice()
        };
        let h = (self.offers.len() as i32 + 6 + note.len() as i32 + typed_rows + runs.len() as i32).min(c.h - 2);
        let (x, y) = ((c.w - w) / 2, ((c.h - h) / 2).max(0));
        for row in y..y + h {
            c.put(x, row, &" ".repeat(w as usize), t.text);
        }
        c.fill(x, y, w, h, t.band);
        c.bold(x + 3, y + 1, "Who reads your alerts?", t.strong);
        let mut row = y + 3;
        for (i, offer) in self.offers.iter().enumerate() {
            if row >= y + h - 1 {
                break;
            }
            let on = i == marked;
            if on {
                c.fill(x + 1, row, w - 2, 1, t.pick);
            }
            let chosen = self.chosen().is_some_and(|o| o.name == offer.name);
            c.put(x + 3, row, if chosen { "◉" } else { "○" }, if chosen { t.res[0] } else { t.faint });
            if on { c.bold(x + 5, row, &offer.name, t.strong) } else { c.put(x + 5, row, &offer.name, t.text) };
            c.hit(x + 1, row, w - 2, 1, Act::Setting(i));
            row += 1;
        }
        row += 1;
        if let Some((line, wrong)) = &typed
            && row + 1 < y + h - 1 {
                c.put(x + 3, row, "Program and arguments", t.dim);
                let end = c.put(x + 3, row + 1, line, t.strong);
                c.put(end, row + 1, "▏", t.strong);
                row += 2;
                for part in wrong {
                    if row < y + h - 1 {
                        c.put(x + 3, row, part, t.warn);
                        row += 1;
                    }
                }
                row += 1;
            }
        if !runs.is_empty() && typed.is_none() && row < y + h - 1 {
            c.section(x + 3, row, inner, "Choosing it runs", "as root");
            row += 1;
        }
        for line in runs.iter().filter(|_| typed.is_none()) {
            if row >= y + h - 1 {
                break;
            }
            line.draw(c, x + 3, row);
            row += 1;
        }
        for line in note {
            row += 1;
            if row < y + h {
                c.put(x + 3, row, &cut(line, inner), t.dim);
            }
        }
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
            if p.id == "programs" && matches!(p.state, State::Fixed(_)) && !self.done.iter().any(|d| d.0 == i) {
                continue;
            }
            c.put(2, y, p.name, t.text);
            let done = self.done.iter().find(|d| d.0 == i);
            let (word, color) = match done {
                Some((_, _, Err(_))) => ("failed", t.warn),
                Some((_, true, _)) if p.id == "scan" && self.scan.as_ref().is_some_and(|s| s.found.is_some()) => ("done", t.name),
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
                c.put(36, y, &cut("goes on by itself, also if you leave", w - 34), t.dim);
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
        if let Some(scan) = self.scan.as_ref().filter(|_| self.busy.is_none()) {
            // The last three rows are those of the button, and two more close this screen.
            y = self.scanned(c, scan, y, w, c.h - 6);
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

    /// The list of checks while the scan goes on, then what it found, one line each. The marked one
    /// says why it matters and how to fix it. Returns the row after it.
    fn scanned(&self, c: &mut Canvas, scan: &Scan, mut y: i32, w: i32, end: i32) -> i32 {
        let t = c.t;
        y += 1;
        let Some(found) = &scan.found else {
            if scan.lost {
                c.put(2, y, &cut("The scan stopped before its end. rasd audit runs it again.", w), t.warn);
                return y + 2;
            }
            if let Some((percent, said)) = scan.view.bar.as_ref().filter(|_| y < end) {
                let cells = (w - len(said) - 8).clamp(0, 30);
                let x = c.put(2, y, &progress::bar(*percent, cells as usize), t.name);
                c.put(x + 1, y, &cut(&format!("{percent}%  {said}"), w - cells - 1), t.text);
                y += 2;
            }
            for line in scan.view.lines.iter().take((end - y).max(0) as usize) {
                let color = match line.mark {
                    '✓' => t.name,
                    '!' => t.warn,
                    '›' => t.past,
                    _ => t.dim,
                };
                c.put(2, y, &line.mark.to_string(), color);
                c.put(4, y, &cut(&line.name, 37), if line.mark == '·' { t.dim } else { t.text });
                c.put(43, y, &audit::fit(&line.said, (w - 41).max(0) as usize), t.dim);
                y += 1;
            }
            return y + 1;
        };
        if found.is_empty() {
            c.put(2, y, "Nothing found. Malware with root can hide from any scan.", t.text);
            return y + 2;
        }
        let wide = found.iter().map(|r| len(&r.what)).max().unwrap_or(0).min((w * 2 / 5).max(16));
        let marked = &found[scan.pick.min(found.len() - 1)];
        let said: Vec<(String, Rgb)> = [("why", &marked.why), ("fix", &marked.fix)]
            .iter()
            .flat_map(|(label, text)| wrap(text, w - 15).into_iter().enumerate().map(move |(i, line)| (if i == 0 { format!("{label}  {line}") } else { format!("     {line}") }, i == 0)))
            .map(|(line, first)| (line, if first { t.text } else { t.dim }))
            .collect();
        // As many as fit next to what the marked one says, and the marked one among them.
        let room = (end - y - said.len() as i32 - 1).max(3) as usize;
        let from = scan.pick.saturating_sub(room - 1).min(found.len().saturating_sub(room));
        for (i, r) in found.iter().enumerate().skip(from).take(room) {
            if y >= end {
                break;
            }
            let color = match r.level {
                Level::Serious => t.warn,
                Level::Weak => t.past,
                Level::Look => t.dim,
            };
            let marked = i == scan.pick;
            c.put(2, y, if marked { "›" } else { " " }, t.strong);
            c.bold(4, y, r.level.label(), color);
            c.put(13, y, &audit::fit(&r.what, wide as usize), if marked { t.strong } else { t.text });
            c.put(15 + wide, y, &cut(&r.said, w - 13 - wide), t.dim);
            y += 1;
            if marked {
                for (line, color) in &said {
                    if y < end {
                        c.put(13, y, &cut(line, w - 11), *color);
                        y += 1;
                    }
                }
            }
        }
        if found.len() > room && y < end {
            c.put(13, y, &format!("{} in all; j and k move", found.len()), t.dim);
            y += 1;
        }
        y + 1
    }

    /// What would change, in a few words each.
    fn summary(&self) -> Vec<String> {
        let line = |(i, on): (usize, bool)| {
            let p = &self.parts[i];
            if self.is_agent(i) {
                let name = self.chosen().map_or("nobody", |o| if o.nobody { "nobody" } else { &o.name });
                return format!("Alerts go to {name}");
            }
            let does = match (on, &p.state) {
                (true, State::Old) => "Update",
                (true, _) if p.id == "programs" => "Install",
                (true, _) if p.id == "scan" => "Run",
                (true, _) => "Turn on",
                (false, _) => "Turn off",
            };
            format!("{does} {}", p.name)
        };
        self.applied().into_iter().map(line).collect()
    }

    fn unapplied(&self, c: &mut Canvas, marked: usize) {
        let t = c.t;
        c.bold(2, 3, "Not applied yet", t.strong);
        let lines = self.summary();
        // The answers stay on the screen also where not all of this fits.
        let room = (c.h - 11).max(1) as usize;
        let shown = if lines.len() > room { room - 1 } else { lines.len() };
        let mut y = 5;
        for line in &lines[..shown] {
            c.put(2, y, line, t.text);
            y += 1;
        }
        if shown < lines.len() {
            c.put(2, y, &format!("and {} more", lines.len() - shown), t.dim);
            y += 1;
        }
        y += 1;
        for (i, name) in ANSWERS.into_iter().enumerate() {
            if i == marked {
                c.fill(1, y, 28, 1, t.pick);
                c.bold(2, y, name, t.strong);
            } else {
                c.put(2, y, name, t.text);
            }
            c.hit(1, y, 28, 1, Act::Setting(i));
            y += 1;
        }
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
            let on = self.pick == Some(i);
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
            Page::Main if !self.changes().is_empty() => &[
                ("j k", "move", Key::Char('j')), ("space", "switch", Key::Char(' ')), ("a", "apply", Key::Char('a')),
                ("c", "commands", Key::Char('c')), ("q", "leave", Key::Char('q')),
            ],
            Page::Main => &[
                ("j k", "move", Key::Char('j')), ("space", "switch", Key::Char(' ')), ("c", "commands", Key::Char('c')), ("q", "leave", Key::Char('q')),
            ],
            Page::Agents(_) if self.typing.is_some() => &[("enter", "use it", Key::Enter), ("esc", "back", Key::Esc)],
            Page::Agents(_) | Page::Defend(..) => &[("enter", "choose", Key::Enter), ("esc", "back", Key::Esc)],
            Page::All(_) => &[("j k", "move", Key::Char('j')), ("esc", "back", Key::Esc)],
            Page::Results if self.inside && self.scan.as_ref().is_some_and(|s| s.found.is_some()) => &[("j k", "why and fix", Key::Char('j')), ("enter", "back to Rasd", Key::Enter), ("b", "change", Key::Char('b'))],
            Page::Results if self.scan.as_ref().is_some_and(|s| s.found.is_some()) => &[("j k", "why and fix", Key::Char('j')), ("enter", "open Rasd", Key::Enter), ("b", "change", Key::Char('b')), ("q", "quit", Key::Char('q'))],
            Page::Results if self.inside => &[("enter", "back to Rasd", Key::Enter), ("b", "change", Key::Char('b'))],
            Page::Results => &[("enter", "open Rasd", Key::Enter), ("b", "change", Key::Char('b')), ("q", "quit", Key::Char('q'))],
            Page::Leave => &[("enter", "choose", Key::Enter), ("esc", "back", Key::Esc)],
            Page::Unapplied(_) => &[("j k", "move", Key::Char('j')), ("enter", "choose", Key::Enter), ("esc", "stay", Key::Esc)],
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The name of a part.
    Head,
    Command,
    /// What a file gets.
    Inside,
}

struct Line {
    indent: i32,
    text: String,
    kind: Kind,
    /// For the further lines of a broken one: what stood between it and the line above.
    joined: Option<&'static str>,
}

/// The lines of a text as [`wrap`] broke it, the further ones set in by `indent`.
fn broken(text: &str, w: i32, indent: i32, kind: Kind) -> Vec<Line> {
    let mut rest = text;
    let mut joined = None;
    let line = |(n, line): (usize, String)| {
        let made = Line { indent: if n > 0 { indent } else { 0 }, joined, kind, text: line };
        rest = rest.get(made.text.len()..).unwrap_or_default();
        joined = Some(if rest.starts_with(' ') { " " } else { "" });
        rest = rest.strip_prefix(' ').unwrap_or(rest);
        made
    };
    wrap(text, w).into_iter().enumerate().map(line).collect()
}

impl Line {
    fn draw(&self, c: &mut Canvas, x: i32, y: i32) {
        let t = c.t;
        let x = x + self.indent;
        let w = len(&self.text);
        c.sources.push(Source { x, y, w, text: self.text.clone(), cut: None, joined: self.joined });
        match self.kind {
            Kind::Head => {
                c.bold(x, y, &self.text, t.strong);
            }
            Kind::Command => {
                let colors = ink(&t, &self.text);
                c.write(x, y, self.text.chars().zip(colors), false);
            }
            Kind::Inside => {
                c.put(x, y, &self.text, t.dim);
            }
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

    fn work(id: &str, how: &str) -> Vec<Work> {
        vec![Work::Run(vec![format!("{how}-{id}")])]
    }

    fn part(id: &'static str, state: State, root: bool, usual: bool) -> Part {
        let runs = id != "programs";
        Part { id, name: id, gives: "", question: "Really?", what: "What it is.", needs: &["little"], without: "Less.", root, runs, usual, state, on: work(id, "on"), off: work(id, "off") }
    }

    fn offer(name: &str, current: bool) -> Offer {
        let line = if name == "Nobody" { String::new() } else { format!("agent {name}\n") };
        let work = vec![Work::Write("/etc/rasd/guard.conf".into(), format!("# A comment\n{line}"))];
        Offer { name: name.into(), current, nobody: name == "Nobody", own: None, work }
    }

    /// The programs, the recorder, the network part, one that is optional, and the agent.
    fn screen(states: [State; 4], setup: &'static str) -> Screen {
        let [a, b, c, d] = states;
        let parts = vec![
            part("programs", a, false, true),
            part("recorder", b, false, true),
            part("network", c, true, true),
            part("steady", d, true, false),
            part("agent", Off, true, false),
        ];
        let offers = vec![offer("One", false), offer("Two", false), offer("Nobody", true)];
        Screen::with(Place::made_up(), parts, offers, Config { setup, ..Config::default() }, None, false)
    }

    fn text(s: &Screen, size: (i32, i32)) -> String {
        s.draw(size, Theme::named(Config::default().theme, None).unwrap()).cells.chunks(size.0 as usize).map(|r| r.iter().map(|c| c.c).collect::<String>() + "\n").collect()
    }

    use State::{Off, Old, On};

    #[test]
    fn one_key_turns_on_what_is_recommended() {
        let mut s = screen([Off, Off, Off, Off], "");
        assert_eq!((s.pick, s.button(), s.changes()), (None, Button::Apply, vec![(0, true), (1, true), (2, true)]));
        let shown = text(&s, (80, 24));
        assert!(shown.contains("Turn on recommended") && shown.contains("on-programs") && shown.contains("on-network"), "{shown}");
        assert_eq!(s.press(Key::Enter), Next::Work);
    }

    #[test]
    fn shows_the_scan_and_then_what_it_found() {
        let mut s = screen([On, On, On, On], "done");
        s.page = Page::Results;
        let mut scan = Scan::new(SystemTime::now());
        scan.view = progress::View::parse("✓\tLogin rules\tall fine\n›\tOpen ports\t\nbar\t40\tabout 30 s left\n");
        s.scan = Some(scan);
        let shown = text(&s, (100, 30));
        assert!(shown.contains("Login rules") && shown.contains("40%  about 30 s left"), "{shown}");
        let row = |level, what: &str, why: &str| audit::Row { level, id: "abcde".into(), new: false, what: what.into(), said: "said".into(), why: why.into(), fix: "do this".into(), full: Vec::new() };
        s.scan.as_mut().unwrap().found = Some(vec![row(Level::Serious, "first", "because one"), row(Level::Look, "second", "because two")]);
        let shown = text(&s, (100, 30));
        assert!(shown.contains("SERIOUS  first") && shown.contains("because one") && !shown.contains("because two"), "{shown}");
        s.press(Key::Char('j'));
        assert!(text(&s, (100, 30)).contains("because two"));
    }

    #[test]
    fn what_is_marked_shows_what_it_would_run() {
        let mut s = screen([On, On, On, Off], "done");
        assert_eq!((s.pick, s.button()), (Some(0), Button::Done));
        s.pick = Some(3);
        let shown = text(&s, (80, 24));
        assert!(shown.contains("If switched on") && shown.contains("on-steady"), "{shown}");
        s.press(Key::Char(' '));
        assert_eq!((s.changes(), s.button()), (vec![(3, true)], Button::Apply));
        s.press(Key::Char(' '));
        assert!(s.changes().is_empty());
        s.pick = Some(2);
        s.press(Key::Char(' '));
        assert_eq!(s.changes(), vec![(2, false)]);
        assert!(text(&s, (80, 24)).contains("off-network"));
    }

    #[test]
    fn what_is_out_of_date_is_updated_by_one_key() {
        let mut s = screen([On, On, Old, Old], "done");
        assert_eq!((s.pick, s.button()), (None, Button::Update));
        let shown = text(&s, (80, 24));
        assert!(shown.contains("2 parts out of date") && shown.contains("on-network") && shown.contains("on-steady"), "{shown}");
        assert_eq!(s.press(Key::Enter), Next::Work);
        assert_eq!(s.changes(), vec![(2, true), (3, true)]);
    }

    #[test]
    fn applying_a_choice_updates_what_is_out_of_date_too() {
        let mut s = screen([On, On, Old, Off], "done");
        s.pick = Some(3);
        s.press(Key::Char(' '));
        s.pick = None;
        let shown = text(&s, (80, 24));
        assert!(shown.contains("Apply 1 change and update 1") && shown.contains("updates") && shown.contains("on-network"), "{shown}");
        assert_eq!(s.press(Key::Char('a')), Next::Work);
        assert_eq!(s.changes(), vec![(2, true), (3, true)]);
    }

    #[test]
    fn nothing_runs_without_the_programs() {
        let mut s = screen([Off, Off, Off, Off], "skipped");
        s.proposed = false;
        s.wishes = vec![None; 5];
        s.pick = Some(1);
        s.press(Key::Char(' '));
        assert_eq!(s.changes(), vec![(0, true), (1, true)]);
        s.pick = Some(0);
        s.press(Key::Char(' '));
        assert!(s.changes().is_empty());
    }

    #[test]
    fn the_programs_come_along_only_as_long_as_something_needs_them() {
        let mut s = screen([Off, On, Off, Off], "done");
        s.pick = Some(2);
        s.press(Key::Char(' '));
        assert_eq!(s.changes(), vec![(0, true), (2, true)]);
        s.press(Key::Char(' '));
        assert!(s.changes().is_empty());
        // Old ones are updated with whatever is turned on, and can't be turned off.
        let mut s = screen([Old, On, Old, Off], "done");
        s.pick = Some(3);
        s.press(Key::Char(' '));
        assert_eq!(s.changes(), vec![(0, true), (3, true)]);
        s.press(Key::Char(' '));
        s.pick = Some(0);
        for _ in 0..2 {
            s.press(Key::Char(' '));
        }
        assert!(s.changes().is_empty());
        assert!(screen([Old, Old, Old, Off], "").button() == Button::Update);
    }

    #[test]
    fn a_click_on_the_button_presses_it_while_a_row_is_marked() {
        let mut s = screen([On, On, Old, Off], "done");
        s.pick = Some(1);
        assert_eq!(s.click(5), Some(Key::Enter));
        assert_eq!(s.pick, None);
        text(&s, (80, 24));
    }

    #[test]
    fn the_recorder_that_the_steady_guard_covers_shows_no_commands() {
        let mut s = screen([On, Off, On, Off], "done");
        for i in [1, 3] {
            s.pick = Some(i);
            s.press(Key::Char(' '));
        }
        s.pick = Some(1);
        let shown = text(&s, (80, 24));
        assert!(shown.contains("in guard") && !shown.contains("on-recorder"), "{shown}");
    }

    #[test]
    fn a_command_of_your_own_is_typed_in() {
        let mut s = screen([On, On, On, On], "done");
        let mine = Offer { name: "Your command".into(), current: false, nobody: false, own: Some(String::new()), work: Vec::new() };
        s.offers.insert(2, mine);
        s.pick = Some(4);
        s.press(Key::Enter);
        s.page = Page::Agents(2);
        s.press(Key::Enter);
        let shown = text(&s, (80, 24));
        assert!(shown.contains("can read your files") && shown.contains("Program and arguments"), "{shown}");
        assert!(!shown.contains("only root writes"), "{shown}");
        // Keys that move elsewhere are text here, and a mistake is told.
        for c in "/no/jq".chars() {
            s.press(Key::Char(c));
        }
        s.press(Key::Enter);
        assert!(text(&s, (80, 24)).contains("isn't a program"));
        s.press(Key::Ctrl('u'));
        for c in "/bin/sh -e".chars() {
            s.press(Key::Char(c));
        }
        s.press(Key::Enter);
        assert_eq!((s.page, s.changes()), (Page::Main, vec![(4, true)]));
        assert!(matches!(&s.work_of(4, true)[0], Work::Write(_, text) if text.ends_with("on-alert /bin/sh -e\n")));
    }

    #[test]
    fn the_agent_is_chosen_from_a_list_that_shows_what_is_written() {
        let mut s = screen([On, On, On, On], "done");
        s.pick = Some(4);
        s.press(Key::Enter);
        assert_eq!(s.page, Page::Agents(2));
        s.press(Key::Char('k'));
        let shown = text(&s, (80, 24));
        assert!(shown.contains("write /etc/rasd/guard.conf") && shown.contains("agent Two") && !shown.contains("A comment"), "{shown}");
        s.press(Key::Enter);
        // Whether it may act is asked then, and yes is marked.
        assert_eq!(s.page, Page::Defend(1, true));
        assert!(text(&s, (80, 24)).contains("Yes, defend (suggested)"));
        s.press(Key::Enter);
        assert_eq!((s.page, s.changes()), (Page::Main, vec![(4, true)]));
        assert!(matches!(&s.work_of(4, true)[0], Work::Write(_, t) if t.ends_with("agent Two\nmay-defend\n")));
        // Choosing who is set already changes nothing.
        s.press(Key::Enter);
        s.press(Key::Char('j'));
        s.press(Key::Enter);
        assert!(s.changes().is_empty());
    }

    #[test]
    fn leaving_with_changes_asks_what_to_do_with_them() {
        let mut s = screen([On, On, On, Off], "done");
        s.pick = Some(3);
        s.press(Key::Char(' '));
        for key in [Key::Char('q'), Key::Esc, Key::Ctrl('c')] {
            assert_eq!(s.press(key), Next::Stay);
            assert_eq!(s.page, Page::Unapplied(0));
            assert!(text(&s, (80, 24)).contains("Turn on steady"));
            s.press(Key::Esc);
            assert_eq!((s.page, s.pick), (Page::Main, Some(3)));
        }
        s.press(Key::Char('q'));
        assert_eq!(s.press(Key::Enter), Next::Work);
        s.page = Page::Main;
        s.press(Key::Char('q'));
        s.press(Key::Char('j'));
        assert_eq!(s.press(Key::Enter), Next::End(false));
        // Taken back, or only proposed: there is nothing to ask about.
        s.page = Page::Main;
        s.press(Key::Char(' '));
        assert_eq!(s.press(Key::Char('q')), Next::End(false));
        assert_ne!(screen([Off, Off, Off, Off], "").press(Key::Ctrl('c')), Next::Stay);
    }

    #[test]
    fn a_broken_command_is_copied_as_one_line() {
        let mut s = screen([On, On, On, Off], "done");
        s.parts[3].on = vec![Work::Run(vec!["install".into(), "/a/very/long/way/to/the/program/that/is/copied".into(), "/usr/local/lib/rasd/rasd".into()])];
        s.pick = Some(3);
        let c = s.draw((80, 24), Theme::named(Config::default().theme, None).unwrap());
        let row = |y: i32| (37..80).map(|x| c.cells[(y * 80 + x) as usize].c).collect::<String>();
        let top = (0..24).find(|y| row(*y).starts_with("install")).unwrap();
        let (text, _) = c.selected((37, top), (79, top + 2));
        assert_eq!(text, "install /a/very/long/way/to/the/program/that/is/copied /usr/local/lib/rasd/rasd");
    }

    #[test]
    fn leaving_asks_once_whether_to_remind() {
        let mut s = screen([Off, Off, Off, Off], "");
        assert_eq!(s.press(Key::Char('q')), Next::Stay);
        s.press(Key::Tab);
        assert_eq!(s.press(Key::Enter), Next::End(false));
        assert_eq!(s.config.setup, "skipped");
        assert_eq!(screen([Off, Off, Off, Off], "skipped").press(Key::Char('q')), Next::End(false));
    }

    #[test]
    fn fits_every_window() {
        let mut s = screen([Off, Off, Off, Off], "");
        let pages = [Page::Main, Page::Agents(1), Page::Defend(1, true), Page::All(0), Page::All(99), Page::Results, Page::Leave, Page::Unapplied(1)];
        for page in pages {
            for pick in [None, Some(2), Some(4)] {
                (s.page, s.pick) = (page, pick);
                for w in (1..160).step_by(7) {
                    for h in 1..45 {
                        s.clamp((w, h));
                        text(&s, (w, h));
                        s.page = page;
                    }
                }
                assert!(text(&s, (80, 24)).contains("Setup"));
            }
        }
    }
}
