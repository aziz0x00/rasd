//! The name in the corner comes alive for a second or two when Rasd opens, every few minutes after
//! that, and when it is clicked, each time in another way. In between, nothing is drawn for it.

use super::canvas::{Canvas, Cell};
use super::theme::mix;
use std::time::{Duration, Instant};

/// Where the name is, and how many letters it has.
const X: i32 = 2;
const Y: i32 = 1;
const LETTERS: i32 = 4;

/// From one effect to the next.
const PAUSE: Duration = Duration::from_secs(240);
const FRAME: Duration = Duration::from_millis(33);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Effect {
    /// A light passes from left to right.
    Sweep,
    /// A small star crosses the name, growing a little. It comes half as often as the others.
    Stars,
    /// Light opens from the middle.
    Ripple,
    /// The letters hop one after another.
    Wave,
    /// The whole name takes a color and gives it back.
    Breath,
    /// One stroke runs under the first half of the name and over the second.
    Line,
    /// The colors of the four resources drift through.
    Aurora,
}

/// The star as it grows.
const STARS: [char; 5] = ['·', '·', '⋆', '⋆', '✦'];

/// The order they play in. All but the star come twice.
const EFFECTS: [Effect; 13] = {
    use Effect::*;
    [Sweep, Stars, Ripple, Wave, Breath, Line, Aurora, Sweep, Ripple, Wave, Breath, Line, Aurora]
};

impl Effect {
    fn length(self) -> f64 {
        match self {
            Effect::Sweep => 0.9,
            Effect::Ripple => 1.0,
            Effect::Wave => 1.2,
            Effect::Stars => 2.4,
            Effect::Line => 1.4,
            Effect::Breath => 1.8,
            Effect::Aurora => 1.6,
        }
    }

    /// Draws the moment `p` of it, from 0 to 1. It starts and ends as the page has the name.
    fn draw(self, c: &mut Canvas, p: f64) {
        let t = c.t;
        let light = t.res[0];
        match self {
            Effect::Stars => return stars(c, p),
            Effect::Wave => return wave(c, p),
            Effect::Line => return line(c, p),
            _ => {}
        }
        for i in 0..LETTERS {
            let at = (Y * c.w + X + i) as usize;
            let (plain, i) = (c.cells[at].f, i as f64);
            c.cells[at].f = match self {
                Effect::Sweep => mix(plain, light, bell(ease(p) * 8.0 - 2.5 - i, 1.8)),
                Effect::Ripple => mix(plain, light, bell(ease(p) * 4.5 - 1.5 - (i - 1.5).abs(), 1.3)),
                Effect::Breath => mix(plain, light, ease(1.0 - (2.0 * p - 1.0).abs())),
                Effect::Aurora => {
                    // The four colors, one after another, pass along the name.
                    let along = (ease(p) * 8.0 - i).clamp(0.0, 7.0);
                    let stop = |n: usize| if n == 0 || n > t.res.len() { plain } else { t.res[n - 1] };
                    let n = along as usize;
                    let color = mix(stop(n), stop(n + 1), along - n as f64);
                    mix(plain, color, bell(2.0 * p - 1.0, 1.0).min(0.5) * 2.0)
                }
                Effect::Stars | Effect::Wave | Effect::Line => plain,
            };
        }
    }
}

/// One small star crosses from the first letter to the gap after the last one, and leaves a
/// little light on the letters that fades at once.
fn stars(c: &mut Canvas, p: f64) {
    let light = c.t.res[0];
    let head = p * 7.0 - 0.5;
    for i in 0..=LETTERS {
        let behind = head - i as f64;
        let cell = &mut c.cells[(Y * c.w + X + i) as usize];
        if (0.0..1.0).contains(&behind) {
            (cell.c, cell.f) = (STARS[i as usize], mix(cell.b, light, 0.75));
        } else if i < LETTERS {
            cell.f = mix(cell.f, light, 0.6 * bell(behind - 1.5, 0.8));
        }
    }
}

/// Each letter in turn lights up and hops into the empty row above.
fn wave(c: &mut Canvas, p: f64) {
    let (light, w) = (c.t.res[0], c.w);
    for i in 0..LETTERS {
        let q = (p - 0.18 * i as f64) / 0.4;
        if !(0.0..1.0).contains(&q) {
            continue;
        }
        let (at, above) = ((Y * w + X + i) as usize, ((Y - 1) * w + X + i) as usize);
        c.cells[at].f = mix(c.cells[at].f, light, bell(2.0 * q - 1.0, 1.0));
        if (0.25..0.75).contains(&q) && c.cells[above].c == ' ' {
            let letter = c.cells[at];
            let empty = c.cells[above];
            (c.cells[above], c.cells[at]) = (Cell { b: empty.b, ..letter }, Cell { b: letter.b, ..empty });
        }
    }
}

/// One stroke runs from the left, under the first two letters and then over the other two, and
/// fades. It is in the empty rows, against the letters, as few terminals can draw a line over one.
fn line(c: &mut Canvas, p: f64) {
    let light = c.t.res[0];
    let head = ease(p / 0.7) * LETTERS as f64;
    let left = 1.0 - ease((p - 0.75) / 0.25);
    for i in 0..LETTERS {
        let (y, mark) = if i < LETTERS / 2 { (Y + 1, '▔') } else { (Y - 1, '▁') };
        let part = (head - i as f64).clamp(0.0, 1.0) * left;
        let cell = &mut c.cells[(y * c.w + X + i) as usize];
        if part > 0.0 && cell.c == ' ' {
            (cell.c, cell.f) = (mark, mix(cell.b, light, part));
        }
    }
}

/// Slow at both ends.
fn ease(p: f64) -> f64 {
    let p = p.clamp(0.0, 1.0);
    p * p * (3.0 - 2.0 * p)
}

/// 1 at 0, falling smoothly to nothing at `reach` on both sides.
fn bell(x: f64, reach: f64) -> f64 {
    ease(1.0 - x.abs() / reach)
}

/// Which effect is next, and when.
pub struct Brand {
    next: usize,
    due: Instant,
    from: Option<Instant>,
}

impl Brand {
    /// The first one, which `seed` picks, plays right away.
    pub fn new(now: Instant, seed: u64) -> Self {
        Brand { next: (seed % EFFECTS.len() as u64) as usize, due: now, from: None }
    }

    /// Plays the next effect now, unless one is playing already.
    pub fn play(&mut self, now: Instant) {
        if self.from.is_none() {
            (self.from, self.due) = (Some(now), now + PAUSE);
        }
    }

    /// Draws the effect over a page, if it is time for one and `on`. Returns how long until the
    /// next frame while one plays.
    pub fn draw(&mut self, c: &mut Canvas, now: Instant, on: bool) -> Option<Duration> {
        if self.from.is_none() && now >= self.due {
            // One that can't be seen now is skipped, not kept for later.
            self.due = now + PAUSE;
            self.from = on.then_some(now);
        }
        let effect = EFFECTS[self.next];
        let p = (now - self.from?).as_secs_f64() / effect.length();
        if p >= 1.0 || !on {
            (self.from, self.next) = (None, (self.next + 1) % EFFECTS.len());
            return None;
        }
        effect.draw(c, p);
        Some(FRAME)
    }
}

#[cfg(test)]
mod tests {
    use super::super::theme::Theme;
    use super::*;

    fn page(t: Theme) -> Canvas {
        let mut c = Canvas::new(12, 3, t);
        c.bold(X, Y, "rasd", t.strong);
        c
    }

    #[test]
    fn starts_and_ends_as_the_name_was() {
        for name in ["rasd", "paper"] {
            let t = Theme::named(name, None).unwrap();
            let plain = page(t).cells;
            for effect in EFFECTS {
                let at = |p| {
                    let mut c = page(t);
                    effect.draw(&mut c, p);
                    c.cells
                };
                assert!(at(0.0) == plain && at(1.0) == plain, "{effect:?}");
                assert!(at(0.5) != plain, "{effect:?}");
                // Nothing changes left of the name, or past the gap after it.
                for step in 0..=20 {
                    let cells = at(step as f64 / 20.0);
                    let outside = |(i, _): &(usize, _)| !(X..=X + LETTERS).contains(&(*i as i32 % 12));
                    assert!(cells.iter().zip(&plain).enumerate().filter(outside).all(|(_, (a, b))| a == b), "{effect:?}");
                }
            }
        }
    }

    #[test]
    fn a_click_plays_the_next_and_never_cuts_one_off() {
        let t = Theme::named("rasd", None).unwrap();
        let start = Instant::now();
        let mut brand = Brand::new(start, 0);
        let secs = Duration::from_secs;
        let mut at = |after, click: bool| {
            if click {
                brand.play(start + after);
            }
            brand.draw(&mut page(t), start + after, true).map(|_| (brand.next, brand.from.unwrap() - start))
        };
        assert_eq!(at(secs(0), false), Some((0, secs(0))));
        assert_eq!(at(Duration::from_millis(500), true), Some((0, secs(0))));
        assert_eq!(at(secs(5), false), None);
        assert_eq!(at(secs(9), true), Some((1, secs(9))));
    }

    #[test]
    fn the_line_runs_under_half_the_name_and_over_the_rest() {
        let t = Theme::named("rasd", None).unwrap();
        let at = |p| {
            let mut c = page(t);
            Effect::Line.draw(&mut c, p);
            let row = |y: i32| (X..X + LETTERS).map(|x| c.cells[(y * 12 + x) as usize].c).collect::<String>();
            (row(Y - 1), row(Y + 1))
        };
        let rows = |over: &str, under: &str| (over.to_string(), under.to_string());
        assert_eq!(at(0.35), rows("    ", "▔▔  "));
        assert_eq!(at(0.72), rows("  ▁▁", "▔▔  "));
    }

    #[test]
    fn plays_each_in_turn_and_then_rests() {
        let t = Theme::named("rasd", None).unwrap();
        let start = Instant::now();
        let mut brand = Brand::new(start, 3);
        let mut play = |after: Duration, on| brand.draw(&mut page(t), start + after, on).map(|_| brand.next);
        let secs = Duration::from_secs;
        assert_eq!(play(secs(0), true), Some(3));
        assert_eq!(play(secs(2), true), None);
        assert_eq!(play(PAUSE - secs(1), true), None);
        assert_eq!(play(PAUSE, true), Some(4));
        // A box opens over it.
        assert_eq!(play(PAUSE, false), None);
        // What is due while it is off is skipped.
        assert_eq!(play(PAUSE * 2, false), None);
        assert_eq!(play(PAUSE * 2 + secs(1), true), None);
        assert_eq!(play(PAUSE * 3, true), Some(5));
    }
}
