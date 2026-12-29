use crate::row::{BATTERY, CPU};
use crate::store::{MINUTES, Store};

const DAYS: i64 = 14;
const DAY: i64 = 86400;
const GAP: i64 = 180;
const HELD: i64 = 1800;
const BLOCK: usize = 10;
const WINDOW: usize = 60;
const CALM: f64 = 10.0;
const USUAL: f64 = 0.3;
const TRUST: f64 = 40.0;

// How long a percent takes at each level compared with one below 60%, for a battery not seen charging yet.
const SHAPE: [(f64, f64); 11] = [
    (0.0, 1.0), (60.0, 1.05), (70.0, 1.2), (80.0, 1.6), (85.0, 1.9), (90.0, 2.5), (93.0, 3.0), (95.0, 4.0), (97.0, 6.0), (98.0, 8.0), (99.0, 8.0),
];

#[derive(Clone, Copy, Debug)]
pub struct Minute {
    pub ts: i64,
    pub level: f64,
    pub load: f64,
}

pub fn load(cores: f64) -> f64 {
    cores.max(0.0).powf(0.8)
}

#[derive(Clone, Default, Debug)]
pub struct Habits {
    drain: Option<(f64, f64)>,
    usual: f64,
    charge: Option<[f64; SHAPE.len()]>,
}

fn band(level: f64) -> usize {
    SHAPE.iter().rposition(|s| s.0 <= level).unwrap_or(0)
}

fn climb(paces: &[f64; SHAPE.len()], from: f64, to: f64) -> f64 {
    let ends = SHAPE.iter().skip(1).map(|s| s.0).chain([f64::MAX]);
    SHAPE.iter().zip(ends).zip(paces).map(|((s, end), pace)| (to.min(end) - from.max(s.0)).max(0.0) * pace).sum()
}

fn stretches(minutes: &[Minute]) -> Vec<(bool, &[Minute])> {
    let mut all = Vec::new();
    let (mut first, mut last, mut up) = (None, 0, false);
    for i in 1..=minutes.len() {
        let gap = i == minutes.len() || minutes[i].ts - minutes[i - 1].ts > GAP;
        let step = if gap { 0.0 } else { minutes[i].level - minutes[i - 1].level };
        let ends = gap || (step != 0.0 && first.is_some() && (up != (step > 0.0) || minutes[i].ts - minutes[last].ts > HELD));
        if ends && let Some(from) = first.take() {
            all.push((up, &minutes[from..=last]));
        }
        if step != 0.0 {
            first = first.or(Some(i));
            (last, up) = (i, step > 0.0);
        }
    }
    all.retain(|(_, s)| (s[s.len() - 1].level - s[0].level).abs() >= 3.0);
    all
}

pub fn learn(minutes: &[Minute]) -> Habits {
    let mut habits = Habits::default();
    let (mut blocks, mut spent, mut risen) = (Vec::new(), [0.0; SHAPE.len()], [0.0; SHAPE.len()]);
    for (up, stretch) in stretches(minutes) {
        if up {
            let mut from = stretch[0];
            for m in stretch.iter().filter(|m| m.level > stretch[0].level) {
                if m.level > from.level {
                    spent[band(from.level)] += (m.ts - from.ts) as f64 / 60.0;
                    risen[band(from.level)] += m.level - from.level;
                    from = *m;
                }
            }
        } else {
            for b in stretch.windows(BLOCK + 1).step_by(BLOCK) {
                let mean = b[..BLOCK].iter().map(|m| m.load).sum::<f64>() / BLOCK as f64;
                blocks.push((mean, (b[0].level - b[BLOCK].level) * 60.0 / (b[BLOCK].ts - b[0].ts) as f64));
            }
        }
    }
    if blocks.len() >= 6 {
        let n = blocks.len() as f64;
        let (x, y) = (blocks.iter().map(|b| b.0).sum::<f64>() / n, blocks.iter().map(|b| b.1).sum::<f64>() / n);
        let spread: f64 = blocks.iter().map(|b| (b.0 - x).powi(2)).sum();
        let slope = blocks.iter().map(|b| (b.0 - x) * (b.1 - y)).sum::<f64>() / spread.max(1e-6);
        let slope = if blocks.len() < 18 || x <= 0.0 { 0.0 } else { slope.clamp(0.0, 0.8 * y / x) };
        habits.usual = x;
        habits.drain = (y > 0.0).then_some((y - slope * x, slope));
    }
    if risen.iter().sum::<f64>() >= 20.0 {
        let fair: f64 = risen.iter().zip(SHAPE).map(|(r, s)| r * s.1).sum();
        let pace = spent.iter().sum::<f64>() / fair;
        habits.charge = Some(std::array::from_fn(|i| (spent[i] + 3.0 * pace * SHAPE[i].1) / (risen[i] + 3.0)));
    }
    habits
}

pub fn history(store: &Store, now: i64) -> Vec<Minute> {
    let mut all = Vec::new();
    for day in (0..=DAYS).rev() {
        let from = (now - day * DAY).div_euclid(DAY) * DAY;
        let rows = store.range(&MINUTES, from, from + DAY).unwrap_or_default();
        all.extend(rows.iter().filter(|r| r.sys[BATTERY] > 0 && r.ts < now).map(|r| Minute {
            ts: r.ts,
            level: r.sys[BATTERY] as f64 - 1.0,
            load: load(r.sys[CPU] as f64 / 10_000.0),
        }));
    }
    all
}

#[derive(Default)]
pub struct Forecast {
    habits: Habits,
    up: Option<bool>,
    run: Vec<Minute>,
    recent: Option<f64>,
}

impl Forecast {
    pub fn learn(&mut self, history: &[Minute]) {
        self.habits = learn(history);
    }

    pub fn resume(&mut self, history: &[Minute], up: bool, now: i64) {
        let from = history.windows(2).rposition(|w| w[1].ts - w[0].ts > GAP).map_or(0, |i| i + 1);
        let last = &history[from..];
        if last.last().is_none_or(|m| now - m.ts > GAP) {
            return;
        }
        last.iter().for_each(|m| self.hear(m.load));
        self.up = Some(up);
        let turn = last.windows(2).rposition(|w| w[1].level != w[0].level && (w[1].level > w[0].level) != up).map_or(0, |i| i + 1);
        let last = &last[turn..];
        if let Some(first) = last.windows(2).position(|w| w[1].level != w[0].level) {
            self.run = last[first + 1..].to_vec();
        }
    }

    pub fn turn(&mut self, up: Option<bool>) -> bool {
        let turned = up != self.up;
        if turned {
            self.run.clear();
            self.up = up;
        }
        turned
    }

    fn hear(&mut self, load: f64) {
        let kept = (-1.0 / CALM).exp();
        self.recent = Some(self.recent.map_or(load, |r| r * kept + load * (1.0 - kept)));
    }

    pub fn add(&mut self, minute: Minute) {
        self.hear(minute.load);
        if self.run.last().is_some_and(|m| minute.ts - m.ts > GAP) {
            self.run.clear();
        }
        self.run.push(minute);
    }

    pub fn minutes(&self, level: f64, goal: f64) -> Option<f64> {
        let up = self.up?;
        let run = &self.run[self.run.len().saturating_sub(WINDOW + 1)..];
        let (moved, took) = match (run.first(), run.last()) {
            (Some(a), Some(b)) => ((b.level - a.level) * if up { 1.0 } else { -1.0 }, (b.ts - a.ts) as f64 / 60.0),
            _ => (0.0, 0.0),
        };
        let (moved, seen) = (moved.max(0.0), moved >= 3.0 && took >= 5.0);
        if up {
            let Some(paces) = &self.habits.charge else {
                let shape = SHAPE.map(|s| s.1);
                return seen.then(|| climb(&shape, level, goal) * took / climb(&shape, run[0].level, run[run.len() - 1].level));
            };
            let fair = run.first().map_or(0.0, |a| climb(paces, a.level, a.level + moved));
            return Some(climb(paces, level, goal) * (took + TRUST) / (fair + TRUST));
        }
        let Some((idle, slope)) = self.habits.drain else {
            return seen.then(|| level * took / moved);
        };
        let load = self.recent.map_or(self.habits.usual, |r| r * (1.0 - USUAL) + self.habits.usual * USUAL);
        let fair: f64 = run.windows(2).map(|w| (idle + slope * w[1].load) * (w[1].ts - w[0].ts) as f64 / 60.0).sum();
        Some((level - goal) / ((idle + slope * load) * (moved + TRUST) / (fair + TRUST)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn use_up(from: i64, start: f64, cores: impl Fn(i64) -> f64, n: i64) -> Vec<Minute> {
        let mut level = start;
        (0..n).map(|i| {
            level -= 0.3 + 0.2 * load(cores(i));
            Minute { ts: from + i * 60, level: level.round(), load: load(cores(i)) }
        }).collect()
    }

    fn fill(from: i64, start: f64, n: i64) -> Vec<Minute> {
        let mut level: f64 = start;
        let next = |i: i64| {
            level += if level < 80.0 { 1.0 } else { 0.4 };
            Minute { ts: from + i * 60, level: level.min(100.0).round(), load: 0.0 }
        };
        (0..n).map(next).collect()
    }

    fn week() -> Vec<Minute> {
        (0..6).flat_map(|d| {
            let mut day = use_up(d * DAY, 95.0, |i| (i / 30 % 3) as f64, 120);
            day.extend(fill(d * DAY + 7200, day[119].level, 130));
            day
        }).collect()
    }

    fn near(got: Option<f64>, want: f64) {
        assert!(got.is_some_and(|g| (g / want - 1.0).abs() < 0.12), "{got:?} is not about {want}");
    }

    #[test]
    fn follows_the_load_and_the_slow_end_of_a_charge() {
        let mut f = Forecast::default();
        f.learn(&week());
        let now = 10 * DAY;
        assert_eq!(f.minutes(50.0, 0.0), None);
        f.turn(Some(false));
        let calm = f.minutes(50.0, 0.0).unwrap();
        use_up(now, 80.0, |_| 0.0, 30).into_iter().for_each(|m| f.add(m));
        let idle = f.minutes(50.0, 0.0).unwrap();
        use_up(now + 1800, 71.0, |_| 8.0, 10).into_iter().for_each(|m| f.add(m));
        let busy = f.minutes(50.0, 0.0).unwrap();
        assert!(idle > calm && busy < idle * 0.6, "{calm} {idle} {busy}");
        assert!(f.turn(Some(true)));
        near(f.minutes(60.0, 80.0), 20.0);
        near(f.minutes(60.0, 100.0), 20.0 + 50.0);
    }

    #[test]
    fn waits_for_enough_when_it_has_learned_nothing() {
        let mut f = Forecast::default();
        f.turn(Some(false));
        let drain: Vec<Minute> = (0..20).map(|i| Minute { ts: i * 60, level: 90.0 - (i / 2) as f64, load: 1.0 }).collect();
        drain[..5].iter().for_each(|m| f.add(*m));
        assert_eq!(f.minutes(88.0, 0.0), None);
        drain[5..].iter().for_each(|m| f.add(*m));
        near(f.minutes(80.0, 0.0), 160.0);
        f.add(Minute { ts: 20 * 60 + 3600, level: 70.0, load: 1.0 });
        assert_eq!(f.minutes(70.0, 0.0), None);
    }

    #[test]
    fn leaves_out_times_of_rest_and_goes_on_from_the_last_run() {
        let mut minutes: Vec<Minute> = (0..60).map(|i| Minute { ts: i * 60, level: 100.0, load: 0.0 }).collect();
        minutes.extend(use_up(3600, 99.0, |_| 1.0, 40));
        let end = minutes[99].ts;
        let runs = stretches(&minutes);
        assert_eq!((runs.len(), runs[0].0, runs[0].1[0].ts), (1, false, 3600));
        let mut f = Forecast::default();
        f.resume(&minutes, false, end + 60);
        assert!(!f.turn(Some(false)));
        near(f.minutes(79.0, 0.0), 79.0 / 0.5);
        let mut late = Forecast::default();
        late.resume(&minutes, false, end + 600);
        assert_eq!((late.minutes(79.0, 0.0), late.run.len()), (None, 0));
    }
}
