//! The words people use for a moment, and how moments are written.

use super::data::{DAY, HOUR, hour_of, midnight};
use crate::time;

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] =
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

pub fn weekday(i: i64) -> &'static str {
    DAYS[i.rem_euclid(7) as usize]
}

pub fn month(i: i64) -> &'static str {
    MONTHS[(i - 1).rem_euclid(12) as usize]
}

/// `Thu 24 Dec`
pub fn day(ts: i64) -> String {
    let t = time::local(ts);
    format!("{} {} {}", weekday(t.weekday), t.day, month(t.month))
}

/// `21:00`
pub fn clock(ts: i64) -> String {
    let t = time::local(ts);
    format!("{:02}:{:02}", t.hour, t.minute)
}

/// `Thu 24 Dec 2026, 21:00`
pub fn full(ts: i64) -> String {
    format!("{} {}, {}", day(ts), time::local(ts).year, clock(ts))
}

/// Reads `yesterday 21`, `last fri 9pm`, `14 nov 2025 21:30`, `2025-11-14`, `3 days ago` or `now`
/// as the start of an hour up to `now`.
pub fn parse(text: &str, now: i64) -> Option<i64> {
    let text = text.to_lowercase();
    let words: Vec<&str> = text
        .split([' ', ','])
        .filter(|w| !w.is_empty() && !["at", "on", "the", "last", "ago", "of"].contains(w))
        .collect();
    if words == ["now"] {
        return Some(hour_of(now));
    }
    if let Some(ts) = back(&words, now) {
        return Some(ts);
    }
    let today = time::local(now);
    let mut date: Option<(i64, i64, i64)> = None;
    let mut hour = None;
    let mut rest = words.as_slice();
    while let [word, tail @ ..] = rest {
        rest = tail;
        if let Some(ago) = match *word {
            "today" => Some(0),
            "yesterday" | "yest" => Some(1),
            w => named(w, &DAYS).map(|d| (today.weekday - d as i64 + 6).rem_euclid(7) + 1),
        } {
            set(&mut date, (today.year, today.month, today.day - ago))?;
        } else if let Some(d) = iso(word) {
            set(&mut date, d)?;
        } else if let Some((h, used)) = clock_words(word, tail) {
            set(&mut hour, h)?;
            rest = &rest[used..];
        } else {
            // A day and a month in either order, and perhaps a year.
            let (d, m) = match (word.parse::<i64>(), tail.first()) {
                (Ok(d), Some(m)) if named(m, &MONTHS).is_some() => (d, named(m, &MONTHS)?),
                (Err(_), Some(d)) => (d.parse().ok()?, named(word, &MONTHS)?),
                (Ok(h @ 0..24), _) => {
                    set(&mut hour, h)?;
                    continue;
                }
                _ => return None,
            };
            rest = &rest[1..];
            let m = m as i64 + 1;
            let mut y = today.year;
            match rest.first().and_then(|w| w.parse().ok()) {
                Some(year @ 1970..=9999) => {
                    y = year;
                    rest = &rest[1..];
                }
                _ if (m, d) > (today.month, today.day) => y -= 1,
                _ => {}
            }
            set(&mut date, real(y, m, d)?)?;
        }
    }
    let ts = match (date, hour) {
        (None, None) => return None,
        (Some((y, m, d)), h) => {
            // Noon is the best guess for a whole day, as far as it has come.
            let ts = time::at(y, m, d, h.unwrap_or(12));
            if h.is_none() && ts > now { time::at(y, m, d, 0) } else { ts }
        }
        (None, Some(h)) => {
            let ts = time::at(today.year, today.month, today.day, h);
            if ts > now { time::at(today.year, today.month, today.day - 1, h) } else { ts }
        }
    };
    (ts <= now).then(|| hour_of(ts))
}

/// Sets something that may only be said once.
fn set<T>(place: &mut Option<T>, value: T) -> Option<()> {
    place.replace(value).is_none().then_some(())
}

/// `3 days`, `2w` or `5h`, counted back from now.
fn back(words: &[&str], now: i64) -> Option<i64> {
    let text = words.concat();
    let digits = text.find(|c: char| !c.is_ascii_digit())?;
    let n: i64 = text[..digits].parse().ok().filter(|n| *n < 100_000)?;
    let t = time::local(now);
    let ts = match &text[digits..] {
        "h" | "hour" | "hours" => now - n * HOUR,
        "d" | "day" | "days" => time::at(t.year, t.month, t.day - n, t.hour),
        "w" | "week" | "weeks" => time::at(t.year, t.month, t.day - 7 * n, t.hour),
        "m" | "month" | "months" => return Some(months_from(now, -n)),
        "y" | "year" | "years" => return Some(months_from(now, -12 * n)),
        _ => return None,
    };
    Some(hour_of(ts))
}

/// The same hour and day some months later or earlier, or the last day of a shorter month.
pub fn months_from(ts: i64, months: i64) -> i64 {
    let t = time::local(ts);
    let month = t.year * 12 + t.month - 1 + months;
    let (y, m) = (month.div_euclid(12), month.rem_euclid(12) + 1);
    let day = (28..=t.day).rev().find(|d| real(y, m, *d).is_some()).unwrap_or(t.day);
    hour_of(time::at(y, m, day, t.hour) + t.minute * 60)
}

/// The place of a name that is written out or cut to three letters or more.
fn named(word: &str, names: &[&str]) -> Option<usize> {
    let full = [
        "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday", "january",
        "february", "march", "april", "may", "june", "july", "august", "september", "october",
        "november", "december",
    ];
    if word.len() < 3 || !full.iter().any(|f| f.starts_with(word)) {
        return None;
    }
    names.iter().position(|n| word.starts_with(&n.to_lowercase()))
}

fn iso(word: &str) -> Option<(i64, i64, i64)> {
    let mut n = word.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (n.next()??, n.next()??, n.next()??);
    if n.next().is_some() { None } else { real(y, m, d) }
}

/// Refuses days like February 30.
fn real(y: i64, m: i64, d: i64) -> Option<(i64, i64, i64)> {
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let t = time::local(time::at(y, m, d, 12));
    ((t.month, t.day) == (m, d)).then_some((y, m, d))
}

/// `21:30`, `9pm` or `9 pm`, as an hour and how many of the following words belong to it.
fn clock_words(word: &str, next: &[&str]) -> Option<(i64, usize)> {
    let (word, half, used) = match (word.strip_suffix("am"), word.strip_suffix("pm"), next.first()) {
        (Some(w), ..) => (w, Some(0), 0),
        (_, Some(w), _) => (w, Some(12), 0),
        (.., Some(&"am")) => (word, Some(0), 1),
        (.., Some(&"pm")) => (word, Some(12), 1),
        _ => (word, None, 0),
    };
    let hour = match word.split_once(':') {
        Some((h, m)) => {
            m.parse::<i64>().ok().filter(|m| (0..60).contains(m))?;
            h
        }
        None if half.is_some() => word,
        None => return None,
    };
    let h: i64 = hour.parse().ok()?;
    match half {
        Some(half) => (1..=12).contains(&h).then_some((h % 12 + half, used)),
        None => (0..24).contains(&h).then_some((h, 0)),
    }
}

/// The same hour `days` later or earlier, also when the clocks change in between.
pub fn days_from(ts: i64, days: i64) -> i64 {
    let t = time::local(ts);
    hour_of(time::at(t.year, t.month, t.day + days, t.hour) + t.minute * 60)
}

/// The hours of the local day of `ts`. There are 23 or 25 on a day when the clocks change.
pub fn hours_of_day(ts: i64) -> Vec<i64> {
    // Rounded up as in `week`.
    let [from, to] = [0, 1].map(|days| hour_of(midnight(ts, days) + HOUR - 1));
    (from..to).step_by(HOUR as usize).collect()
}

/// Seven local days ending with the one of `ts`, as the start of each hour.
pub fn week(ts: i64) -> Vec<i64> {
    (0..7 * 24)
        .map(|i| {
            let t = time::local(midnight(ts, i / 24 - 6) + DAY / 2);
            // Rounded up, because some time zones are off by half an hour, and the record that
            // starts within the local hour is the one that belongs to it.
            hour_of(time::at(t.year, t.month, t.day, i % 24) + HOUR - 1)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_moments() {
        // A Thursday, at 14:02 local time.
        let now = time::at(2026, 12, 24, 14) + 2 * 60;
        let at = |m, d, h| Some(hour_of(time::at(2026, m, d, h)));
        for (text, want) in [
            ("now", at(12, 24, 14)),
            ("yesterday", at(12, 23, 12)),
            ("Yesterday at 21:30", at(12, 23, 21)),
            ("last fri 21", at(12, 18, 21)),
            ("thursday 9pm", at(12, 17, 21)),
            ("wed", at(12, 23, 12)),
            ("9", at(12, 24, 9)),
            ("21", at(12, 23, 21)),
            ("12 am", at(12, 24, 0)),
            ("today", at(12, 24, 12)),
            ("3 days ago", at(12, 21, 14)),
            ("5h", at(12, 24, 9)),
            ("2 weeks", at(12, 10, 14)),
            ("14 nov 9pm", at(11, 14, 21)),
            ("nov 14 2026", at(11, 14, 12)),
            ("2026-03-05 8", at(3, 5, 8)),
            ("25 dec", Some(hour_of(time::at(2025, 12, 25, 12)))),
            ("1 y", Some(hour_of(time::at(2025, 12, 24, 14)))),
        ] {
            assert_eq!(parse(text, now), want, "{text}");
        }
        for bad in ["", "soon", "30 feb", "25:00", "13pm", "9 9", "2027-01-01", "fri sat", "nov", "monkey", "é"] {
            assert_eq!(parse(bad, now), None, "{bad}");
        }
    }

    #[test]
    fn lays_out_a_week() {
        let ts = hour_of(time::at(2026, 12, 24, 21) + HOUR - 1);
        let week = week(ts);
        assert_eq!(week[6 * 24 + 21], ts);
        assert_eq!(days_from(ts, -1), week[5 * 24 + 21]);
        assert_eq!(hours_of_day(ts), week[6 * 24..]);
        let end = hour_of(time::at(2026, 3, 31, 9) + HOUR - 1);
        assert_eq!(months_from(end, -1), hour_of(time::at(2026, 2, 28, 9) + HOUR - 1));
    }
}
