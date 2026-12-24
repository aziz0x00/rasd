//! Local time, through the C library so that the system's time zone rules apply.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// Seconds since boot, not counting sleep.
pub fn awake() -> f64 {
    clock(libc::CLOCK_MONOTONIC)
}

/// Seconds since boot, with sleep.
pub fn since_start() -> f64 {
    clock(libc::CLOCK_BOOTTIME)
}

fn clock(which: libc::clockid_t) -> f64 {
    // SAFETY: `t` is valid for writing.
    let t = unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(which, &mut t);
        t
    };
    t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
}

/// How long to wait to land in the middle of the next second of the clock. Staying away from its
/// edges means that no second is counted twice or skipped.
pub fn to_next_second() -> f64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    1.5 - since.subsec_nanos() as f64 / 1e9
}

/// Formats a time as `2026-12-24 15:04:05`, in local time.
pub fn format(ts: i64) -> String {
    let t = broken_down(ts);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.tm_year as i64 + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec
    )
}

/// A moment in local time. Weekdays count from Monday, which is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Local {
    pub year: i64,
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
    pub weekday: i64,
}

pub fn local(ts: i64) -> Local {
    let t = broken_down(ts);
    let [month, day, hour, minute, second, weekday] =
        [t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, (t.tm_wday + 6) % 7].map(i64::from);
    Local { year: t.tm_year as i64 + 1900, month, day, hour, minute, second, weekday }
}

/// The start of an hour in local time. Days and hours past the end of a month or day carry over,
/// so `day - 1` is always yesterday, also when the clocks change.
pub fn at(year: i64, month: i64, day: i64, hour: i64) -> i64 {
    // SAFETY: an all-zero `tm` is valid, and mktime only reads and normalizes it.
    unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        (t.tm_year, t.tm_mon, t.tm_mday) = (year as i32 - 1900, month as i32 - 1, day as i32);
        (t.tm_hour, t.tm_isdst) = (hour as i32, -1);
        libc::mktime(&mut t)
    }
}

fn broken_down(ts: i64) -> libc::tm {
    // SAFETY: both pointers are valid, and an all-zero `tm` is a valid value.
    unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        libc::localtime_r(&(ts as libc::time_t), &mut t);
        t
    }
}

/// Reads `2025-11-14`, `2025-11-14 21` or `2025-11-14 21:30`, in local time.
pub fn parse(text: &str) -> Option<i64> {
    let mut words = text.split([' ', 'T']).filter(|w| !w.is_empty());
    let mut date = words.next()?.split('-').map(|p| p.parse::<i32>().ok());
    let (y, m, d) = (date.next()??, date.next()??, date.next()??);
    let mut time = words.next().unwrap_or("0").split(':').map(|p| p.parse::<i32>().ok());
    let (h, min) = (time.next()??, time.next().unwrap_or(Some(0))?);
    let fits = (1970..=9999).contains(&y) && (0..24).contains(&h) && (0..60).contains(&min);
    if !fits || date.next().is_some() || time.next().is_some() || words.next().is_some() {
        return None;
    }
    // SAFETY: an all-zero `tm` is valid, and mktime only reads and normalizes it.
    let ts = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        (t.tm_year, t.tm_mon, t.tm_mday) = (y - 1900, m - 1, d);
        (t.tm_hour, t.tm_min, t.tm_isdst) = (h, min, -1);
        libc::mktime(&mut t)
    };
    // mktime turns February 30 into March 2, so check that the date survived.
    let t = broken_down(ts);
    ((t.tm_mon, t.tm_mday) == (m - 1, d)).then_some(ts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_it_writes() {
        let ts = parse("2025-11-14 21:30").unwrap();
        assert_eq!(format(ts), "2025-11-14 21:30:00");
        assert_eq!(parse("2025-11-14T21"), Some(ts - 1800));
        for bad in ["", "2025", "2025-02-30", "2025-13-01", "2025-11-14 25", "2025-11-14 1:2:3", "x"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
