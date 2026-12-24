//! Numbers as people read them.

use crate::net::counters::Peer;
use crate::net::log;

/// From 1/10000 of one thread, where 100% is one thread fully busy.
pub fn percent(v: u64) -> String {
    format!("{:.1}%", v as f64 / 100.0)
}

pub fn kib(v: u64) -> String {
    bytes(v.saturating_mul(1024))
}

pub fn bytes(v: u64) -> String {
    if v < 1000 {
        return format!("{v} B");
    }
    let mut n = v as f64 / 1024.0;
    for unit in ["KB", "MB", "GB"] {
        // Compared as they will be rounded, or 999.7 would show as 1000 and take a wider column.
        if n < 99.95 {
            return format!("{n:.1} {unit}");
        }
        if n < 999.5 {
            return format!("{n:.0} {unit}");
        }
        n /= 1024.0;
    }
    format!("{n:.1} TB")
}

/// `11.3 of 15.3 GB`, from KiB.
pub fn part(used: u64, total: u64) -> String {
    let all = kib(total);
    let Some((number, unit)) = all.split_once(' ') else { return all };
    let each = (total as f64 / number.parse::<f64>().unwrap_or(1.0).max(1e-9)).max(1e-9);
    format!("{:.1} of {number} {unit}", used as f64 / each)
}

/// The other end of a conversation, in words.
pub fn peer(p: &Peer) -> String {
    let kind = if p.udp { "udp" } else { "tcp" };
    if *p == log::OTHERS {
        "everyone else".into()
    } else if p.incoming {
        format!("from {}, to our port {}", p.addr, p.port)
    } else if p.addr.is_unspecified() {
        format!("unknown, {kind}")
    } else {
        format!("{}, {kind} port {}", p.addr, p.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_before_choosing_a_unit() {
        // The points where btop's own tests found numbers that jump or grow a digit.
        let kb = |n: f64| bytes((n * 1024.0).round() as u64);
        for (n, want) in [
            (1.04, "1.0 KB"), (1.06, "1.1 KB"), (9.94, "9.9 KB"), (9.96, "10.0 KB"), (99.94, "99.9 KB"),
            (99.96, "100 KB"), (499.4, "499 KB"), (999.4, "999 KB"), (999.6, "1.0 MB"), (1024.0, "1.0 MB"),
        ] {
            assert_eq!(kb(n), want, "{n}");
        }
        assert_eq!((bytes(0), bytes(999), bytes(1000)), ("0 B".into(), "999 B".into(), "1.0 KB".into()));
        assert_eq!((part(11_848_908, 16_043_212), part(0, 0)), ("11.3 of 15.3 GB".into(), "0.0 of 0 B".into()));
        assert_eq!(kib(u64::MAX), "16777216.0 TB");
    }
}
