//! Numbers as people read them.

/// From 1/10000 of one thread, where 100% is one thread fully busy.
pub fn percent(v: u64) -> String {
    format!("{:.1}%", v as f64 / 100.0)
}

pub fn kib(v: u64) -> String {
    bytes(v.saturating_mul(1024))
}

pub fn bytes(v: u64) -> String {
    let mut n = v as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if n < 1000.0 {
            return if unit == "B" || n >= 100.0 { format!("{n:.0} {unit}") } else { format!("{n:.1} {unit}") };
        }
        n /= 1024.0;
    }
    format!("{n:.1} TB")
}
