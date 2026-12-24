//! One stretch of time, from a second to an hour, and how stretches combine into longer ones.

use std::collections::HashMap;
use std::sync::Arc;

/// How a column combines when rows are merged.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Merge {
    /// Averaged over the time covered.
    Mean,
    Max,
    Sum,
}
use Merge::*;

// The column order is part of the file format: only ever add at the end.

/// Processor time in 1/10000 of one thread, so 10000 is one thread fully busy.
pub const CPU: usize = 0;
pub const CPU_PEAK: usize = 1;
/// KiB.
pub const MEM: usize = 2;
pub const MEM_PEAK: usize = 3;
/// Bytes over the whole row.
pub const READ: usize = 4;
pub const WRITE: usize = 5;
/// Bytes over the whole row. An app's leave out packet headers, and traffic that stays on this
/// computer.
pub const NET_RX: usize = 6;
pub const NET_TX: usize = 7;
pub const APP_COLS: usize = 8;
const APP_MERGE: [Merge; APP_COLS] = [Mean, Max, Mean, Max, Sum, Sum, Sum, Sum];

// The first eight system columns are the same as an app's.
/// Bytes per second in the busiest second.
pub const NET_RX_PEAK: usize = 8;
pub const NET_TX_PEAK: usize = 9;
pub const SWAP: usize = 10;
/// Processor time that no app could be given, such as programs too short to be seen.
pub const CPU_UNKNOWN: usize = 11;
pub const CPUS: usize = 12;
pub const MEM_TOTAL: usize = 13;
/// Seconds in which network use was counted per app. Without it, zero would look like no use.
pub const NET_SECS: usize = 14;
pub const SYS_COLS: usize = 15;
const SYS_MERGE: [Merge; SYS_COLS] =
    [Mean, Max, Mean, Max, Sum, Sum, Sum, Sum, Max, Max, Mean, Mean, Max, Max, Sum];

pub type App = Arc<str>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Unix time at which the row starts.
    pub ts: i64,
    /// How many seconds were really recorded. Less than the row's length means there is a gap.
    pub secs: u32,
    pub sys: [u64; SYS_COLS],
    /// When the busiest second was, and the app using the most processor time in it.
    pub peak_ts: i64,
    pub peak_app: Option<App>,
    pub apps: Vec<(App, [u64; APP_COLS])>,
}

impl Row {
    /// Keeps the `n` most relevant apps. Two fifths of the places go to processor use, and one
    /// each to memory, disk and network, so a quiet app that holds a lot of memory isn't lost.
    pub fn keep_top(&mut self, n: usize) {
        if self.apps.len() > n {
            let mut keep = vec![false; self.apps.len()];
            let score = |c: &[u64; APP_COLS], by: usize| match by {
                0 => c[CPU],
                1 => c[MEM],
                2 => c[READ] + c[WRITE],
                3 => c[NET_RX] + c[NET_TX],
                _ => c[CPU_PEAK],
            };
            let mut order: Vec<usize> = (0..self.apps.len()).collect();
            // Places left over by one measure go to the next, and finally to the highest peaks.
            let mut places = 0;
            for (by, share) in [(0, n * 2 / 5), (1, n / 5), (2, n / 5), (3, n / 5), (4, n)] {
                places = (places + share).min(n);
                order.sort_by_key(|&i| std::cmp::Reverse(score(&self.apps[i].1, by)));
                for &i in &order {
                    if keep.iter().filter(|k| **k).count() >= places || score(&self.apps[i].1, by) == 0 {
                        break;
                    }
                    keep[i] = true;
                }
            }
            let mut keep = keep.into_iter();
            self.apps.retain(|_| keep.next().unwrap_or(false));
        }
        self.apps.retain(|(_, c)| c.iter().any(|v| *v > 0));
        self.apps.sort_by_key(|(_, c)| std::cmp::Reverse((c[CPU], c[MEM])));
    }
}

/// Merges rows into one longer row.
#[derive(Default)]
pub struct Rollup {
    secs: u64,
    sys: [u128; SYS_COLS],
    apps: HashMap<App, [u128; APP_COLS]>,
    peak: Option<(u64, i64, Option<App>)>,
}

impl Rollup {
    pub fn is_empty(&self) -> bool {
        self.secs == 0
    }

    pub fn add(&mut self, row: &Row) {
        self.secs += row.secs as u64;
        merge(&mut self.sys, &row.sys, &SYS_MERGE, row.secs);
        for (app, cols) in &row.apps {
            // Looked up first, because an entry would copy the name every time.
            match self.apps.get_mut(app) {
                Some(acc) => merge(acc, cols, &APP_MERGE, row.secs),
                None => {
                    let mut acc = [0; APP_COLS];
                    merge(&mut acc, cols, &APP_MERGE, row.secs);
                    self.apps.insert(app.clone(), acc);
                }
            }
        }
        if self.peak.as_ref().is_none_or(|p| row.sys[CPU_PEAK] > p.0) {
            self.peak = Some((row.sys[CPU_PEAK], row.peak_ts, row.peak_app.clone()));
        }
    }

    /// Returns the merged row and starts over.
    pub fn take(&mut self, ts: i64) -> Option<Row> {
        let done = std::mem::take(self);
        let (_, peak_ts, peak_app) = done.peak?;
        let secs = done.secs.max(1);
        Some(Row {
            ts,
            secs: done.secs as u32,
            sys: finish(&done.sys, &SYS_MERGE, secs),
            peak_ts,
            peak_app,
            apps: done.apps.iter().map(|(a, c)| (a.clone(), finish(c, &APP_MERGE, secs))).collect(),
        })
    }
}

fn merge<const N: usize>(acc: &mut [u128; N], row: &[u64; N], how: &[Merge; N], secs: u32) {
    for i in 0..N {
        let v = row[i] as u128;
        match how[i] {
            Mean => acc[i] += v * secs as u128,
            Max => acc[i] = acc[i].max(v),
            Sum => acc[i] += v,
        }
    }
}

fn finish<const N: usize>(acc: &[u128; N], how: &[Merge; N], secs: u64) -> [u64; N] {
    std::array::from_fn(|i| {
        let v = if how[i] == Mean { (acc[i] + secs as u128 / 2) / secs as u128 } else { acc[i] };
        v.min(u64::MAX as u128) as u64
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ts: i64, secs: u32, apps: &[(&str, u64, u64)]) -> Row {
        let mut sys = [0; SYS_COLS];
        sys[CPU] = apps.iter().map(|a| a.1).sum();
        sys[CPU_PEAK] = sys[CPU];
        sys[READ] = 100;
        let top = apps.iter().max_by_key(|a| a.1).map(|a| a.0.into());
        let apps = apps.iter().map(|&(n, cpu, mem)| (n.into(), [cpu, cpu, mem, mem, 0, 7, 0, 3])).collect();
        Row { ts, secs, sys, peak_ts: ts, peak_app: top, apps }
    }

    #[test]
    fn merges_by_time_covered() {
        let mut r = Rollup::default();
        r.add(&row(0, 1, &[("a", 9000, 10)]));
        r.add(&row(1, 3, &[("a", 1000, 10), ("b", 400, 80)]));
        let out = r.take(0).unwrap();
        assert_eq!(out.secs, 4);
        assert_eq!(out.sys[CPU], (9000 + 3 * 1400) / 4);
        assert_eq!(out.sys[READ], 200);
        assert_eq!((out.peak_ts, out.peak_app.as_deref()), (0, Some("a")));
        let b = &out.apps.iter().find(|a| &*a.0 == "b").unwrap().1;
        // Present for three of the four seconds.
        assert_eq!(b, &[300, 400, 60, 80, 0, 7, 0, 3]);
        assert!(r.take(0).is_none());
    }

    #[test]
    fn keeps_memory_heavy_apps() {
        let names: Vec<String> = (0..20).map(|i| format!("busy{i}")).collect();
        let mut apps: Vec<(&str, u64, u64)> =
            names.iter().enumerate().map(|(i, n)| (n.as_str(), 100 + i as u64, 1)).collect();
        apps.push(("hoarder", 0, 9_000_000));
        let mut r = row(0, 1, &apps);
        r.keep_top(8);
        assert_eq!(r.apps.len(), 8);
        assert!(r.apps.iter().any(|a| &*a.0 == "hoarder"));
        assert_eq!(&*r.apps[0].0, "busy19");
    }
}
