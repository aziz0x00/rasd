//! Writes a made-up history of almost three years, to try the interface with:
//! `cargo run --release --example demo -- /tmp/demo && RASD_DIR=/tmp/demo rasd`

use rasd::codec;
use rasd::net::counters::{Peer, Talk};
use rasd::net::log;
use rasd::row::*;
use rasd::time;
use std::collections::BTreeMap;
use std::io::{Error, ErrorKind};
use std::path::PathBuf;

/// The same made-up number between 0 and 1 for the same input.
fn chance(a: i64, b: i64) -> f64 {
    let mut h = (a as u64 ^ 0x9e37_79b9_7f4a_7c15).wrapping_mul(0xff51_afd7_ed55_8ccd) ^ b as u64;
    h = (h ^ h >> 33).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    ((h ^ h >> 33) >> 11) as f64 / (1u64 << 53) as f64
}

/// How busy the computer is at work and in the evening.
fn moods(ts: i64) -> (f64, f64) {
    let t = time::local(ts);
    let near = |hour: f64, width: f64| (-((t.hour as f64 - hour) / width).powi(2)).exp();
    let weekend = if t.weekday > 4 { 0.3 } else { 1.0 };
    ((near(11.0, 2.6) + near(15.5, 2.8)) * weekend, near(21.0, 2.6))
}

fn row(ts: i64, step: i64) -> Option<Row> {
    let day = ts.div_euclid(86_400);
    let hour = time::local(ts).hour;
    let holiday = day.rem_euclid(365) > 210 && day.rem_euclid(365) < 224;
    if holiday || (hour as f64) < 7.5 + chance(day, 3) * 2.0 && hour > 0 {
        return None;
    }
    let (work, evening) = moods(ts);
    // Name, percent of a thread, MiB, KiB/s on disk and on the network, and when it is used.
    let apps = [
        ("cargo", 700.0, 2400.0, 9000.0, 60.0, work),
        ("brave", 160.0, 4600.0, 400.0, 700.0, work * 0.6 + evening),
        ("rust-analyzer", 90.0, 2200.0, 80.0, 0.0, work),
        ("hyprland", 22.0, 400.0, 0.0, 0.0, 0.7),
        ("container:postgres", 35.0, 700.0, 300.0, 4.0, work),
        ("service:docker", 6.0, 300.0, 20.0, 0.0, work),
        ("spotify", 9.0, 500.0, 40.0, 40.0, work * 0.5 + evening * 0.7),
        ("nvim", 6.0, 200.0, 2.0, 0.0, work),
        ("ghostty", 5.0, 200.0, 0.0, 0.0, 0.6),
        ("service:syncthing", 8.0, 120.0, 200.0, 90.0, 0.4),
        ("blender", 1150.0, 9000.0, 600.0, 0.0, if chance(day, 71) > 0.95 { evening } else { 0.0 }),
        ("kernel", 12.0, 0.0, 0.0, 0.0, 0.7),
    ];
    let mut sys = [0; SYS_COLS];
    let mut used = Vec::new();
    for (i, (name, cpu, mem, disk, network, when)) in apps.into_iter().enumerate() {
        let level = when * (0.3 + 1.1 * chance(ts, i as i64)) * (0.5 + chance(day / 6, 90 + i as i64));
        if level < 0.05 {
            continue;
        }
        let cpu = (cpu * 100.0 * level) as u64;
        let mem = (mem * 1024.0 * (0.6 + 0.4 * level.min(1.0))) as u64;
        let disk = (disk * 1024.0 * level * step as f64) as u64;
        let mut cols = [0; APP_COLS];
        (cols[CPU], cols[CPU_PEAK]) = (cpu, (cpu + (cpu as f64 * chance(ts, 40 + i as i64)) as u64).min(115_000));
        (cols[MEM], cols[MEM_PEAK], cols[READ], cols[WRITE]) = (mem, mem + mem / 9, disk / 3, disk);
        (0..APP_COLS).for_each(|c| sys[c] += cols[c]);
        // As if counting network use per app had been turned on in the middle of the history.
        if network > 0.0 && ts > time::now() - 400 * 86_400 {
            cols[NET_RX] = (network * 1024.0 * level * step as f64) as u64;
            cols[NET_TX] = cols[NET_RX] / 9;
        }
        used.push((App::from(name), cols));
    }
    sys[NET_SECS] = if ts > time::now() - 400 * 86_400 { step as u64 } else { 0 };
    (sys[CPUS], sys[MEM_TOTAL]) = (12, 16 << 20);
    (sys[CPU], sys[CPU_PEAK]) = (sys[CPU].min(118_000), sys[CPU_PEAK].min(120_000));
    sys[MEM] = (sys[MEM] + (2 << 20)).min(15 << 20);
    // The apps' own use, and at least what fits the time of day.
    let apps = sys[NET_RX];
    sys[NET_RX] = apps.max(((work + 2.0 * evening) * 900_000.0 * chance(ts, 7) * step as f64) as u64);
    sys[NET_TX] = sys[NET_RX] / 9;
    let peak_app = used.iter().max_by_key(|a| a.1[CPU_PEAK]).map(|a| a.0.clone());
    let peak_ts = ts + (chance(ts, 5) * step as f64) as i64;
    let mut row = Row { ts, secs: step as u32, sys, peak_ts, peak_app, apps: used };
    row.keep_top(40);
    Some(row)
}

fn main() -> Result<(), Error> {
    let dir = std::env::args().nth(1).map(PathBuf::from);
    let dir = dir.ok_or_else(|| Error::new(ErrorKind::InvalidInput, "name a new folder to write to"))?;
    if dir.exists() {
        return Err(Error::new(ErrorKind::AlreadyExists, "that folder exists already"));
    }
    let now = time::now();
    let hour = now - now.rem_euclid(3600);
    // A tier's folder, seconds per row, where it starts and ends, and how much of the date names
    // a file.
    for (tier, step, from, to, name) in [
        ("hours", 3600, hour - 25_300 * 3600, hour, 7),
        ("minutes", 60, hour, now - 60, 10),
        ("seconds", 1, now - 300, now, 13),
    ] {
        std::fs::create_dir_all(dir.join(tier))?;
        let mut files: BTreeMap<String, Vec<Row>> = BTreeMap::new();
        for ts in (from..to).step_by(step as usize) {
            if let Some(row) = row(ts, step) {
                files.entry(utc(ts)[..name].into()).or_default().push(row);
            }
        }
        for (name, rows) in files {
            std::fs::write(dir.join(tier).join(name + ".rasd"), codec::encode(&rows, 9)?)?;
        }
    }
    std::fs::create_dir_all(dir.join("talks"))?;
    let mut files: BTreeMap<String, Vec<(i64, Vec<Talk>)>> = BTreeMap::new();
    for ts in (hour - 90 * 86_400..=hour).step_by(3600) {
        let talks = row(ts, 3600).map_or(Vec::new(), |row| row.apps.iter().flat_map(talks).collect());
        files.entry(utc(ts)[..10].into()).or_default().push((ts, talks));
    }
    for (name, hours) in files {
        std::fs::write(dir.join("talks").join(name + ".rasd"), log::encode(&hours, 9)?)?;
    }
    Ok(())
}

/// Splits what an app sent and received over some addresses that are set aside for examples.
fn talks((app, cols): &(App, [u64; APP_COLS])) -> Vec<Talk> {
    let part = |i: u8| Talk {
        app: app.clone(),
        peer: Peer { addr: [203, 0, 113, app.len() as u8 * 9 + i].into(), port: 443, udp: i == 1, incoming: false },
        bytes: [cols[NET_RX], cols[NET_TX]].map(|b| b >> (i + 1)),
    };
    if cols[NET_RX] == 0 { Vec::new() } else { (0..6).map(part).collect() }
}

/// `2026-12-24T15` in UTC.
fn utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400) + 719_468;
    let era = days.div_euclid(146_097);
    let d = days.rem_euclid(146_097);
    let y = (d - d / 1460 + d / 36_524 - d / 146_096) / 365;
    let day_of_year = d - (365 * y + y / 4 - y / 100);
    let m = (5 * day_of_year + 2) / 153;
    let (month, year) = if m < 10 { (m + 3, y + era * 400) } else { (m - 9, y + era * 400 + 1) };
    let day = day_of_year - (153 * m + 2) / 5 + 1;
    format!("{year:04}-{month:02}-{day:02}T{:02}", ts.rem_euclid(86_400) / 3600)
}
