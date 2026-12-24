//! The command people type. For now it prints plain text; the full-screen interface comes later.

use rasd::app::Via;
use rasd::codec;
use rasd::row::*;
use rasd::sample::Sampler;
use rasd::store::{HOURS, MINUTES, Store, TIERS, default_dir};
use rasd::time;
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{self, Write};
use std::thread::sleep;
use std::time::Duration;

const HELP: &str = "\
Usage: rasd <command>

  now                    What each app is using
  at <date> [hour[:min]] What each app used then, such as: rasd at 2025-11-14 21
  apps                   Which app each process was given to, and why
  status                 What is recorded, and how much space it takes

History comes from rasd-recorder. It is kept in ~/.local/state/rasd, or in RASD_DIR.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = String::new();
    let result = match args.as_slice() {
        ["now"] => now(&mut out),
        ["at", when @ ..] if !when.is_empty() => at(&mut out, &when.join(" ")),
        ["apps"] => apps(&mut out),
        ["status"] => status(&mut out),
        [] | ["help" | "-h" | "--help"] => {
            out.push_str(HELP);
            Ok(())
        }
        _ => Err("unknown command; see rasd help".into()),
    };
    // A closed pipe, as with `rasd apps | head`, is not an error.
    let _ = io::stdout().write_all(out.as_bytes());
    if let Err(e) = result {
        eprintln!("rasd: {e}");
        std::process::exit(1);
    }
}

type Done = Result<(), Box<dyn Error>>;

fn store() -> Result<Store, Box<dyn Error>> {
    Ok(Store::open(default_dir().ok_or("no home directory; set RASD_DIR")?))
}

fn now(out: &mut String) -> Done {
    let mut sampler = Sampler::new()?;
    sleep(Duration::from_secs(1));
    let mut row = sampler.sample(time::now())?;
    row.keep_top(15);
    show(out, &row, false);
    Ok(())
}

fn at(out: &mut String, when: &str) -> Done {
    let ts = time::parse(when).ok_or("write the time as 2025-11-14 21 or 2025-11-14 21:30")?;
    let store = store()?;
    let minute = if when.contains(':') { store.at(&MINUTES, ts)? } else { None };
    let (mut row, step) = match minute {
        Some(row) => (row, MINUTES.step),
        None => match store.at(&HOURS, ts)? {
            Some(row) => (row, HOURS.step),
            None => return Err(format!("nothing was recorded in the hour of {when}").into()),
        },
    };
    let unit = if step == 3600 { "Hour" } else { "Minute" };
    *out += &format!("{unit} from {}", time::format(row.ts));
    if (row.secs as i64) < step * 98 / 100 {
        *out += &format!(", with only {} of {} minutes recorded", row.secs.div_ceil(60), step / 60);
    }
    out.push('\n');
    row.keep_top(20);
    show(out, &row, true);
    Ok(())
}

fn show(out: &mut String, row: &Row, past: bool) {
    let s = &row.sys;
    let threads = s[CPUS].max(1);
    *out += &format!(
        "Processor {} of {} threads   Memory {} of {}   Swap {}\n",
        percent((s[CPU] / threads).min(10_000)), threads, kib(s[MEM]), kib(s[MEM_TOTAL]), kib(s[SWAP]),
    );
    *out += &format!(
        "Disk {} read, {} written   Network {} in, {} out\n",
        bytes(s[READ]), bytes(s[WRITE]), bytes(s[NET_RX]), bytes(s[NET_TX]),
    );
    if past {
        let app = row.peak_app.as_deref().unwrap_or("nothing in particular");
        let peak = percent((s[CPU_PEAK] / threads).min(10_000));
        *out += &format!("Busiest at {}: {peak}, mostly {app}\n", time::format(row.peak_ts));
    }
    *out += &format!("\n{:<32}{:>9}{:>9}{:>11}{:>11}{:>11}\n", "APP", "CPU", "PEAK", "MEMORY", "READ", "WRITTEN");
    for (app, c) in &row.apps {
        *out += &format!(
            "{:<32}{:>9}{:>9}{:>11}{:>11}{:>11}\n",
            app, percent(c[CPU]), percent(c[CPU_PEAK]), kib(c[MEM]), bytes(c[READ]), bytes(c[WRITE]),
        );
    }
    if s[CPU_UNKNOWN] >= 100 {
        *out += &format!("{:<32}{:>9}\n", "(not tied to an app)", percent(s[CPU_UNKNOWN]));
    }
}

fn apps(out: &mut String) -> Done {
    let sampler = Sampler::new()?;
    let mut groups: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    let all: Vec<_> = sampler.processes().collect();
    for p in all.iter().filter(|p| p.via != Via::Kernel) {
        groups.entry(p.app).or_default().push(p);
    }
    for (app, mut procs) in groups {
        procs.sort_by_key(|p| p.pid);
        *out += &format!("{app}  ({} processes)\n", procs.len());
        for p in procs {
            let via = match p.via {
                Via::Kernel => "kernel",
                Via::Container => "container",
                Via::Terminal => "terminal command",
                Via::AppUnit => "app unit",
                Via::Service => "service",
                Via::Ancestry => "parent process",
            };
            *out += &format!("  {:>8}  {:<24}{:<18}{}\n", p.pid, p.name, via, p.cgroup.escape_debug());
        }
    }
    Ok(())
}

fn status(out: &mut String) -> Done {
    let store = store()?;
    *out += if store.is_recording() { "Recording\n" } else { "Not recording: start rasd-recorder\n" };
    for tier in TIERS {
        let (mut size, mut rows, mut damaged) = (0, 0, 0);
        let mut span: Option<(i64, i64)> = None;
        for file in store.files(tier)? {
            let data = std::fs::read(file)?;
            let read = codec::read(&data);
            size += data.len() as u64;
            rows += read.rows.len();
            damaged += read.damaged as u64;
            for r in read.rows {
                let (from, to) = span.unwrap_or((r.ts, r.ts));
                span = Some((from.min(r.ts), to.max(r.ts)));
            }
        }
        *out += &format!("{:<8}{:>9}{:>9} rows", tier.name, bytes(size), rows);
        if let Some((from, to)) = span {
            *out += &format!("  {} to {}", time::format(from), time::format(to));
        }
        if damaged > 0 {
            *out += &format!("  {} unreadable", bytes(damaged));
        }
        out.push('\n');
    }
    Ok(())
}

fn percent(v: u64) -> String {
    format!("{:.1}%", v as f64 / 100.0)
}

fn kib(v: u64) -> String {
    bytes(v.saturating_mul(1024))
}

fn bytes(v: u64) -> String {
    let mut n = v as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if n < 1000.0 {
            return if unit == "B" || n >= 100.0 { format!("{n:.0} {unit}") } else { format!("{n:.1} {unit}") };
        }
        n /= 1024.0;
    }
    format!("{n:.1} TB")
}
