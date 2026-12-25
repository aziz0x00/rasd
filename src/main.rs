//! The command people type: the full-screen interface, or plain text for one question.

use rasd::app::Via;
use rasd::net::counters::{Peer, Talk};
use rasd::net::log;
use rasd::net::names::Names;
use rasd::{codec, guard};
use rasd::row::*;
use rasd::sample::Sampler;
use rasd::store::{HOURS, MINUTES, Store, TALKS, TIERS, default_dir};
use rasd::units::{bytes, kib, part, peer, percent};
use rasd::{setup, time, ui};
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::io::{self, IsTerminal, Write};
use std::thread::sleep;
use std::time::Duration;

const HELP: &str = "\
Usage: rasd [command]

  rasd alone opens the full-screen interface. Press ? there for its keys.

  setup                  Turn on history, alerts and network use per app, or off again
  now                    What each app is using
  at <date> [hour[:min]] What each app used then, such as: rasd at 2025-11-14 21
  net [date [hour]]      Who each app talks to, now or in that hour
  apps                   Which app each process was given to, and why
  exposed                What can be reached from outside: ports, tunnels, Bluetooth, USB
  audit                  Weak spots and odd things that are here already. Only reads
  alerts                 What the guard found, and what it is able to check
  alerts quiet           What it noticed that means little by itself
  sources                Where other people's code comes from, and what is seen of it
  status                 What is recorded, and how much space it takes
  --version              Which version this is

History comes from rasd-recorder. It is kept in ~/.local/state/rasd, or in RASD_DIR.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = String::new();
    let result = match args.as_slice() {
        ["setup"] if io::stdin().is_terminal() && io::stdout().is_terminal() => ui::set_up().map_err(Into::into).and_then(|open| {
            if open { Ok(ui::run(store()?)?) } else { Ok(()) }
        }),
        ["setup"] | ["setup", "--plain"] => setup::plain(),
        ["now"] => now(&mut out),
        ["at", when @ ..] if !when.is_empty() => at(&mut out, &when.join(" ")),
        ["net"] => net_now(&mut out),
        ["net", when @ ..] => net_at(&mut out, &when.join(" ")),
        ["apps"] => apps(&mut out),
        ["exposed"] => exposed(&mut out),
        ["audit", rest @ ..] => rasd::audit::command(rest),
        ["alerts"] => alerts(&mut out),
        ["alerts", "quiet"] => quiet(&mut out),
        ["sources"] => sources(&mut out),
        ["status"] => status(&mut out),
        [] if io::stdin().is_terminal() && io::stdout().is_terminal() => {
            store().and_then(|s| Ok(ui::run(s)?))
        }
        ["version" | "-V" | "--version"] => {
            out.push_str(concat!("rasd ", env!("CARGO_PKG_VERSION"), "\n"));
            Ok(())
        }
        [] | ["help" | "-h" | "--help"] => {
            out.push_str(HELP);
            Ok(())
        }
        _ => Err("unknown command; see rasd help".into()),
    };
    // A closed pipe, as with `rasd apps | head`, is not an error.
    let _ = io::stdout().write_all(out.as_bytes());
    if let Err(e) = result {
        // Not `eprintln`, which would abort if the terminal is gone.
        let _ = writeln!(io::stderr(), "rasd: {e}");
        std::process::exit(1);
    }
}

type Done = Result<(), Box<dyn Error>>;

fn store() -> Result<Store, Box<dyn Error>> {
    Ok(Store::open(default_dir().ok_or("no home directory; set RASD_DIR")?))
}

fn now(out: &mut String) -> Done {
    let mut sampler = Sampler::new()?;
    // The first look works hard, and would show Rasd itself as what keeps the computer busy.
    sampler.sample(time::now())?;
    sleep(Duration::from_millis(500));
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
        "CPU {}   Memory {}   Swap {}\n",
        percent((s[CPU] / threads).min(10_000)), part(s[MEM], s[MEM_TOTAL]), kib(s[SWAP]),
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
    let net = s[NET_SECS] > 0;
    if !net {
        *out += "Network use per app wasn't counted; see rasd net\n";
    } else if s[NET_SECS] < row.secs as u64 * 98 / 100 {
        *out += &format!("Network use per app was counted for {} of {} seconds\n", s[NET_SECS], row.secs);
    }
    let wide = row.apps.iter().map(|a| a.0.chars().count() + 1).fold(32, usize::max);
    *out += &format!("\n{:<wide$}{:>9}{:>9}{:>11}{:>11}{:>11}", "APP", "CPU", "PEAK", "MEMORY", "READ", "WRITTEN");
    *out += &if net { format!("{:>11}{:>11}\n", "NET IN", "NET OUT") } else { "\n".into() };
    for (app, c) in &row.apps {
        *out += &format!(
            "{:<wide$}{:>9}{:>9}{:>11}{:>11}{:>11}",
            app, percent(c[CPU] / threads), percent(c[CPU_PEAK] / threads), kib(c[MEM]), bytes(c[READ]), bytes(c[WRITE]),
        );
        *out += &if net {
            format!("{:>11}{:>11}\n", bytes(c[NET_RX]), bytes(c[NET_TX]))
        } else {
            "\n".into()
        };
    }
    if s[CPU_UNKNOWN] >= 100 * threads {
        *out += &format!("{:<wide$}{:>9}\n", "(not tied to an app)", percent(s[CPU_UNKNOWN] / threads));
    }
}

const NOT_COUNTED: &str = "\
network use per app isn't being counted. The kernel has to be told to, once per start of the
computer. To have that done each time: rasd setup";

fn net_now(out: &mut String) -> Done {
    let mut sampler = Sampler::new()?;
    if sampler.net().is_for_another() {
        return Err("network use per app is being counted, but for another user to read".into());
    }
    let Some(since) = sampler.net().since() else { return Err(NOT_COUNTED.into()) };
    let since = since.duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    sleep(Duration::from_secs(1));
    let row = sampler.sample(time::now())?;
    sampler.talks();
    let mut names = Names::default();
    names.refresh(store()?.dir())?;
    let now = row.apps.iter().map(|(app, c)| (app.clone(), [c[NET_RX], c[NET_TX]])).collect();
    *out += &format!("In the last second, and in total since {}\n", time::format(since));
    show_net(out, &names, Some(&now), &sampler.net().total_apps(), sampler.net().total_talks());
    Ok(())
}

fn net_at(out: &mut String, when: &str) -> Done {
    let ts = time::parse(when).ok_or("write the time as 2025-11-14 21")?;
    let start = ts - ts.rem_euclid(HOURS.step);
    let store = store()?;
    let mut names = Names::default();
    names.refresh(store.dir())?;
    let row = store.at(&HOURS, ts)?.filter(|r| r.sys[NET_SECS] > 0);
    let row = row.ok_or_else(|| format!("no network use per app was recorded in the hour of {when}"))?;
    let talks = store.talks(start, start + HOURS.step)?.pop().map(|h| h.1).unwrap_or_default();
    *out += &format!("Hour from {}", time::format(row.ts));
    if row.sys[NET_SECS] < HOURS.step as u64 * 98 / 100 {
        *out += &format!(", with only {} of 60 minutes counted", row.sys[NET_SECS].div_ceil(60));
    }
    out.push('\n');
    if talks.is_empty() {
        *out += "Who the apps talked to is not known for this hour. It is deleted after 90 days.\n";
    }
    let apps = row.apps.iter().map(|(app, c)| (app.clone(), [c[NET_RX], c[NET_TX]])).collect();
    show_net(out, &names, None, &apps, talks);
    Ok(())
}

/// Lists apps by how much they used the network, each with the peers it used it with most.
fn show_net(
    out: &mut String,
    names: &Names,
    now: Option<&HashMap<App, [u64; 2]>>,
    total: &HashMap<App, [u64; 2]>,
    talks: Vec<Talk>,
) {
    const PEERS: usize = 6;
    let size = |b: &[u64; 2]| b[0].saturating_add(b[1]);
    let mut by_app: HashMap<App, Vec<(Peer, [u64; 2])>> = HashMap::new();
    for t in talks {
        by_app.entry(t.app).or_default().push((t.peer, t.bytes));
    }
    let mut apps: Vec<(&App, [u64; 2])> =
        total.iter().filter(|a| size(a.1) > 0 || by_app.contains_key(a.0)).map(|a| (a.0, *a.1)).collect();
    // The hourly history holds only the biggest apps, so some may appear among the talks alone.
    let missing = by_app.keys().filter(|a| !total.contains_key(*a));
    apps.extend(missing.map(|a| {
        let sum = |i: usize| by_app[a].iter().map(|p| p.1[i]).fold(0, u64::saturating_add);
        (a, [sum(0), sum(1)])
    }));
    apps.sort_by_key(|(app, b)| (std::cmp::Reverse(size(b)), *app));
    let line = |name: &str, now: Option<[u64; 2]>, b: [u64; 2]| {
        let now = now.map_or(String::new(), |n| format!("{:>11}{:>11}", bytes(n[0]), bytes(n[1])));
        format!("{name:<52}{now}{:>11}{:>11}\n", bytes(b[0]), bytes(b[1]))
    };
    let head = if now.is_some() { format!("{:>11}{:>11}", "IN/S", "OUT/S") } else { String::new() };
    *out += &format!("\n{:<52}{head}{:>11}{:>11}\n", "APP", "IN", "OUT");
    for (app, b) in apps {
        *out += &line(app, now.map(|n| n.get(app).copied().unwrap_or_default()), b);
        let mut peers = by_app.get(app).cloned().unwrap_or_default();
        // The ones that were added up go last, and so do those that don't fit.
        peers.sort_by_key(|(p, b)| (*p == log::OTHERS, std::cmp::Reverse(size(b)), *p));
        let shown = if peers.len() > PEERS + 1 { PEERS } else { peers.len() };
        let blank = if now.is_some() { " ".repeat(22) } else { String::new() };
        for (p, b) in &peers[..shown] {
            let name = names.of(p.addr).map_or(String::new(), |n| format!(", {n}"));
            *out += &format!("  {:<50}{blank}{:>11}{:>11}\n", peer(p) + &name, bytes(b[0]), bytes(b[1]));
        }
        if peers.len() > shown {
            let sum = |i: usize| peers[shown..].iter().map(|p| p.1[i]).fold(0, u64::saturating_add);
            let rest = format!("and {} more", peers.len() - shown);
            *out += &format!("  {rest:<50}{blank}{:>11}{:>11}\n", bytes(sum(0)), bytes(sum(1)));
        }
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

/// Shows every way in, whether or not the guard runs.
fn exposed(out: &mut String) -> Done {
    use rasd::ways::{bluetooth, network, ports, tunnels, usb};
    let open = ports::open()?;
    let mut owners = ports::Owners::default();
    owners.refresh(&open);
    *out += &format!("{:<11}{:<24}{:<26}FROM\n", "PORT", "APP", "ADDRESS");
    // One that listens on both IPv4 and IPv6 is there twice.
    let mut lines: Vec<String> = Vec::new();
    for p in &open {
        let from = match p.reach {
            ports::Reach::Network => "network",
            ports::Reach::Discovery => "network, group messages only",
            ports::Reach::Temporary => "network, temporary",
            ports::Reach::Local => "this computer",
        };
        let port = format!("{} {}", if p.tcp { "tcp" } else { "udp" }, p.port);
        let addr = if p.addr.is_unspecified() { "any".to_string() } else { p.addr.to_string() };
        let line = format!("{port:<11}{:<24}{addr:<26}{from}\n", owners.of(p).name);
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    out.extend(lines);
    *out += "Whether a firewall is in the way can't be known without root.\n\nTunnels\n";
    let tunnels = tunnels::open();
    for t in &tunnels {
        let from = if t.public { "the internet" } else { "another computer" };
        *out += &format!("  {:<24}from {from} to {}\n", t.program, t.to.as_deref().unwrap_or("this computer"));
    }
    if tunnels.is_empty() {
        *out += "  none known\n";
    }
    *out += "\nBluetooth\n";
    let mut adapters = 0;
    for name in bluetooth::links() {
        let Some(number) = name.strip_prefix("hci").and_then(|n| n.parse().ok()) else { continue };
        adapters += 1;
        let state = match bluetooth::adapter(number) {
            Ok(a) if a.visible => "on, visible to every device nearby",
            Ok(a) if a.on => "on, not visible",
            Ok(_) => "off",
            Err(_) => "no answer",
        };
        *out += &format!("  {name:<24}{state}\n");
    }
    if adapters == 0 {
        *out += "  no adapter\n";
    }
    if bluetooth::has_service() {
        for d in bluetooth::devices().unwrap_or_default().1 {
            let state = [(d.paired, "paired"), (d.connected, "connected")].iter().filter(|s| s.0).map(|s| s.1).collect::<Vec<_>>();
            *out += &format!("  {:<24}{}, {}\n", guard::plain(&d.name), state.join(", "), d.address);
        }
    }
    *out += "\nNetwork\n";
    let net = network::now();
    if let Some(w) = net.wifi {
        let lock = match w.lock {
            network::Lock::Open => "no encryption",
            network::Lock::Wep => "WEP, which is broken",
            network::Lock::Good => "encrypted",
        };
        *out += &format!("  {:<24}{}, {lock}\n", "Wi-Fi", guard::plain(&w.name));
    }
    if let Some(g) = net.gateway {
        *out += &format!("  {:<24}{}, {}\n", "gateway", g.addr, g.mac);
    }
    let dns: Vec<String> = net.dns.iter().map(|a| a.to_string()).collect();
    *out += &format!("  {:<24}{}\n\nUSB\n", "DNS", if dns.is_empty() { "none".into() } else { dns.join(", ") });
    let sys = std::path::Path::new("/sys");
    let mut devices: Vec<_> =
        usb::places(sys).iter().filter_map(|p| Some((usb::read(sys, &p.0)?, usb::built_in(&p.0)))).collect();
    devices.sort_by_key(|d| d.1.map_or(1, |built_in| 2 * built_in as u8));
    for (d, built_in) in &devices {
        let place = match built_in {
            Some(true) => "built in",
            Some(false) => "plugged in",
            None => "unknown whether built in",
        };
        let powers = d.powers().iter().map(|p| format!(", {p}")).collect::<String>();
        *out += &format!("  {:<11}{:<42} {place}{powers}\n", d.id, guard::plain(&d.name));
    }
    if devices.iter().all(|d| d.1 == Some(true)) {
        *out += "  nothing plugged in\n";
    }
    Ok(())
}

fn list(out: &mut String, found: &[guard::Finding], file: &str) {
    for f in found.iter().skip(found.len().saturating_sub(50)) {
        *out += &format!("{}  {:<18}{}\n", time::format(f.ts), f.check, f.text);
    }
    if found.len() > 50 {
        *out += &format!("({} older ones are in {file})\n", found.len() - 50);
    }
}

fn quiet(out: &mut String) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let noted = guard::quiet(&dir)?;
    list(out, &noted, &format!("{}/guard/quiet", dir.display()));
    *out += match noted.is_empty() {
        true => "Nothing noted yet.\n",
        false => "\nAttacks do these things, but so does ordinary work. That is why none of them was an alert.\n",
    };
    Ok(())
}

fn alerts(out: &mut String) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let found = guard::findings(&dir)?;
    list(out, &found, &format!("{}/guard/findings", dir.display()));
    if found.is_empty() {
        *out += "Nothing found by the checks below. That doesn't prove the system is clean.\n";
    }
    let noted = guard::quiet(&dir)?.len();
    if noted > 0 {
        *out += &format!("\n{noted} weaker signs were only noted. To see them: rasd alerts quiet\n");
    }
    if guard::unscanned(&dir) {
        *out += "What was here before Rasd counts as known. To see it: rasd audit\n";
    }
    if !store()?.is_recording() {
        *out += "\nNot watching now: start rasd-recorder\n";
        return Ok(());
    }
    *out += "\nWatching now:\n";
    let checks = guard::status(&dir)?;
    if checks.is_empty() {
        *out += "  nothing: the guard isn't running, or has just started\n";
    }
    for (check, reach) in checks {
        *out += &format!("  {check:<18}{reach}\n");
    }
    Ok(())
}

fn sources(out: &mut String) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let recording = store()?.is_recording();
    let checks = if recording { guard::status(&dir)? } else { Vec::new() };
    if !recording {
        *out += "Not watching now: start rasd-recorder\n\n";
    }
    let home = std::env::var_os("HOME").ok_or("no home directory")?;
    let config = std::env::var_os("XDG_CONFIG_HOME").filter(|c| !c.is_empty()).map(std::path::PathBuf::from);
    rasd::sources::show(out, &checks, std::path::Path::new(&home), config.as_deref());
    Ok(())
}

fn status(out: &mut String) -> Done {
    let store = store()?;
    *out += if store.is_recording() { "Recording\n" } else { "Not recording: start rasd-recorder\n" };
    let counting = Sampler::new()?.net().since().is_some();
    *out += if counting { "Counting network use per app\n" } else { "Not counting network use per app: see rasd net\n" };
    for tier in TIERS.into_iter().chain([&TALKS]) {
        let (mut size, mut rows, mut damaged) = (0, 0, 0);
        let mut span: Option<(i64, i64)> = None;
        for file in store.files(tier)? {
            let data = std::fs::read(file)?;
            size += data.len() as u64;
            let times: Vec<i64> = if tier.name == TALKS.name {
                let read = log::read(&data);
                damaged += read.damaged as u64;
                read.rows.iter().map(|r| r.0).collect()
            } else {
                let read = codec::read(&data);
                damaged += read.damaged as u64;
                read.rows.iter().map(|r| r.ts).collect()
            };
            rows += times.len();
            for ts in times {
                let (from, to) = span.unwrap_or((ts, ts));
                span = Some((from.min(ts), to.max(ts)));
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
