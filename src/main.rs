use rasd::agent::{self, Choice};
use rasd::verdict::{self, Verdict};
use rasd::app::Via;
use rasd::net::counters::{Peer, Talk};
use rasd::net::log;
use rasd::net::names::Names;
use rasd::{codec, guard, tell};
use rasd::row::*;
use rasd::sample::Sampler;
use rasd::store::{HOURS, MINUTES, Store, TALKS, TIERS, default_dir};
use rasd::units::{bytes, kib, part, peer, percent};
use rasd::{setup, time, ui};
use std::os::unix::process::CommandExt;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::io::{self, IsTerminal, Write};
use std::thread::sleep;
use std::time::Duration;

const HELP: &str = "\
Usage: rasd [command]

  rasd alone opens the full-screen interface. Press ? there for its keys.

  setup                  Turn on history, alerts and network use per app, or off again
  remove                 Turn everything off and remove Rasd. Asks first, and keeps your history
  now                    What each app is using
  at <date> [hour[:min]] What each app used then, such as: rasd at 2025-11-14 21
  net [date [hour]]      Who each app talks to, now or in that hour
  apps                   Which app each process was given to, and why
  exposed                What can be reached from outside: ports, tunnels, Bluetooth, USB
  audit                  Weak spots and odd things that are here already. Only reads
  bait [on|off]          Fake keys that no program has a reason to read
  alerts                 What the guard found, and what it is able to check
  alerts <number>...     All that is known about these alerts
  alerts quiet           What it noticed that means little by itself
  alerts paused          What it would have paused. or did pause, and what came of it
  alerts continue <n>    Let the program behind this alert go on, if it is paused
  alerts end <n>         End it instead, with all that it started
  alerts restore <name>  Put back files that your agent changed
  alerts learned         The false alarms that Rasd learned from your agent
  alerts forget <number> Unlearn one of them
  agent                  Which AI agent looks at new alerts
  agent <name> [session] Choose it, such as: rasd agent claude. off stops it
  agent run <program>    Pass alerts to a program of your own instead
  agent may-pause yes    Let it have Rasd pause the program behind a grave alert. no stops that
  talk <number>          Open the session in which the agent looked at this alert
  sources                Where other people's code comes from, and what is seen of it
  status                 What is recorded, and how much space it takes
  --version              Which version this is

History comes from rasd-recorder. It is kept in ~/.local/state/rasd, or in RASD_DIR.
";

fn main() {
    rasd::memory::keep_small();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = String::new();
    let result = match args.as_slice() {
        ["setup"] if io::stdin().is_terminal() && io::stdout().is_terminal() => ui::set_up().map_err(Into::into).and_then(|open| {
            if open { Ok(ui::run(store()?)?) } else { Ok(()) }
        }),
        ["setup"] | ["setup", "--plain"] => setup::plain(),
        ["remove"] => setup::remove(),
        ["now"] => now(&mut out),
        ["at", when @ ..] if !when.is_empty() => at(&mut out, &when.join(" ")),
        ["net"] => net_now(&mut out),
        ["net", when @ ..] => net_at(&mut out, &when.join(" ")),
        ["apps"] => apps(&mut out),
        ["exposed"] => exposed(&mut out),
        ["bait", rest @ ..] => bait(&mut out, rest),
        ["audit", rest @ ..] => rasd::audit::command(rest),
        ["alerts"] => alerts(&mut out),
        ["alerts", "quiet"] => quiet(&mut out),
        ["alerts", "paused"] => paused(&mut out),
        ["alerts", "learned"] => learned(&mut out),
        ["alerts", "forget", id] => forget(&mut out, id),
        ["alerts", "continue", number] => answer(&mut out, number, true),
        ["alerts", "end", number] => answer(&mut out, number, false),
        ["alerts", "restore", id] => default_dir()
            .ok_or_else(|| "no home directory; set RASD_DIR".into())
            .and_then(|dir| guard::undo::restore(&dir, id))
            .map(|said| out += &format!("{said}\n"))
            .map_err(Into::into),
        ["agent"] => agents(&mut out),
        ["agent", "off"] => choose(Choice::Nothing, None),
        ["agent", "run", program, args @ ..] => own_program(program, args),
        ["agent", "may-pause", answer @ ("yes" | "no")] => may_pause(*answer == "yes"),
        ["agent", "may-pause", ..] => Err("write rasd agent may-pause yes, or no".into()),
        ["agent", name] => agent_for(name, None),
        ["agent", name, session] => agent_for(name, Some(session)),
        ["alerts", numbers @ ..] => details(&mut out, numbers),
        ["talk", number] => talk(number),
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
    let _ = io::stdout().write_all(out.as_bytes());
    if let Err(e) = result {
        let _ = writeln!(io::stderr(), "rasd: {e}");
        std::process::exit(1);
    }
}

type Done = Result<(), Box<dyn Error>>;

fn store() -> Result<Store, Box<dyn Error>> {
    Ok(Store::open(default_dir().ok_or("no home directory; set RASD_DIR")?))
}

fn bait(out: &mut String, args: &[&str]) -> Done {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty()).ok_or("HOME isn't set")?;
    let home = std::path::Path::new(&home);
    let placed = match args {
        [] => guard::bait::placed(home),
        ["on"] => guard::bait::place(home)?,
        ["off"] => {
            guard::bait::remove(home)?;
            Vec::new()
        }
        _ => return Err("write rasd bait, rasd bait on or rasd bait off".into()),
    };
    if placed.is_empty() {
        out.push_str("There are no bait files. rasd bait on puts them in place\n");
    } else {
        out.push_str("These open nothing. The guard tells of a program that reads one:\n");
        placed.iter().for_each(|p| out.push_str(&format!("  {}\n", p.display())));
    }
    Ok(())
}

fn now(out: &mut String) -> Done {
    let mut sampler = Sampler::new()?;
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

fn exposed(out: &mut String) -> Done {
    use rasd::ways::{bluetooth, firewall, network, ports, tunnels, usb};
    let open = ports::open()?;
    let mut owners = ports::Owners::default();
    owners.refresh(&open);
    let (rules, links) = (firewall::Firewall::read(), firewall::links());
    *out += &format!("{:<11}{:<24}{:<26}FROM\n", "PORT", "APP", "ADDRESS");
    let mut lines: Vec<String> = Vec::new();
    for p in &open {
        let from = match p.reach {
            ports::Reach::Local => "this computer".to_string(),
            reach => {
                let access = rules.as_ref().map_or("unknown", |r| r.of(p, &links).name());
                match reach {
                    ports::Reach::Discovery => format!("{access}, group messages only"),
                    ports::Reach::Temporary => format!("{access}, temporary"),
                    _ => access.to_string(),
                }
            }
        };
        let port = format!("{} {}", if p.tcp { "tcp" } else { "udp" }, p.port);
        let addr = if p.addr.is_unspecified() { "any".to_string() } else { p.addr.to_string() };
        let line = format!("{port:<11}{:<24}{addr:<26}{from}\n", owners.of(p).name);
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    out.extend(lines);
    *out += match rules.and_then(|r| r.on(&links)) {
        Some(true) => "The firewall is on.",
        Some(false) => "No firewall is on.",
        None => "What the firewall does isn't known. rasd setup can tell it.",
    };
    *out += "\n\nTunnels\n";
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

fn paused(out: &mut String) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let paused = guard::paused(&dir)?;
    list(out, &paused, &format!("{}/guard/pauses", dir.display()));
    *out += match paused.is_empty() {
        true => "Nothing would have been paused yet.\n",
        false if guard::pause::is_on() => "",
        false => "\nPausing is off, so this is a record of what would have been paused. rasd setup turns it on.\n",
    };
    waiting(out, &dir);
    Ok(())
}

fn waiting(out: &mut String, dir: &std::path::Path) {
    let numbers = guard::numbered(dir).unwrap_or_default();
    let held = guard::pause::held(dir);
    for h in &held {
        let n = numbers.iter().rev().find(|(_, f)| h.is_about(f)).map_or(h.id.clone(), |a| a.0.to_string());
        *out += &format!("\nPaused until you answer{}: {}\n  rasd alerts continue {n}    lets it go on\n  rasd alerts end {n}    ends it\n", h.asked(), h.told(&held));
    }
}

fn answer(out: &mut String, number: &str, go_on: bool) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let number = number.trim_start_matches('#');
    let all = guard::numbered(&dir)?;
    let finding = all.iter().find(|a| a.0.to_string() == number).map(|a| &a.1);
    let held = guard::pause::held(&dir).into_iter().find(|h| h.id == number || finding.is_some_and(|f| h.is_about(f)));
    let held = held.ok_or("nothing is paused for this alert")?;
    guard::pause::answer(&dir, &held.id, go_on)?;
    *out += if go_on { "It goes on.\n" } else { "It was ended.\n" };
    Ok(())
}

fn agents(out: &mut String) -> Done {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("no home directory")?);
    *out += &match Choice::current() {
        Choice::Nothing => "Nothing looks at new alerts yet.\n".to_string(),
        choice => format!("New alerts are passed to {}.\n", choice.text()),
    };
    if agent::may_pause() {
        *out += &format!("{}\n", setup::PAUSE);
    }
    let found = agent::found(&home);
    if found.is_empty() {
        *out += "No agent that Rasd knows is installed here.\n";
    } else {
        *out += &format!("\nEach of them: {}\n\nFound here:\n", agent::MAY);
        for (a, _) in found {
            *out += &format!("  {}\n", a.id);
        }
    }
    *out += "\n  rasd agent <name>             choose one, which starts a new session for each alert\n  \
             rasd agent <name> <session>   add to a session of it instead\n  \
             rasd agent run <program>      a program of your own: it gets the numbers of the alerts\n  \
             rasd agent may-pause yes      let it have Rasd pause the program behind a grave alert. no stops that\n  \
             rasd agent off                pass nothing on\n";
    Ok(())
}

fn agent_for(name: &str, session: Option<&str>) -> Done {
    let Some(a) = agent::known(name) else {
        let names: Vec<&str> = agent::AGENTS.iter().map(|a| a.id).collect();
        return Err(format!("Rasd knows {}. For another one: rasd agent run <program>", names.join(", ")).into());
    };
    let program = agent::find(a.id).ok_or_else(|| format!("{} isn't installed", a.name))?;
    let home = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("no home directory")?);
    let session = session.map(|id| agent::session(a, id, &home, &std::env::current_dir().unwrap_or_else(|_| home.clone())));
    let session = session.transpose()?;
    if session.is_some() {
        println!("Alert text becomes part of that session. When you work in it later, with your usual rights, the agent still has it in mind.");
    }
    let act = match std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        true => Some(setup::ask(setup::ACT, true)?),
        false => (!matches!(Choice::current(), Choice::Agent { agent, .. } if agent.id == a.id)).then_some(false),
    };
    choose(Choice::Agent { agent: a, program, session }, act)
}

fn may_pause(yes: bool) -> Done {
    let choice = Choice::current();
    if !choice.holds_alerts() {
        return Err("choose an agent first, such as: rasd agent claude".into());
    }
    if yes {
        println!("{}", setup::PAUSE);
    }
    println!("This is kept in {}, which only root can write.", agent::SETTINGS);
    setup::let_pause(&choice, yes)?;
    println!("{}", if yes { "It may do that from now on." } else { "It can't do that any more." });
    Ok(())
}

fn own_program(program: &str, args: &[&str]) -> Done {
    let words: Vec<&str> = [program].iter().chain(args).copied().collect();
    let choice = Choice::own(&words, &std::env::var("HOME").unwrap_or_default())?;
    if choice.changeable() {
        println!("Safer if only root can change it, as in /usr/local/bin.");
    }
    choose(choice, None)
}

fn choose(choice: Choice, act: Option<bool>) -> Done {
    println!("This is kept in {}, which only root can write.", agent::SETTINGS);
    setup::choose_agent(&choice, act)?;
    println!("New alerts are passed to {}.", choice.text());
    if !store()?.is_recording() {
        println!("It takes effect once the recorder runs: see rasd setup.");
    }
    Ok(())
}

fn details(out: &mut String, numbers: &[&str]) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let numbers = numbers.iter().map(|n| n.trim_start_matches('#').parse());
    let numbers: Vec<u64> = numbers.collect::<Result<_, _>>().map_err(|_| "give the numbers that rasd alerts shows")?;
    *out += &tell::report(&dir, &numbers)?;
    let decided = verdict::all(&dir);
    for (n, f) in guard::numbered(&dir)?.iter().filter(|a| numbers.contains(&a.0)) {
        if let Some(l) = decided.get(&(*n, f.ts)) {
            let verdict = l.verdict.map_or("no verdict", Verdict::text);
            *out += &format!("\nAlert {n}, as {} saw it: {verdict}\n", l.agent);
            if !l.note.is_empty() {
                *out += &format!("  {}\n", l.note);
            }
        }
    }
    Ok(())
}

fn learned(out: &mut String) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    for (id, text) in guard::notice::learned(&dir) {
        *out += &format!("{id:>4}  {text}\n");
    }
    *out += match out.is_empty() {
        true => "No false alarms have been learned.\n",
        false => "\nThese aren't raised again while the same files do the same. rasd alerts forget <number> unlearns one.\n",
    };
    Ok(())
}

fn forget(out: &mut String, id: &str) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let id: u64 = id.parse().map_err(|_| "give a number that rasd alerts learned shows")?;
    if !guard::notice::forget(&dir, id)? {
        return Err("no false alarm has this number".into());
    }
    *out += "Forgotten. It will be raised again.\n";
    Ok(())
}

fn talk(number: &str) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let number: u64 = number.trim_start_matches('#').parse().map_err(|_| "give a number that rasd alerts shows")?;
    let ts = guard::numbered(&dir)?.into_iter().find(|a| a.0 == number).map(|a| a.1.ts);
    let l = ts.and_then(|ts| verdict::all(&dir).remove(&(number, ts)));
    let l = l.filter(|l| !l.session.is_empty()).ok_or("no agent session is known for this alert")?;
    let agent = agent::known(&l.agent).ok_or("Rasd doesn't know this agent")?;
    let program = agent::find(agent.id).ok_or_else(|| format!("{} isn't installed", agent.name))?;
    let acts = agent::may_act();
    if !acts {
        println!("{} has no tools here. For it to read or act, open session {} yourself.", agent.name, l.session);
    }
    let error = agent::talk(agent, &program, &l.session, acts).current_dir(&l.folder).exec();
    Err(error.into())
}

fn alerts(out: &mut String) -> Done {
    let dir = default_dir().ok_or("no home directory; set RASD_DIR")?;
    let (numbers, found): (Vec<u64>, Vec<_>) = guard::numbered(&dir)?.into_iter().unzip();
    let skip = found.len().saturating_sub(50);
    for (n, f) in numbers.iter().zip(&found).skip(skip) {
        *out += &format!("{n:>4}  {}  {:<18}{}\n", time::format(f.ts), f.check, f.text);
    }
    if skip > 0 {
        *out += &format!("({skip} older ones are in {}/guard/findings)\n", dir.display());
    }
    if found.is_empty() {
        *out += "Nothing found by the checks below. That doesn't prove the system is clean.\n";
    }
    waiting(out, &dir);
    let noted = guard::quiet(&dir)?.len();
    if noted > 0 {
        *out += &format!("\n{noted} weaker signs were only noted. To see them: rasd alerts quiet\n");
    }
    if guard::unscanned(&dir) {
        *out += "What was here before Rasd counts as known. To see it: rasd audit\n";
    }
    let choice = Choice::current();
    if !matches!(choice, Choice::Nothing) {
        *out += &format!("New alerts are passed to {}\n", choice.text());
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
    if rasd::setup::guard_is_old() {
        *out += "The guard runs an older version: rasd setup updates it\n";
    }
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
