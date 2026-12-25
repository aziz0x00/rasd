//! Programs that let others in without an open port: they connect to a server outside, which
//! sends back whoever comes to it.

use super::{args, pids};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    pub program: String,
    /// Whether anyone on the internet may be let in, or only the server that it connects to.
    pub public: bool,
    /// Where on this side it leads, if the command says so.
    pub to: Option<String>,
    pub pid: i32,
}

/// Programs that make tunnels, and a word that must be in the command, if they also do other
/// things.
const PROGRAMS: &[(&str, &[&str])] = &[
    ("cloudflared", &["tunnel", "--url"]),
    ("ngrok", &["http", "tcp", "tls", "start"]),
    ("tailscale", &["funnel"]),
    ("frpc", &[]),
    ("rathole", &[]),
    ("bore", &["local"]),
    ("zrok", &["share"]),
    ("devtunnel", &["host"]),
    ("code", &["tunnel"]),
    ("code-tunnel", &[]),
    ("lt", &["--port", "-p"]),
    ("localtunnel", &["--port", "-p"]),
    ("playit", &[]),
    ("pagekite", &[]),
    ("pagekite.py", &[]),
];

/// The tunnel that a command makes. Nothing else of the command is kept.
fn read(pid: i32, args: &[String]) -> Option<Tunnel> {
    let last = |a: &String| a.rsplit('/').next().unwrap_or(a).to_string();
    let first = last(args.first()?);
    let script = first.starts_with("python") || matches!(first.as_str(), "node" | "bun" | "deno");
    let (program, args) = if script { (last(args.get(1)?), &args[2..]) } else { (first, &args[1..]) };
    if matches!(program.as_str(), "ssh" | "autossh") {
        let to = ssh(args)?;
        return Some(Tunnel { program, public: false, to, pid });
    }
    if program == "chisel" {
        let mut back = args.iter().filter_map(|a| a.strip_prefix("R:"));
        let to = back.next()?;
        return Some(Tunnel { program, public: false, to: end(to), pid });
    }
    let words = PROGRAMS.iter().find(|p| p.0 == program)?.1;
    // Its setup commands make no tunnel.
    let setup = |a: &String| ["login", "list", "create", "delete", "info", "route", "status", "--version", "--help"].contains(&a.as_str());
    let named = |a: &String| words.contains(&a.split('=').next().unwrap_or(a));
    if args.iter().any(setup) || !words.is_empty() && !args.iter().any(named) {
        return None;
    }
    Some(Tunnel { program, public: true, to: target(args), pid })
}

/// Where a command says that its tunnel leads. Only the places meant for that are read, because
/// others can hold passwords.
fn target(args: &[String]) -> Option<String> {
    const FLAGS: [&str; 3] = ["--url", "--port", "-p"];
    const WORDS: [&str; 7] = ["http", "tcp", "tls", "local", "funnel", "public", "private"];
    let flag = args.iter().enumerate().find_map(|(i, a)| match a.split_once('=') {
        Some((flag, value)) if FLAGS.contains(&flag) => address(value),
        _ if FLAGS.contains(&a.as_str()) => address(args.get(i + 1)?),
        _ => None,
    });
    let after = || args.iter().position(|a| WORDS.contains(&a.as_str())).and_then(|i| address(args.get(i + 1)?));
    flag.or_else(after)
}

/// Where the first `-R` of an SSH command leads. The outer `None` means that there is none.
fn ssh(args: &[String]) -> Option<Option<String>> {
    const WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWwM";
    let mut words = 0;
    let mut args = args.iter();
    while let Some(a) = args.next() {
        let Some(letters) = a.strip_prefix('-') else {
            // After the server comes what to run there.
            words += 1;
            if words == 2 {
                return None;
            }
            continue;
        };
        // `-M` takes a value with autossh only, where it comes with a number.
        let valued = |c: char| WITH_VALUE.contains(c) && (c != 'M' || args.as_slice().first().is_some_and(|n| n.parse::<u16>().is_ok()));
        let Some(at) = letters.find(valued) else { continue };
        let rest = &letters[at + 1..];
        let value = if rest.is_empty() { args.next()?.as_str() } else { rest };
        if letters[at..].starts_with('R') {
            return Some(end(value));
        }
    }
    None
}

/// The last two parts of `port:host:port`, which are the ones on this side.
fn end(way: &str) -> Option<String> {
    let (rest, port) = way.rsplit_once(':')?;
    let host = match rest.rfind('[') {
        Some(i) if rest.ends_with(']') => &rest[i..],
        _ => rest.rsplit(':').next().unwrap_or(rest),
    };
    address(&format!("{host}:{port}"))
}

/// Reads `3000`, `localhost:3000` or `http://localhost:3000/x` as an address on this side.
fn address(text: &str) -> Option<String> {
    let text = text.split_once("://").map_or(text, |t| t.1);
    let text = text.split(['/', '?', '#']).next()?;
    let text = text.rsplit('@').next()?;
    let (host, port) = text.rsplit_once(':').unwrap_or(("localhost", text));
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    let good = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-_[]:".contains(c));
    good.then(|| format!("{host}:{port}"))
}

/// All tunnels that run now.
pub fn open() -> Vec<Tunnel> {
    Tunnels::default().look()
}

/// Remembers which processes were looked at, because most never change.
#[derive(Default)]
pub struct Tunnels {
    seen: HashMap<i32, (u8, Option<Tunnel>)>,
}

impl Tunnels {
    pub fn look(&mut self) -> Vec<Tunnel> {
        // A process can become another program, most often right after it was made.
        const LOOKS: u8 = 3;
        let pids = pids();
        self.seen.retain(|p, _| pids.binary_search(p).is_ok());
        for pid in pids {
            let seen = self.seen.entry(pid).or_default();
            // One that makes a tunnel is read each time, so that another with its id isn't taken for it.
            if seen.0 < LOOKS || seen.1.is_some() {
                *seen = ((seen.0 + 1).min(LOOKS), read(pid, &args(pid)));
            }
        }
        let mut out: Vec<Tunnel> = Vec::new();
        out.extend(self.seen.values().filter_map(|s| s.1.clone()));
        out.sort_by(|a, b| (&a.program, &a.to, a.public, a.pid).cmp(&(&b.program, &b.to, b.public, b.pid)));
        out.dedup_by(|a, b| (&a.program, &a.to, a.public) == (&b.program, &b.to, b.public));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_commands() {
        let of = |command: &str| {
            let args: Vec<String> = command.split(' ').map(String::from).collect();
            read(1, &args).map(|t| (t.program, t.public, t.to.unwrap_or_default()))
        };
        for (command, program, public, to) in [
            ("/usr/bin/cloudflared tunnel --no-autoupdate --url http://127.0.0.1:8765", "cloudflared", true, "127.0.0.1:8765"),
            ("cloudflared tunnel --url=http://me:secret@localhost:80/x", "cloudflared", true, "localhost:80"),
            ("cloudflared --config /etc/c.yml tunnel run --token abc", "cloudflared", true, ""),
            ("ngrok http 3000", "ngrok", true, "localhost:3000"),
            ("node /usr/bin/lt --port 8000", "lt", true, "localhost:8000"),
            ("bore local 5000 --to bore.pub", "bore", true, "localhost:5000"),
            ("ngrok http --basic-auth user:1234 3000", "ngrok", true, ""),
            ("bore local --secret 1234 5000", "bore", true, ""),
            ("cloudflared tunnel --metrics 127.0.0.1:20241 --url http://localhost:3000", "cloudflared", true, "localhost:3000"),
            ("frpc -c x.toml", "frpc", true, ""),
            ("ssh -R 80:localhost:3000 serveo.net", "ssh", false, "localhost:3000"),
            ("ssh -p 443 -fNR0:[::1]:22 me@a.b", "ssh", false, "[::1]:22"),
            ("ssh me@a.b -R 1080", "ssh", false, ""),
            ("autossh -M 0 -N -R 9000:127.0.0.1:22 a.b", "autossh", false, "127.0.0.1:22"),
            ("chisel client a.b:8080 R:9000:localhost:3000", "chisel", false, "localhost:3000"),
        ] {
            assert_eq!(of(command), Some((program.into(), public, to.into())), "{command}");
        }
        for command in [
            "ssh a.b grep -R x", "ssh -L 80:localhost:80 a.b", "ssh -i -R a.b", "ssh -MN a.b", "cloudflared access ssh",
            "cloudflared tunnel list", "code .", "tailscale status", "vim -R 80:localhost:80", "", "python", "node",
        ] {
            assert_eq!(of(command), None, "{command}");
        }
    }
}
