//! What the firewall does with a connection that another computer starts.
//!
//! Only root may read the rules. `rasd-setup firewall` reads them once a minute with the kernel's
//! own tools and leaves them in [`RULES`] for one user, and they are judged here. ufw, firewalld,
//! nftables and iptables all end up in those listings, so there is one way for all of them.
//!
//! A port is only called blocked when nothing in the rules lets a new connection to it through. A
//! rule that lets in some senders counts as open. A rule that can't be followed makes it unknown.

use super::ports::Port;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// Where the rules are left, for one user to read.
pub const RULES: &str = "/run/rasd/firewall/rules";
/// Older than this, and they say nothing about now.
const FRESH: u64 = 180;
/// What holds words apart in nft's listing besides spaces. In iptables' one, a comma joins a list.
const NFT: &[char] = &[',', '{', '}', ';'];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Blocked,
    Unknown,
    Open,
}

impl Access {
    pub fn name(self) -> &'static str {
        match self {
            Access::Blocked => "blocked",
            Access::Unknown => "unknown",
            Access::Open => "open",
        }
    }
}

/// How well a rule fits a new connection. The least of its tests counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    No,
    /// There is a test that can't be followed.
    Unclear,
    /// It fits some senders.
    Some,
    All,
}

impl Fit {
    fn not(self) -> Fit {
        match self {
            Fit::No => Fit::All,
            Fit::All => Fit::No,
            other => other,
        }
    }

    fn when(yes: bool) -> Fit {
        if yes { Fit::All } else { Fit::No }
    }
}

struct Arrives<'a> {
    v6: bool,
    tcp: bool,
    port: u16,
    /// As the kernel numbers it: to this computer, to all, or to a group.
    kind: u8,
    from: &'a str,
}

struct Chain {
    /// Which table it is in. Chains only lead to others of the same one.
    table: usize,
    name: String,
    /// Whether what comes in goes through it, and what happens at its end.
    input: Option<bool>,
    v4: bool,
    v6: bool,
    rules: Vec<Vec<String>>,
}

#[derive(Default)]
pub struct Firewall {
    chains: Vec<Chain>,
    /// What is in each named set or map, by table.
    sets: HashMap<(usize, String), Vec<String>>,
    /// Whether the chains are those of iptables' own listing, by table.
    old: Vec<bool>,
}

/// What a chain does with what reaches it.
#[derive(Clone, Copy, Default)]
struct End {
    /// Whether something lets it in, and whether that is sure.
    lets: Option<Access>,
    /// Whether some of it comes back to the chain that led here.
    back: bool,
}

impl End {
    fn let_in(&mut self, how: Option<Access>) {
        self.lets = self.lets.max(how);
    }
}

fn sure(fit: Fit) -> Access {
    if fit == Fit::Unclear { Access::Unknown } else { Access::Open }
}

/// The words of a line, split at `between` too. What is in quotes is one word.
fn words(line: &str, between: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    let (mut word, mut quoted) = (String::new(), false);
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            _ if quoted => {
                word.push(c);
                continue;
            }
            _ if c == ' ' || c == '\t' || between.contains(&c) => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                if c == '{' || c == '}' {
                    out.push(c.to_string());
                }
                continue;
            }
            _ => {}
        }
        if c != '"' {
            word.push(c);
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// The lines of nft's listing, with those of a list in braces joined.
fn joined(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut open = 0i32;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let starts = open == 0 && line.ends_with('{') && ["table ", "chain ", "set ", "map "].iter().any(|s| line.starts_with(s));
        let mut quoted = false;
        let braces: i32 = line.chars().map(|c| {
            quoted ^= c == '"';
            match c {
                '{' if !quoted => 1,
                '}' if !quoted => -1,
                _ => 0,
            }
        }).sum();
        match out.last_mut().filter(|_| open > 0) {
            Some(last) => {
                last.push(' ');
                last.push_str(line);
            }
            None => out.push(line.to_string()),
        }
        if !starts && line != "}" {
            open = (open + braces).max(0);
        }
    }
    out
}

impl Firewall {
    /// The rules as last read, if that was a short while ago.
    pub fn read() -> Option<Firewall> {
        Firewall::read_from(Path::new(RULES))
    }

    fn read_from(path: &Path) -> Option<Firewall> {
        let age = fs::metadata(path).ok()?.modified().ok()?.elapsed().unwrap_or_default();
        if age.as_secs() > FRESH || fs::metadata(path).ok()?.uid() != 0 {
            return None;
        }
        Some(Firewall::parse(&fs::read_to_string(path).ok()?))
    }

    /// Reads what [`list`] put together.
    pub fn parse(text: &str) -> Firewall {
        let mut parts: HashMap<&str, String> = HashMap::new();
        let mut part = "";
        for line in text.lines() {
            match line.strip_prefix("#rasd ") {
                Some(name) => part = name,
                None => {
                    let text = parts.entry(part).or_default();
                    text.push_str(line);
                    text.push('\n');
                }
            }
        }
        let mut out = Firewall::default();
        let mut taken = [false; 2];
        for (name, v6) in [("iptables", false), ("ip6tables", true)] {
            if let Some(text) = parts.get(name) {
                taken[v6 as usize] = out.iptables(text, v6);
            }
        }
        if let Some(text) = parts.get("nft") {
            out.nft(text, taken);
        }
        out
    }

    fn iptables(&mut self, text: &str, v6: bool) -> bool {
        let table = self.old.len();
        let (mut filter, first) = (false, self.chains.len());
        for line in text.lines() {
            if let Some(name) = line.strip_prefix('*') {
                filter = name == "filter";
            } else if let Some(chain) = line.strip_prefix(':').filter(|_| filter) {
                let mut chain = chain.split(' ');
                let name = chain.next().unwrap_or("").to_string();
                let input = (name == "INPUT").then(|| chain.next() != Some("DROP"));
                self.chains.push(Chain { table, name, input, v4: !v6, v6, rules: Vec::new() });
            } else if let Some(rule) = line.strip_prefix("-A ").filter(|_| filter) {
                let mut rule = words(rule, &[]);
                if rule.is_empty() {
                    continue;
                }
                let name = rule.remove(0);
                if let Some(chain) = self.chains[first..].iter_mut().find(|c| c.name == name) {
                    chain.rules.push(rule);
                }
            }
        }
        let any = self.chains.len() > first;
        if any {
            self.old.push(true);
        }
        any
    }

    /// `taken` tells which of IPv4 and IPv6 have their rules from iptables already, which lists
    /// them better than nft does.
    fn nft(&mut self, text: &str, taken: [bool; 2]) {
        let lines = joined(text);
        let mut lines = lines.iter().map(String::as_str);
        while let Some(line) = lines.next() {
            let Some(head) = line.strip_prefix("table ") else { continue };
            let family = head.split(' ').next().unwrap_or("");
            let (v4, v6) = (matches!(family, "ip" | "inet"), matches!(family, "ip6" | "inet"));
            let table = self.old.len();
            self.old.push(false);
            let first = self.chains.len();
            while let Some(line) = lines.next().filter(|l| *l != "}") {
                let mut head = line.split(' ');
                let (what, name) = (head.next().unwrap_or(""), head.next().unwrap_or("").to_string());
                if !line.ends_with('{') {
                    continue;
                }
                let mut chain = Chain { table, name: name.clone(), input: None, v4, v6, rules: Vec::new() };
                for line in lines.by_ref().take_while(|l| *l != "}") {
                    if what == "chain" && line.starts_with("type ") {
                        if line.starts_with("type filter hook input ") {
                            chain.input = Some(!line.contains("policy drop"));
                        }
                    } else if what == "chain" {
                        chain.rules.push(words(line, NFT));
                    } else if let Some(elements) = line.strip_prefix("elements = ") {
                        let elements = words(elements, NFT).into_iter().filter(|w| w != "{" && w != "}").collect();
                        self.sets.insert((table, name.clone()), elements);
                    }
                }
                if what == "chain" {
                    self.chains.push(chain);
                }
            }
            let of_iptables = self.chains[first..].iter().any(|c| ["INPUT", "FORWARD", "OUTPUT"].contains(&c.name.as_str()));
            if of_iptables && (v4 && !v6 && taken[0] || v6 && !v4 && taken[1]) {
                self.chains.truncate(first);
            }
        }
    }

    fn chain(&self, table: usize, name: &str, at: &Arrives, depth: u8) -> End {
        let found = self.chains.iter().find(|c| c.table == table && c.name == name);
        match found {
            Some(chain) if depth < 16 => self.walk(chain, at, depth),
            _ => End { lets: Some(Access::Unknown), back: true },
        }
    }

    fn walk(&self, chain: &Chain, at: &Arrives, depth: u8) -> End {
        let mut end = End::default();
        for rule in &chain.rules {
            let (fit, then) = if self.old[chain.table] { iptables_rule(rule, at) } else { self.nft_rule(chain.table, rule, at) };
            for (fit, verdict, to) in then.into_iter().map(|t| (t.0.min(fit), t.1, t.2)) {
                if fit == Fit::No {
                    continue;
                }
                let all = fit == Fit::All;
                match verdict.as_str() {
                    "accept" => end.let_in(Some(sure(fit))),
                    "queue" => end.let_in(Some(Access::Unknown)),
                    "drop" | "reject" => {}
                    "return" => end.back = true,
                    "jump" | "goto" => {
                        let there = self.chain(chain.table, &to, at, depth + 1);
                        end.let_in(there.lets.map(|a| a.min(sure(fit))));
                        if verdict == "goto" {
                            end.back |= there.back;
                        } else if there.back {
                            continue;
                        }
                    }
                    _ => continue,
                }
                if all {
                    return end;
                }
            }
        }
        end.back = true;
        end
    }

    /// The tests of a rule, and each thing that it may then do.
    fn nft_rule(&self, table: usize, rule: &[String], at: &Arrives) -> (Fit, Vec<(Fit, String, String)>) {
        let word = |i: usize| rule.get(i).map_or("", String::as_str);
        let (mut fit, mut then, mut i) = (Fit::All, Vec::new(), 0);
        while i < rule.len() {
            let (key, long) = match (word(i), word(i + 1), word(i + 2)) {
                ("counter", "packets", _) => {
                    i += 5;
                    continue;
                }
                ("comment", ..) => {
                    i += 2;
                    continue;
                }
                ("log", ..) => {
                    i += 1;
                    while matches!(word(i), "prefix" | "level" | "group" | "snaplen" | "queue-threshold" | "flags") {
                        i += 2;
                    }
                    continue;
                }
                ("limit", "rate", _) => {
                    fit = fit.min(Fit::Some);
                    i += 2 + usize::from(word(i + 2) == "over") + 1;
                    if word(i) == "burst" {
                        i += 3;
                    }
                    continue;
                }
                (verdict @ ("accept" | "drop" | "queue" | "return" | "continue"), ..) => {
                    then.push((Fit::All, verdict.to_string(), String::new()));
                    i += 1;
                    continue;
                }
                ("reject", ..) => {
                    then.push((Fit::All, "reject".into(), String::new()));
                    break;
                }
                (verdict @ ("jump" | "goto"), to, _) => {
                    then.push((Fit::All, verdict.to_string(), to.to_string()));
                    i += 2;
                    continue;
                }
                ("fib", "daddr", "type") => ("fib", 3),
                (a @ ("ct" | "tcp" | "udp" | "th" | "ip" | "ip6" | "meta" | "icmp" | "icmpv6"), b, _) => match (a, b) {
                    ("meta", "iif" | "iifname") => ("iif", 2),
                    ("meta", "l4proto") | ("ip", "protocol") | ("ip6", "nexthdr") => ("proto", 2),
                    ("meta", "nfproto") => ("family", 2),
                    ("meta", "pkttype") => ("pkttype", 2),
                    ("ct", "state") => ("state", 2),
                    ("ct", "status") => ("status", 2),
                    ("tcp", "dport") => ("tcp", 2),
                    ("udp", "dport") => ("udp", 2),
                    ("th", "dport") => ("port", 2),
                    ("tcp" | "udp" | "th", "sport") => ("sport", 2),
                    ("ip", "saddr" | "daddr") => ("v4", 2),
                    ("ip6", "saddr" | "daddr") => ("v6", 2),
                    ("icmp" | "icmpv6", _) => ("icmp", 2),
                    _ => ("", 1),
                },
                ("iif" | "iifname", ..) => ("iif", 1),
                ("pkttype", ..) => ("pkttype", 1),
                _ => ("", 1),
            };
            i += long;
            if key.is_empty() {
                fit = fit.min(Fit::Unclear);
                continue;
            }
            // Negated or not, a test of one protocol's field fits none of another.
            if matches!((key, at.tcp, at.v6), ("tcp", false, _) | ("udp", true, _) | ("v4", _, true) | ("v6", _, false)) {
                return (Fit::No, Vec::new());
            }
            if key == "icmp" {
                return (Fit::No, Vec::new());
            }
            let not = word(i) == "!=";
            i += usize::from(not || word(i) == "==");
            let map = word(i) == "vmap";
            i += usize::from(map);
            // What it is held against: a list in braces, a named set, or words joined by commas,
            // which are apart by now.
            let mut values: Vec<&str> = Vec::new();
            if word(i) == "{" {
                i += 1;
                while i < rule.len() && word(i) != "}" {
                    values.push(word(i));
                    i += 1;
                }
                i += 1;
            } else if let Some(name) = word(i).strip_prefix('@') {
                // An empty one holds nothing.
                values.extend(self.sets.get(&(table, name.to_string())).into_iter().flatten().map(String::as_str));
                i += 1;
            } else {
                values.push(word(i));
                i += 1;
                while key == "state" && word(i).starts_with("0x") {
                    values.push(word(i));
                    i += 1;
                }
            }
            if map {
                let mut left = values.as_slice();
                while let [value, ":", verdict, rest @ ..] = left {
                    let (to, rest) = match rest {
                        [to, rest @ ..] if *verdict == "jump" || *verdict == "goto" => (*to, rest),
                        _ => ("", rest),
                    };
                    then.push((holds(key, &[value], at), verdict.to_string(), to.to_string()));
                    left = rest;
                }
            } else {
                let found = holds(key, &values, at);
                fit = fit.min(if not { found.not() } else { found });
            }
        }
        (fit, then)
    }

    /// What happens to a new connection to this port.
    fn arrives(&self, at: &Arrives) -> Access {
        let ins = self.chains.iter().filter(|c| c.input.is_some() && if at.v6 { c.v6 } else { c.v4 });
        // Every one of them has to let it in.
        ins.map(|chain| {
            let mut end = self.walk(chain, at, 0);
            if end.back && chain.input == Some(true) {
                end.let_in(Some(Access::Open));
            }
            end.lets.unwrap_or(Access::Blocked)
        })
        .min()
        .unwrap_or(Access::Open)
    }

    /// Whether another computer can start a connection to this port, over any of the links.
    pub fn access(&self, tcp: bool, port: u16, addr: IpAddr, links: &[String]) -> Access {
        // One that listens on every IPv6 address mostly takes IPv4 as well.
        let families: &[bool] = match addr {
            IpAddr::V4(_) => &[false],
            IpAddr::V6(a) if a.is_unspecified() => &[false, true],
            IpAddr::V6(_) => &[true],
        };
        let kinds: &[u8] = match (addr.is_multicast(), tcp) {
            (true, _) => &[2],
            (false, true) => &[0],
            (false, false) => &[0, 1],
        };
        let nowhere = [String::new()];
        let links = if links.is_empty() { &nowhere[..] } else { links };
        let mut most = Access::Blocked;
        for &v6 in families {
            for &kind in kinds {
                for from in links {
                    most = most.max(self.arrives(&Arrives { v6, tcp, port, kind, from }));
                }
            }
        }
        most
    }

    pub fn of(&self, port: &Port, links: &[String]) -> Access {
        self.access(port.tcp, port.port, port.addr, links)
    }

    /// Whether it keeps out what nothing asked for, judged by a port that no rule would name.
    pub fn on(&self, links: &[String]) -> Option<bool> {
        let any = |tcp| self.access(tcp, 1, IpAddr::from([0u16; 8]), links);
        match any(true).max(any(false)) {
            Access::Blocked => Some(true),
            Access::Open => Some(false),
            Access::Unknown => None,
        }
    }
}

/// How well a test with these values fits.
fn holds(key: &str, values: &[&str], at: &Arrives) -> Fit {
    let number = |v: &str| v.strip_prefix("0x").map_or_else(|| v.parse::<u32>().ok(), |h| u32::from_str_radix(h, 16).ok());
    let port = |values: &[&str]| {
        let mut all = Fit::No;
        for value in values {
            let (from, to) = value.split_once(['-', ':']).unwrap_or((value, value));
            match (from.parse::<u16>(), to.parse::<u16>()) {
                (Ok(from), Ok(to)) if (from..=to).contains(&at.port) => return Fit::All,
                (Ok(_), Ok(_)) => {}
                _ => all = Fit::Unclear,
            }
        }
        all
    };
    let any = |found: &dyn Fn(&str) -> bool| Fit::when(values.iter().any(|v| found(v)));
    let link = |name: &str| name.strip_suffix('*').map_or(at.from == name, |start| at.from.starts_with(start));
    match key {
        // The protocol and the family were looked at before.
        "tcp" | "udp" | "port" => port(values),
        "sport" | "v4" | "v6" => Fit::Some,
        "iif" if at.from.is_empty() => if values.iter().all(|v| *v == "lo") { Fit::No } else { Fit::Some },
        "iif" => any(&link),
        "proto" => any(&|v| number(v) == Some(if at.tcp { 6 } else { 17 }) || v == if at.tcp { "tcp" } else { "udp" }),
        "family" => any(&|v| number(v) == Some(if at.v6 { 10 } else { 2 }) || v == if at.v6 { "ipv6" } else { "ipv4" }),
        "pkttype" => any(&|v| number(v) == Some(at.kind.into()) || v == ["host", "broadcast", "multicast"][at.kind as usize]),
        // A new connection.
        "state" => any(&|v| number(v).is_some_and(|n| n & 8 != 0) || v == "new"),
        // Nothing that comes straight to a port was sent on by this computer.
        "status" => any(&|v| number(v).is_none_or(|n| n & 0x30 == 0) && v != "dnat"),
        "fib" => any(&|v| number(v) == Some([2, 3, 5][at.kind as usize]) || v == ["local", "broadcast", "multicast"][at.kind as usize]),
        _ => Fit::Unclear,
    }
}

/// The same for a rule as iptables lists it.
fn iptables_rule(rule: &[String], at: &Arrives) -> (Fit, Vec<(Fit, String, String)>) {
    let (mut fit, mut then, mut i, mut not) = (Fit::All, Vec::new(), 0, false);
    while i < rule.len() {
        let word = rule[i].as_str();
        let value = rule.get(i + 1).map_or("", String::as_str);
        i += 2;
        let one = [value];
        let many: Vec<&str> = value.split(',').collect();
        let found = match word {
            "!" => {
                not = true;
                i -= 1;
                continue;
            }
            "-m" | "--comment" | "--reject-with" | "--log-prefix" | "--log-level" => continue,
            "-j" | "-g" => {
                let (verdict, to) = match value {
                    "ACCEPT" => ("accept", ""),
                    "DROP" | "REJECT" => ("drop", ""),
                    "RETURN" => ("return", ""),
                    "NFQUEUE" | "QUEUE" | "TPROXY" => ("queue", ""),
                    "LOG" | "NFLOG" | "MARK" | "CONNMARK" | "AUDIT" | "TRACE" | "CT" | "TCPMSS" | "SET" => ("", ""),
                    chain => (if word == "-g" { "goto" } else { "jump" }, chain),
                };
                then.push((Fit::All, verdict.to_string(), to.to_string()));
                continue;
            }
            "-p" if value == "icmp" || value == "icmpv6" || value == "ipv6-icmp" => Fit::No,
            "-p" => holds("proto", &one, at),
            "-i" => holds("iif", &[&value.replace('+', "*")], at),
            "--dport" | "--dports" => holds("port", &many, at),
            "--sport" | "--sports" | "-s" | "-d" | "--src-range" | "--dst-range" | "--limit" => Fit::Some,
            "--limit-burst" => continue,
            "--ctstate" | "--state" => Fit::when(many.contains(&"NEW")),
            "--dst-type" => Fit::when(many.contains(&["LOCAL", "BROADCAST", "MULTICAST"][at.kind as usize])),
            "--src-type" => Fit::Some,
            "--pkt-type" => Fit::when(value == ["unicast", "broadcast", "multicast"][at.kind as usize]),
            _ => {
                // What it takes can't be known, so it ends where the next option starts.
                i -= 1;
                while rule.get(i).is_some_and(|w| !w.starts_with('-') && w != "!") {
                    i += 1;
                }
                Fit::Unclear
            }
        };
        fit = fit.min(if std::mem::take(&mut not) { found.not() } else { found });
    }
    (fit, then)
}

/// The links that others can come in over: those that are up and lead out of this computer, and
/// not those to its own containers.
pub fn links() -> Vec<String> {
    let all = fs::read_dir("/sys/class/net").into_iter().flatten().flatten();
    let outside = all.filter(|link| {
        let file = |name: &str| fs::read_to_string(link.path().join(name)).unwrap_or_default();
        // A card, or a tunnel to other computers.
        let leads_out = link.path().join("device").exists() || file("type").trim() == "65534";
        leads_out && file("operstate").trim() != "down"
    });
    outside.filter_map(|link| link.file_name().into_string().ok()).collect()
}

/// The rules as the kernel's tools list them. Only root gets them.
pub fn list() -> io::Result<String> {
    let run = |program: &str, args: &[&str]| -> io::Result<Option<String>> {
        let path = OsString::from("/usr/sbin:/usr/bin:/sbin:/bin");
        let out = Command::new(program).args(args).env("PATH", path).stdin(Stdio::null()).output();
        match out {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(out) if out.status.success() => Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned())),
            Ok(_) => Err(io::Error::other(format!("{program} could not list the rules"))),
        }
    };
    let mut out = String::new();
    let mut listed = false;
    if let Some(rules) = run("nft", &["-n", "-y", "list", "ruleset"])? {
        out += "#rasd nft\n";
        out += &rules;
        listed = true;
    }
    for (part, program, old, names) in
        [("iptables", "iptables-save", "iptables-legacy-save", "/proc/net/ip_tables_names"), ("ip6tables", "ip6tables-save", "ip6tables-legacy-save", "/proc/net/ip6_tables_names")]
    {
        out += &format!("#rasd {part}\n");
        if let Some(rules) = run(program, &["-t", "filter"])? {
            out += &rules;
            listed = true;
        }
        // Rules of the old kind, next to those of the new one.
        if fs::read_to_string(names).is_ok_and(|n| n.lines().any(|l| l == "filter")) {
            out += &run(old, &["-t", "filter"])?.ok_or_else(|| io::Error::other(format!("{old} is missing")))?;
        }
    }
    if !listed {
        return Err(io::Error::other("neither nft nor iptables is installed"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether another computer on the Wi-Fi gets to a port, over IPv4 and over IPv6.
    fn reach(rules: &Firewall, tcp: bool, port: u16) -> [Access; 2] {
        ["0.0.0.0", "fe80::1"].map(|a| rules.access(tcp, port, a.parse().unwrap(), &["wlan0".into()]))
    }

    fn nft(input: &str, more: &str) -> Firewall {
        Firewall::parse(&format!("#rasd nft\ntable inet filter {{\n{more}\tchain input {{\n\t\ttype filter hook input priority 0; {input}\n\t}}\n}}\n"))
    }

    const CLOSED: [Access; 2] = [Access::Blocked; 2];
    const OPEN: [Access; 2] = [Access::Open; 2];

    #[test]
    fn lets_in_what_the_rules_name() {
        let rules = nft(
            "policy drop;\n\t\tct state vmap { 0x1 : drop, 0x2 : accept, 0x4 : accept }\n\t\tct state 0x2,0x4 accept\n\t\tiif \"lo\" accept\n\t\t\
             iifname \"docker0\" accept\n\t\ttcp dport @web counter packets 3 bytes 180 accept\n\t\tudp dport != 1-9000 ip saddr 10.0.0.0/8 accept\n\t\t\
             jump more\n\t\tmeta pkttype 0 limit rate 5/second burst 5 packets reject with icmpx 3",
            "\tset web {\n\t\ttype inet_service\n\t\tflags interval\n\t\telements = { 80, 443,\n\t\t\t     8000-8100 }\n\t}\n\tchain more {\n\t\tiifname vmap { \"wlan0\" : goto wifi }\n\t}\n\tchain wifi {\n\t\tmeta nfproto 2 tcp dport 22 accept\n\t}\n",
        );
        for port in [80, 443, 8050] {
            assert_eq!(reach(&rules, true, port), OPEN, "{port}");
        }
        assert_eq!(reach(&rules, true, 22), [Access::Open, Access::Blocked]);
        assert_eq!(reach(&rules, true, 9999), CLOSED);
        // A rule for TCP says nothing of UDP, also when it is turned around.
        assert_eq!(reach(&rules, false, 80), CLOSED);
        assert_eq!(reach(&rules, false, 9999), [Access::Open, Access::Blocked]);
        assert_eq!(rules.on(&["wlan0".into()]), Some(true));
    }

    #[test]
    fn says_when_it_cant_tell() {
        let rules = nft("policy drop;\n\t\tmeta mark 0x00000001 tcp dport 22 accept", "");
        assert_eq!(reach(&rules, true, 22), [Access::Unknown; 2]);
        assert_eq!(reach(&rules, true, 23), CLOSED);
        // Dropping some senders is no firewall, and neither is none at all.
        assert_eq!(nft("policy accept;\n\t\tip saddr 1.2.3.4 drop", "").on(&[]), Some(false));
        assert_eq!(Firewall::parse("#rasd nft\n").on(&[]), Some(false));
        // Every chain that sees what comes in has to let it in.
        let two = "table ip a {\n\tchain b {\n\t\ttype filter hook input priority 9; policy accept;\n\t\ttcp dport 22 drop\n\t}\n}\n";
        let both = Firewall::parse(&format!("#rasd nft\ntable inet c {{\n\tchain d {{\n\t\ttype filter hook input priority 0; policy accept;\n\t}}\n}}\n{two}"));
        assert_eq!(reach(&both, true, 22), [Access::Blocked, Access::Open]);
    }

    /// As ufw sets it up, which iptables lists. nft's listing of the same table hides what the
    /// rules test, so it is left out.
    #[test]
    fn reads_iptables_own_listing() {
        let listing = "*filter\n:INPUT DROP [0:0]\n:user - [0:0]\n-A INPUT -i lo -j ACCEPT\n\
            -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -j user\n\
            -A user -p tcp -m tcp --dport 22 -m recent --update --seconds 30 --hitcount 6 -j DROP\n\
            -A user -p tcp -m tcp --dport 22 -j ACCEPT\n\
            -A user -p tcp -m multiport --dports 80,8000:8100 -m comment --comment \"web, and more\" -j ACCEPT\n\
            -A user -s 10.0.0.0/8 -p udp -m udp --dport 53 -j ACCEPT\n\
            -A user -m limit --limit 3/min -j LOG --log-prefix \"[UFW BLOCK] \"\n-A user -j REJECT --reject-with icmp-port-unreachable\nCOMMIT\n";
        let hidden = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority 0; policy drop;\n\t\txt match \"conntrack\" accept\n\t}\n}\n";
        let rules = Firewall::parse(&format!("#rasd nft\n{hidden}#rasd iptables\n{listing}#rasd ip6tables\n"));
        for port in [22, 80, 8050] {
            assert_eq!(reach(&rules, true, port)[0], Access::Open, "{port}");
        }
        assert_eq!(reach(&rules, false, 53)[0], Access::Open);
        assert_eq!(reach(&rules, true, 23)[0], Access::Blocked);
        // Nothing was set up for IPv6 here.
        assert_eq!(reach(&rules, true, 23)[1], Access::Open);
    }
}
