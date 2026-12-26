//! Which name an address was looked up by. The system's own resolver, systemd-resolved, tells what
//! it answers to whoever its rules let listen. So nothing is asked over the network, and programs
//! that look names up by themselves, as browsers can, are not covered.

use super::counters::Talk;
use crate::container::connect;
use crate::guard::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

const SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
/// It never asks for a password: without a rule that allows it, the answer is just no.
const ASK: &[u8] = b"{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"more\":true}\0";
/// Seconds until the next try after a no.
const AGAIN: f64 = 300.0;
/// Addresses whose names are remembered, in case something connects to them.
const REMEMBERED: usize = 8192;
/// Names that are kept for one address. Large hosts put many sites behind each.
const EACH: usize = 6;
/// Names of one address that are read back from the history.
const KNOWN: usize = 64;
const LONGEST_ANSWER: usize = 1 << 20;

/// Hears the names, and writes down those of addresses that something talked to.
pub struct Listener {
    socket: PathBuf,
    stream: Option<UnixStream>,
    try_at: f64,
    unread: Vec<u8>,
    /// The latest name last.
    heard: HashMap<IpAddr, Vec<String>>,
    order: VecDeque<IpAddr>,
    /// What today's file has.
    written: HashSet<(IpAddr, String)>,
    file: PathBuf,
}

impl Default for Listener {
    fn default() -> Self {
        Self::new(SOCKET)
    }
}

impl Listener {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Listener {
            socket: socket.into(),
            stream: None,
            try_at: 0.0,
            unread: Vec::new(),
            heard: HashMap::new(),
            order: VecDeque::new(),
            written: HashSet::new(),
            file: PathBuf::new(),
        }
    }

    /// Takes in what was looked up since the last call, without waiting. `now` is in seconds.
    pub fn listen(&mut self, now: f64) {
        if self.stream.is_none() {
            if now < self.try_at {
                return;
            }
            self.try_at = now + AGAIN;
            self.unread.clear();
            self.stream = connect(&self.socket).ok().and_then(|mut s| {
                s.set_nonblocking(true).ok()?;
                s.write_all(ASK).ok()?;
                Some(s)
            });
        }
        let Some(stream) = &mut self.stream else { return };
        let mut buffer = [0; 16384];
        // A busy resolver must not keep the recorder from its other work.
        let mut open = true;
        for _ in 0..64 {
            match stream.read(&mut buffer) {
                Ok(n) if n > 0 => self.unread.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                _ => {
                    open = false;
                    break;
                }
            }
        }
        let end = self.unread.iter().rposition(|b| *b == 0).map_or(0, |i| i + 1);
        let whole: Vec<u8> = self.unread.drain(..end).collect();
        for message in whole.split(|b| *b == 0).filter(|m| !m.is_empty()) {
            let message = String::from_utf8_lossy(message);
            match answer(&message) {
                Some((name, addrs)) => addrs.into_iter().for_each(|a| self.hear(a, &name)),
                None => open = false,
            }
        }
        if !open || self.unread.len() > LONGEST_ANSWER {
            self.stream = None;
        }
    }

    fn hear(&mut self, addr: IpAddr, name: &str) {
        let addr = addr.to_canonical();
        if !is_name(name) || addr.is_loopback() || addr.is_unspecified() {
            return;
        }
        let names = self.heard.entry(addr).or_insert_with(|| {
            self.order.push_back(addr);
            Vec::new()
        });
        latest(names, name, EACH);
        if self.order.len() > REMEMBERED {
            self.order.pop_front().and_then(|old| self.heard.remove(&old));
        }
    }

    /// Writes the names of the addresses in `talks` to the file of the day in `dir`, which holds
    /// the history.
    pub fn note(&mut self, dir: &Path, day: &str, talks: &[Talk]) -> io::Result<()> {
        let file = folder(dir).join(day);
        if self.file != file {
            (self.file, self.written) = (file, HashSet::new());
        }
        let mut new = String::new();
        let mut added = Vec::new();
        for addr in talks.iter().map(|t| t.peer.addr).collect::<HashSet<_>>() {
            for name in self.heard.get(&addr).into_iter().flatten() {
                let key = (addr, name.clone());
                if !self.written.contains(&key) {
                    new += &format!("{addr}\t{name}\n");
                    added.push(key);
                }
            }
        }
        if new.is_empty() {
            return Ok(());
        }
        DirBuilder::new().recursive(true).mode(0o700).create(folder(dir))?;
        let mut f = OpenOptions::new().append(true).create(true).mode(0o600).open(&self.file)?;
        f.write_all(new.as_bytes())?;
        self.written.extend(added);
        Ok(())
    }
}

/// Deletes the files of days before `day`.
pub fn expire(dir: &Path, day: &str) -> io::Result<()> {
    for f in files(dir)?.into_iter().filter(|f| f.file_name().is_some_and(|n| n < day)) {
        fs::remove_file(f)?;
    }
    Ok(())
}

fn folder(dir: &Path) -> PathBuf {
    dir.join("names")
}

/// The files with names, oldest first.
fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(folder(dir)) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut files = entries.map(|e| Ok(e?.path())).collect::<io::Result<Vec<_>>>()?;
    files.sort();
    Ok(files)
}

/// The name that was looked up and its addresses, or nothing if the resolver says no.
fn answer(message: &str) -> Option<(String, Vec<IpAddr>)> {
    let (mut asked, mut first, mut addrs, mut refused) = (String::new(), None, HashMap::new(), false);
    json::walk(message, &mut |way, value| {
        let way: Vec<&str> = way.iter().map(String::as_str).collect();
        match way[..] {
            ["error"] => refused = true,
            ["parameters", "question", "0", "name"] => asked = value.into(),
            // What the program asked for, before one name led to another.
            ["parameters", "collectedQuestions", "0", "name"] => first = Some(value.to_string()),
            ["parameters", "answer", i, "rr", "address", _] => {
                let bytes: &mut Vec<u8> = addrs.entry(i.to_string()).or_default();
                bytes.extend(value.parse::<u8>().ok());
            }
            _ => {}
        }
    });
    let addrs = addrs.into_values().filter_map(|b: Vec<u8>| match b.len() {
        4 => <[u8; 4]>::try_from(b).ok().map(IpAddr::from),
        _ => <[u8; 16]>::try_from(b).ok().map(IpAddr::from),
    });
    (!refused).then(|| (first.unwrap_or(asked).to_lowercase(), addrs.collect()))
}

/// Names come from outside, and are shown in a terminal.
fn is_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
    (1..=253).contains(&name.len()) && name.bytes().all(plain)
}

/// Puts a name last, which is where the latest one is.
fn latest(names: &mut Vec<String>, name: &str, most: usize) {
    if names.last().is_some_and(|n| n == name) {
        return;
    }
    names.retain(|n| n != name);
    names.push(name.into());
    if names.len() > most {
        names.remove(0);
    }
}

/// The names of addresses, as they were written down.
#[derive(Default)]
pub struct Names {
    /// The latest name last.
    all: HashMap<IpAddr, Vec<String>>,
    /// How much of each file was read.
    read: HashMap<PathBuf, u64>,
}

impl Names {
    /// Reads what is new.
    pub fn refresh(&mut self, dir: &Path) -> io::Result<()> {
        for path in files(dir)? {
            let had = self.read.get(&path).copied().unwrap_or(0);
            let mut file = fs::File::open(&path)?;
            if file.metadata()?.len() <= had {
                continue;
            }
            let mut text = Vec::new();
            file.seek(SeekFrom::Start(had))?;
            file.read_to_end(&mut text)?;
            // The last line may still be being written.
            text.truncate(text.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1));
            for line in String::from_utf8_lossy(&text).lines() {
                if let Some((addr, name)) = line.split_once('\t')
                    && let Ok(addr) = addr.parse()
                    && is_name(name)
                {
                    latest(self.all.entry(addr).or_default(), name, KNOWN);
                }
            }
            self.read.insert(path, had + text.len() as u64);
        }
        Ok(())
    }

    /// The name that an address was last looked up by.
    pub fn of(&self, addr: IpAddr) -> Option<&str> {
        self.all.get(&addr)?.last().map(String::as_str)
    }

    /// All of its names that are known, the latest first.
    pub fn all_of(&self, addr: IpAddr) -> impl Iterator<Item = &str> {
        self.all.get(&addr).into_iter().flatten().rev().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::counters::Peer;
    use std::os::unix::net::UnixListener;

    #[test]
    fn hears_and_keeps_names() {
        let dir = std::env::temp_dir().join(format!("rasd-names-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("socket");
        let server = UnixListener::bind(&socket).unwrap();
        let mut l = Listener::new(&socket);
        l.listen(0.0);
        let (mut s, _) = server.accept().unwrap();
        let mut asked = vec![0; ASK.len()];
        s.read_exact(&mut asked).unwrap();
        assert_eq!(asked, ASK);
        let say = |s: &mut UnixStream, text: &str| s.write_all(text.as_bytes()).unwrap();
        say(&mut s, "{\"parameters\":{\"ready\":true},\"continues\":true}\0");
        let of = |name: &str, more: &str, addr: &str| format!(
            r#"{{"parameters":{{"state":"success","question":[{{"class":1,"type":1,"name":"{name}"}}],{more}
            "answer":[{{"rr":{{"key":{{"type":5,"name":"x"}},"name":"y.example"}},"raw":"A"}},
            {{"rr":{{"key":{{"type":1,"name":"y.example"}},"address":[{addr}]}},"raw":"A","ifindex":3}}]}},"continues":true}}"#
        ) + "\0";
        say(&mut s, &of("old.example", "", "203,0,113,7"));
        let whole = of("y.example", r#""collectedQuestions":[{"class":1,"type":1,"name":"Shop.example"}],"#, "203,0,113,7");
        let (start, end) = whole.split_at(150);
        say(&mut s, start);
        l.listen(1.0);
        assert_eq!(l.heard.len(), 1);
        say(&mut s, end);
        say(&mut s, &of("six.example", "", "32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1"));
        say(&mut s, &of("bad\\u001b[31m", "", "203,0,113,9"));
        l.listen(2.0);
        assert_eq!(l.heard.len(), 2);

        // Only what something talked to is written, and once a day.
        let talk = |addr: &str| Talk {
            app: "a".into(),
            peer: Peer { addr: addr.parse().unwrap(), port: 443, udp: false, incoming: false },
            bytes: [1, 1],
        };
        let mut names = Names::default();
        for _ in 0..2 {
            l.note(&dir, "2026-01-02", &[talk("203.0.113.7"), talk("203.0.113.8")]).unwrap();
            names.refresh(&dir).unwrap();
        }
        assert_eq!(fs::read_to_string(dir.join("names/2026-01-02")).unwrap().lines().count(), 2);
        let addr = "203.0.113.7".parse().unwrap();
        assert_eq!(names.of(addr), Some("shop.example"));
        assert_eq!(names.all_of(addr).collect::<Vec<_>>(), ["shop.example", "old.example"]);
        assert_eq!(names.of("2001:db8::1".parse().unwrap()), None);
        l.note(&dir, "2026-01-03", &[talk("2001:db8::1")]).unwrap();
        names.refresh(&dir).unwrap();
        assert_eq!(names.of("2001:db8::1".parse().unwrap()), Some("six.example"));
        expire(&dir, "2026-01-03").unwrap();
        assert_eq!(files(&dir).unwrap().len(), 1);

        // After a no, it waits before it asks again.
        say(&mut s, "{\"error\":\"io.systemd.InteractiveAuthenticationRequired\",\"parameters\":{}}\0");
        l.listen(3.0);
        assert!(l.stream.is_none());
        l.listen(4.0);
        assert!(l.stream.is_none());
        l.listen(4.0 + AGAIN);
        assert!(l.stream.is_some());
        fs::remove_dir_all(dir).unwrap();
    }
}
