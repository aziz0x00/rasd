//! What the guard found, what it already knows, and what it is able to check.
//!
//! A few small files in `guard/`, next to the history. They belong to the user, so malware with
//! the user's rights could edit them. Every finding is therefore also written to standard error,
//! which systemd keeps in a journal that only root can change.
//!
//! What means little by itself goes to a quiet list, which nobody is told about but anyone can read.

use super::cause::{self, Cause};
use super::Finding;
use crate::say;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Findings written per hour and check. Something that sets off thousands must neither fill the
/// disk nor drown out the other checks.
const MAX_PER_HOUR: usize = 50;
/// Findings remembered as reported. The oldest go first.
const MAX_REPORTED: usize = 5000;
/// The files with findings, and with what is too weak to be one.
const FINDINGS: &str = "findings";
const QUIET: &str = "quiet";
/// What would have been paused, if the guard paused anything.
const PAUSES: &str = "pauses";
/// The findings file is started anew above this size. One older file is kept.
const MAX_SIZE: u64 = 1 << 20;

pub fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let new = path.with_extension("new");
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
    f.write_all(text.as_bytes())?;
    f.sync_data()?;
    fs::rename(new, path)
}

/// Makes text safe to show in a terminal and to keep on one line.
pub fn plain(text: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    text.chars().map(|c| if hidden(c) { '?' } else { c }).collect()
}

/// Shortens text to at most `max` characters.
pub fn short(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &text[..i]),
        None => text.to_string(),
    }
}

/// Reads a whole file, and never waits: a pipe put in its place would hold the guard for good.
pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a file"));
    }
    let mut data = Vec::new();
    io::Read::read_to_end(&mut file, &mut data)?;
    Ok(data)
}

/// What the guard has seen before, by kind and name.
pub struct Memory {
    path: PathBuf,
    map: BTreeMap<(String, String), String>,
    changed: bool,
}

impl Memory {
    fn open(path: PathBuf) -> io::Result<Self> {
        let text = match read_file(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            text => text?,
        };
        let mut map = BTreeMap::new();
        for line in String::from_utf8_lossy(&text).lines() {
            let mut f = line.splitn(3, '\t');
            if let (Some(kind), Some(name), Some(value)) = (f.next(), f.next(), f.next()) {
                map.insert((kind.to_string(), name.to_string()), value.to_string());
            }
        }
        Ok(Memory { path, map, changed: false })
    }

    pub fn get(&self, kind: &str, name: &str) -> Option<&str> {
        self.map.get(&(kind.to_string(), plain(name))).map(String::as_str)
    }

    pub fn set(&mut self, kind: &str, name: &str, value: &str) {
        let (key, value) = ((kind.to_string(), plain(name)), plain(value));
        if self.map.get(&key) != Some(&value) {
            self.map.insert(key, value);
            self.changed = true;
        }
    }

    pub fn remove(&mut self, kind: &str, name: &str) {
        self.changed |= self.map.remove(&(kind.to_string(), plain(name))).is_some();
    }

    pub fn names(&self, kind: &str) -> Vec<String> {
        self.map.keys().filter(|k| k.0 == kind).map(|k| k.1.clone()).collect()
    }

    /// Remembers that something was reported.
    pub fn set_reported(&mut self, key: &str, ts: i64) {
        self.remember("reported", key, ts);
    }

    /// Keeps a key of one kind, of which only the newest stay.
    pub fn remember(&mut self, kind: &str, key: &str, ts: i64) {
        self.set(kind, key, &ts.to_string());
        let mut all: Vec<(i64, String)> = Vec::new();
        for (k, v) in self.map.iter().filter(|(k, _)| k.0 == kind) {
            all.push((v.parse().unwrap_or(0), k.1.clone()));
        }
        if all.len() > MAX_REPORTED {
            all.sort();
            all[..MAX_REPORTED / 10].iter().for_each(|(_, k)| self.remove(kind, k));
        }
    }

    pub fn save(&mut self) -> io::Result<()> {
        if self.changed {
            let text: String = self.map.iter().map(|((k, n), v)| format!("{k}\t{n}\t{v}\n")).collect();
            write_private(&self.path, &text)?;
            self.changed = false;
        }
        Ok(())
    }
}

/// The guard's files.
pub struct Log {
    dir: PathBuf,
    pub memory: Memory,
    status: BTreeMap<String, String>,
    hour: i64,
    this_hour: HashMap<(&'static str, String), usize>,
}

impl Log {
    /// `dir` is the directory that also holds the history.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let dir = dir.join("guard");
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let memory = Memory::open(dir.join("known"))?;
        // What an earlier run was able to check says nothing about this one.
        let _ = fs::remove_file(dir.join("status"));
        Ok(Log { dir, memory, status: BTreeMap::new(), hour: 0, this_hour: HashMap::new() })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes a finding down, and returns whether there was still room for it this hour. Without
    /// room, it is found again later.
    pub fn add(&mut self, f: &Finding) -> io::Result<bool> {
        self.add_to(FINDINGS, f)
    }

    /// The same for the quiet list. It has room of its own, so filling it can't silence a finding.
    pub fn add_quiet(&mut self, f: &Finding) -> io::Result<bool> {
        self.add_to(QUIET, f)
    }

    /// The same for what would have been paused.
    pub fn add_pause(&mut self, f: &Finding) -> io::Result<bool> {
        self.add_to(PAUSES, f)
    }

    fn add_to(&mut self, list: &'static str, f: &Finding) -> io::Result<bool> {
        if f.ts / 3600 != self.hour {
            self.hour = f.ts / 3600;
            self.this_hour.clear();
        }
        let n = self.this_hour.entry((list, f.check.clone())).or_default();
        *n += 1;
        let text = match *n {
            n if n < MAX_PER_HOUR => plain(&f.text),
            MAX_PER_HOUR => "Too many findings of this kind. More of them are held back this hour.".to_string(),
            _ => return Ok(false),
        };
        let room = *n < MAX_PER_HOUR;
        write(&self.dir, list, f.ts, &f.check, &text)?;
        Ok(room)
    }

    /// Keeps the process that a finding is about.
    pub fn add_cause(&self, f: &Finding, cause: &Cause) -> io::Result<()> {
        append(&self.dir, cause::FILE, &cause.line(&format!("{}\t{}\t{}", f.ts, plain(&f.check), plain(&f.text))))
    }

    pub fn add_end(&self, cause: &Cause, ts: i64) -> io::Result<()> {
        append(&self.dir, cause::FILE, &cause.end_line(ts))
    }

    /// Says how far a check reaches right now. People see this next to the findings, so that
    /// silence is never taken for more than it is.
    pub fn status(&mut self, check: &str, text: String) {
        if self.status.get(check) != Some(&text) {
            self.status.insert(check.to_string(), text);
            let all: String =
                self.status.iter().map(|(k, v)| format!("{k}\t{}\n", plain(v))).collect();
            if let Err(e) = write_private(&self.dir.join("status"), &all) {
                say(&format!("can't write the guard's status: {e}"));
            }
        }
    }
}

fn write(dir: &Path, list: &str, ts: i64, check: &str, text: &str) -> io::Result<()> {
    // The journal's levels for a warning and for information.
    let level = if list == FINDINGS { 4 } else { 6 };
    say(&format!("<{level}>{check}: {text}"));
    if list != FINDINGS {
        return append(dir, list, &format!("{ts}\t{check}\t{text}\n"));
    }
    // An alert gets a number, by which it can be asked for. The guard and the watch over the disks
    // both write here.
    static NUMBERS: Mutex<()> = Mutex::new(());
    let _held = NUMBERS.lock();
    let n = read_in(dir, list)?.last().map_or(0, |f| f.0) + 1;
    append(dir, list, &format!("{ts}\t{check}\t{text}\t{n}\n"))
}

fn append(dir: &Path, name: &str, line: &str) -> io::Result<()> {
    let path = dir.join(name);
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_SIZE) {
        fs::rename(&path, dir.join(format!("{name}.old")))?;
    }
    let mut file = OpenOptions::new().append(true).create(true).mode(0o600).custom_flags(libc::O_NONBLOCK).open(path)?;
    file.write_all(line.as_bytes())
}

/// Writes down something that was found outside of the guard. `dir` is the directory of the history.
pub fn note(dir: &Path, f: &Finding) -> io::Result<()> {
    let dir = dir.join("guard");
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    write(&dir, FINDINGS, f.ts, &f.check, &plain(&f.text))
}

/// Reads the findings back, oldest first.
pub fn findings(dir: &Path) -> io::Result<Vec<Finding>> {
    Ok(numbered(dir)?.into_iter().map(|f| f.1).collect())
}

/// The findings with their numbers, oldest first.
pub fn numbered(dir: &Path) -> io::Result<Vec<(u64, Finding)>> {
    read_in(&dir.join("guard"), FINDINGS)
}

/// Reads back what was too weak to be a finding, oldest first.
pub fn quiet(dir: &Path) -> io::Result<Vec<Finding>> {
    Ok(read_in(&dir.join("guard"), QUIET)?.into_iter().map(|f| f.1).collect())
}

/// Writes down what came of a pause, from outside of the guard.
pub fn add_pause(dir: &Path, f: &Finding) -> io::Result<()> {
    append(&dir.join("guard"), PAUSES, &format!("{}\t{}\t{}\n", f.ts, plain(&f.check), plain(&f.text)))
}

/// Reads back what was paused or would have been, oldest first.
pub fn paused(dir: &Path) -> io::Result<Vec<Finding>> {
    Ok(read_in(&dir.join("guard"), PAUSES)?.into_iter().map(|f| f.1).collect())
}

fn read_in(dir: &Path, list: &str) -> io::Result<Vec<(u64, Finding)>> {
    let mut all = Vec::new();
    let mut n = 0;
    for name in [&format!("{list}.old"), list] {
        let text = match read_file(&dir.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            text => text?,
        };
        for line in String::from_utf8_lossy(&text).lines() {
            let mut f = line.splitn(4, '\t');
            if let (Some(ts), Some(check), Some(text)) = (f.next(), f.next(), f.next())
                && let Ok(ts) = ts.parse()
            {
                // Lines from before alerts had numbers are counted.
                n = f.next().and_then(|n| n.parse().ok()).unwrap_or(n + 1);
                all.push((n, Finding { ts, check: plain(check), text: plain(text) }));
            }
        }
    }
    Ok(all)
}

/// Each check, and how far it reached when the recorder last ran.
pub fn status(dir: &Path) -> io::Result<Vec<(String, String)>> {
    let text = match read_file(&dir.join("guard/status")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        text => text?,
    };
    let text = String::from_utf8_lossy(&text);
    Ok(text.lines().filter_map(|l| l.split_once('\t')).map(|(k, v)| (plain(k), plain(v))).collect())
}
