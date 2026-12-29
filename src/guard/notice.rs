use super::cause::{Cause, Suspect};
use super::{Finding, connect, log, plain, say, secrets, shell, write_private};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

const OWED: &str = "owed";
const PINS: &str = "pins";
const LEARNED: &str = "learned";
const ASKED: &str = "asked";
const KEPT: usize = 200;

static HOLDING: AtomicBool = AtomicBool::new(false);
static LOCK: Mutex<()> = Mutex::new(());

pub fn holding(yes: bool) {
    HOLDING.store(yes, Ordering::Relaxed);
}

pub fn holds() -> bool {
    HOLDING.load(Ordering::Relaxed)
}

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn lines(dir: &Path, name: &str) -> Vec<String> {
    fs::read_to_string(dir.join("guard").join(name)).unwrap_or_default().lines().map(String::from).collect()
}

fn put(dir: &Path, name: &str, lines: &[String]) -> io::Result<()> {
    let from = lines.len().saturating_sub(KEPT);
    let text: String = lines[from..].iter().map(|l| format!("{l}\n")).collect();
    write_private(&dir.join("guard").join(name), &text)
}

fn add(dir: &Path, name: &str, line: String) -> io::Result<()> {
    let _held = lock();
    let mut all = lines(dir, name);
    all.push(line);
    put(dir, name, &all)
}

pub fn ask(dir: &Path, number: u64, ts: i64) -> io::Result<()> {
    let mut file = fs::OpenOptions::new().append(true).create(true).mode(0o600).open(dir.join("guard").join(ASKED))?;
    file.write_all(format!("{number}\t{ts}\n").as_bytes())
}

pub fn take_asked(dir: &Path) -> Vec<(u64, i64)> {
    let taken = format!("{ASKED}.taken");
    if fs::rename(dir.join("guard").join(ASKED), dir.join("guard").join(&taken)).is_err() {
        return Vec::new();
    }
    lines(dir, &taken).iter().filter_map(|l| l.split_once('\t')).filter_map(|(n, ts)| Some((n.parse().ok()?, ts.parse().ok()?))).collect()
}

fn key(f: &Finding) -> String {
    format!("{}\t{}\t{}", f.ts, f.check, plain(&f.text))
}

static KEPT_HERE: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());

fn here() -> MutexGuard<'static, Vec<(PathBuf, String)>> {
    KEPT_HERE.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grade {
    Plain,
    Strong,
    Urgent,
}

pub type Doers = Vec<(i32, u64)>;

static GRADES: Mutex<VecDeque<(PathBuf, String, Grade, Doers)>> = Mutex::new(VecDeque::new());

fn grades() -> MutexGuard<'static, VecDeque<(PathBuf, String, Grade, Doers)>> {
    GRADES.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn grade(dir: &Path, f: &Finding, grade: Grade, doers: Doers) {
    if grade == Grade::Plain {
        return;
    }
    let entry = (dir.into(), key(f), grade, doers);
    let mut all = grades();
    if all.len() >= KEPT {
        all.pop_front();
    }
    all.push_back(entry);
}

pub fn take_grade(dir: &Path, f: &Finding) -> (Grade, Doers) {
    let key = key(f);
    let mut all = grades();
    let at = all.iter().position(|g| g.0 == dir && g.1 == key);
    at.and_then(|i| all.remove(i)).map_or((Grade::Plain, Vec::new()), |g| (g.2, g.3))
}

pub fn owe(dir: &Path, f: &Finding) -> io::Result<()> {
    let mut kept = here();
    if kept.len() >= KEPT {
        return Err(io::Error::other("too many notifications are waiting"));
    }
    kept.push((dir.into(), key(f)));
    drop(kept);
    if let Err(e) = add(dir, OWED, key(f)) {
        say(&format!("can't write down a waiting notification: {e}"));
    }
    Ok(())
}

pub fn owed(dir: &Path) -> Vec<Finding> {
    let mut all = lines(dir, OWED);
    for (_, line) in here().iter().filter(|k| k.0 == dir) {
        if !all.contains(line) {
            all.push(line.clone());
        }
    }
    let read = |l: &String| {
        let mut parts = l.splitn(3, '\t');
        Some(Finding { ts: parts.next()?.parse().ok()?, check: parts.next()?.into(), text: parts.next()?.into() })
    };
    all.iter().filter_map(read).collect()
}

pub fn settle(dir: &Path, f: &Finding) -> bool {
    let gone = key(f);
    let mut kept = here();
    let held = kept.len();
    kept.retain(|k| k.0 != dir || k.1 != gone);
    let mut found = kept.len() != held;
    drop(kept);
    let _held = lock();
    let mut all = lines(dir, OWED);
    let before = all.len();
    all.retain(|l| *l != gone);
    if all.len() != before {
        let _ = put(dir, OWED, &all);
        found = true;
    }
    found
}

fn state(path: &str) -> Option<String> {
    let m = fs::metadata(path).ok().filter(|m| m.is_file())?;
    let odd = path.contains(['\t', '\n', '|']);
    (!odd).then(|| format!("{path}|{}:{}:{}:{}.{}:{}.{}", m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()))
}

fn named(text: &str) -> impl Iterator<Item = &str> {
    text.split_whitespace().map(|w| w.trim_matches(|c: char| "()[]\"'`,:;.".contains(c))).filter(|w| w.starts_with('/'))
}

pub fn pins(suspect: Option<&Suspect>, text: &str) -> Option<String> {
    let mut all: Vec<String> = named(text).filter_map(state).collect();
    if let Some(suspect) = suspect {
        let path = Cause::read(suspect)?.path?;
        let name = secrets::file_name(&path);
        if secrets::is_copier(&path) || secrets::reads_all(&path) {
            return None;
        }
        all.push(state(&path)?);
        if shell::is_shell(name) || connect::is_interpreter(&path) {
            all.push(state(&suspect.script.as_ref()?.0)?);
        }
    }
    all.sort();
    all.dedup();
    (!all.is_empty()).then(|| all.join("\t"))
}

fn act(check: &str, text: &str, pins: &str) -> String {
    format!("{check}\t{}\t{pins}", plain(text))
}

pub fn pin(dir: &Path, f: &Finding, pins: &str) -> io::Result<()> {
    add(dir, PINS, format!("{}\t{}", key(f), pins))
}

pub fn learn(dir: &Path, f: &Finding) -> io::Result<bool> {
    let _held = lock();
    let start = format!("{}\t", key(f));
    let Some(pins) = lines(dir, PINS).iter().find_map(|l| l.strip_prefix(&start).map(String::from)) else { return Ok(false) };
    let act = act(&f.check, &f.text, &pins);
    let mut all = lines(dir, LEARNED);
    if all.iter().any(|l| l.splitn(3, '\t').nth(2) == Some(&act)) {
        return Ok(true);
    }
    let id = all.iter().filter_map(|l| l.split('\t').next()?.parse::<u64>().ok()).max().unwrap_or(0) + 1;
    all.push(format!("{id}\t{}\t{act}", log::short(&plain(&f.text), 300)));
    put(dir, LEARNED, &all)?;
    Ok(true)
}

pub fn knows(dir: &Path, check: &str, text: &str, pins: &str) -> bool {
    let act = act(check, text, pins);
    lines(dir, LEARNED).iter().any(|l| l.splitn(3, '\t').nth(2) == Some(&act))
}

pub fn learned(dir: &Path) -> Vec<(u64, String)> {
    let read = |l: &String| {
        let mut parts = l.splitn(3, '\t');
        Some((parts.next()?.parse().ok()?, parts.next()?.to_string()))
    };
    lines(dir, LEARNED).iter().filter_map(read).collect()
}

pub fn forget(dir: &Path, id: u64) -> io::Result<bool> {
    let _held = lock();
    let mut all = lines(dir, LEARNED);
    let before = all.len();
    all.retain(|l| l.split('\t').next() != Some(&id.to_string()));
    let found = all.len() != before;
    if found {
        put(dir, LEARNED, &all)?;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learns_one_act_of_one_file_and_no_more() {
        let dir = std::env::temp_dir().join(format!("rasd-notice-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("guard")).unwrap();
        let file = dir.join("unit");
        fs::write(&file, "a").unwrap();
        let text = format!("Changed service: {}", file.display());
        let f = Finding { ts: 1, check: "Startup".into(), text: text.clone() };
        let first = pins(None, &text).unwrap();
        assert!(!learn(&dir, &f).unwrap());
        pin(&dir, &f, &first).unwrap();
        owe(&dir, &f).unwrap();
        assert_eq!(owed(&dir).len(), 1);
        settle(&dir, &f);
        assert!(owed(&dir).is_empty());
        assert!(learn(&dir, &f).unwrap());
        assert!(knows(&dir, "Startup", &text, &first));
        assert!(!knows(&dir, "Secrets", &text, &first));
        fs::write(&file, "bb").unwrap();
        assert!(!knows(&dir, "Startup", &text, &pins(None, &text).unwrap()));
        assert!(forget(&dir, learned(&dir)[0].0).unwrap());
        assert!(!knows(&dir, "Startup", &text, &first));
        assert_eq!(pins(None, "nothing to pin"), None);
        let _ = fs::remove_dir_all(&dir);
    }
}
