//! How full the disks are, and whether one of them stops answering.

use crate::guard::{self, Finding};
use crate::{say, time};
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// The check that findings about disks belong to.
pub const CHECK: &str = "Disks";
/// How long nothing may come back from a disk, in seconds. One that spins may first have to start.
const HANG: f64 = 10.0;
const SPIN_UP: f64 = 30.0;
/// How far back to look for requests that are only counted as waiting, and never finish.
const USUAL: f64 = 60.0;
/// A look that comes later than this says nothing about what happened in between.
const LATE: f64 = 3.0;
/// More bytes than this in ten seconds, and the disk is only busy.
const BUSY: u64 = 10 << 20;
/// How often the recorder notes how full the disks are, and for how long it keeps that.
const NOTE_EVERY: i64 = 600;
const KEEP: i64 = 26 * 3600;

/// Room on one file system, in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Space {
    /// Where it is mounted.
    pub place: String,
    pub used: u64,
    pub free: u64,
}

impl Space {
    /// What programs may use, which is less than its size where some is kept for root.
    pub fn total(&self) -> u64 {
        self.used + self.free
    }

    pub fn share(&self) -> f64 {
        self.used as f64 / self.total().max(1) as f64
    }
}

/// Each file system on a disk of this computer. This can wait for a disk that doesn't answer.
pub fn spaces() -> Vec<Space> {
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    places(&mounts).into_iter().filter_map(space).collect()
}

fn space(place: String) -> Option<Space> {
    let path = CString::new(place.as_str()).ok()?;
    // SAFETY: `path` is NUL-terminated, and an all-zero `s` is valid and written by the call.
    let s = unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &mut s) == 0).then_some(s)?
    };
    let block = s.f_frsize as u64;
    let used = (s.f_blocks as u64).saturating_sub(s.f_bfree as u64) * block;
    Some(Space { place, used, free: s.f_bavail as u64 * block }).filter(|s| s.total() > 0)
}

/// Where the disks are mounted, one place for each. Those only for starting the computer and
/// those that are always full are left out.
fn places(mounts: &str) -> Vec<String> {
    let mut found: Vec<(&str, String)> = Vec::new();
    for line in mounts.lines() {
        let Some((left, right)) = line.split_once(" - ") else { continue };
        let Some(place) = left.split(' ').nth(4).map(unescape) else { continue };
        let mut right = right.split(' ');
        let (Some(kind), Some(source)) = (right.next(), right.next()) else { continue };
        let pool = kind == "zfs";
        let disk = pool || source.starts_with("/dev/") && !source.starts_with("/dev/loop");
        let boot = ["/boot", "/efi"].iter().any(|b| Path::new(&place).starts_with(b));
        if !disk || boot || ["squashfs", "iso9660", "udf", "erofs"].contains(&kind) {
            continue;
        }
        // Several parts of one file system can be mounted, and share its room.
        let source = if pool { source.split('/').next().unwrap_or(source) } else { source };
        match found.iter_mut().find(|f| f.0 == source) {
            Some(f) if f.1.len() > place.len() => f.1 = place,
            Some(_) => {}
            None => found.push((source, place)),
        }
    }
    found.sort_by(|a, b| a.1.cmp(&b.1));
    found.into_iter().map(|f| f.1).collect()
}

/// Spaces and a few others are written as `\040` in this file.
fn unescape(text: &str) -> String {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        let code = (*first == b'\\').then(|| tail.get(..3)).flatten();
        let code = code.and_then(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 8).ok());
        out.push(code.unwrap_or(*first));
        rest = if code.is_some() { &tail[3..] } else { tail };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What `/proc/diskstats` said about a disk at one moment.
#[derive(Clone, Copy, Debug, Default)]
struct Look {
    at: f64,
    /// Requests finished, the milliseconds they took together, and bytes moved.
    done: u64,
    took: u64,
    bytes: u64,
    waiting: u64,
}

struct Disk {
    limit: f64,
    /// The last few seconds.
    looks: VecDeque<Look>,
    /// How many requests were waiting in the last minute while nothing was wrong, and when.
    usual: VecDeque<(f64, u64)>,
    /// Since when more than usual wait, without an answer to any.
    since: Option<f64>,
    /// Whether it is known to hang right now.
    hangs: bool,
}

/// A disk that doesn't answer, or didn't for a while.
#[derive(Clone, Debug, PartialEq)]
pub struct Hang {
    pub disk: String,
    pub secs: f64,
    /// Whether it answers again.
    pub over: bool,
}

/// Notices when requests to a disk stay unanswered.
#[derive(Default)]
pub struct Hangs {
    disks: HashMap<String, Disk>,
}

impl Hangs {
    /// Reads how the disks are doing. Call it once a second.
    pub fn look(&mut self) -> Vec<Hang> {
        let text = fs::read_to_string("/proc/diskstats").unwrap_or_default();
        self.judge(&text, time::since_start(), |name| {
            let dir = Path::new("/sys/block").join(name);
            dir.join("device").exists().then(|| {
                let spins = fs::read_to_string(dir.join("queue/rotational")).is_ok_and(|r| r.trim() == "1");
                if spins { SPIN_UP } else { HANG }
            })
        })
    }

    /// `limit` tells how long a disk may take, and nothing for what isn't one.
    fn judge(&mut self, text: &str, at: f64, limit: impl Fn(&str) -> Option<f64>) -> Vec<Hang> {
        let mut found = Vec::new();
        for line in text.lines() {
            let mut words = line.split_whitespace().skip(2);
            let Some(name) = words.next() else { continue };
            let f: Vec<u64> = words.map(|w| w.parse().unwrap_or(0)).collect();
            let [reads, _, read, read_ms, writes, _, written, write_ms, waiting, ..] = f[..] else { continue };
            if !self.disks.contains_key(name) {
                let Some(limit) = limit(name) else { continue };
                self.disks.insert(name.into(), Disk::new(limit));
            }
            let Some(d) = self.disks.get_mut(name) else { continue };
            let look = Look {
                at, waiting, done: reads + writes, took: read_ms + write_ms, bytes: (read + written) * 512,
            };
            if let Some((secs, over)) = d.add(look) {
                found.push(Hang { disk: name.into(), secs, over });
            }
        }
        self.disks.retain(|_, d| d.looks.back().is_some_and(|l| l.at == at));
        found
    }
}

impl Disk {
    fn new(limit: f64) -> Self {
        Disk { limit, looks: VecDeque::new(), usual: VecDeque::new(), since: None, hangs: false }
    }

    /// Returns for how long the disk hasn't answered, and whether it does again.
    fn add(&mut self, look: Look) -> Option<(f64, bool)> {
        if self.looks.back().is_some_and(|l| look.at - l.at > LATE || look.done < l.done) {
            // The computer slept, or this is another disk with the same name.
            *self = Disk::new(self.limit);
        }
        let last = self.looks.back().copied();
        let answers = last.is_none_or(|l| l.done != look.done);
        let waits = self.usual.iter().map(|u| u.1).min().is_some_and(|usual| look.waiting > usual);
        // Since the last answer, every look saw more requests waiting than there usually are.
        self.since = waits.then(|| self.since.filter(|_| !answers).unwrap_or(look.at));
        if answers || !waits {
            self.usual.push_back((look.at, look.waiting));
            self.usual.retain(|u| look.at - u.0 < USUAL + self.limit);
        }
        self.looks.push_back(look);
        self.looks.retain(|l| look.at - l.at <= HANG);
        let secs = self.since.map_or(0.0, |since| look.at - since);
        if secs >= self.limit {
            self.hangs = true;
            return Some((secs, false));
        }
        let last = last?;
        let done = look.done - last.done;
        if done == 0 {
            return None;
        }
        // How long those took that were just answered.
        let each = look.took.saturating_sub(last.took) as f64 / 1000.0 / done as f64;
        let near = self.looks.front().map_or(look.bytes, |l| l.bytes);
        let hung = std::mem::take(&mut self.hangs) || each >= self.limit && look.bytes - near < BUSY;
        hung.then_some((each.max(self.limit), true))
    }
}

/// Whether nothing tells an SSD which blocks are free, which some need to stay fast.
fn never_trimmed(disk: &str) -> bool {
    let read = |name: &str| fs::read_to_string(Path::new("/sys/block").join(disk).join("queue").join(name));
    let is_ssd = read("rotational").is_ok_and(|r| r.trim() == "0")
        && read("discard_max_bytes").is_ok_and(|b| b.trim() != "0");
    let virtual_machine = fs::read_to_string("/proc/cpuinfo").is_ok_and(|c| c.contains(" hypervisor"));
    let timer = ["/etc", "/usr/lib"].iter().any(|d| {
        fs::symlink_metadata(Path::new(d).join("systemd/system/timers.target.wants/fstrim.timer")).is_ok()
    });
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let on_its_own = mounts.lines().any(|l| l.contains(" - zfs ") || l.contains(",discard"));
    is_ssd && !virtual_machine && Path::new("/run/systemd/system").exists() && !timer && !on_its_own
}

/// How full the disks were, oldest first: when, and where.
pub fn past(dir: &Path) -> Vec<(i64, Space)> {
    let text = fs::read_to_string(dir.join("storage")).unwrap_or_default();
    let line = |l: &str| {
        let mut f = l.splitn(4, '\t');
        let (ts, used, free) = (f.next()?.parse().ok()?, f.next()?.parse().ok()?, f.next()?.parse().ok()?);
        Some((ts, Space { place: f.next()?.into(), used, free }))
    };
    text.lines().filter_map(line).collect()
}

/// Adds how full the disks are now, and drops what is too old.
fn note(dir: &Path, now: i64) -> io::Result<()> {
    let mut all = past(dir);
    all.retain(|(ts, _)| (now - KEEP..now).contains(ts));
    // Tabs and line ends in a name would break the file.
    all.extend(spaces().into_iter().filter(|s| !s.place.contains(['\t', '\n'])).map(|s| (now, s)));
    let text: String =
        all.iter().map(|(ts, s)| format!("{ts}\t{}\t{}\t{}\n", s.used, s.free, s.place)).collect();
    let (path, new): (PathBuf, PathBuf) = (dir.join("storage"), dir.join("storage.new"));
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
    file.write_all(text.as_bytes())?;
    fs::rename(new, path)
}

/// Watches the disks on a thread of its own, because writing to one that hangs would wait for it.
pub fn start(dir: &Path, stop: &'static AtomicBool) -> io::Result<JoinHandle<()>> {
    let dir = dir.to_path_buf();
    let notes = dir.clone();
    // Asking a disk that hangs how full it is waits too. Nothing waits for this thread to end.
    std::thread::Builder::new().name("storage".into()).spawn(move || {
        let mut due = past(&notes).last().map_or(0, |p| p.0 + NOTE_EVERY);
        while !stop.load(Ordering::Relaxed) {
            let now = time::now();
            if !(due - NOTE_EVERY..due).contains(&now) {
                due = now + NOTE_EVERY;
                if let Err(e) = note(&notes, now) {
                    say(&format!("can't note how full the disks are: {e}"));
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    })?;
    std::thread::Builder::new().name("disks".into()).spawn(move || {
        let (mut hangs, mut told) = (Hangs::default(), HashMap::new());
        while !stop.load(Ordering::Relaxed) {
            for h in hangs.look() {
                let text = |secs: f64| {
                    let trim = if never_trimmed(&h.disk) { "; trim is not scheduled" } else { "" };
                    format!("{} gave no answer for {secs:.0} s{trim}", h.disk)
                };
                if !h.over {
                    // Before anything is written, which may have to wait for this very disk.
                    if told.insert(h.disk.clone(), h.secs).is_none() {
                        guard::notify(&Finding { ts: time::now(), check: CHECK.into(), text: text(h.secs) });
                    }
                    continue;
                }
                let secs = told.remove(&h.disk).unwrap_or(0.0).max(h.secs);
                if let Err(e) = guard::note(&dir, &Finding { ts: time::now(), check: CHECK.into(), text: text(secs) }) {
                    say(&format!("can't write a finding down: {e}"));
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_disks() {
        let mounts = "\
            43 1 0:30 /@ / rw shared:1 - btrfs /dev/mapper/root rw\n\
            44 1 0:30 /@home /home rw shared:1 - btrfs /dev/mapper/root rw\n\
            45 1 259:1 / /boot rw - vfat /dev/nvme0n1p1 rw\n\
            46 1 7:1 / /snap/x rw - squashfs /dev/loop1 ro\n\
            47 1 0:31 / /tmp rw - tmpfs tmpfs rw\n\
            48 1 8:1 / /run/media/me/My\\040Disk rw - ext4 /dev/sda1 rw\n\
            49 1 0:40 / /tank/a rw - zfs tank/a rw\n\
            50 1 0:41 / /tank rw - zfs tank rw\n\
            51 1 0:50 / /mnt/nas rw - nfs4 nas:/x rw\n";
        assert_eq!(places(mounts), ["/", "/run/media/me/My Disk", "/tank"]);
        assert!(spaces().iter().all(|s| s.share() <= 1.0));
    }

    /// Feeds looks a second apart, and returns what was said about the disk.
    fn feed(looks: impl IntoIterator<Item = (u64, u64, u64)>) -> Vec<(usize, f64, bool)> {
        let mut hangs = Hangs::default();
        let mut found = Vec::new();
        for (i, (done, took, waiting)) in looks.into_iter().enumerate() {
            let text = format!("259 0 nvme0n1 {done} 0 {done} {took} 0 0 0 0 {waiting} 0 0\n 7 0 loop0 1 1 1 1 1 1 1 1 9 1 1\n");
            let limit = |n: &str| (n == "nvme0n1").then_some(HANG);
            found.extend(hangs.judge(&text, i as f64, limit).into_iter().map(|h| (i, h.secs, h.over)));
        }
        found
    }

    #[test]
    fn notices_a_disk_that_hangs() {
        // It answers for 20 s, is silent for 14 s, and answers all at once.
        let calm = (0..20).map(|i| (i * 5, i * 5, 0));
        let found = feed(calm.clone().chain((0..14).map(|_| (95, 95, 3))).chain([(98, 95 + 3 * 14_000, 0), (99, 42_100, 0)]));
        assert_eq!(found.first(), Some(&(30, 10.0, false)));
        assert_eq!(found[3..], [(33, 13.0, false), (34, 14.0, true)]);
        // After any time without requests, and without keeping all of it.
        for idle in [1, 65, 5000] {
            let found = feed((0..idle).map(|_| (5, 5, 0)).chain((0..14).map(|_| (5, 5, 1))));
            assert_eq!((found.len(), found[0].1), (4, 10.0), "{idle}");
        }
        let mut disk = Disk::new(HANG);
        for at in 0..5000 {
            disk.add(Look { at: at as f64, done: 5, took: 5, waiting: 0, bytes: 0 });
        }
        assert!(disk.looks.len() + disk.usual.len() < 90);
        // One request that took long, though others came back meanwhile.
        let found = feed([(5, 5, 1), (6, 6, 1), (7, 30_006, 0)]);
        assert_eq!(found, [(2, 30.0, true)]);
    }

    #[test]
    fn leaves_other_disks_alone() {
        // Without requests, with one that is always counted, and with many that take a second.
        assert!(feed((0..90).map(|_| (5, 5, 0))).is_empty());
        assert!(feed((0..90).map(|_| (5, 5, 1))).is_empty());
        assert!(feed((0..90).map(|i| (5 + (i > 40) as u64, 5, 1))).is_empty());
        assert!(feed((0..90).map(|i| (i * 100, i * 100_000, 100))).is_empty());
    }
}
