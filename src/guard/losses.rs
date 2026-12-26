//! Tells when a program deletes or overwrites many of the user's files within a minute, as what
//! encrypts them for ransom does, or what wipes them.
//!
//! The kernel notes each file that had lain there for a while, outside of folders for caches and
//! builds. Ordinary work does this to many files as well: a formatter, `git switch`, a folder
//! deleted by hand. So what counts is what is left of the files, and who did it.

use super::cause::Suspect;
use super::identity::{Id, is_packaged};
use super::opens::{Lent, Rights};
use super::reads::{self, Recent};
use super::secrets::file_name;
use super::{Guard, connect, identity, programs, ways};
use crate::time;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const CHECK: &str = "Lost files";
/// Files lost to one program within `WITHIN` seconds that are too many.
const MANY: usize = 100;
const WITHIN: f64 = 60.0;
/// Files of which it is looked at what is left.
const LOOKED_AT: usize = 12;
/// Letters for a file of which is told what they hold.
const START: usize = 4096;
/// File managers, whose deleting is by hand as well.
const MANAGERS: &[&str] = &["nautilus", "dolphin", "kioworker", "thunar", "Thunar", "nemo", "caja", "pcmanfm", "pcmanfm-qt", "yazi", "lf", "nnn", "mc"];
/// What runs the commands of a project.
const BUILDERS: &[&str] = &["make", "gmake", "ninja"];
/// These replace and delete many files as a part of their work. Judged by the program itself, as
/// what a package manager runs can be anybody's.
const KEEPERS: &[&str] = &[
    "git", "syncthing", "rsync", "restic", "borg", "jj", "hg", "pacman", "apt", "apt-get", "dpkg", "dnf", "zypper", "flatpak", "snap",
];

/// What one program did lately.
#[derive(Default)]
struct Group {
    lost: VecDeque<(f64, Lent)>,
    /// The processes in it that were told of, and when they last did it. Until they stop, they
    /// aren't told of again. Not by program, as one interpreter runs many scripts.
    told: HashMap<i32, f64>,
}

pub struct Losses {
    ring: Rights,
    home: PathBuf,
    /// Whether it was read before.
    reading: bool,
    /// By the process that stands for the program.
    groups: HashMap<i32, Group>,
}

/// What became of the files.
#[derive(Debug, Default, PartialEq, Eq)]
struct Left {
    /// Of those looked at, how many are gone, are there and hold what can be read, or hold what
    /// can't be told from noise.
    gone: usize,
    readable: usize,
    noise: usize,
}

impl Losses {
    pub fn new(kernel: &Path, home: &Path) -> Self {
        Losses { ring: Rights::lost(kernel), home: home.into(), reading: false, groups: HashMap::new() }
    }

    pub fn ring(&mut self) -> &mut crate::kernel::ring::Ring {
        self.ring.ring()
    }

    /// Whether as many wait to be looked at as may be too many.
    pub fn are_many(&mut self) -> bool {
        self.ring.ring().waiting() >= MANY as u64
    }

    /// Reads what was lost, before what started is read.
    pub fn take(&mut self) -> Option<Vec<Lent>> {
        let new = self.ring.read_all()?;
        // What was lost while nobody read can be the work of hours, and it isn't noted when it was.
        let first = !std::mem::replace(&mut self.reading, true);
        Some(if first { Vec::new() } else { new })
    }

    pub fn look(&mut self, g: &mut Guard, new: Option<Vec<Lent>>, recent: &Recent) {
        let Some(new) = new else {
            return g.log.status(CHECK, "off: needs rasd-setup".into());
        };
        let now = time::awake();
        for l in new {
            let parents = reads::chain(l.by.pid, &l.by.parents, recent);
            let group = self.groups.entry(reads::root_of(&parents, false)).or_default();
            if let Some(last) = group.told.get_mut(&l.by.pid) {
                *last = now;
                continue;
            }
            // One file can be opened and then deleted.
            let same = |o: &&mut (f64, Lent)| (o.1.by.device, o.1.by.inode) == (l.by.device, l.by.inode);
            match group.lost.iter_mut().rev().take(MANY).find(same) {
                Some(known) => known.1.by.erased |= l.by.erased,
                None => group.lost.push_back((now, l)),
            }
        }
        for (root, group) in &mut self.groups {
            while group.lost.front().is_some_and(|l| now - l.0 > WITHIN) {
                group.lost.pop_front();
            }
            if group.lost.len() >= MANY {
                // Unless it was the worst, it is judged again when as many more are lost.
                if let Some(by) = judge(g, *root, &group.lost, &self.home, recent) {
                    group.told.insert(by, now);
                }
                group.lost.clear();
            }
        }
        self.groups.retain(|_, group| {
            group.told.retain(|_, last| now - *last < WITHIN);
            !group.lost.is_empty() || !group.told.is_empty()
        });
        g.log.status(CHECK, format!("{MANY} or more of your files deleted or overwritten within a minute"));
    }
}

/// Returns the process, if it was told that it encrypts.
fn judge(g: &mut Guard, root: i32, lost: &VecDeque<(f64, Lent)>, home: &Path, recent: &Recent) -> Option<i32> {
    let own = |l: &&(f64, Lent)| !identity::is_container(l.1.by.root) || !l.1.places().is_empty();
    let lost: Vec<&Lent> = lost.iter().filter(own).map(|l| &l.1).collect();
    // The program that did most of it, as others that it isn't about can be among them.
    let mut times: HashMap<Id, usize> = HashMap::new();
    lost.iter().for_each(|l| *times.entry(l.by.exe).or_default() += 1);
    let most = times.into_iter().max_by_key(|t| t.1).filter(|t| t.1 * 2 >= MANY)?.0;
    let lost: Vec<&Lent> = lost.into_iter().filter(|l| l.by.exe == most).collect();
    let last = lost.last()?;
    let path = reads::opener(&last.by, recent)?;
    let path = path.trim_end_matches(" (deleted)").to_string();
    if g.allowed(&path) {
        return None;
    }
    let left = what_is_left(&lost);
    let looked = left.gone + left.readable + left.noise;
    let encrypts = left.noise > 0 && left.noise * 2 >= looked;
    // Text that is still text was worked on, as a formatter does.
    let edited = left.gone * 2 < looked || looked == 0;
    let packaged = is_packaged(&path);
    let is = |names: &[&str]| packaged && names.contains(&file_name(&path));
    let by_hand = is(MANAGERS) || by_hand(&path, last, recent);
    let common = common_folder(&lost);
    // Programs keep house in their own folders, most of which are hidden.
    let house = common.as_ref().and_then(|f| f.strip_prefix(home).ok()?.components().next()).is_some_and(|c| c.as_os_str().to_string_lossy().starts_with('.'));
    let doers = doers(&lost, root, recent);
    let vault = packaged && doers.iter().any(|p| super::pause::serves_files(*p));
    let folder = common.map(|f| format!(" in {}", f.display())).unwrap_or_default();
    let n = lost.len();
    let text = match encrypts {
        true => format!("{path} overwrote {n} of your files within a minute with what can't be read{folder}, as ransomware does"),
        false if edited => format!("{path} changed {n} of your files within a minute{folder}"),
        false => format!("{path} deleted {n} of your files within a minute{folder}"),
    };
    let doer = doers.first().copied().unwrap_or(last.by.pid);
    let suspect = reads::noted(recent, doer).cloned().unwrap_or_else(|| Suspect::of(doer));
    // By the process that did it, so that the next one to do so is told of as well. Encryption is
    // told of even after the same one was told of for deleting.
    let kind = if encrypts { "encrypted" } else { "lost" };
    let key = format!("{kind} {} {} {doer} {}", ways::steady(&path), super::boot(), suspect.start.unwrap_or(0));
    let ordinary = if encrypts { vault } else { edited || by_hand || house || is(KEEPERS) };
    if ordinary {
        g.blaming(suspect, |g| g.note(CHECK, &key, text));
        return None;
    }
    g.blaming(suspect, |g| {
        // Encryption by a tool of the user's own, such as an archive with a password, looks alike.
        g.asks = !by_hand && !is(KEEPERS) && g.pause(CHECK, &text, &doers);
        g.report(CHECK, &key, text);
        g.asks = false;
    });
    encrypts.then_some(last.by.pid)
}

/// Whether somebody typed the command that did this into a shell. All between the two must be from
/// packages, and nothing that runs a script, which can be anybody's.
fn by_hand(path: &str, last: &Lent, recent: &Recent) -> bool {
    let chain = reads::chain(last.by.pid, &last.by.parents, recent);
    let Some(shell) = chain.iter().position(|p| reads::typed_into(*p, &programs::name(*p))) else { return false };
    let exe = |pid: i32| programs::exe(pid).or_else(|| reads::noted(recent, pid)?.path.clone());
    let above: Vec<Option<String>> = chain.get(1..shell).unwrap_or_default().iter().map(|p| exe(*p)).collect();
    let builds = |i: usize| above.get(i).is_some_and(|e| e.as_deref().is_some_and(|e| BUILDERS.contains(&file_name(e))));
    // What `make` runs goes through a shell.
    let fine = |(i, e): (usize, &Option<String>)| e.as_deref().is_some_and(|e| is_packaged(e) && (!connect::runs_scripts(e) || builds(i + 1)));
    shell > 0 && is_packaged(path) && !connect::runs_scripts(path) && above.iter().enumerate().all(fine)
}

/// The processes that did it, or the one that started one after another for it. `root` is the
/// farthest that counts. Those that have ended are left out.
fn doers(lost: &[&Lent], root: i32, recent: &Recent) -> Vec<i32> {
    let runs = |l: &Lent| programs::is_same(l.by.pid, l.by.start) && programs::started(l.by.pid).is_some();
    // One that did most of it is all that it is about.
    let mut times: HashMap<i32, usize> = HashMap::new();
    lost.iter().for_each(|l| *times.entry(l.by.pid).or_default() += 1);
    if let Some(l) = lost.iter().rev().find(|l| times[&l.by.pid] * 2 > lost.len() && runs(l)) {
        return vec![l.by.pid];
    }
    let mut seen = HashSet::new();
    let each: Vec<&Lent> = lost.iter().rev().filter(|l| seen.insert(l.by.pid)).copied().collect();
    let mut all = each.iter().map(|l| reads::chain(l.by.pid, &l.by.parents, recent));
    let mut common = all.next().unwrap_or_default();
    common.truncate(common.iter().position(|p| *p == root).map_or(0, |at| at + 1));
    all.for_each(|c| common.retain(|p| c.contains(p)));
    // An editor or an AI agent runs many things that have nothing to do with each other, so only a
    // shell that runs a script stands for what it started, or what was itself started for this.
    let stands = |pid: i32| {
        let name = programs::name(pid);
        let age = programs::started(pid).map(|t| time::awake() - t as f64 / crate::procfs::ticks_per_second().max(1) as f64);
        reads::SHELLS.contains(&name.as_str()) && !reads::typed_into(pid, &name) || age.is_some_and(|a| a < 2.0 * WITHIN)
    };
    match common.iter().copied().find(|p| programs::started(*p).is_some()) {
        Some(one) if each.len() > 1 && stands(one) && super::pause::can_pause(one) => vec![one],
        _ => each.iter().filter(|l| runs(l)).map(|l| l.by.pid).collect(),
    }
}

/// The folder that all of them lay in.
fn common_folder(lost: &[&Lent]) -> Option<PathBuf> {
    let mut all = lost.iter().filter_map(|l| Some(l.places().into_iter().next()?.parent()?.to_path_buf()));
    let mut common = all.next()?;
    for f in all {
        while !f.starts_with(&common) {
            common.pop();
        }
    }
    (common.components().count() > 1).then_some(common)
}

fn what_is_left(lost: &[&Lent]) -> Left {
    let mut left = Left::default();
    let mut folders = HashSet::new();
    // From all over, and not only the last ones, which may not be done yet.
    for l in lost.iter().step_by(lost.len().div_ceil(LOOKED_AT)) {
        let places = l.places();
        if let Some(there) = places.iter().find(|p| p.symlink_metadata().is_ok()) {
            count(&mut left, there);
            continue;
        }
        // The kernel keeps the start of a long name, and not all folders of a deep one. So a file
        // that isn't found is only gone if it was deleted.
        if !l.by.erased {
            continue;
        }
        left.gone += 1;
        folders.extend(places.iter().filter_map(|p| p.parent().map(Path::to_path_buf)));
    }
    // What encrypts often writes to a new file and deletes the old one. Then each that is gone has
    // one that is new next to it.
    let new = |e: &fs::DirEntry| e.metadata().is_ok_and(|m| m.is_file() && time::now() - m.ctime() < 2 * WITHIN as i64);
    let mut beside = Left::default();
    for f in folders.iter().take(LOOKED_AT) {
        let all = fs::read_dir(f).into_iter().flatten().flatten().take(2000);
        all.filter(new).take(LOOKED_AT).for_each(|e| count(&mut beside, &e.path()));
    }
    let swapped = left.gone.min(beside.noise);
    left.gone -= swapped;
    left.noise += swapped;
    left
}

fn count(left: &mut Left, path: &Path) {
    let mut start = Vec::new();
    let file = File::options().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(path).ok();
    let read = file.filter(|f| f.metadata().is_ok_and(|m| m.is_file())).and_then(|f| f.take(START as u64).read_to_end(&mut start).ok());
    match read {
        Some(_) if is_noise(&start) => left.noise += 1,
        // Emptied, or filled with one byte, nothing is left of it.
        Some(_) if start.iter().all(|b| *b == start[0]) => left.gone += 1,
        _ => left.readable += 1,
    }
}

/// Whether bytes look like what a cipher gives out: any is as frequent as any other, and they don't
/// start as a kind of file does that is packed, such as a picture.
fn is_noise(data: &[u8]) -> bool {
    const PACKED: &[&[u8]] = &[
        b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"PK\x03\x04", b"\x1f\x8b", b"\x28\xb5\x2f\xfd", b"\xfd7zXZ", b"BZh", b"7z\xbc\xaf", b"%PDF",
        b"RIFF", b"OggS", b"fLaC", b"ID3", b"\x1a\x45\xdf\xa3", b"Rar!", b"wOF2",
    ];
    if data.starts_with(b"-----BEGIN PGP MESSAGE") || data.starts_with(b"-----BEGIN AGE ENCRYPTED") {
        return true;
    }
    if data.len() < 32 || PACKED.iter().any(|p| data.starts_with(p)) || data.get(4..8) == Some(b"ftyp") {
        return false;
    }
    if let Some(inside) = unspelled(data) {
        return is_noise(&inside);
    }
    // Too little to count, so by whether it is text in any language.
    if data.len() < 512 {
        let odd = data.iter().filter(|b| !matches!(b, b'\t' | b'\n' | b'\r' | b' '..=b'~')).count();
        return std::str::from_utf8(data).is_err() && odd * 5 > data.len() * 2;
    }
    let mut times = [0u32; 256];
    data.iter().for_each(|b| times[*b as usize] += 1);
    // The usual measure of how evenly they are spread. For chance it is about 255, whatever the
    // length, and for text many times that.
    let mean = data.len() as f64 / 256.0;
    let off: f64 = times.iter().map(|t| (*t as f64 - mean).powi(2) / mean).sum();
    off < 400.0
}

/// What is spelled in letters as base64, if that is all there is.
fn unspelled(data: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut n) = (Vec::new(), 0u32, 0);
    for b in data.iter().filter(|b| !matches!(b, b'\n' | b'\r' | b'=')) {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        (bits, n) = (bits << 6 | value as u32, n + 6);
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    (out.len() >= 32).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        };
        (0..len).map(|_| next()).collect()
    }

    #[test]
    fn sees_what_is_left() {
        let dir = std::env::temp_dir().join(format!("rasd-left-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut left = Left::default();
        for (name, data) in [("zeros", vec![0; 900]), ("empty", Vec::new()), ("text", b"some text".to_vec()), ("noise", noise(900))] {
            fs::write(dir.join(name), data).unwrap();
            count(&mut left, &dir.join(name));
        }
        assert_eq!(left, Left { gone: 2, readable: 1, noise: 1 });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tells_noise_from_files() {
        assert!(is_noise(&noise(4096)) && is_noise(&noise(600)) && is_noise(&noise(120)));
        let letters = |data: &[u8]| -> Vec<u8> {
            const ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let three = data.as_chunks::<3>().0.iter().map(|c| (c[0] as usize) << 16 | (c[1] as usize) << 8 | c[2] as usize);
            three.flat_map(|v| [18, 12, 6, 0].map(|by| ALL[v >> by & 63])).collect()
        };
        assert_eq!(unspelled(&letters(&[7u8; 60])), Some(vec![7u8; 60]));
        assert!(is_noise(&letters(&noise(3000))) && !is_noise(&letters(&b"To whom it may concern, ".repeat(50))));
        let picture = [b"\xff\xd8\xff".to_vec(), noise(4000)].concat();
        let program = fs::read(std::env::current_exe().unwrap()).unwrap()[..4096].to_vec();
        for not in [picture, program, b"To whom it may concern, ".repeat(100), "\u{645}\u{631}\u{62d}\u{628}\u{627}".repeat(9).into(), Vec::new(), noise(20)] {
            assert!(!is_noise(&not));
        }
    }
}
