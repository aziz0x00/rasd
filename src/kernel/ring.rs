//! A circle of entries that a program in the kernel writes, and that the user can only read.
//!
//! Every entry has its number in the first eight bytes, written first, and once more in the last
//! eight, written last. That tells which entries are complete, and when some were overwritten
//! before they were read.

use super::bpf;
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// Places in a circle that a lot goes through. A power of two, as all are.
pub const PLACES: u32 = 4096;
/// The largest entry.
const LARGEST: usize = 1024;

pub fn four(entry: &[u8], at: i16) -> u32 {
    entry.get(at as usize..).and_then(|e| e.first_chunk()).map_or(0, |b| u32::from_ne_bytes(*b))
}

pub fn eight(entry: &[u8], at: i16) -> u64 {
    entry.get(at as usize..).and_then(|e| e.first_chunk()).map_or(0, |b| u64::from_ne_bytes(*b))
}

/// Text that ends at a zero byte, or fills its place.
pub fn text(entry: &[u8], at: i16, len: i16) -> String {
    let part = entry.get(at as usize..(at + len) as usize).unwrap_or_default();
    String::from_utf8_lossy(part.split(|b| *b == 0).next().unwrap_or_default()).into_owned()
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Complete,
    /// Still being written.
    Unfinished,
    Overwritten,
}

fn state(entry: &[u8], number: u64) -> State {
    let first = eight(entry, 0);
    if first > number {
        State::Overwritten
    } else if first != number || eight(entry, entry.len() as i16 - 8) != number {
        State::Unfinished
    } else {
        State::Complete
    }
}

struct Tables {
    ring: OwnedFd,
    count: OwnedFd,
    /// Tells this setup from a later one.
    id: (u64, u64),
}

/// Reads one circle.
pub struct Ring {
    pin: PathBuf,
    count_pin: PathBuf,
    size: usize,
    places: u64,
    tables: Option<Tables>,
    /// How many have been read.
    read: u64,
    /// How many were overwritten before they could be read.
    pub missed: u64,
    /// How far an earlier reader got, and in which setup.
    before: Option<(u64, u64)>,
}

impl Ring {
    pub fn new(pin: PathBuf, count_pin: PathBuf, size: usize, places: u32) -> Self {
        assert!((16..=LARGEST).contains(&size));
        Ring { pin, count_pin, size, places: places as u64, tables: None, read: 0, missed: 0, before: None }
    }

    /// The entries since the last call, or `None` if the kernel doesn't write them. The first call
    /// returns what is still there.
    pub fn read(&mut self) -> Option<Vec<Vec<u8>>> {
        let id = fs::metadata(&self.pin).ok().map(|m| (m.dev(), m.ino()))?;
        let known = self.missed;
        let new = self.tables.as_ref().is_none_or(|t| t.id != id);
        if new {
            let open = |p: &PathBuf| bpf::open_map(p).ok();
            self.tables = Some(Tables { ring: open(&self.pin)?, count: open(&self.count_pin)?, id });
            let count = self.count().ok()?;
            self.read = count.saturating_sub(self.places);
            if let Some((setup, read)) = self.before.take()
                && setup == id.1
                && read <= count
            {
                self.read = self.read.max(read);
            }
        }
        let entries = self.read_new().ok();
        if new {
            // What was overwritten before anyone was there to read it isn't missed.
            self.missed = known;
        }
        entries
    }

    /// How many entries there are that haven't been read.
    pub fn waiting(&self) -> u64 {
        self.count().map_or(0, |c| c.saturating_sub(self.read))
    }

    /// Which setup is read, and how far, for a later reader to go on from.
    pub fn position(&self) -> Option<(u64, u64)> {
        self.tables.as_ref().map(|t| (t.id.1, self.read)).or(self.before)
    }

    /// Leaves out what an earlier reader has already read.
    pub fn resume(&mut self, before: (u64, u64)) {
        self.before = Some(before);
    }

    fn count(&self) -> io::Result<u64> {
        let tables = self.tables.as_ref().ok_or(io::ErrorKind::NotFound)?;
        Ok(u64::from_ne_bytes(bpf::lookup(&tables.count, 0)?))
    }

    fn entry(&self, at: u64) -> io::Result<Vec<u8>> {
        let tables = self.tables.as_ref().ok_or(io::ErrorKind::NotFound)?;
        let mut entry = bpf::lookup::<LARGEST>(&tables.ring, (at % self.places) as u32)?.to_vec();
        entry.truncate(self.size);
        Ok(entry)
    }

    fn read_new(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let count = self.count()?;
        let oldest = count.saturating_sub(self.places);
        if self.read < oldest {
            self.missed += oldest - self.read;
            self.read = oldest;
        }
        let mut out = Vec::new();
        while self.read < count {
            let entry = self.entry(self.read)?;
            match state(&entry, self.read + 1) {
                State::Complete => out.push((self.read, entry)),
                State::Overwritten => self.missed += 1,
                // It takes a moment, unless something went wrong with this one.
                State::Unfinished if count - self.read < 64 => break,
                State::Unfinished => self.missed += 1,
            }
            self.read += 1;
        }
        // Whatever the kernel may have begun to overwrite meanwhile can be half of each.
        let oldest = self.count()?.saturating_sub(self.places - 1);
        let read = out.len();
        out.retain(|(at, _)| *at >= oldest);
        self.missed += (read - out.len()) as u64;
        Ok(out.into_iter().map(|(_, e)| e).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_complete_entries() {
        let mut e = [0u8; 24];
        e[..8].copy_from_slice(&7u64.to_ne_bytes());
        assert_eq!(state(&e, 7), State::Unfinished);
        assert_eq!(state(&e, 6), State::Overwritten);
        assert_eq!(state(&e, 8), State::Unfinished);
        e[16..].copy_from_slice(&7u64.to_ne_bytes());
        assert_eq!(state(&e, 7), State::Complete);
        assert_eq!((four(&e, 0), eight(&e, 16), eight(&e, 20)), (7, 7, 0));
    }
}
