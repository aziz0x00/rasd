//! Readers for `/proc` and `/sys`. They reuse one buffer, because the recorder reads several
//! files per process every second.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// The fields Rasd uses from `/proc/<pid>/stat`. Times are in clock ticks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub ppid: i32,
    pub tty: i32,
    /// User and system time of this process.
    pub time: u64,
    /// Time of children that ended and were waited for, including their own children.
    pub child_time: u64,
    pub start: u64,
    /// Resident pages, which the kernel only counts roughly here.
    pub rss: u64,
    /// The letter for what it is doing, such as `R` for running and `S` for sleeping.
    pub state: u8,
    pub priority: i32,
    pub nice: i32,
    pub threads: u32,
    /// Address space, in bytes.
    pub size: u64,
    /// The processor thread it ran on last.
    pub cpu: u32,
}

pub struct Proc {
    dir: OwnedFd,
    buf: Vec<u8>,
    /// Whether each disk and network interface is real hardware, by its path in `/sys`.
    hardware: HashMap<String, bool>,
}

impl Proc {
    pub fn open() -> io::Result<Self> {
        Ok(Proc { dir: fs::File::open("/proc")?.into(), buf: vec![0; 8192], hardware: HashMap::new() })
    }

    /// Reads the start of a small file under `/proc`. Everything read here fits in one page.
    pub fn read(&mut self, path: &str) -> io::Result<&[u8]> {
        let fd = self.open_file(path)?;
        self.read_open(&fd)
    }

    fn open_file(&self, path: &str) -> io::Result<OwnedFd> {
        let path = CString::new(path)?;
        // SAFETY: `path` is NUL-terminated, and the new descriptor is owned right away.
        unsafe {
            let fd = libc::openat(
                self.dir.as_raw_fd(),
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }

    /// Reads a file from its start, which makes the kernel fill it in anew.
    fn read_open(&mut self, fd: &OwnedFd) -> io::Result<&[u8]> {
        // SAFETY: the buffer is valid for `len` bytes.
        let n =
            unsafe { libc::pread(fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(&self.buf[..n as usize]) }
    }

    pub fn pids(&self) -> io::Result<Vec<i32>> {
        Ok(fs::read_dir("/proc")?
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .collect())
    }

    /// Returns the stat fields, and whether the command name in `comm` had to be replaced.
    ///
    /// `file` keeps the file open for the next time, which takes a third of the time of opening
    /// it again. It stays tied to this very process, even if another gets the same id.
    pub fn stat(
        &mut self,
        pid: i32,
        file: &mut Option<OwnedFd>,
        comm: &mut Vec<u8>,
    ) -> Option<(Stat, bool)> {
        if let Some(open) = file {
            if let Ok(text) = self.read_open(open) {
                return parse_stat(text, comm);
            }
            *file = None;
        }
        let open = self.open_file(&format!("{pid}/stat")).ok()?;
        let stat = parse_stat(self.read_open(&open).ok()?, comm);
        *file = Some(open);
        stat
    }

    /// Memory backed by neither a file nor shared memory, in KiB. After a fork, parent and child
    /// both count the pages that they still share; see [`Proc::fair_anon_kib`].
    pub fn anon_kib(&mut self, pid: i32) -> Option<u64> {
        let text = self.read(&format!("{pid}/statm")).ok()?;
        let mut f = fields(text).skip(1);
        let (resident, shared) = (f.next()?, f.next()?);
        Some(resident.saturating_sub(shared) * page_kib())
    }

    /// Like [`Proc::anon_kib`], but with each page divided among the processes that share it.
    /// The kernel has to visit every page for this, so it can take milliseconds. Only the owner
    /// and root may read it.
    pub fn fair_anon_kib(&mut self, pid: i32) -> Option<u64> {
        let text = self.read(&format!("{pid}/smaps_rollup")).ok()?;
        text.split(|b| *b == b'\n').any(|l| l.starts_with(b"Pss_Anon:")).then(|| value(text, b"Pss_Anon:"))
    }

    /// A process's memory in KiB: its own, shared with others, and swapped out. The kernel visits
    /// every page for this, so it is only for one process. Only the owner and root may read it.
    pub fn memory_split(&mut self, pid: i32) -> Option<[u64; 3]> {
        parse_split(self.read(&format!("{pid}/smaps_rollup")).ok()?)
    }

    /// Bytes read from and written to disk, including by children that were waited for. Only the
    /// owner and root may read this.
    pub fn io(&mut self, pid: i32) -> io::Result<[u64; 2]> {
        let text = self.read(&format!("{pid}/io"))?;
        Ok([value(text, b"read_bytes:"), value(text, b"write_bytes:")])
    }

    /// What a process has in memory, and the part of it that others may share, in KiB.
    pub fn resident_kib(&mut self, pid: i32) -> Option<[u64; 2]> {
        let text = self.read(&format!("{pid}/statm")).ok()?;
        let mut f = fields(text).skip(1);
        Some([f.next()? * page_kib(), f.next()? * page_kib()])
    }

    /// The user a process runs as, and what it has in swap in KiB.
    pub fn user_and_swap(&mut self, pid: i32) -> Option<(u32, u64)> {
        let text = self.read(&format!("{pid}/status")).ok()?;
        Some((value(text, b"Uid:") as u32, value(text, b"VmSwap:")))
    }

    /// The command as it was typed, or as much of it as fits one read. Nothing for the kernel's
    /// own threads.
    pub fn command(&mut self, pid: i32) -> Option<String> {
        let text = self.read(&format!("{pid}/cmdline")).ok()?;
        let end = text.iter().rposition(|b| *b != 0)?;
        let words = text[..=end].split(|b| *b == 0).map(String::from_utf8_lossy);
        Some(words.collect::<Vec<_>>().join(" "))
    }

    /// The threads of a process: id, name and the clock ticks each has used.
    pub fn threads(&mut self, pid: i32) -> Vec<(i32, String, u64)> {
        let ids = fs::read_dir(format!("/proc/{pid}/task")).into_iter().flatten();
        let ids: Vec<i32> = ids.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect();
        ids.into_iter()
            .filter_map(|tid| {
                let mut name = Vec::new();
                let stat = parse_stat(self.read(&format!("{pid}/task/{tid}/stat")).ok()?, &mut name)?.0;
                Some((tid, String::from_utf8_lossy(&name).into_owned(), stat.time))
            })
            .collect()
    }

    pub fn thread_nice(&mut self, pid: i32, tid: i32) -> Option<i32> {
        let text = self.read(&format!("{pid}/task/{tid}/stat")).ok()?;
        parse_stat(text, &mut Vec::new()).map(|s| s.0.nice)
    }

    pub fn cgroup(&mut self, pid: i32) -> Option<String> {
        let text = String::from_utf8_lossy(self.read(&format!("{pid}/cgroup")).ok()?);
        parse_cgroup(&text).map(String::from)
    }

    pub fn exe(&self, pid: i32) -> Option<String> {
        Some(fs::read_link(format!("/proc/{pid}/exe")).ok()?.to_string_lossy().into_owned())
    }

    pub fn first_arg(&mut self, pid: i32) -> Option<String> {
        let text = self.read(&format!("{pid}/cmdline")).ok()?;
        let arg = text.split(|b| *b == 0).nth(1)?;
        Some(String::from_utf8_lossy(arg).into_owned())
    }
}

fn parse_stat(text: &[u8], comm: &mut Vec<u8>) -> Option<(Stat, bool)> {
    // The name may hold spaces and parentheses, so it ends at the last one.
    let open = text.iter().position(|b| *b == b'(')?;
    let close = text.iter().rposition(|b| *b == b')')?;
    let name = text.get(open + 1..close)?;
    let renamed = name != comm.as_slice();
    if renamed {
        comm.clear();
        comm.extend_from_slice(name);
    }
    let mut it = text[close + 1..].split(|b| b.is_ascii_whitespace()).filter(|f| !f.is_empty());
    let state = *it.next()?.first()?; // field 3
    let mut get = |skip: usize| -> Option<u64> { it.nth(skip).map(signed).map(|v| v as u64) };
    let ppid = get(0)? as i32; // field 4
    let tty = get(2)? as i32; // field 7
    let time = get(6)? + get(0)?; // fields 14 and 15
    let child_time = get(0)? + get(0)?; // fields 16 and 17
    let (priority, nice, threads) = (get(0)? as i32, get(0)? as i32, get(0)? as u32); // up to 20
    let start = get(1)?; // field 22
    let (size, rss) = (get(0)?, get(0)?); // fields 23 and 24
    let cpu = get(14).unwrap_or(0) as u32; // field 39
    Some((Stat { ppid, tty, time, child_time, start, rss, state, priority, nice, threads, size, cpu }, renamed))
}

fn parse_split(text: &[u8]) -> Option<[u64; 3]> {
    let has = |key: &[u8]| text.split(|b| *b == b'\n').any(|l| l.starts_with(key));
    let of = |key: &[u8]| value(text, key);
    has(b"Private_Dirty:").then(|| {
        [of(b"Private_Clean:") + of(b"Private_Dirty:"), of(b"Shared_Clean:") + of(b"Shared_Dirty:"), of(b"Swap:")]
    })
}

/// The cgroup v2 path, or systemd's own hierarchy on older setups.
fn parse_cgroup(text: &str) -> Option<&str> {
    let find = |controller: &str| {
        text.lines().find_map(|l| l.split_once(':')?.1.strip_prefix(controller)?.strip_prefix(':'))
    };
    match find("") {
        Some(path) if path != "/" => Some(path),
        v2 => find("name=systemd").or(v2),
    }
}

fn number(text: &[u8]) -> u64 {
    text.iter().take_while(|b| b.is_ascii_digit()).fold(0, |n, b| {
        n.wrapping_mul(10).wrapping_add((b - b'0') as u64)
    })
}

fn signed(text: &[u8]) -> i64 {
    match text.strip_prefix(b"-") {
        Some(text) => -(number(text) as i64),
        None => number(text) as i64,
    }
}

pub fn fields(text: &[u8]) -> impl Iterator<Item = u64> + '_ {
    text.split(|b| b.is_ascii_whitespace()).filter(|f| !f.is_empty()).map(number)
}

/// The number after `key` at the start of a line.
pub fn value(text: &[u8], key: &[u8]) -> u64 {
    text.split(|b| *b == b'\n')
        .find_map(|l| l.strip_prefix(key))
        .and_then(|rest| fields(rest).next())
        .unwrap_or(0)
}

pub fn page_kib() -> u64 {
    // SAFETY: sysconf has no preconditions.
    (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }) as u64 / 1024
}

/// How many files this process may have open.
pub fn max_open_files() -> usize {
    // SAFETY: sysconf has no preconditions.
    // A negative answer means that there is no limit.
    usize::try_from(unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }).unwrap_or(usize::MAX)
}

pub fn ticks_per_second() -> u64 {
    // SAFETY: sysconf has no preconditions.
    (unsafe { libc::sysconf(libc::_SC_CLK_TCK) }) as u64
}

/// Counters for the whole machine. All but memory only ever grow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct System {
    /// Clock ticks spent working, over all threads.
    pub busy: u64,
    pub cpus: u64,
    /// Processes and threads ever started.
    pub started: u64,
    pub mem_total_kib: u64,
    pub mem_used_kib: u64,
    pub swap_used_kib: u64,
    pub disk: [u64; 2],
    /// Received and sent bytes on physical interfaces.
    pub net: [u64; 2],
}

impl Proc {
    pub fn system(&mut self) -> io::Result<System> {
        let mut s = System::default();
        let stat = fs::read_to_string("/proc/stat")?;
        for line in stat.lines() {
            let Some(rest) = line.strip_prefix("cpu") else { continue };
            if rest.starts_with(' ') {
                // user nice system idle iowait irq softirq steal; guest time is already in user.
                s.busy = fields(rest.as_bytes())
                    .take(8)
                    .enumerate()
                    .filter(|(i, _)| ![3, 4, 7].contains(i))
                    .map(|(_, v)| v)
                    .sum();
            } else {
                s.cpus += 1;
            }
        }
        s.started = value(stat.as_bytes(), b"processes ");
        let mem = fs::read("/proc/meminfo")?;
        s.mem_total_kib = value(&mem, b"MemTotal:");
        let arc = fs::read("/proc/spl/kstat/zfs/arcstats").map_or(0, |text| arc_kib(&text));
        s.mem_used_kib = s.mem_total_kib.saturating_sub(value(&mem, b"MemAvailable:") + arc);
        s.swap_used_kib = value(&mem, b"SwapTotal:").saturating_sub(value(&mem, b"SwapFree:"));
        // Partitions, and devices built on other devices, would count the same bytes twice.
        s.disk = disk(&fs::read_to_string("/proc/diskstats").unwrap_or_default(), |name| {
            self.is_hardware(format!("/sys/block/{name}/device"))
        });
        // Bridges, tunnels and containers carry traffic that a physical interface also counts.
        s.net = net(&fs::read_to_string("/proc/net/dev").unwrap_or_default(), |name| {
            self.is_hardware(format!("/sys/class/net/{name}/device"))
        });
        Ok(s)
    }

    fn is_hardware(&mut self, path: String) -> bool {
        if self.hardware.len() > 256 {
            // Containers come and go with interfaces of their own.
            self.hardware.clear();
        }
        *self.hardware.entry(path).or_insert_with_key(|p| fs::metadata(p).is_ok())
    }
}

/// The part of ZFS's cache that it gives back when programs need the memory. Linux doesn't count
/// that as available, unlike its own cache of files.
pub fn arc_kib(text: &[u8]) -> u64 {
    // Each line is a name, a type and the value.
    let get = |name: &[u8]| {
        text.split(|b| *b == b'\n')
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(b" "))
            .and_then(|rest| fields(rest).nth(1))
            .unwrap_or(0)
    };
    get(b"size").saturating_sub(get(b"c_min")) / 1024
}

fn disk(text: &str, mut physical: impl FnMut(&str) -> bool) -> [u64; 2] {
    let mut total = [0; 2];
    for line in text.lines() {
        let Some(name) = line.split_whitespace().nth(2) else { continue };
        if physical(name) {
            let f: Vec<u64> = line.split_whitespace().skip(3).map(|v| number(v.as_bytes())).collect();
            // Sectors in this file are always 512 bytes.
            total[0] += f.get(2).unwrap_or(&0) * 512;
            total[1] += f.get(6).unwrap_or(&0) * 512;
        }
    }
    total
}

fn net(text: &str, mut physical: impl FnMut(&str) -> bool) -> [u64; 2] {
    let mut total = [0; 2];
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else { continue };
        if physical(name.trim()) {
            let f: Vec<u64> = fields(rest.as_bytes()).collect();
            total[0] += f.first().unwrap_or(&0);
            total[1] += f.get(8).unwrap_or(&0);
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_memory() {
        let text = b"00-ff ---p 0 00:00 0 [rollup]\nRss:   700 kB\nShared_Clean:   90 kB\nShared_Dirty:   10 kB\n\
            Private_Clean:   100 kB\nPrivate_Dirty:   500 kB\nSwap:   60 kB\nSwapPss:   30 kB\n";
        assert_eq!(parse_split(text), Some([600, 100, 60]));
        assert_eq!(parse_split(b""), None);
    }

    #[test]
    fn stat_survives_a_hostile_name() {
        let mut comm = Vec::new();
        let text = b"42 (a) R 1 (b) S 7 42 42 34817 42 4194304 1 2 3 4 100 20 30 4 -6 -11 5 0 987654 4096 2 9 9 9 9 9 9 9 9 9 9 9 9 9 17 3";
        let got = parse_stat(text, &mut comm).unwrap();
        assert!(!parse_stat(text, &mut comm).unwrap().1);
        assert_eq!(comm, b"a) R 1 (b");
        let want = Stat {
            ppid: 7, tty: 34817, time: 120, child_time: 34, start: 987654, rss: 2, state: b'S',
            priority: -6, nice: -11, threads: 5, size: 4096, cpu: 3,
        };
        assert_eq!(got, (want, true));
        assert!(parse_stat(b"42 (x) S 1", &mut comm).is_none());
    }

    #[test]
    fn cgroup_versions() {
        assert_eq!(parse_cgroup("0::/user.slice/a.scope\n"), Some("/user.slice/a.scope"));
        let hybrid = "4:memory:/x\n1:name=systemd:/system.slice/b.service\n0::/\n";
        assert_eq!(parse_cgroup(hybrid), Some("/system.slice/b.service"));
        assert_eq!(parse_cgroup("0::/\n"), Some("/"));
    }

    #[test]
    fn zfs_cache_is_not_used_memory() {
        let text = b"13 1 0x01 147 39984 5 9\nname                            type data\n\
            hits                            4    900\nc_min                           4    1048576\n\
            size                            4    5242880\ncompressed_size                 4    7\n";
        assert_eq!(arc_kib(text), 4096);
        assert_eq!(arc_kib(b""), 0);
    }

    #[test]
    fn counts_each_device_once() {
        let disks = " 259 0 nvme0n1 10 0 100 5 20 0 200 5 0 0 0\n 259 1 nvme0n1p1 10 0 100 5 20 0 200 5 0 0 0\n";
        assert_eq!(disk(disks, |n| n == "nvme0n1"), [51200, 102400]);
        let ifaces = "h\nh\n  lo: 9 1 0 0 0 0 0 0 9 1\n wlan0: 500 1 0 0 0 0 0 0 70 1 0\n";
        assert_eq!(net(ifaces, |n| n == "wlan0"), [500, 70]);
    }
}
