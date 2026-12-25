//! The `bpf` system call: the few commands Rasd needs.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// The argument of every command. Each uses a different layout, so fields are written by offset.
#[repr(C, align(8))]
struct Attr([u8; 144]);

impl Attr {
    fn new() -> Self {
        Attr([0; 144])
    }
    fn u32(mut self, at: usize, v: u32) -> Self {
        self.0[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        self
    }
    fn fd(self, at: usize, fd: &OwnedFd) -> Self {
        self.u32(at, fd.as_raw_fd() as u32)
    }
    fn u64(mut self, at: usize, v: u64) -> Self {
        self.0[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        self
    }
    fn pointer<T: ?Sized>(self, at: usize, p: *const T) -> Self {
        self.u64(at, p.cast::<u8>() as u64)
    }
    /// Names are only for people looking at `bpftool`.
    fn name(mut self, at: usize, name: &str) -> Self {
        let n = name.len().min(15);
        self.0[at..at + n].copy_from_slice(&name.as_bytes()[..n]);
        self
    }

    /// # Safety
    /// Every pointer in the argument must be valid for what the command does with it.
    unsafe fn call(&mut self, command: libc::c_int) -> io::Result<libc::c_int> {
        // SAFETY: the argument is as large as stated, and the caller vouches for its pointers.
        let r = unsafe { libc::syscall(libc::SYS_bpf, command, self.0.as_mut_ptr(), self.0.len()) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as libc::c_int) }
    }

    /// Runs a command that returns a new descriptor.
    ///
    /// # Safety
    /// As for [`Attr::call`], and the command must be one that returns a descriptor.
    unsafe fn open(mut self, command: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: the caller vouches for both, and nothing else owns the new descriptor.
        unsafe { Ok(OwnedFd::from_raw_fd(self.call(command)?)) }
    }
}

const HASH: u32 = 1;
const ARRAY: u32 = 2;
const LRU_HASH: u32 = 9;
const SK_STORAGE: u32 = 24;
/// Programs in the kernel may still write to it, but no one outside can.
const READ_ONLY: u32 = 1 << 3;
const NO_PREALLOC: u32 = 1;

/// Creates a table that drops what was used least recently when it is full.
pub fn create_table(name: &str, key: usize, value: usize, entries: u32) -> io::Result<OwnedFd> {
    let attr = Attr::new().u32(0, LRU_HASH).u32(4, key as u32).u32(8, value as u32);
    // SAFETY: there are no pointers.
    unsafe { attr.u32(12, entries).u32(16, READ_ONLY).name(28, name).open(0) }
}

/// Creates a table that only programs in the kernel use, and that nothing is pinned to. One that
/// is full drops what was used least recently if `forgets`.
pub fn create_private_table(name: &str, key: usize, value: usize, entries: u32, forgets: bool) -> io::Result<OwnedFd> {
    let kind = if forgets { LRU_HASH } else { HASH };
    let attr = Attr::new().u32(0, kind).u32(4, key as u32).u32(8, value as u32);
    // SAFETY: there are no pointers.
    unsafe { attr.u32(12, entries).name(28, name).open(0) }
}

/// Puts one value into a table, and then lets nobody change it from outside.
pub fn fill(map: &OwnedFd, entries: &[(&[u8], u32)]) -> io::Result<()> {
    for (key, value) in entries {
        let mut attr = Attr::new().fd(0, map).pointer(8, key.as_ptr()).pointer(16, &raw const *value);
        // SAFETY: the caller made the table with keys of this length and values of four bytes.
        unsafe { attr.call(2)? };
    }
    // SAFETY: there are no pointers.
    unsafe { Attr::new().fd(0, map).call(22).map(drop) }
}

/// Creates a fixed row of values, found by their position.
pub fn create_array(name: &str, value: usize, entries: u32) -> io::Result<OwnedFd> {
    let attr = Attr::new().u32(0, ARRAY).u32(4, 4).u32(8, value as u32).u32(12, entries);
    // SAFETY: there are no pointers.
    unsafe { attr.u32(16, READ_ONLY).name(28, name).open(0) }
}

/// Creates a place for one `u32` attached to a socket, which goes away along with the socket.
pub fn create_socket_storage(name: &str) -> io::Result<OwnedFd> {
    // The kernel wants the types described: here, one `int` for both key and value.
    let mut btf = [0xeb9f_u16.to_ne_bytes(), [1, 0]].concat();
    for v in [24, 0, 16, 16, 5, 1, 1 << 24, 4, 1 << 24 | 32] {
        btf.extend(u32::to_ne_bytes(v));
    }
    btf.extend(b"\0int\0");
    // SAFETY: the pointer is valid for the size given with it.
    let types = unsafe { Attr::new().pointer(0, btf.as_ptr()).u32(16, btf.len() as u32).open(18)? };
    let attr = Attr::new().u32(0, SK_STORAGE).u32(4, 4).u32(8, 4).u32(16, NO_PREALLOC);
    // SAFETY: there are no pointers.
    unsafe { attr.name(28, name).fd(48, &types).u32(52, 1).u32(56, 1).open(0) }
}

/// When a program runs. The number is the kernel's id for the type of what it is attached to.
#[derive(Clone, Copy)]
pub enum When {
    /// Whenever a kernel function returns.
    Exit(u32),
    /// Whenever the kernel passes a tracepoint.
    Tracepoint(u32),
}

/// Loads a program and starts it. It runs for as long as the returned link exists.
pub fn attach(name: &str, code: &[[u8; 8]], when: When) -> io::Result<OwnedFd> {
    // Some of the kernel functions it calls are only for programs with a GPL-compatible license.
    const LICENSE: &CStr = c"Dual MIT/GPL";
    const TRACING: u32 = 26;
    let (kind, target) = match when {
        When::Exit(id) => (25, id),
        When::Tracepoint(id) => (23, id),
    };
    let mut log = Vec::new();
    let load = |log: &mut Vec<u8>| {
        let attr = Attr::new()
            .u32(0, TRACING)
            .u32(4, code.len() as u32)
            .pointer(8, code.as_ptr())
            .pointer(16, LICENSE.as_ptr())
            .u32(24, !log.is_empty() as u32)
            .u32(28, log.len() as u32)
            .u64(32, if log.is_empty() { 0 } else { log.as_mut_ptr() as u64 })
            .name(48, name)
            .u32(68, kind)
            .u32(108, target);
        // SAFETY: the code, license and log are valid for the sizes given with them.
        unsafe { attr.open(5) }
    };
    let program = match load(&mut log) {
        Ok(p) => p,
        Err(e) => {
            // Again, this time asking the kernel for its reason.
            log = vec![0; 1 << 20];
            let _ = load(&mut log);
            let text = CStr::from_bytes_until_nul(&log).unwrap_or_default().to_string_lossy();
            let lines: Vec<&str> = text.lines().collect();
            let end = lines[lines.len().saturating_sub(6)..].join("\n  ");
            return Err(io::Error::new(e.kind(), format!("the kernel refused {name}: {e}\n  {end}")));
        }
    };
    // SAFETY: there are no pointers; a null name means what was chosen when loading.
    unsafe { Attr::new().fd(8, &program).open(17) }
}

fn path(p: &Path) -> io::Result<CString> {
    Ok(CString::new(p.as_os_str().as_bytes())?)
}

/// Gives a map or link a name in a bpf file system, which keeps it alive after we exit.
pub fn pin(fd: &OwnedFd, at: &Path) -> io::Result<()> {
    let at = path(at)?;
    // SAFETY: the path is NUL-terminated.
    unsafe { Attr::new().pointer(0, at.as_ptr()).fd(8, fd).call(6).map(drop) }
}

/// Opens a pinned map for reading.
pub fn open_map(at: &Path) -> io::Result<OwnedFd> {
    let at = path(at)?;
    // SAFETY: the path is NUL-terminated.
    unsafe { Attr::new().pointer(0, at.as_ptr()).u32(12, READ_ONLY).open(7) }
}

/// Reads one value of an array.
pub fn lookup<const V: usize>(map: &OwnedFd, at: u32) -> io::Result<[u8; V]> {
    let mut value = [0; V];
    let mut attr = Attr::new().fd(0, map).pointer(8, &raw const at).u64(16, value.as_mut_ptr() as u64);
    // SAFETY: the key is 4 bytes, as in every array, and the caller created the map with values
    // of `V` bytes.
    unsafe { attr.call(1)? };
    Ok(value)
}

/// Reads a whole table with keys of `K` bytes and values of `V` bytes, using few calls.
pub struct Reader<const K: usize, const V: usize> {
    keys: Vec<[u8; K]>,
    values: Vec<[u8; V]>,
}

impl<const K: usize, const V: usize> Reader<K, V> {
    /// For a table of up to `entries`, which is read a part at a time.
    pub fn new(entries: usize) -> Self {
        // Far more than the kernel keeps together, which has to fit in one part.
        let entries = entries.min(256);
        Reader { keys: vec![[0; K]; entries], values: vec![[0; V]; entries] }
    }

    pub fn read(&mut self, map: &OwnedFd, mut each: impl FnMut(&[u8; K], &[u8; V])) -> io::Result<()> {
        // Opaque to us: where the kernel wants to go on.
        let (mut from, mut to) = ([0u8; 8], [0u8; 8]);
        let mut first = true;
        loop {
            let mut attr = Attr::new()
                .u64(0, if first { 0 } else { from.as_ptr() as u64 })
                .u64(8, to.as_mut_ptr() as u64)
                .u64(16, self.keys.as_mut_ptr() as u64)
                .u64(24, self.values.as_mut_ptr() as u64)
                .u32(32, self.keys.len() as u32)
                .fd(36, map);
            // SAFETY: both buffers have room for the number of entries given, of the sizes that
            // the map was created with, and a hash table's position takes four bytes.
            let result = unsafe { attr.call(24) };
            let end = match &result {
                Ok(_) => false,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => true,
                Err(_) => return result.map(drop),
            };
            let n = u32::from_ne_bytes([attr.0[32], attr.0[33], attr.0[34], attr.0[35]]) as usize;
            for (k, v) in self.keys.iter().zip(&self.values).take(n) {
                each(k, v);
            }
            if end {
                return Ok(());
            }
            (from, first) = (to, false);
        }
    }
}
