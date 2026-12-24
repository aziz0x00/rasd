//! Tells which directories changed, through inotify, so that nothing has to be looked at while
//! nothing happens.

use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub struct Watcher {
    fd: OwnedFd,
    dirs: HashMap<i32, PathBuf>,
}

/// Something in a directory changed.
pub enum Change {
    In(PathBuf, String),
    /// Too much happened at once, so anything may have changed.
    Unknown,
}

impl Watcher {
    pub fn new() -> io::Result<Self> {
        // SAFETY: a new descriptor that nothing else owns, once checked.
        let fd = unsafe {
            let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        Ok(Watcher { fd, dirs: HashMap::new() })
    }

    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Watches a directory. Doing so again is harmless.
    pub fn add(&mut self, dir: &Path) -> io::Result<()> {
        let mask = libc::IN_CLOSE_WRITE
            | libc::IN_CREATE
            | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM
            | libc::IN_DELETE
            | libc::IN_ONLYDIR
            | libc::IN_EXCL_UNLINK;
        let path = CString::new(dir.as_os_str().as_bytes())?;
        // SAFETY: the path is NUL-terminated.
        let wd = unsafe { libc::inotify_add_watch(self.fd(), path.as_ptr(), mask) };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        self.dirs.insert(wd, dir.to_path_buf());
        Ok(())
    }

    /// What changed since the last call. Never waits.
    pub fn changes(&mut self) -> Vec<Change> {
        const HEAD: usize = size_of::<libc::inotify_event>();
        let mut out = Vec::new();
        let mut buf = [0u8; 16 << 10];
        loop {
            // SAFETY: the buffer is valid for its length.
            let n = unsafe { libc::read(self.fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return out;
            }
            let mut rest = &buf[..n as usize];
            while rest.len() >= HEAD {
                // SAFETY: there are enough bytes, and any bytes make a valid event.
                let e: libc::inotify_event = unsafe { std::ptr::read_unaligned(rest.as_ptr().cast()) };
                let end = (HEAD + e.len as usize).min(rest.len());
                let name = rest[HEAD..end].split(|b| *b == 0).next().unwrap_or_default();
                if e.mask & libc::IN_Q_OVERFLOW != 0 {
                    out.push(Change::Unknown);
                } else if e.mask & libc::IN_IGNORED != 0 {
                    // The directory is gone.
                    self.dirs.remove(&e.wd);
                } else if let Some(dir) = self.dirs.get(&e.wd) {
                    out.push(Change::In(dir.clone(), String::from_utf8_lossy(name).into_owned()));
                }
                rest = &rest[end..];
            }
        }
    }
}
