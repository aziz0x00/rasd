//! Asks the kernel for lists over netlink.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const HEAD: usize = 16;
const ERROR: u16 = 2;
const DONE: u16 = 3;

pub struct Netlink(OwnedFd);

impl Netlink {
    pub fn open(protocol: i32) -> io::Result<Self> {
        // SAFETY: a new descriptor that nothing else owns, once checked.
        let fd = unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        // The kernel answers at once, but the guard must never hang.
        let wait = libc::timeval { tv_sec: 2, tv_usec: 0 };
        // SAFETY: `wait` is valid for the size given.
        let done = unsafe {
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const wait).cast(), size_of_val(&wait) as u32)
        };
        if done < 0 { Err(io::Error::last_os_error()) } else { Ok(Netlink(fd)) }
    }

    /// Asks for a list, or for one thing, and gives each part of the answer to `each`.
    pub fn ask(&self, kind: u16, list: bool, body: &[u8], mut each: impl FnMut(&[u8])) -> io::Result<()> {
        // A single answer ends with an acknowledgement.
        let how = libc::NLM_F_REQUEST | if list { libc::NLM_F_DUMP } else { libc::NLM_F_ACK };
        let mut message = Vec::with_capacity(HEAD + body.len());
        message.extend(((HEAD + body.len()) as u32).to_ne_bytes());
        message.extend(kind.to_ne_bytes());
        message.extend((how as u16).to_ne_bytes());
        message.extend([0; 8]);
        message.extend(body);
        // SAFETY: the message is valid for its length.
        if unsafe { libc::send(self.0.as_raw_fd(), message.as_ptr().cast(), message.len(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; 64 << 10];
        loop {
            // SAFETY: the buffer is valid for its length.
            let n = unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let mut rest = &buf[..n as usize];
            while let (Some(size), Some(kind)) = (u32_at(rest, 0), u16_at(rest, 4)) {
                let Some(body) = rest.get(HEAD..size as usize) else { break };
                match kind {
                    DONE => return Ok(()),
                    ERROR => {
                        return match u32_at(body, 0).unwrap_or(0) as i32 {
                            0 => Ok(()),
                            e => Err(io::Error::from_raw_os_error(-e)),
                        };
                    }
                    _ => each(body),
                }
                rest = rest.get((size as usize).next_multiple_of(4)..).unwrap_or_default();
            }
        }
    }
}

/// The attributes in a part of an answer: their kinds and values.
pub fn attrs(mut rest: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let size = u16_at(rest, 0)? as usize;
        // The two highest bits say how the value is stored.
        let kind = u16_at(rest, 2)? & 0x3fff;
        let value = rest.get(4..size)?;
        rest = rest.get(size.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, value))
    })
}

pub fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend((4 + value.len() as u16).to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

pub fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(*b.get(at..)?.first_chunk()?))
}

pub fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(*b.get(at..)?.first_chunk()?))
}
