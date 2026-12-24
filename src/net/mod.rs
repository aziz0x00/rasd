//! Network use per app: how much each one sends and receives, and who it talks to.

mod asm;
mod bpf;
mod btf;
pub mod counters;
pub mod kernel;
pub mod log;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// Where the kernel's counts are found once `rasd-net` has set them up.
pub const DIR: &str = "/run/rasd/net";

/// Entries read at a time, and the least that a table holds. The kernel drops those used least
/// recently when one is full.
const APPS: usize = 2048;
const PEERS: usize = 4096;

// Sizes in bytes. They are part of the file names, so that a program built for other sizes
// doesn't open them.
const APP_KEY: usize = 16;
const APP_VALUE: usize = 48;
const PEER_KEY: usize = 32;
const PEER_VALUE: usize = 16;

fn app_pin(dir: &Path) -> PathBuf {
    dir.join(format!("apps-{APP_KEY}-{APP_VALUE}"))
}

fn peer_pin(dir: &Path) -> PathBuf {
    dir.join(format!("peers-{PEER_KEY}-{PEER_VALUE}"))
}

/// Why counting couldn't start.
#[derive(Debug)]
pub enum Error {
    NotRoot,
    /// This kernel lacks something, described here.
    Unsupported(String),
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotRoot => write!(f, "this needs root"),
            Error::Unsupported(what) => write!(f, "this kernel can't count network use per app: {what}"),
            Error::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}
