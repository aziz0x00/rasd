pub mod counters;
pub(crate) mod kernel;
pub mod log;
pub mod names;

use std::path::{Path, PathBuf};

pub(crate) const APPS: usize = 2048;
pub(crate) const PEERS: usize = 4096;

pub(crate) const APP_KEY: usize = 16;
pub(crate) const APP_VALUE: usize = 48;
pub(crate) const PEER_KEY: usize = 32;
pub(crate) const PEER_VALUE: usize = 16;

pub(crate) fn app_pin(dir: &Path) -> PathBuf {
    dir.join(format!("apps-{APP_KEY}-{APP_VALUE}"))
}

pub(crate) fn peer_pin(dir: &Path) -> PathBuf {
    dir.join(format!("peers-{PEER_KEY}-{PEER_VALUE}"))
}
