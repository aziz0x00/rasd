//! The ways into this computer from outside: open ports, tunnels, Bluetooth, the network it is on
//! and what is plugged in. Everything here only reads, and works without root.

pub mod bluetooth;
pub mod firewall;
pub mod logins;
mod netlink;
pub mod network;
pub mod ports;
pub mod tunnels;
pub mod usb;

use std::fs;
use std::path::Path;

/// A small file without the spaces and line breaks around its text, or nothing.
fn text(path: impl AsRef<Path>) -> String {
    let text = fs::read(path).unwrap_or_default();
    String::from_utf8_lossy(&text).trim().to_string()
}

/// What a process was started with. Callers must not keep more of it than they need, because it
/// can hold passwords.
fn args(pid: i32) -> Vec<String> {
    let text = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    text.trim_end_matches('\0').split('\0').map(String::from).collect()
}

/// The ids of all processes, the oldest first unless ids started over.
fn pids() -> Vec<i32> {
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    let mut all: Vec<i32> = all.filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    all.sort_unstable();
    all
}
