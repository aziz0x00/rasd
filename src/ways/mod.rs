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

fn text(path: impl AsRef<Path>) -> String {
    let text = fs::read(path).unwrap_or_default();
    String::from_utf8_lossy(&text).trim().to_string()
}

fn args(pid: i32) -> Vec<String> {
    let text = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    text.trim_end_matches('\0').split('\0').map(String::from).collect()
}

fn pids() -> Vec<i32> {
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    let mut all: Vec<i32> = all.filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    all.sort_unstable();
    all
}
