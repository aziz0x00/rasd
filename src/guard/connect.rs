//! Tells when a program that no package installed connects to the internet for the first time.
//!
//! Every program does that once, so without the package manager's word this would mostly report
//! what someone just installed on purpose.

use super::Guard;
use super::cause::Suspect;
use super::programs::{space, without_numbers};
use super::startup::{Owned, owner};
use crate::kernel::bpf::{Reader, open_map};
use crate::net::{PEER_KEY, PEER_VALUE, PEERS, peer_pin};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;

pub const CHECK: &str = "Connections";

/// Asking the package manager takes a while, so only a few programs get their turn per look.
const PER_LOOK: usize = 5;
/// Seconds of watching during which programs are only remembered. By then most of those in use
/// have been seen. Time that the computer is off doesn't count.
const LEARNING: i64 = 8 * 3600;
/// How often the progress of that is written down.
const NOTE_EVERY: i64 = 600;

/// A process: its id, and its start in nanoseconds after boot.
type Process = (i32, u64);

#[derive(Default)]
pub struct Connections {
    done: HashSet<Process>,
    /// Seconds watched since that was last written down.
    watched: i64,
}

/// Whether an address is out on the internet, as opposed to this computer or its network.
fn is_far(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            let [a0, a1, ..] = a.octets();
            // 100.64.0.0/10 is what Tailscale and providers use inside their own networks.
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast())
                && a0 != 0
                && !(a0 == 100 && (64..128).contains(&a1))
        }
        // Global addresses all start this way.
        IpAddr::V6(a) => a.segments()[0] & 0xe000 == 0x2000,
    }
}

/// Programs in containers come from an image, which the package manager knows nothing about.
fn in_container(pid: i32) -> bool {
    if let (Some(own), Some(its)) = (space("self"), space(&pid.to_string())) {
        return own != its;
    }
    // Only root may know that of other users' processes.
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    ["docker", "libpod", "containerd", "kubepods", "lxc", "machine.slice"].iter().any(|c| cgroup.contains(c))
}

impl Connections {
    /// `who` tells the program of a process, with its path, and `passed` is the time in seconds since the last
    /// look. Returns how far the check reaches.
    pub fn look(&mut self, g: &mut Guard, dir: &Path, who: impl Fn(Process) -> Option<Suspect>, passed: i64) -> String {
        const OFF: &str = "off: needs rasd-setup";
        let Ok(table) = open_map(&peer_pin(dir)) else { return OFF.into() };
        // The first far address of each process.
        let mut talking: HashMap<Process, (IpAddr, u16)> = HashMap::new();
        let read = Reader::<PEER_KEY, PEER_VALUE>::new(PEERS).read(&table, |k, _| {
            let pid = i32::from_ne_bytes(*k.first_chunk().unwrap_or(&[0; 4]));
            let start = u64::from_ne_bytes(*k[8..].first_chunk().unwrap_or(&[0; 8]));
            let addr = Ipv6Addr::from(*k[16..].first_chunk::<16>().unwrap_or(&[0; 16])).to_canonical();
            let port = u16::from_ne_bytes([k[4], k[5]]);
            let incoming = k[7] != 0;
            if !incoming && is_far(addr) {
                talking.entry((pid, start)).or_insert((addr, port));
            }
        });
        if read.is_err() {
            return OFF.into();
        }
        self.done.retain(|p| talking.contains_key(p));
        let before = g.log.memory.get("state", "connections").and_then(|t| t.parse::<i64>().ok()).unwrap_or(0);
        self.watched += passed;
        let learning = before + self.watched < LEARNING;
        if before < LEARNING && (!learning || self.watched >= NOTE_EVERY) {
            g.log.memory.set("state", "connections", &(before + self.watched).to_string());
            self.watched = 0;
        }
        let mut asked = 0;
        for (process, (addr, port)) in talking {
            if self.done.contains(&process) {
                continue;
            }
            let Some((suspect, path)) = who(process).and_then(|s| Some((s.clone(), s.path?))) else {
                self.done.insert(process);
                continue;
            };
            let path = path.strip_suffix(" (deleted)").unwrap_or(&path).to_string();
            if !path.starts_with('/') || in_container(process.0) || g.allowed(&path) {
                self.done.insert(process);
                continue;
            }
            let key = without_numbers(&path);
            if g.log.memory.get("connected", &key).is_some() {
                self.done.insert(process);
                continue;
            }
            if asked == PER_LOOK {
                break;
            }
            asked += 1;
            let known = if path.starts_with("/nix/store/") || path.starts_with("/gnu/store/") {
                "package"
            } else {
                match owner(&path) {
                    Owned::By(_) => "package",
                    Owned::Nobody => return "off: needs pacman or dpkg".into(),
                    Owned::Unclear => {
                        self.done.insert(process);
                        continue;
                    }
                    Owned::No if learning => "before",
                    Owned::No => {
                        let to = if addr.is_ipv6() { format!("[{addr}]:{port}") } else { format!("{addr}:{port}") };
                        let text = format!("{path}, which no package installed, connected to the internet for the first time, to {to}");
                        if !g.blaming(suspect, |g| g.report_again(CHECK, text)) {
                            continue;
                        }
                        "told"
                    }
                }
            };
            g.log.memory.set("connected", &key, known);
            self.done.insert(process);
        }
        let mut reach = "programs from no package".to_string();
        if learning {
            let left = (LEARNING - before - self.watched + 3599) / 3600;
            reach += &format!("; learning, {left} h left");
        }
        reach
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn far_addresses() {
        for (addr, want) in [
            ("1.1.1.1", true), ("192.168.1.1", false), ("10.0.0.1", false), ("127.0.0.1", false), ("0.0.0.0", false),
            ("100.100.1.1", false), ("224.0.0.251", false), ("2606:4700::1111", true), ("fe80::1", false),
            ("fd00::1", false), ("::", false), ("ff02::fb", false),
        ] {
            assert_eq!(is_far(addr.parse().unwrap()), want, "{addr}");
        }
    }
}
