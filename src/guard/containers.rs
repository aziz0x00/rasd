//! Looks at containers as Docker makes them. One that gets the computer's own files, or its
//! kernel, isn't held in by being a container.

use super::json::walk;
use super::log::short;
use super::{Guard, plain};
use crate::container::{ask, connect};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::time::Duration;

const CHECK: &str = "Containers";
/// How long to wait before trying to reach Docker again.
const RETRY: Duration = Duration::from_secs(30);
/// Docker is slow while it makes many containers, and nothing else waits for this thread.
const PATIENCE: Duration = Duration::from_secs(5);
/// Longer than any answer to one event.
const MAX_LINE: usize = 1 << 20;

enum News {
    On(bool),
    Made(Made),
}

struct Made {
    image: String,
    project: String,
    powers: BTreeSet<String>,
}

pub struct Containers {
    news: Receiver<News>,
    status: &'static str,
}

impl Containers {
    /// Listens on a thread of its own, since a container can be gone again within a second.
    pub fn new(sockets: &[PathBuf], home: &Path) -> Self {
        let (send, news) = sync_channel(64);
        let (sockets, home) = (sockets.to_vec(), home.to_path_buf());
        let thread = std::thread::Builder::new().name("containers".into()).stack_size(256 << 10);
        let _ = thread.spawn(move || {
            loop {
                for s in &sockets {
                    if matches!(listen(s, &home, &send), Err(Stop::Guard)) {
                        return;
                    }
                }
                if send.send(News::On(false)).is_err() {
                    return;
                }
                std::thread::sleep(RETRY);
            }
        });
        Containers { news, status: "off: Docker isn't running, or doesn't let this user ask" }
    }

    pub fn look(&mut self, g: &mut Guard) {
        loop {
            match self.news.try_recv() {
                Ok(News::On(on)) => self.status = if on { "Docker, as they are made" } else { "off: Docker isn't running, or doesn't let this user ask" },
                Ok(News::Made(m)) => {
                    let powers = m.powers.into_iter().collect::<Vec<_>>().join(", ");
                    let of = if m.project.is_empty() { String::new() } else { format!(" of {}", m.project) };
                    let text = format!("A container{of} from {} can control this computer: {powers}", short(&m.image, 100));
                    g.report(CHECK, &format!("{} {} {powers}", m.image, m.project), text);
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        g.log.status(CHECK, self.status.into());
    }
}

enum Stop {
    /// Docker ended or was never there.
    Docker,
    /// Nobody listens to us any more.
    Guard,
}

impl From<io::Error> for Stop {
    fn from(_: io::Error) -> Self {
        Stop::Docker
    }
}

fn listen(socket: &Path, home: &Path, send: &SyncSender<News>) -> Result<(), Stop> {
    // systemd starts Docker for whoever asks at this one, and we don't need it to run.
    if socket == Path::new("/run/docker.sock") && !Path::new("/run/docker.pid").exists() {
        return Err(Stop::Docker);
    }
    let mut s = connect(socket)?;
    s.set_read_timeout(None)?;
    // {"type":["container"],"event":["create"]}
    let filter = "%7B%22type%22%3A%5B%22container%22%5D%2C%22event%22%3A%5B%22create%22%5D%7D";
    write!(s, "GET /events?filters={filter} HTTP/1.0\r\n\r\n")?;
    let (mut data, mut part, mut on) = (Vec::new(), [0; 4096], false);
    loop {
        let n = s.read(&mut part)?;
        if n == 0 || data.len() > MAX_LINE {
            return Err(Stop::Docker);
        }
        data.extend_from_slice(&part[..n]);
        while let Some(end) = data.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = data.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            if !on {
                on = line.contains(" 200 ");
                if !on {
                    return Err(Stop::Docker);
                }
                send.send(News::On(true)).map_err(|_| Stop::Guard)?;
            }
            let mut id = String::new();
            walk(&line, &mut |way, value| {
                if way.join(".") == "Actor.ID" {
                    id = value.to_string();
                }
            });
            if id.len() < 12 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            if let Ok(Some(answer)) = ask(socket, &format!("/containers/{id}/json"), PATIENCE) {
                let made = read(&answer, home, |volume| ask(socket, &format!("/volumes/{volume}"), PATIENCE).ok().flatten());
                if !made.powers.is_empty() {
                    send.send(News::Made(made)).map_err(|_| Stop::Guard)?;
                }
            }
        }
    }
}

/// Reads Docker's description of a container. `volume` asks for that of a volume, which can stand
/// for any folder of the computer.
fn read(text: &str, home: &Path, volume: impl Fn(&str) -> Option<String>) -> Made {
    let mut m = Made { image: String::new(), project: String::new(), powers: BTreeSet::new() };
    let (mut from, mut volumes) = (Vec::new(), Vec::new());
    walk(text, &mut |way, value| {
        let mut add = |what: &str| {
            m.powers.insert(what.to_string());
        };
        match way.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["Config", "Image"] => m.image = plain(value),
            ["Config", "Labels", "com.docker.compose.project"] => m.project = plain(value),
            ["HostConfig", "Privileged"] if value == "true" => add("it is privileged"),
            ["HostConfig", "PidMode"] if value == "host" => add("it sees all processes"),
            ["HostConfig", "CapAdd", _] => {
                let cap = value.trim_start_matches("CAP_");
                if ["ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF"].contains(&cap) {
                    add(&format!("it has the right {cap}"));
                }
            }
            ["HostConfig", "Devices", _, "PathOnHost"] if is_disk(value) => add(&format!("it can use {value}")),
            ["Mounts", _, "Source"] => from.push(value.to_string()),
            ["Mounts", _, "Name"] => volumes.push(value.to_string()),
            _ => {}
        }
    });
    let word = |v: &&String| v.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    for v in volumes.iter().filter(word) {
        walk(&volume(v).unwrap_or_default(), &mut |way, value| {
            if way.join(".") == "Options.device" {
                from.push(value.to_string());
            }
        });
    }
    for path in from {
        // A link leads somewhere else.
        let real = fs::canonicalize(&path).unwrap_or_else(|_| PathBuf::from(&path));
        if is_sensitive(&real, home) {
            m.powers.insert(format!("it has {}", plain(&real.display().to_string())));
        }
    }
    m
}

fn is_disk(device: &str) -> bool {
    ["/dev/sd", "/dev/nvme", "/dev/vd", "/dev/dm-", "/dev/mapper", "/dev/mem", "/dev/kmsg"].iter().any(|d| device.starts_with(d))
}

/// Folders and files through which a container can take over the computer or the user's accounts.
fn is_sensitive(path: &Path, home: &Path) -> bool {
    let own = [".ssh", ".aws", ".gnupg", ".kube", ".config", ".local", ".bashrc", ".zshrc", ".docker"];
    let whole = ["/", "/etc", "/boot", "/root", "/home", "/usr", "/var", "/var/lib", "/var/lib/docker", "/run", "/run/systemd", "/proc", "/sys", "/dev"];
    path == home
        || whole.iter().any(|w| path == Path::new(w))
        || path.ends_with("docker.sock")
        || path.ends_with("containerd.sock")
        || own.iter().any(|o| path == home.join(o) || *o == ".ssh" && path.starts_with(home.join(o)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_ways_out_of_a_container() {
        let powers = |text: &str| {
            let volume = |v: &str| (v == "all").then(|| r#"{"Name":"all","Options":{"device":"/","type":"none"}}"#.to_string());
            read(text, Path::new("/home/a"), volume).powers.into_iter().collect::<Vec<_>>().join(", ")
        };
        for (text, want) in [
            (r#"{"HostConfig":{"Privileged":true}}"#, "it is privileged"),
            (r#"{"HostConfig":{"CapAdd":["CAP_SYS_ADMIN","NET_ADMIN"]}}"#, "it has the right SYS_ADMIN"),
            (r#"{"Mounts":[{"Type":"bind","Source":"/"}]}"#, "it has /"),
            (r#"{"Mounts":[{"Type":"volume","Name":"all","Source":"/var/lib/docker/volumes/all/_data"}]}"#, "it has /"),
            (r#"{"Mounts":[{"Type":"bind","Source":"/home/a/.ssh"}]}"#, "it has /home/a/.ssh"),
            (r#"{"Mounts":[{"Type":"bind","Source":"/home/a/work/site"},{"Type":"bind","Source":"/etc/localtime"}],"HostConfig":{"Privileged":false,"PidMode":""}}"#, ""),
        ] {
            assert_eq!(powers(text), want, "{text}");
        }
    }
}
