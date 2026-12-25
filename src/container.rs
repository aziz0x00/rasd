//! Finds the names of containers, so that history says `container:postgres` and not an id that
//! changes every time the container is made again.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Docker answers in a few milliseconds. The recorder must not wait for one that hangs, so this
/// is the most that all of its answer may take.
const PATIENCE: Duration = Duration::from_millis(200);
const MAX_ANSWER: usize = 1 << 20;
/// Samples to wait before asking again after a failure.
const RETRY: u64 = 60;

pub struct Names {
    /// Where Docker may listen.
    sockets: Vec<PathBuf>,
    /// Podman's lists of containers. Podman runs no service, but its files can be read.
    lists: Vec<PathBuf>,
    known: HashMap<String, String>,
    /// Containers without a known name, and when to ask again.
    unknown: HashMap<String, u64>,
    /// When to talk to Docker again after it didn't answer in time.
    docker_from: u64,
}

/// Where Docker may listen.
pub fn sockets() -> Vec<PathBuf> {
    let host = std::env::var("DOCKER_HOST").ok();
    let host = host.and_then(|h| h.strip_prefix("unix://").map(PathBuf::from));
    let own = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()).map(|d| Path::new(&d).join("docker.sock"));
    host.into_iter().chain(own).chain([PathBuf::from("/run/docker.sock")]).collect()
}

impl Default for Names {
    fn default() -> Self {
        let dir = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let data = dir("XDG_DATA_HOME").or_else(|| dir("HOME").map(|h| h.join(".local/share")));
        let list = "containers/storage/overlay-containers/containers.json";
        Names::new(
            sockets(),
            data.into_iter().chain([PathBuf::from("/var/lib")]).map(|d| d.join(list)).collect(),
        )
    }
}

impl Names {
    fn new(sockets: Vec<PathBuf>, lists: Vec<PathBuf>) -> Self {
        Names { sockets, lists, known: HashMap::new(), unknown: HashMap::new(), docker_from: 0 }
    }

    /// Puts the container's name in place of its id in an app's name, if it is known.
    pub fn rename(&mut self, app: String, tick: u64) -> String {
        match app.strip_prefix("container:").and_then(|id| self.get(id, tick)) {
            Some(name) => format!("container:{name}"),
            None => app,
        }
    }

    /// The name of the container with this id, which may be shortened. `tick` counts samples.
    pub fn get(&mut self, id: &str, tick: u64) -> Option<String> {
        if let Some(name) = self.known.get(id) {
            return Some(name.clone());
        }
        if self.unknown.get(id).is_some_and(|at| tick < *at) {
            return None;
        }
        let Some(name) = self.look_up(id, tick) else {
            self.unknown.insert(id.to_string(), tick + RETRY);
            return None;
        };
        self.unknown.remove(id);
        if self.known.len() >= 256 {
            self.known.clear();
        }
        self.known.insert(id.to_string(), name.clone());
        Some(name)
    }

    /// Asks again for the names that are due, and returns the ones found. Containers that aren't
    /// `running` any more are forgotten.
    pub fn retry(&mut self, tick: u64, running: impl Fn(&str) -> bool) -> Vec<(String, String)> {
        let due: Vec<String> =
            self.unknown.iter().filter(|(_, at)| tick >= **at).map(|(id, _)| id.clone()).collect();
        let mut found = Vec::new();
        for id in due {
            if !running(&id) {
                self.unknown.remove(&id);
            } else if let Some(name) = self.get(&id, tick) {
                found.push((id, name));
            }
        }
        found
    }

    fn look_up(&mut self, id: &str, tick: u64) -> Option<String> {
        // The id goes into a request, so it must be nothing but an id.
        if id.len() < 12 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if tick >= self.docker_from {
            for socket in &self.sockets {
                match ask_docker(socket, id) {
                    Ok(Some(name)) => return Some(name),
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        self.docker_from = tick + RETRY;
                        break;
                    }
                    _ => {}
                }
            }
        }
        self.lists.iter().find_map(|l| find_in_list(&std::fs::read_to_string(l).ok()?, id))
    }
}

fn ask_docker(socket: &Path, id: &str) -> io::Result<Option<String>> {
    // Only the container's own name starts with a slash. Quotes inside other values are escaped,
    // so they can't imitate this.
    let answer = ask(socket, &format!("/containers/{id}/json"), PATIENCE)?;
    Ok(answer.and_then(|a| text_after(&a, "\"Name\":\"/")))
}

/// Asks Docker one question. There is no answer if it doesn't know what was asked about.
pub fn ask(socket: &Path, path: &str, patience: Duration) -> io::Result<Option<String>> {
    let deadline = Instant::now() + patience;
    let mut s = connect(socket)?;
    s.set_write_timeout(Some(patience))?;
    // Version 1.0 makes Docker close the connection after its answer.
    // All at once, as an answer to the first part would end it early.
    s.write_all(format!("GET {path} HTTP/1.0\r\n\r\n").as_bytes())?;
    let mut answer = Vec::new();
    let mut part = [0; 4096];
    while answer.len() < MAX_ANSWER {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        s.set_read_timeout(Some(left))?;
        match s.read(&mut part)? {
            0 => break,
            n => answer.extend_from_slice(&part[..n]),
        }
    }
    let answer = String::from_utf8_lossy(&answer);
    let found = answer.lines().next().is_some_and(|status| status.contains(" 200 "));
    let body = answer.split_once("\r\n\r\n").map(|a| a.1.to_string());
    Ok(body.filter(|_| found))
}

/// Connects at once or not at all. The standard library would wait without a limit for a server
/// that has stopped accepting.
pub fn connect(path: &Path) -> io::Result<UnixStream> {
    let path = path.as_os_str().as_bytes();
    // SAFETY: an all-zero address is valid, the path is checked to fit with its final zero, and
    // the new descriptor is owned right away.
    unsafe {
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if path.len() >= addr.sun_path.len() {
            return Err(ErrorKind::InvalidInput.into());
        }
        for (to, from) in addr.sun_path.iter_mut().zip(path) {
            *to = *from as libc::c_char;
        }
        let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        let fd = libc::socket(libc::AF_UNIX, kind, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let s = UnixStream::from_raw_fd(fd);
        let size = size_of::<libc::sockaddr_un>() as libc::socklen_t;
        if libc::connect(fd, (&raw const addr).cast(), size) < 0 {
            return Err(io::Error::last_os_error());
        }
        s.set_nonblocking(false)?;
        Ok(s)
    }
}

/// Looks for `{"id":"<id>...","names":["<name>"],...}`.
fn find_in_list(list: &str, id: &str) -> Option<String> {
    let at = list.find(&format!("\"id\":\"{id}"))?;
    let rest = &list[at + 6..];
    // Stop at the next container, in case this one has no name.
    text_after(rest.split("\"id\":\"").next()?, "\"names\":[\"")
}

fn text_after(text: &str, key: &str) -> Option<String> {
    let rest = &text[text.find(key)? + key.len()..];
    let name = &rest[..rest.find('"')?];
    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    (!name.is_empty() && name.chars().all(valid)).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    const ID: &str = "a1b2c3d4e5f6";

    #[test]
    fn asks_docker_once() {
        let path = std::env::temp_dir().join(format!("rasd-docker-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let server = UnixListener::bind(&path).unwrap();
        let answer = std::thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap();
            let mut request = [0; 256];
            let n = s.read(&mut request).unwrap();
            let body = r#"{"Id":"a1b2","Env":["X=\"Name\":\"/no"],"Name":"/shop-db-1","HostConfig":{"RestartPolicy":{"Name":"no"}}}"#;
            write!(s, "HTTP/1.0 200 OK\r\n\r\n{body}").unwrap();
            String::from_utf8_lossy(&request[..n]).into_owned()
        });
        let mut names = Names::new(vec!["/nowhere".into(), path.clone()], vec![]);
        assert_eq!(names.get(ID, 0).as_deref(), Some("shop-db-1"));
        assert!(answer.join().unwrap().starts_with("GET /containers/a1b2c3d4e5f6/json HTTP/1.0\r\n"));
        // The server is gone, so this comes from memory.
        assert_eq!(names.get(ID, 0).as_deref(), Some("shop-db-1"));
        assert_eq!(names.get("ffffffffffff", 0), None);
        assert_eq!(names.get("../../version", 0), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gives_up_on_a_docker_that_hangs_and_asks_again_later() {
        let path = std::env::temp_dir().join(format!("rasd-hang-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let server = UnixListener::bind(&path).unwrap();
        // It sends something now and then, which must not extend the wait.
        std::thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap();
            while s.write_all(b"H").is_ok() {
                std::thread::sleep(PATIENCE / 4);
            }
            let (mut s, _) = server.accept().unwrap();
            let _ = s.read(&mut [0; 256]);
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\n{\"Name\":\"/web\"}");
        });
        let start = Instant::now();
        let mut names = Names::new(vec![path.clone()], vec![]);
        // Many processes and containers, but only one wait.
        for id in [ID, ID, ID, "ffffffffffff"] {
            assert_eq!(names.get(id, 5), None);
        }
        assert!(start.elapsed() < PATIENCE * 2);
        assert!(names.retry(5 + RETRY - 1, |_| true).is_empty());
        let found = names.retry(5 + RETRY, |id| id == ID);
        assert_eq!(found, [(ID.to_string(), "web".to_string())]);
        assert!(names.unknown.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reads_podmans_list() {
        let list = r#"[{"id":"ffff00000000aa","image":"x"},{"id":"a1b2c3d4e5f6aa","names":["web"],"layer":"y"}]"#;
        assert_eq!(find_in_list(list, ID).as_deref(), Some("web"));
        assert_eq!(find_in_list(list, "ffff00000000"), None);
    }
}
