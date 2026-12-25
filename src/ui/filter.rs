//! What `/` looks for. Each word has to be in one of the fields of a row. `:80` is the start of a
//! port, and `@root` a user, in lists that have those.

use std::collections::HashSet;
use std::fs;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Word {
    Text(String),
    Port(String),
    User(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    words: Vec<Word>,
}

/// What the rows of a list have besides text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Has {
    Text,
    Ports,
    Users,
}

impl Filter {
    pub fn new(text: &str, has: Has) -> Self {
        let word = |w: &str| match (w.split_at_checked(1), has) {
            // An address of the new kind starts with two of them.
            (Some((":", port)), Has::Ports | Has::Users) if port.bytes().all(|b| b.is_ascii_digit()) => Word::Port(port.into()),
            (Some(("@", user)), Has::Users) => Word::User(user.into()),
            _ => Word::Text(w.into()),
        };
        Filter { words: text.to_lowercase().split_whitespace().map(word).collect() }
    }

    /// Whether a row has them all.
    pub fn fits(&self, fields: &[&str], port: Option<u16>) -> bool {
        self.fits_with(fields, |start| port.is_some_and(|p| p.to_string().starts_with(start)), |_| false)
    }

    /// The same where ports and users have to be asked for.
    pub fn fits_with(&self, fields: &[&str], port: impl Fn(&str) -> bool, user: impl Fn(&str) -> bool) -> bool {
        self.words.iter().all(|w| match w {
            Word::Text(text) => fields.iter().any(|f| f.to_lowercase().contains(text)),
            Word::Port(start) => port(start),
            Word::User(name) => user(name),
        })
    }

    pub fn user(&self) -> Option<&str> {
        self.words.iter().find_map(|w| match w {
            Word::User(name) => Some(&**name),
            _ => None,
        })
    }

    /// The start of a port, if there is more to it than the colon.
    pub fn port(&self) -> Option<&str> {
        self.words.iter().find_map(|w| match w {
            Word::Port(start) if !start.is_empty() => Some(&**start),
            _ => None,
        })
    }

    /// What to mark in the rows, and whether only at the start of a word.
    pub fn marks(&self) -> Vec<(&str, bool)> {
        let of = self.words.iter().map(|w| match w {
            Word::Text(w) => (w.as_str(), false),
            Word::Port(w) | Word::User(w) => (w.as_str(), true),
        });
        of.filter(|w| !w.0.is_empty()).collect()
    }
}

/// The processes that use a local port which starts like this, and whether some of them can't be
/// known without root.
pub fn holders(start: &str) -> (HashSet<i32>, bool) {
    let mut sockets: HashSet<String> = HashSet::new();
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let text = fs::read_to_string(format!("/proc/net/{table}")).unwrap_or_default();
        sockets.extend(text.lines().skip(1).filter_map(|l| socket(l, start)));
    }
    let (mut found, mut left) = (HashSet::new(), sockets.clone());
    let pids = fs::read_dir("/proc").into_iter().flatten().flatten();
    for pid in pids.filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok()) {
        if sockets.is_empty() {
            break;
        }
        for fd in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
            let Ok(to) = fs::read_link(fd.path()) else { continue };
            let socket = to.to_str().and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']'));
            if let Some(socket) = socket.filter(|s| sockets.contains(*s)) {
                left.remove(socket);
                found.insert(pid);
            }
        }
    }
    (found, !left.is_empty())
}

/// The socket behind a line of such a table, if its local port starts like this.
fn socket(line: &str, start: &str) -> Option<String> {
    let mut f = line.split_whitespace();
    let port = u16::from_str_radix(f.nth(1)?.rsplit_once(':')?.1, 16).ok()?;
    // Connections that are over belong to nobody.
    let socket = f.nth(7).filter(|s| *s != "0")?;
    port.to_string().starts_with(start).then(|| socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_for_each_word() {
        let fits = |text, has, fields: &[&str], port| Filter::new(text, has).fits(fields, port);
        assert!(fits("", Has::Text, &["a"], None) && fits("SYNC net", Has::Text, &["syncthing", "Network"], None));
        assert!(!fits("sync local", Has::Text, &["syncthing", "network"], None));
        // The start of a port, and not any part of it.
        assert!(fits(":80", Has::Ports, &[], Some(8080)) && fits(":", Has::Ports, &[], Some(1)));
        assert!(!fits(":80", Has::Ports, &["80"], Some(1080)) && !fits(":80", Has::Ports, &[], None));
        // Without ports, a colon is only text, as it is within an address.
        assert!(fits(":80", Has::Text, &["a:80"], None) && fits("::1", Has::Ports, &["::1"], Some(5)));
        let f = Filter::new("@Root :22 ssh", Has::Users);
        assert_eq!((f.user(), f.port(), f.marks()), (Some("root"), Some("22"), vec![("root", true), ("22", true), ("ssh", false)]));
        assert_eq!(Filter::new("@x", Has::Ports).user(), None);
    }

    #[test]
    fn finds_who_holds_a_port() {
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = open.local_addr().unwrap().port().to_string();
        assert!(holders(&port).0.contains(&(std::process::id() as i32)));
        let line = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 100 0 0 10 0";
        assert_eq!((socket(line, "80"), socket(line, "90"), socket("", "8")), (Some("4242".into()), None, None));
    }
}
