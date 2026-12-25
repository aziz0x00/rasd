//! Who is logged in from another computer, as told by systemd.

use super::text;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    pub id: String,
    pub user: String,
    /// The address or name of the other computer.
    pub from: String,
    /// What let them in, most often sshd.
    pub service: String,
}

/// `None` if nothing on this system keeps track.
pub fn from_outside(run: &Path) -> Option<Vec<Login>> {
    let all = fs::read_dir(run.join("systemd/sessions")).ok()?;
    Some(all.flatten().filter_map(|e| read(e.file_name().to_str()?, &text(e.path()))).collect())
}

fn read(id: &str, session: &str) -> Option<Login> {
    let get = |name: &str| session.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('=')).filter(|v| !v.is_empty());
    let from = get("REMOTE_HOST").filter(|_| get("REMOTE") == Some("1"))?;
    // Without a name, the user's number.
    let user = get("USER").or(get("UID"))?;
    Some(Login { id: id.into(), user: user.into(), from: from.into(), service: get("SERVICE").unwrap_or("unknown").into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_sessions() {
        let far = "# This is private data. Do not parse.\nUID=1000\nUSER=me\nREMOTE=1\nREMOTE_HOST=10.0.0.9\nSERVICE=sshd\n";
        let want = Login { id: "7".into(), user: "me".into(), from: "10.0.0.9".into(), service: "sshd".into() };
        assert_eq!(read("7", far), Some(want));
        assert_eq!(read("7", &far.replace("REMOTE=1", "REMOTE=0")), None);
        assert_eq!(read("7", ""), None);
    }
}
