//! Watches the folders in which a person's own commands lie, as whoever types a command gets what
//! is found there first.
//!
//! A new program there that goes by the name of one of the system's is told. Any other is only
//! noted, as people and their tools put programs there all the time.

use super::{Guard, built};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const CHECK: &str = "Commands";
const HOME: &[&str] = &[".local/bin", "bin", ".cargo/bin", ".bun/bin", "go/bin", ".local/go/bin", ".npm-global/bin"];
const SYSTEM: &[&str] = &["usr/local/bin", "usr/local/sbin"];
/// Seconds that a new file is left alone, as it may still be written.
const SETTLE: i64 = 2;

pub struct Folders {
    dirs: Vec<PathBuf>,
    /// Where the system's own programs are.
    usr: PathBuf,
}

impl Folders {
    pub fn new(root: &Path, home: &Path) -> Self {
        let dirs = HOME.iter().map(|d| home.join(d)).chain(SYSTEM.iter().map(|d| root.join(d))).collect();
        Folders { dirs, usr: root.join("usr") }
    }

    /// Whether this goes by the name of a command of the system, and is another program.
    fn stands_in(&self, path: &Path, name: &str) -> bool {
        let real = self.usr.join("bin").join(name);
        // A link to one of the system's own hides nothing.
        real.exists() && !fs::canonicalize(path).is_ok_and(|to| fs::canonicalize(&self.usr).is_ok_and(|usr| to.starts_with(usr)))
    }

    pub fn look(&self, g: &mut Guard) {
        for dir in &self.dirs {
            // Also when the folder isn't there, so that one that turns up later is news.
            let first = g.first_look(&format!("commands {}", dir.display()));
            let mut now = HashMap::new();
            let mut unsettled = false;
            for e in fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = e.path();
                if !fs::metadata(&path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0) {
                    continue;
                }
                let at = built::changed(&path.to_string_lossy()).unwrap_or(0);
                unsettled |= !first && (0..SETTLE).contains(&(crate::time::now() - at));
                now.insert(e.file_name().to_string_lossy().into_owned(), self.stands_in(&path, &e.file_name().to_string_lossy()));
            }
            if unsettled {
                continue;
            }
            let before: Vec<String> = g.log.memory.names("command").into_iter().filter(|p| Path::new(p).parent() == Some(dir)).collect();
            let mut plain = Vec::new();
            for (name, hides) in &now {
                let key = dir.join(name).to_string_lossy().into_owned();
                let was = g.log.memory.get("command", &key).map(String::from);
                let is = if *hides { "hides" } else { "new" };
                if was.as_deref() == Some(is) {
                    continue;
                }
                // Those that passwords are typed into are told of by the watch over weak spots.
                if !first && *hides && !crate::audit::system::TRUSTED.contains(&name.as_str()) && !g.allowed(&key) {
                    let text = format!("{key} is new, and has the name of the system's {name}. Typing {name} may run it instead");
                    if !g.report_again(CHECK, text) {
                        continue;
                    }
                } else if !first && was.is_none() && !*hides {
                    plain.push(name.as_str());
                }
                g.log.memory.set("command", &key, is);
            }
            if !plain.is_empty() {
                plain.sort_unstable();
                let text = format!("New in {}: {}", dir.display(), super::short(&plain.join(", "), 200));
                g.note(CHECK, &format!("{} {}", dir.display(), crate::time::now()), text);
            }
            // What is gone counts as new if it comes back.
            for key in before {
                if !Path::new(&key).file_name().is_some_and(|n| now.contains_key(&*n.to_string_lossy())) {
                    g.log.memory.remove("command", &key);
                }
            }
        }
        g.log.status(CHECK, "new programs where your commands lie".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn tells_of_what_stands_in_for_a_command() {
        let mut g = Guard::for_test("folders");
        let top = g.log.dir().parent().unwrap().join("tree");
        let (root, home) = (top.join("root"), top.join("home"));
        let bin = home.join(".local/bin");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        let program = |path: PathBuf| {
            fs::write(&path, "x").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        for name in ["git", "curl", "ls"] {
            program(root.join("usr/bin").join(name));
        }
        let folders = Folders::new(&root, &home);
        // The folder isn't there at first.
        folders.look(&mut g);
        fs::create_dir_all(&bin).unwrap();
        for name in ["git", "todo"] {
            program(bin.join(name));
        }
        symlink(root.join("usr/bin/ls"), bin.join("ls")).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(SETTLE as u64 + 1));
        folders.look(&mut g);
        folders.look(&mut g);
        assert_eq!(g.found().len(), 1);
        assert!(g.found()[0].contains(".local/bin/git is new, and has the name of the system's git"));
        assert_eq!(g.noted().len(), 1);
        assert!(g.noted()[0].ends_with(".local/bin: ls, todo"));
    }
}
