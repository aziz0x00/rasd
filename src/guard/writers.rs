//! Who wrote a file that starts programs, as far up as it can be told, and writes to root's files,
//! which the guard can't read.

use super::opens::Open;
use super::programs;
use super::reads::{self, Recent};
use crate::{app, procfs};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Programs that are named above the writer at most.
const SHOWN: usize = 6;
/// Stands for one whose name nobody can tell anymore.
const ENDED: &str = "a process that ended";
/// The start files of a shell that lie in a home folder itself.
const SHELL_FILES: &[&str] = &[
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".zshrc", ".zshenv",
    ".zprofile", ".zlogin",
];

/// The processes that a write came from.
pub struct Trail {
    /// Those above the writer, the closest first.
    pub above: Vec<(i32, String)>,
    /// The same in words, with the folder that it works in. Empty if nothing is above.
    pub told: String,
}

pub fn trail(o: &Open, recent: &Recent) -> Trail {
    let chain = reads::chain(o.pid, &o.parents, recent);
    let mut proc = procfs::Proc::open().ok();
    let mut above = Vec::new();
    for &pid in chain.iter().skip(1) {
        let noted = recent.iter().rev().find(|r| r.1.pid == pid).and_then(|r| r.1.path.clone());
        let exe = noted.or_else(|| programs::exe(pid));
        let first = || proc.as_mut().and_then(|p| p.first_arg(pid));
        let comm = programs::name(pid);
        let mut name = app::program_name(exe.as_deref(), &comm, first);
        if exe.is_none() && comm.is_empty() {
            name = ENDED.into();
        }
        // What runs a session is above everything, and tells nothing.
        if name == "systemd" {
            break;
        }
        above.push((pid, name));
    }
    // One in between that can't be named anymore, mostly a shell's copy of itself, adds nothing.
    let mut names: Vec<&str> = above.iter().map(|a| a.1.as_str()).filter(|n| *n != ENDED).collect();
    names.dedup();
    let more = names.len() > SHOWN;
    names.truncate(SHOWN);
    let mut told = String::new();
    if !names.is_empty() {
        told = format!(", under {}", names.join(" ← "));
        let top = *chain.last().unwrap_or(&o.pid);
        if more {
            told += " ← …";
        } else if top > 1 && programs::parent(top).is_none() {
            told += " (the trail stops there, as what was above has ended)";
        }
    }
    // A shell or what raises rights often stands elsewhere than the program that told it what to do.
    let between = |name: &str| app::is_shell(None, name) || matches!(name, ENDED | "sudo" | "su" | "doas" | "env");
    let folder = |pid: i32| fs::read_link(format!("/proc/{pid}/cwd")).ok().filter(|d| d != Path::new("/"));
    let found = above.iter().filter(|a| !between(&a.1)).find_map(|a| folder(a.0));
    if let Some(dir) = found.or_else(|| chain.iter().find_map(|p| folder(*p))) {
        told += &format!(", in {}", dir.display());
    }
    Trail { above, told }
}

/// Whether what was written is a file of root that starts programs or lets somebody log in. Gives
/// what it is and where. `home` is root's home folder, whose files can't be looked at.
pub fn of_root(o: &Open, home: &Path) -> Option<(&'static str, PathBuf)> {
    let meta = fs::metadata(home).ok()?;
    // As a filesystem of its own, its folder goes by another name inside.
    let mounted = home.parent().and_then(|p| fs::metadata(p).ok()).is_some_and(|p| p.dev() != meta.dev());
    let is_home = |at: usize| o.folders[at] == meta.ino() && (mounted || home.file_name().is_some_and(|n| *n == *o.names[at + 1]));
    let [file, folder, ..] = &o.names;
    if is_home(0) && SHELL_FILES.contains(&file.as_str()) {
        return Some(("root's shell startup file", home.join(file)));
    }
    let what = match file.as_str() {
        "authorized_keys" => "root's list of keys that can log in",
        "rc" => "root's shell startup file",
        _ => return None,
    };
    (folder == ".ssh" && is_home(1)).then(|| (what, home.join(folder).join(file)))
}

/// Whether what was written lies right in one of these folders, which only root can look into.
/// Gives where it is.
pub fn in_closed(o: &Open, folder: &Path) -> Option<PathBuf> {
    let meta = fs::metadata(folder).ok()?;
    let is_it = o.folders[0] == meta.ino() && folder.file_name().is_some_and(|n| *n == *o.names[1]);
    // The kernel keeps the start of a long name.
    is_it.then(|| folder.join(if o.names[0].len() < 31 { o.names[0].clone() } else { format!("{}…", o.names[0]) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_roots_files_from_others() {
        let home = std::env::temp_dir().join(format!("rasd-writers-{}", std::process::id())).join("root");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        let ino = |p: &Path| fs::metadata(p).unwrap().ino();
        let open = |names: [&str; 3], folders: [u64; 2]| Open {
            names: [names[0].into(), names[1].into(), names[2].into(), String::new()],
            folders,
            ..Default::default()
        };
        let top = ino(home.parent().unwrap());
        let found = |o: Open| of_root(&o, &home).map(|f| f.1);
        assert_eq!(found(open([".bashrc", "root", "x"], [ino(&home), top])), Some(home.join(".bashrc")));
        let keys = home.join(".ssh/authorized_keys");
        assert_eq!(found(open(["authorized_keys", ".ssh", "root"], [ino(&home.join(".ssh")), ino(&home)])), Some(keys));
        // Another folder that is called the same, and another file.
        assert_eq!(found(open([".bashrc", "root", "x"], [top, 1])), None);
        assert_eq!(found(open(["notes", "root", "x"], [ino(&home), top])), None);
        assert_eq!(found(open(["authorized_keys", ".ssh", "sam"], [1, top])), None);
        // One in a folder that nobody else can look into.
        let rules = |names, folder| in_closed(&open(names, [folder, 1]), &home.join(".ssh"));
        assert_eq!(rules(["x", ".ssh", "root"], ino(&home.join(".ssh"))), Some(home.join(".ssh/x")));
        assert_eq!((rules(["x", ".ssh", "root"], top), rules(["x", "y", ".ssh"], ino(&home.join(".ssh")))), (None, None));
        fs::remove_dir_all(home.parent().unwrap()).unwrap();
    }

    #[test]
    fn names_what_is_above_a_writer() {
        // As the kernel notes it: this test and what is above it, and a child that has ended.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id() as i32;
        child.wait().unwrap();
        let o = Open { pid, parents: [std::process::id() as i32, 0, 0, 0], ..Default::default() };
        let found = trail(&o, &Default::default());
        assert_eq!(found.above[0].0, std::process::id() as i32);
        // One in between that has ended is left out of the words.
        let o = Open { parents: [pid, std::process::id() as i32, 0, 0], pid: i32::MAX, ..Default::default() };
        let through = trail(&o, &Default::default());
        assert_eq!((through.above[0].1.as_str(), &through.told), (ENDED, &found.told));
        assert!(found.told.starts_with(", under writers") || found.told.starts_with(", under rasd"), "{}", found.told);
        assert!(found.told.contains(", in /"), "{}", found.told);
    }
}
