//! A file or a folder that an alert is about, read without running or changing anything.

use super::when;
use crate::units::bytes;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// How much of a file is shown.
const MOST: u64 = 256 << 10;
const MOST_NAMES: usize = 5000;

pub struct File {
    pub path: PathBuf,
    pub facts: Vec<(&'static str, String)>,
    /// What the list below holds: `Content` or `Files`.
    pub title: &'static str,
    pub lines: Vec<String>,
    /// Said in place of lines, when there are none.
    pub empty: &'static str,
    pub folder: bool,
    stamp: Option<SystemTime>,
}

fn stamp(path: &Path) -> Option<SystemTime> {
    fs::symlink_metadata(path).and_then(|m| m.modified()).ok()
}

impl File {
    pub fn read(path: &Path) -> Self {
        let mut file = File {
            path: path.into(), facts: Vec::new(), title: "Content", lines: Vec::new(), empty: "Empty", folder: false,
            stamp: stamp(path),
        };
        if let Err(e) = file.fill() {
            file.empty = match e.kind() {
                io::ErrorKind::NotFound => "Deleted",
                io::ErrorKind::PermissionDenied => "Not readable by you",
                _ => "Not readable",
            };
        }
        file
    }

    /// Whether it changed since it was read.
    pub fn is_old(&self) -> bool {
        self.stamp != stamp(&self.path)
    }

    fn fill(&mut self) -> io::Result<()> {
        if let Ok(target) = fs::read_link(&self.path) {
            self.facts.push(("Link to", target.display().to_string()));
        }
        let m = fs::metadata(&self.path)?;
        let kind = m.file_type();
        self.facts.push(("Owner", format!("{}:{}", name("/etc/passwd", m.uid()), name("/etc/group", m.gid()))));
        self.facts.push(("Mode", format!("{}  {:04o}", mode(m.mode()), m.mode() & 0o7777)));
        if kind.is_file() {
            self.facts.push(("Size", bytes(m.len())));
        }
        self.facts.push(("Modified", when::full(m.mtime())));
        self.facts.push(("Changed", when::full(m.ctime())));
        if kind.is_dir() {
            (self.title, self.folder) = ("Files", true);
            let all = fs::read_dir(&self.path)?.flatten().take(MOST_NAMES);
            let mut all: Vec<(bool, String)> = all
                .map(|e| (!e.path().is_dir(), e.file_name().to_string_lossy().into_owned()))
                .collect();
            all.sort();
            self.lines = all.into_iter().map(|(file, name)| if file { name } else { name + "/" }).collect();
            return Ok(());
        }
        if !kind.is_file() {
            self.empty = if kind.is_socket() { "Socket" } else if kind.is_fifo() { "Pipe" } else { "Device" };
            return Ok(());
        }
        // It may turn into a pipe in between, which must not hold everything up.
        let open = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&self.path)?;
        let mut data = Vec::new();
        if open.metadata()?.is_file() {
            open.take(MOST).read_to_end(&mut data)?;
        }
        if data.contains(&0) {
            self.empty = if data.starts_with(b"\x7fELF") { "Program, not text" } else { "Not text" };
            return Ok(());
        }
        self.lines = String::from_utf8_lossy(&data).lines().map(|l| l.replace('\t', "    ")).collect();
        if m.len() > MOST {
            self.facts.push(("Shown", format!("first {}", bytes(MOST))));
        }
        Ok(())
    }

    /// The first line that a command is on, whole or by its longest word.
    pub fn find(&self, command: &str) -> Option<usize> {
        let word = command.split_whitespace().max_by_key(|w| w.len())?;
        [command, word].iter().find_map(|text| self.lines.iter().position(|l| l.contains(text)))
    }
}

pub fn user(id: u32) -> String {
    name("/etc/passwd", id)
}

/// The name of a user or a group, or its number.
fn name(list: &str, id: u32) -> String {
    let id = id.to_string();
    let text = fs::read_to_string(list).unwrap_or_default();
    let found = text.lines().find_map(|l| {
        let mut parts = l.split(':');
        let name = parts.next()?;
        (parts.nth(1)? == id).then(|| name.to_string())
    });
    found.unwrap_or(id)
}

/// As `ls -l` writes it.
fn mode(mode: u32) -> String {
    let kind = match mode & libc::S_IFMT {
        libc::S_IFDIR => 'd',
        libc::S_IFSOCK => 's',
        libc::S_IFIFO => 'p',
        libc::S_IFBLK => 'b',
        libc::S_IFCHR => 'c',
        _ => '-',
    };
    let bits = (0..9).map(|i| {
        let on = mode & (0o400 >> i) != 0;
        let special = i % 3 == 2 && mode & (0o4000 >> (i / 3)) != 0;
        match (special, on) {
            (true, on) => ["Ss", "Ss", "Tt"][i / 3].as_bytes()[on as usize] as char,
            (_, true) => ['r', 'w', 'x'][i % 3],
            _ => '-',
        }
    });
    std::iter::once(kind).chain(bits).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_files_and_folders() {
        assert_eq!((mode(0o100644), mode(0o104755), mode(0o041777)), ("-rw-r--r--".into(), "-rwsr-xr-x".into(), "drwxrwxrwt".into()));
        assert_eq!((name("/etc/passwd", 0), name("/etc/passwd", 4_000_000_000)), ("root".into(), "4000000000".into()));
        let dir = std::env::temp_dir().join(format!("rasd-file-{}", std::process::id()));
        fs::create_dir_all(dir.join("b")).unwrap();
        fs::write(dir.join("a.json"), "{\n\t\"command\": \"node\",\n\t\"args\": [\"setup.js\"]\n}\n").unwrap();
        fs::write(dir.join("bin"), b"\x7fELF\0\0").unwrap();
        let folder = File::read(&dir);
        assert!(folder.folder && folder.lines == ["b/", "a.json", "bin"]);
        let file = File::read(&dir.join("a.json"));
        assert_eq!((file.lines.len(), file.find("node setup.js"), file.find("x")), (4, Some(2), None));
        assert_eq!(File::read(&dir.join("bin")).empty, "Program, not text");
        assert_eq!(File::read(&dir.join("none")).empty, "Deleted");
        fs::remove_dir_all(&dir).unwrap();
        assert!(folder.is_old());
    }
}
