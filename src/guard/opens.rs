//! Notes who opens a file with keys or passwords for reading, and who writes one that starts
//! programs, inside the kernel.
//!
//! The kernel can't be asked to tell of every file that is opened, so it only looks for names: of
//! files such as `shadow`, and of folders such as `.ssh`. Which of those are secret is decided
//! outside, in `reads`. Each process is noted once per file. The list of names is filled in by root
//! and then closed, so nothing that runs as the user can take a name out.

use crate::kernel::asm::*;
use crate::kernel::bpf::{self, When};
use crate::kernel::btf::Btf;
use crate::kernel::ring::{self, PLACES, Ring};
use crate::kernel::{Error, Part, offset};
use std::ffi::OsString;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// Names of files that are noted wherever they are.
const FILES: &[&str] = &[
    "shadow", "gshadow", "Login Data", "Login Data For Account", "Cookies", "logins.json", "key4.db",
    "cookies.sqlite", ".git-credentials", ".netrc", "hosts.yml", "credentials.toml", ".npmrc", ".pypirc",
    "wallet.dat",
];
/// Names of folders in which every file is noted, also up to two levels further down.
const FOLDERS: &[&str] = &[".ssh", ".aws", ".kube", "private-keys-v1.d", ".password-store", "keyrings", "gcloud"];
/// Files of which only the start of the name counts.
const PREFIX: &[u8; 4] = b".env";

/// The names of files and folders that start programs, or decide who may log in: those of shells,
/// of the services and programs of a session, of timed commands and of SSH.
const STARTS: &[&str] = &[
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".zshrc", ".zshenv",
    ".zprofile", ".zlogin", "config.fish", ".xprofile", ".xinitrc", "bash.bashrc", "profile", "authorized_keys",
    "crontab", "rc.local", "ld.so.preload",
];
const START_FOLDERS: &[&str] = &["autostart", "systemd", "conf.d", "cron.d", "profile.d", ".ssh"];

const IS_FILE: u32 = 1;
const IS_FOLDER: u32 = 2;
/// The longest name that is compared, with its end.
const NAME: usize = 32;
/// Processes and files that were noted lately, and aren't noted again.
const SEEN: u32 = 16384;

// The layout of an entry.
const NUMBER: i16 = 0;
const PID: i16 = 8;
const UID: i16 = 12;
const START: i16 = 16;
const INODE: i16 = 24;
const SPACE: i16 = 32;
const DEVICE: i16 = 36;
const COMM: i16 = 40;
const PARENTS: i16 = 56;
const NAMES: i16 = 72;
/// The file and three folders above it.
const DEPTH: usize = 4;
/// The numbers of the two folders above the file.
const FOLDER_INODES: i16 = NAMES + (DEPTH * NAME) as i16;
const NUMBER_AGAIN: i16 = FOLDER_INODES + 16;
const SIZE: usize = NUMBER_AGAIN as usize + 8;

fn pin(dir: &Path) -> PathBuf {
    dir.join(format!("opens-{PLACES}-{SIZE}"))
}

fn count_pin(dir: &Path) -> PathBuf {
    dir.join("opens-count")
}

fn written_pin(dir: &Path) -> PathBuf {
    dir.join(format!("writes-{PLACES}-{SIZE}"))
}

fn written_count_pin(dir: &Path) -> PathBuf {
    dir.join("writes-count")
}

/// What is noted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hook {
    Read,
    Write,
    /// A file put in another's place, as editors and most tools write them.
    Rename,
}

/// Starts noting who reads what is secret.
pub(crate) fn load(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    noted(btf, &[(Hook::Read, "sensitive-reads")], FILES, FOLDERS, [name(count_pin(at)), name(pin(at))])
}

/// Starts noting who writes what starts programs.
pub(crate) fn load_writes(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    let hooks = [(Hook::Write, "startup-writes"), (Hook::Rename, "startup-renames")];
    noted(btf, &hooks, STARTS, START_FOLDERS, [name(written_count_pin(at)), name(written_pin(at))])
}

fn noted(
    btf: &Btf, hooks: &[(Hook, &'static str)], files: &[&str], folders: &[&str], [count_name, ring_name]: [OsString; 2],
) -> Result<Part, Error> {
    let names = bpf::create_private_table("rasd_names", NAME, 4, (files.len() + folders.len()) as u32, false)?;
    let seen = bpf::create_private_table("rasd_seen", 24, 4, SEEN, true)?;
    let ring = bpf::create_array("rasd_opens", SIZE, PLACES)?;
    let count = bpf::create_array("rasd_opened", 8, 1)?;

    let mut list = Vec::new();
    for (all, is) in [(files, IS_FILE), (folders, IS_FOLDER)] {
        for name in all {
            let mut key = [0u8; NAME];
            key[..name.len()].copy_from_slice(name.as_bytes());
            list.push((key, is));
        }
    }
    let list: Vec<(&[u8], u32)> = list.iter().map(|(k, is)| (&k[..], *is)).collect();
    bpf::fill(&names, &list)?;

    let mut links = Vec::new();
    for &(hook, link) in hooks {
        let (to, args) = match hook {
            Hook::Rename => ("security_inode_rename", 5),
            _ => ("security_file_open", 1),
        };
        let func = btf.funcs(&[to]).remove(to).filter(|f| f.args == args);
        let func = func.ok_or_else(|| Error::Unsupported("it doesn't tell when a file is opened".into()))?;
        let code = program(btf, hook, [&names, &seen, &ring, &count])?;
        links.push((link, bpf::attach("rasd_open", &code, When::Exit(func.id))?));
    }
    Ok(Part { links, maps: vec![(count_name, count), (ring_name, ring)] })
}

fn program(btf: &Btf, hook: Hook, [names, seen, ring, count]: [&OwnedFd; 4]) -> Result<Vec<[u8; 8]>, Error> {
    let at = |structure: &str, member: &str| offset(btf, structure, member);
    // The stack: the names, then the small things.
    const NAMES_AT: i16 = -((DEPTH * NAME) as i16);
    const KEY: i16 = NAMES_AT - 4;
    const MINE: i16 = NAMES_AT - 16;
    const SEEN_KEY: i16 = NAMES_AT - 40;
    const SEEN_VALUE: i16 = NAMES_AT - 44;
    // `FMODE_READ`, and the bits of a mode that tell a folder.
    const READS: i32 = 1;
    const WRITES: i32 = 2;
    const KIND: i32 = 0o170000;
    const FOLDER: u32 = 0o040000;

    let mut a = Asm::default();
    let out = a.label();
    let record = a.label();

    // R8 is the inode, R7 where we are on the way up. After what the hook was given comes what
    // it returned, and nothing is noted that was refused.
    if hook == Hook::Rename {
        a.load(U64, R2, R1, 40);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, 24);
        a.load(U64, R8, R1, 8);
        a.load(U64, R8, R8, at("dentry", "d_inode")?);
    } else {
        a.load(U64, R2, R1, 8);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, 0);
        a.load(U32, R1, R9, at("file", "f_mode")?);
        a.mask(R1, if hook == Hook::Read { READS } else { WRITES });
        a.if_zero(R1, out);
        a.load(U64, R8, R9, at("file", "f_inode")?);
        a.load(U16, R1, R8, at("inode", "i_mode")?);
        a.mask(R1, KIND);
        a.if_u32_is(R1, FOLDER, out);
        a.load(U64, R9, R9, at("file", "f_path.dentry")?);
    }

    for i in 0..(DEPTH * NAME / 8) as i16 {
        a.store_value(U64, FP, NAMES_AT + 8 * i, 0);
    }
    a.copy(R7, R9);
    for i in 0..DEPTH {
        a.copy(R1, FP);
        a.add(R1, (NAMES_AT as i32) + (i * NAME) as i32);
        a.set(R2, NAME as i32);
        a.load(U64, R3, R7, at("dentry", "d_name.name")?);
        a.call(Helper::ProbeReadKernelStr);
        a.load(U64, R7, R7, at("dentry", "d_parent")?);
    }

    // The file's own name, or that of one of the two folders above.
    for (i, is) in [(0, IS_FILE), (1, IS_FOLDER), (2, IS_FOLDER), (3, IS_FOLDER)] {
        let next = a.label();
        a.map(R1, names.as_raw_fd());
        a.copy(R2, FP);
        a.add(R2, (NAMES_AT as i32) + (i * NAME) as i32);
        a.call(Helper::MapLookup);
        a.if_zero(R0, next);
        a.load(U32, R1, R0, 0);
        a.if_any_bit(R1, is as i32, record);
        a.place(next);
    }
    if hook == Hook::Read {
        a.load(U32, R1, FP, NAMES_AT);
        a.if_u32_is_not(R1, u32::from_ne_bytes(*PREFIX), out);
    } else {
        a.jump(out);
    }

    a.place(record);
    // Once per process and file.
    a.call(Helper::CurrentTask);
    a.load(U64, R7, R0, at("task_struct", "group_leader")?);
    a.load(U32, R1, R7, at("task_struct", "tgid")?);
    a.store_value(U64, FP, SEEN_KEY, 0);
    a.store(U32, FP, SEEN_KEY, R1);
    a.load(U64, R1, R8, at("inode", "i_ino")?);
    a.store(U64, FP, SEEN_KEY + 8, R1);
    a.load(U64, R1, R7, at("task_struct", "start_boottime")?);
    a.store(U64, FP, SEEN_KEY + 16, R1);
    a.store_value(U32, FP, SEEN_VALUE, 1);
    a.map(R1, seen.as_raw_fd());
    a.copy(R2, FP);
    a.add(R2, SEEN_KEY as i32);
    a.copy(R3, FP);
    a.add(R3, SEEN_VALUE as i32);
    // Only if it isn't there.
    a.set(R4, 1);
    a.call(Helper::MapUpdate);
    a.if_not_zero(R0, out);

    let find = |a: &mut Asm, map: &OwnedFd| {
        a.map(R1, map.as_raw_fd());
        a.copy(R2, FP);
        a.add(R2, KEY as i32);
        a.call(Helper::MapLookup);
        a.if_zero(R0, out);
    };
    a.store_value(U32, FP, KEY, 0);
    find(&mut a, count);
    a.set(R1, 1);
    a.atomic_fetch_add(R0, 0, R1);
    a.copy(R2, R1);
    a.mask(R2, PLACES as i32 - 1);
    a.store(U32, FP, KEY, R2);
    a.add(R1, 1);
    a.store(U64, FP, MINE, R1);
    find(&mut a, ring);
    // R6 is the entry.
    a.copy(R6, R0);
    a.load(U64, R1, FP, MINE);
    a.store(U64, R6, NUMBER, R1);
    a.load(U32, R1, R7, at("task_struct", "tgid")?);
    a.store(U32, R6, PID, R1);
    a.load(U64, R1, R7, at("task_struct", "start_boottime")?);
    a.store(U64, R6, START, R1);
    a.call(Helper::CurrentUidGid);
    a.store(U32, R6, UID, R0);
    a.load(U64, R1, R8, at("inode", "i_ino")?);
    a.store(U64, R6, INODE, R1);
    a.load(U64, R1, R8, at("inode", "i_sb")?);
    a.load(U32, R1, R1, at("super_block", "s_dev")?);
    a.store(U32, R6, DEVICE, R1);
    a.load(U64, R1, R7, at("task_struct", "nsproxy")?);
    a.load(U64, R1, R1, at("nsproxy", "pid_ns_for_children")?);
    a.load(U32, R1, R1, at("pid_namespace", "ns.inum")?);
    a.store(U32, R6, SPACE, R1);
    a.copy(R1, R6);
    a.add(R1, COMM as i32);
    a.set(R2, 16);
    a.copy(R3, R7);
    a.add(R3, at("task_struct", "comm")? as i32);
    a.call(Helper::ProbeReadKernel);
    for i in 0..4 {
        a.load(U64, R7, R7, at("task_struct", "real_parent")?);
        a.load(U32, R1, R7, at("task_struct", "tgid")?);
        a.store(U32, R6, PARENTS + 4 * i, R1);
    }
    for i in 0..(DEPTH * NAME / 8) as i16 {
        a.load(U64, R1, FP, NAMES_AT + 8 * i);
        a.store(U64, R6, NAMES + 8 * i, R1);
    }
    // R9 is still the file's entry in its folder.
    a.copy(R7, R9);
    for i in 0..2 {
        a.load(U64, R7, R7, at("dentry", "d_parent")?);
        a.load(U64, R1, R7, at("dentry", "d_inode")?);
        a.load(U64, R1, R1, at("inode", "i_ino")?);
        a.store(U64, R6, FOLDER_INODES + 8 * i, R1);
    }
    a.load(U64, R1, FP, MINE);
    a.store(U64, R6, NUMBER_AGAIN, R1);
    a.place(out);
    a.set(R0, 0);
    a.exit();
    Ok(a.finish())
}

/// A file that was opened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Open {
    pub pid: i32,
    pub uid: u32,
    /// Nanoseconds after boot at which its process was made.
    pub start: u64,
    pub inode: u64,
    /// The number of the group of processes that it can see.
    pub space: u64,
    pub comm: String,
    /// The closest first.
    pub parents: [i32; 4],
    /// The numbers of the folder that it is in, and of the one above.
    pub folders: [u64; 2],
    /// The file's name, and those of the folders it is in, going up.
    pub names: [String; DEPTH],
}

fn parse(b: &[u8; SIZE]) -> Open {
    Open {
        pid: ring::four(b, PID) as i32,
        uid: ring::four(b, UID),
        start: ring::eight(b, START),
        inode: ring::eight(b, INODE),
        space: ring::four(b, SPACE) as u64,
        comm: ring::text(b, COMM, 16),
        parents: std::array::from_fn(|i| ring::four(b, PARENTS + 4 * i as i16) as i32),
        folders: std::array::from_fn(|i| ring::eight(b, FOLDER_INODES + 8 * i as i16)),
        names: std::array::from_fn(|i| ring::text(b, NAMES + (i * NAME) as i16, NAME as i16)),
    }
}

/// Whether the kernel notes who writes what starts programs.
pub fn sees_writes(dir: &Path) -> bool {
    bpf::open_map(&written_pin(dir)).is_ok()
}

/// Reads what the kernel noted.
pub struct Opens(Ring);

impl Opens {
    pub fn new(dir: &Path) -> Self {
        Opens(Ring::new(pin(dir), count_pin(dir), SIZE))
    }

    /// Those that were written to, or put in place.
    pub fn writes(dir: &Path) -> Self {
        Opens(Ring::new(written_pin(dir), written_count_pin(dir), SIZE))
    }

    /// The files opened since the last call, or `None` if the kernel doesn't note them.
    pub fn read(&mut self) -> Option<Vec<Open>> {
        Some(self.0.read()?.iter().filter_map(|e| Some(parse(e.first_chunk()?))).collect())
    }

    /// How many were overwritten before they could be read.
    pub fn missed(&self) -> u64 {
        self.0.missed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_entries() {
        let mut b = [0; SIZE];
        b[PID as usize] = 42;
        b[NAMES as usize..][..6].copy_from_slice(b"id_rsa");
        b[NAMES as usize + NAME..][..4].copy_from_slice(b".ssh");
        b[PARENTS as usize + 4] = 7;
        let o = parse(&b);
        assert_eq!((o.pid, o.parents[1], o.names[0].as_str(), o.names[1].as_str()), (42, 7, "id_rsa", ".ssh"));
    }

    /// Needs root and a kernel with type information: `tests/vm.sh` runs it in a virtual machine.
    #[test]
    #[ignore]
    fn kernel_notes_opens() {
        use std::fs;
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        let home = Path::new("/tmp/h");
        for d in [".ssh/sub", ".aws", "x"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let files = [".ssh/id_rsa", ".ssh/sub/deep", ".aws/credentials", "x/.env.local", "x/plain", "x/Cookies", "x/shadow"];
        files.iter().for_each(|f| fs::write(home.join(f), "x").unwrap());
        let mut opens = Opens::new(dir);
        opens.read().unwrap();
        // Twice, to be noted once. Writing and listing folders aren't noted.
        for _ in 0..2 {
            files.iter().for_each(|f| drop(fs::read(home.join(f)).unwrap()));
        }
        fs::write(home.join(".ssh/written"), "x").unwrap();
        fs::read_dir(home.join(".ssh")).unwrap().count();
        let all = opens.read().unwrap();
        let mine: Vec<&Open> = all.iter().filter(|o| o.pid == std::process::id() as i32).collect();
        let seen: Vec<String> = mine.iter().map(|o| format!("{}/{}", o.names[1], o.names[0])).collect();
        assert_eq!(seen, [".ssh/id_rsa", "sub/deep", ".aws/credentials", "x/.env.local", "x/Cookies", "x/shadow"]);
        let meta = std::os::unix::fs::MetadataExt::ino(&fs::metadata(home.join(".ssh/id_rsa")).unwrap());
        assert_eq!((mine[0].inode, mine[0].uid, mine[0].names[2].as_str()), (meta, 0, "h"));
        assert!(mine[0].space > 0 && mine[0].parents[0] > 0 && !mine[0].comm.is_empty());
        crate::kernel::stop(dir).unwrap();
    }

    /// Needs root, as above.
    #[test]
    #[ignore]
    fn kernel_notes_writes() {
        use std::fs;
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        let home = Path::new("/tmp/w");
        for d in [".config/systemd/user", "x"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let made = std::process::Command::new("/bin/sh").args(["-c", "echo x >/tmp/w/.zshrc"]).status().unwrap();
        assert!(made.success());
        let mut writes = Opens::writes(dir);
        writes.read().unwrap();
        // Reading isn't noted, nor other files.
        fs::read(home.join(".zshrc")).unwrap();
        fs::write(home.join("x/plain"), "x").unwrap();
        fs::write(home.join(".config/systemd/user/a.service"), "x").unwrap();
        fs::write(home.join("x/new"), "x").unwrap();
        fs::rename(home.join("x/new"), home.join(".bashrc")).unwrap();
        fs::OpenOptions::new().append(true).open(home.join(".zshrc")).unwrap();
        let all = writes.read().unwrap();
        let mine = all.iter().filter(|o| o.pid == std::process::id() as i32);
        let seen: Vec<String> = mine.map(|o| format!("{}/{}", o.names[1], o.names[0])).collect();
        assert_eq!(seen, ["user/a.service", "w/.bashrc", "w/.zshrc"]);
        let ino = |p: &str| std::os::unix::fs::MetadataExt::ino(&fs::metadata(p).unwrap());
        let last = all.iter().rfind(|o| o.pid == std::process::id() as i32).unwrap();
        assert_eq!(last.folders, [ino("/tmp/w"), ino("/tmp")]);
        crate::kernel::stop(dir).unwrap();
    }

    #[test]
    fn names_fit() {
        assert!(FILES.iter().chain(FOLDERS).chain(STARTS).chain(START_FOLDERS).all(|n| n.len() < NAME));
    }
}
