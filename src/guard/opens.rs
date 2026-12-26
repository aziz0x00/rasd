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
use crate::kernel::{Error, Part, note_file, offset};
use super::identity::{self, Id};
use std::ffi::OsString;
use std::os::fd::{AsRawFd, OwnedFd};
use std::fs;
use std::os::unix::fs::MetadataExt;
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
    "crontab", "rc.local", "ld.so.preload", "rc.common", "randomize_va_space", "sudoers", "environment",
];
const START_FOLDERS: &[&str] = &[
    "autostart", "systemd", "conf.d", "cron.d", "profile.d", ".ssh", "cron", "crontabs", "cron.hourly", "cron.daily",
    "cron.weekly", "cron.monthly", "sudoers.d", "pam.d", "environment.d", "rules.d",
];

/// Folders whose files come and go, so that many lost there mean nothing.
const FLEETING: &[&str] = &[
    ".cache", "Cache", "Code Cache", "GPUCache", "CacheStorage", "node_modules", "target", ".git", "__pycache__", ".venv", "venv",
    "build", "dist", ".next", ".tox", ".npm", ".cargo", ".rustup", ".gradle", ".m2", "pnpm", "Trash", "containers", ".mozilla",
    "google-chrome", "chromium", "BraveSoftware", ".terraform", "tmp",
];
/// Seconds that a file must have lain there as it is to count as lost.
const LASTING: i32 = 600;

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
/// The file that the process runs.
const EXE: i16 = FOLDER_INODES + 16;
const EXE_DEVICE: i16 = EXE + 8;
/// Whether an open for writing cuts the file or adds to it.
const CHANGES_AT: i16 = EXE + 12;
/// Stands there if it is the file of a program that runs, and was deleted or replaced.
const LOSS: i32 = 2;
/// If it is code that was loaded.
const LOAD: i32 = 3;
/// If the file is gone, and nothing was put in its place.
const ERASED: i32 = 4;
/// Where the files of the process start, which for a container is a place of its own.
const ROOT: i16 = EXE + 16;
const ROOT_DEVICE: i16 = ROOT + 8;
const SIZE: usize = ROOT as usize + 24;

/// Where rights are lent there is no telling from a name, so the names of all folders are noted, as
/// far up as `DEEP` goes. That takes room, but happens seldom.
const DEEP_NAMES: i16 = SIZE as i16 - 8;
const DEEP: usize = 12;
const RIGHTS_SIZE: usize = SIZE + DEEP * NAME;
const RIGHTS_PLACES: u32 = 256;
/// Lost files are noted in the same way, but there can be many at once.
const LOST_PLACES: u32 = 1024;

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

fn rights_pin(dir: &Path) -> PathBuf {
    dir.join(format!("rights-{RIGHTS_PLACES}-{RIGHTS_SIZE}"))
}

fn rights_count_pin(dir: &Path) -> PathBuf {
    dir.join("rights-count")
}

fn lost_pin(dir: &Path) -> PathBuf {
    dir.join(format!("lost-{LOST_PLACES}-{RIGHTS_SIZE}"))
}

fn lost_count_pin(dir: &Path) -> PathBuf {
    dir.join("lost-count")
}

/// What is noted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hook {
    Read,
    Write,
    /// A file put in another's place, as editors and most tools write them.
    Rename,
    /// A program's file deleted while it runs, or another put in its place.
    Delete,
    Replace,
    /// A file made to run with the rights of its owner or group.
    Chmod,
    /// A file given capabilities, which are some of root's rights.
    Capability,
    /// A file that has such rights from the start.
    Create,
    /// One that lends its owner's rights gets another name, or another place. One with capabilities
    /// isn't recognized then.
    Link,
    Move,
    /// Somebody's own code loaded into a program of root's, by `LD_PRELOAD` for example.
    Load,
    /// One of the user's files that had lain there for a while deleted, replaced by another, or
    /// opened to be written.
    Erase,
    Displace,
    Rewrite,
}

impl Hook {
    /// Whether it is about a file that lends the rights of its owner.
    fn is_rights(self) -> bool {
        matches!(self, Hook::Chmod | Hook::Capability | Hook::Create | Hook::Link | Hook::Move)
    }

    /// Whether it is about files that somebody may miss.
    fn is_mass(self) -> bool {
        matches!(self, Hook::Erase | Hook::Displace | Hook::Rewrite)
    }

    /// The size of an entry, and how many there is room for.
    fn room(self) -> (usize, u32) {
        match self {
            _ if self.is_mass() => (RIGHTS_SIZE, LOST_PLACES),
            _ if self.is_rights() => (RIGHTS_SIZE, RIGHTS_PLACES),
            _ => (SIZE, PLACES),
        }
    }

    /// Whether the names of all folders are noted.
    fn is_deep(self) -> bool {
        self.is_rights() || self.is_mass()
    }

    /// Whether it is about the file of a program that runs.
    fn is_loss(self) -> bool {
        matches!(self, Hook::Delete | Hook::Replace)
    }

    /// The function in the kernel, and how many arguments it takes.
    fn function(self) -> (&'static str, usize) {
        match self {
            Hook::Read | Hook::Write | Hook::Rewrite => ("security_file_open", 1),
            Hook::Delete | Hook::Erase => ("security_inode_unlink", 2),
            Hook::Rename | Hook::Replace | Hook::Move | Hook::Displace => ("security_inode_rename", 5),
            Hook::Chmod => ("security_path_chmod", 2),
            Hook::Capability => ("security_inode_setxattr", 6),
            Hook::Create => ("security_inode_create", 3),
            Hook::Link => ("security_inode_link", 3),
            Hook::Load => ("security_mmap_file", 3),
        }
    }
}

/// Starts noting who reads what is secret.
pub(crate) fn load(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    // In the same circle, so that what was loaded before a read is also found before it.
    noted(btf, &[(Hook::Read, "sensitive-reads"), (Hook::Load, "foreign-code")], FILES, FOLDERS, [name(count_pin(at)), name(pin(at))])
}

/// Starts noting who writes what starts programs.
pub(crate) fn load_writes(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    let hooks = [
        (Hook::Write, "startup-writes"),
        (Hook::Rename, "startup-renames"),
        (Hook::Delete, "program-deletes"),
        (Hook::Replace, "program-replaces"),
    ];
    noted(btf, &hooks, STARTS, START_FOLDERS, [name(written_count_pin(at)), name(written_pin(at))])
}

/// Starts noting which files lend the rights of their owner.
pub(crate) fn load_rights(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    let mut hooks = vec![
        (Hook::Capability, "rights-capabilities"),
        (Hook::Create, "rights-creates"),
        (Hook::Link, "rights-links"),
        (Hook::Move, "rights-moves"),
        (Hook::Chmod, "rights-changes"),
    ];
    // Kernels built without hooks on paths don't tell of changed rights, and in older ones some
    // take other arguments.
    hooks.retain(|(hook, _)| {
        let (to, args) = hook.function();
        btf.funcs(&[to]).get(to).is_some_and(|f| f.args == args)
    });
    noted(btf, &hooks, &[], &[], [name(rights_count_pin(at)), name(rights_pin(at))])
}

/// Starts noting which files of the user's are lost.
pub(crate) fn load_lost(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    let hooks = [(Hook::Erase, "lost-deletes"), (Hook::Displace, "lost-replaces"), (Hook::Rewrite, "lost-writes")];
    noted(btf, &hooks, &[], FLEETING, [name(lost_count_pin(at)), name(lost_pin(at))])
}

fn noted(
    btf: &Btf, hooks: &[(Hook, &'static str)], files: &[&str], folders: &[&str], [count_name, ring_name]: [OsString; 2],
) -> Result<Part, Error> {
    let names = bpf::create_private_table("rasd_names", NAME, 4, (files.len() + folders.len()).max(1) as u32, false)?;
    let seen = bpf::create_private_table("rasd_seen", 24, 4, SEEN, true)?;
    let (size, places) = hooks.first().map_or((SIZE, PLACES), |h| h.0.room());
    let ring = bpf::create_array("rasd_opens", size, places)?;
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
        let (to, args) = hook.function();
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
    const TIME: i16 = NAMES_AT - 56;
    const FILE: i16 = NAMES_AT - 64;
    // `FMODE_READ`, and the bits of a mode that tell a folder.
    const READS: i32 = 1;
    const WRITES: i32 = 2;
    const KIND: i32 = 0o170000;
    const FOLDER: u32 = 0o040000;
    // Those that lend the owner's or the group's rights.
    const LENDS: i32 = 0o6000;

    let mut a = Asm::default();
    let out = a.label();
    let record = a.label();
    let lends = a.label();

    // Without root's rights, one can only lend one's own. Whoever does that over and over would
    // push out what matters. It is the kernel's number for the user, which no container changes.
    if hook.is_rights() {
        a.copy(R6, R1);
        a.call(Helper::CurrentTask);
        a.load(U64, R2, R0, at("task_struct", "cred")?);
        a.load(U32, R2, R2, at("cred", "euid")?);
        a.if_not_zero(R2, out);
        a.copy(R1, R6);
    }

    // R8 is the inode, R7 where we are on the way up. After what the hook was given comes what
    // it returned, and nothing is noted that was refused.
    if hook == Hook::Create {
        a.load(U64, R2, R1, 24);
        a.if_not_zero(R2, out);
        a.load(U64, R2, R1, 16);
        a.if_any_bit(R2, LENDS, lends);
        a.jump(out);
        a.place(lends);
        // There is no file yet, only its name.
        a.load(U64, R9, R1, 8);
        a.load(U64, R8, R9, at("dentry", "d_inode")?);
    } else if matches!(hook, Hook::Link | Hook::Move) {
        let [result, new, old] = if hook == Hook::Link { [24, 16, 0] } else { [40, 24, 8] };
        a.load(U64, R2, R1, result);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, new);
        a.load(U64, R8, R1, old);
        a.load(U64, R8, R8, at("dentry", "d_inode")?);
        a.load(U16, R2, R8, at("inode", "i_mode")?);
        a.if_any_bit(R2, LENDS, lends);
        a.jump(out);
        a.place(lends);
        a.mask(R2, KIND);
        a.if_u32_is(R2, FOLDER, out);
    } else if hook == Hook::Load {
        const RUNS: i32 = 4;
        a.load(U64, R2, R1, 24);
        a.if_not_zero(R2, out);
        a.load(U64, R2, R1, 8);
        a.if_any_bit(R2, RUNS, lends);
        a.jump(out);
        a.place(lends);
        a.load(U64, R9, R1, 0);
        a.if_zero(R9, out);
        a.load(U64, R8, R9, at("file", "f_inode")?);
        a.load(U32, R2, R8, at("inode", "i_uid")?);
        a.if_zero(R2, out);
        a.load(U64, R9, R9, at("file", "f_path.dentry")?);
        a.call(Helper::CurrentTask);
        a.load(U64, R7, R0, at("task_struct", "mm")?);
        a.load(U64, R7, R7, at("mm_struct", "exe_file")?);
        a.load(U64, R7, R7, at("file", "f_inode")?);
        a.load(U32, R2, R7, at("inode", "i_uid")?);
        a.if_not_zero(R2, out);
    } else if hook.is_loss() || matches!(hook, Hook::Erase | Hook::Displace) {
        let [result, dentry] = if matches!(hook, Hook::Delete | Hook::Erase) { [16, 8] } else { [40, 24] };
        a.load(U64, R2, R1, result);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, dentry);
        a.load(U64, R8, R9, at("dentry", "d_inode")?);
        a.if_zero(R8, out);
        if hook.is_loss() {
            // While a program runs, the count of who writes to its file is below zero, so that nobody can.
            a.load(U32, R1, R8, at("inode", "i_writecount.counter")?);
            a.if_any_bit(R1, i32::MIN, lends);
            a.jump(out);
            a.place(lends);
        }
    } else if hook == Hook::Rename {
        a.load(U64, R2, R1, 40);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, 24);
        a.load(U64, R8, R1, 8);
        a.load(U64, R8, R8, at("dentry", "d_inode")?);
    } else if hook == Hook::Capability {
        // Only the attribute that holds capabilities. Its name is compared with the names of
        // folders where they will be put next.
        a.load(U64, R2, R1, 48);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, 8);
        a.load(U64, R3, R1, 16);
        for i in 0..2 {
            a.store_value(U64, FP, NAMES_AT + 8 * i, 0);
        }
        a.copy(R1, FP);
        a.add(R1, NAMES_AT as i32);
        a.set(R2, 16);
        a.call(Helper::ProbeReadKernelStr);
        a.load(U32, R2, FP, NAMES_AT);
        a.if_u32_is_not(R2, u32::from_ne_bytes(*b"secu"), out);
        a.load(U32, R2, FP, NAMES_AT + 8);
        a.if_u32_is_not(R2, u32::from_ne_bytes(*b".cap"), out);
        a.load(U64, R8, R9, at("dentry", "d_inode")?);
    } else if hook == Hook::Chmod {
        a.load(U64, R2, R1, 16);
        a.if_not_zero(R2, out);
        a.load(U64, R2, R1, 8);
        a.if_any_bit(R2, LENDS, lends);
        a.jump(out);
        a.place(lends);
        a.load(U64, R9, R1, 0);
        a.load(U64, R9, R9, at("path", "dentry")?);
        a.load(U64, R8, R9, at("dentry", "d_inode")?);
        a.load(U16, R1, R8, at("inode", "i_mode")?);
        a.mask(R1, KIND);
        // On a folder they only say whose the new files are.
        a.if_u32_is(R1, FOLDER, out);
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
        a.store(U64, FP, FILE, R9);
        a.load(U64, R9, R9, at("file", "f_path.dentry")?);
    }

    if hook.is_mass() {
        const FILE_KIND: u32 = 0o100000;
        // In memory, on another computer, or made by a program, where looking at a file could take
        // forever: tmpfs, FUSE, NFS and both of SMB.
        const ELSEWHERE: [u32; 5] = [0x0102_1994, 0x6573_5546, 0x6969, 0xfe53_4d42, 0xff53_4d42];
        a.load(U16, R1, R8, at("inode", "i_mode")?);
        a.mask(R1, KIND);
        a.if_u32_is_not(R1, FILE_KIND, out);
        // The system's own files are its package manager's.
        a.load(U32, R1, R8, at("inode", "i_uid")?);
        a.if_zero(R1, out);
        a.load(U64, R1, R8, at("inode", "i_sb")?);
        a.load(U64, R1, R1, at("super_block", "s_magic")?);
        for kind in ELSEWHERE {
            a.if_u32_is(R1, kind, out);
        }
        // When the file or anything about it last changed. Unlike its other times, this one can't be
        // set back. Changing a file's rights or name does make it new. The half minute between the two clocks doesn't matter.
        let changed = ["i_ctime_sec", "__i_ctime.tv_sec", "i_ctime.tv_sec"].into_iter().find_map(|m| at("inode", m).ok());
        let changed = changed.ok_or_else(|| Error::Unsupported("it doesn't tell the age of a file".into()))?;
        a.call(Helper::KtimeGetTaiNs);
        a.divide(R0, 1_000_000_000);
        a.load(U64, R1, R8, changed);
        a.subtract_other(R0, R1);
        a.add(R0, -LASTING);
        a.if_not_positive(R0, out);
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

    if hook.is_mass() {
        const ONE: i16 = NAMES_AT - 96;
        for i in 1..DEEP {
            let mut name = NAMES_AT + (i * NAME) as i16;
            if i >= DEPTH {
                name = ONE;
                for w in 0..(NAME / 8) as i16 {
                    a.store_value(U64, FP, ONE + 8 * w, 0);
                }
                a.copy(R1, FP);
                a.add(R1, ONE as i32);
                a.set(R2, NAME as i32);
                a.load(U64, R3, R7, at("dentry", "d_name.name")?);
                a.call(Helper::ProbeReadKernelStr);
                a.load(U64, R7, R7, at("dentry", "d_parent")?);
            }
            a.map(R1, names.as_raw_fd());
            a.copy(R2, FP);
            a.add(R2, name as i32);
            a.call(Helper::MapLookup);
            a.if_not_zero(R0, out);
        }
        a.jump(record);
    } else if hook.is_rights() || hook.is_loss() || hook == Hook::Load {
        a.jump(record);
    } else {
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
    }

    a.place(record);
    // Once per process and file. For a change, once again a few seconds later, as it may be
    // another one; a change of rights every time.
    a.call(Helper::CurrentTask);
    a.load(U64, R7, R0, at("task_struct", "group_leader")?);
    if !hook.is_rights() {
        a.load(U32, R1, R7, at("task_struct", "tgid")?);
        a.store_value(U64, FP, SEEN_KEY, 0);
        a.store(U32, FP, SEEN_KEY, R1);
        if hook == Hook::Load {
            // Once is enough for each program that a process runs.
            a.store_value(U32, FP, SEEN_KEY + 4, 1);
        } else if hook != Hook::Read && !hook.is_mass() {
            // The upper half of the clock changes every four seconds.
            a.call(Helper::KtimeGetNs);
            a.store(U64, FP, TIME, R0);
            a.load(U32, R1, FP, TIME + 4);
            if hook == Hook::Rename {
                // What was just written under another name gets its real one only now.
                a.add(R1, i32::MIN);
            }
            a.store(U32, FP, SEEN_KEY + 4, R1);
        }
        let mut file = R8;
        if hook == Hook::Load {
            a.load(U64, R1, R7, at("task_struct", "mm")?);
            a.load(U64, R1, R1, at("mm_struct", "exe_file")?);
            a.load(U64, R1, R1, at("file", "f_inode")?);
            file = R1;
        }
        a.load(U64, R1, file, at("inode", "i_ino")?);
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
    }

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
    a.mask(R2, hook.room().1 as i32 - 1);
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
    a.load(U64, R1, R9, at("dentry", "d_sb")?);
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
    // `O_TRUNC` and `O_APPEND`. A file put in another's place changes it by itself.
    a.store_value(U32, R6, CHANGES_AT, match hook {
        Hook::Delete | Hook::Replace => LOSS,
        Hook::Load => LOAD,
        Hook::Erase => ERASED,
        _ => i32::from(hook == Hook::Rename),
    });
    if hook == Hook::Write {
        const CUTS_OR_ADDS: i32 = 0o3000;
        let changes = a.label();
        let done = a.label();
        a.load(U64, R1, FP, FILE);
        a.load(U32, R1, R1, at("file", "f_flags")?);
        a.if_any_bit(R1, CUTS_OR_ADDS, changes);
        a.jump(done);
        a.place(changes);
        a.store_value(U32, R6, CHANGES_AT, 1);
        a.place(done);
    }
    a.call(Helper::CurrentTask);
    a.load(U64, R7, R0, at("task_struct", "group_leader")?);
    a.load(U64, R2, R7, at("task_struct", "fs")?);
    a.load(U64, R2, R2, at("fs_struct", "root.dentry")?);
    note_file(&mut a, btf, R2, R6, [ROOT, ROOT_DEVICE])?;
    a.load(U64, R7, R7, at("task_struct", "mm")?);
    a.load(U64, R7, R7, at("mm_struct", "exe_file")?);
    a.load(U64, R7, R7, at("file", "f_path.dentry")?);
    note_file(&mut a, btf, R7, R6, [EXE, EXE_DEVICE])?;
    let mut end = SIZE as i16 - 8;
    if hook.is_deep() {
        a.copy(R7, R9);
        for i in 0..DEEP {
            a.copy(R1, R6);
            a.add(R1, DEEP_NAMES as i32 + (i * NAME) as i32);
            a.set(R2, NAME as i32);
            a.load(U64, R3, R7, at("dentry", "d_name.name")?);
            a.call(Helper::ProbeReadKernelStr);
            a.load(U64, R7, R7, at("dentry", "d_parent")?);
        }
        end = RIGHTS_SIZE as i16 - 8;
    }
    a.load(U64, R1, FP, MINE);
    a.store(U64, R6, end, R1);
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
    /// The device that it is on.
    pub device: u32,
    /// The number of the group of processes that it can see.
    pub space: u64,
    pub comm: String,
    /// The closest first.
    pub parents: [i32; 4],
    /// The numbers of the folder that it is in, and of the one above.
    pub folders: [u64; 2],
    /// The file's name, and those of the folders it is in, going up.
    pub names: [String; DEPTH],
    /// Whether what was there is cut, added to or replaced, and not merely opened for writing.
    pub changes: bool,
    /// Whether a program ran from the file, and it was deleted or replaced.
    pub loss: bool,
    /// Whether it is code that isn't root's, and a program of root's loaded it.
    pub load: bool,
    /// Whether the file was deleted.
    pub erased: bool,
    /// The file that the process ran then. It can run another one since.
    pub exe: Id,
    /// Where its files started.
    pub root: Id,
}

/// A file that was made to lend the rights of its owner, or one that was lost.
#[derive(Clone)]
pub struct Lent {
    pub by: Open,
    /// Its name and those of the folders above. They end where its filesystem does.
    names: [String; DEEP],
}

impl Lent {
    /// Where it lay, if that can be said: its filesystem can have several places, or none.
    pub fn places(&self) -> Vec<PathBuf> {
        let Some(end) = self.names.iter().position(|n| n == "/") else { return Vec::new() };
        let within: PathBuf = self.names[..end].iter().rev().collect();
        identity::places_on(self.by.device, &Path::new("/").join(within))
    }

    /// Whether it is known where to look, so that a file that isn't found is gone.
    pub fn has_place(&self) -> bool {
        !self.places().is_empty()
    }

    /// Where it lies, if it still does.
    pub fn path(&self) -> Option<PathBuf> {
        // One that was only about to be made had no number yet.
        let found = |at: &PathBuf| fs::symlink_metadata(at).is_ok_and(|m| m.is_file() && (self.by.inode == 0 || m.ino() == self.by.inode));
        self.places().into_iter().find(found)
    }

    /// Where it lies, or else as much of it as is known.
    pub fn shown(&self) -> String {
        self.path().map_or_else(|| format!("…/{}", self.names[0]), |p| p.display().to_string())
    }
}

fn parse(b: &[u8]) -> Open {
    Open {
        pid: ring::four(b, PID) as i32,
        uid: ring::four(b, UID),
        start: ring::eight(b, START),
        inode: ring::eight(b, INODE),
        device: ring::four(b, DEVICE),
        space: ring::four(b, SPACE) as u64,
        comm: ring::text(b, COMM, 16),
        parents: std::array::from_fn(|i| ring::four(b, PARENTS + 4 * i as i16) as i32),
        folders: std::array::from_fn(|i| ring::eight(b, FOLDER_INODES + 8 * i as i16)),
        names: std::array::from_fn(|i| ring::text(b, NAMES + (i * NAME) as i16, NAME as i16)),
        changes: ring::four(b, CHANGES_AT) != 0,
        loss: ring::four(b, CHANGES_AT) == LOSS as u32,
        load: ring::four(b, CHANGES_AT) == LOAD as u32,
        erased: ring::four(b, CHANGES_AT) == ERASED as u32,
        exe: Id { device: ring::four(b, EXE_DEVICE), inode: ring::eight(b, EXE) },
        root: Id { device: ring::four(b, ROOT_DEVICE), inode: ring::eight(b, ROOT) },
    }
}

/// Whether the kernel notes all that this version reads.
pub fn sees_all(dir: &Path) -> bool {
    [pin(dir), written_pin(dir), rights_pin(dir), lost_pin(dir)].iter().all(|p| bpf::open_map(p).is_ok())
}

/// Reads what the kernel noted.
pub struct Opens(Ring);

impl Opens {
    /// Where it has read to, see `Ring`.
    pub fn ring(&mut self) -> &mut Ring {
        &mut self.0
    }

    pub fn new(dir: &Path) -> Self {
        Opens(Ring::new(pin(dir), count_pin(dir), SIZE, PLACES))
    }

    /// Those that were written to, or put in place.
    pub fn writes(dir: &Path) -> Self {
        Opens(Ring::new(written_pin(dir), written_count_pin(dir), SIZE, PLACES))
    }

    /// The files opened since the last call, or `None` if the kernel doesn't note them.
    pub fn read(&mut self) -> Option<Vec<Open>> {
        Some(self.0.read()?.iter().map(|e| parse(e)).collect())
    }

    /// How many were overwritten before they could be read.
    pub fn missed(&self) -> u64 {
        self.0.missed
    }
}

/// Reads which files were made to lend rights, or were lost.
pub struct Rights(Ring);

impl Rights {
    pub fn new(dir: &Path) -> Self {
        Rights(Ring::new(rights_pin(dir), rights_count_pin(dir), RIGHTS_SIZE, RIGHTS_PLACES))
    }

    pub fn lost(dir: &Path) -> Self {
        Rights(Ring::new(lost_pin(dir), lost_count_pin(dir), RIGHTS_SIZE, LOST_PLACES))
    }

    pub fn ring(&mut self) -> &mut Ring {
        &mut self.0
    }

    pub fn read(&mut self) -> Vec<Lent> {
        self.read_all().unwrap_or_default()
    }

    /// `None` if the kernel doesn't note them.
    pub fn read_all(&mut self) -> Option<Vec<Lent>> {
        let names = |e: &[u8]| std::array::from_fn(|i| ring::text(e, DEEP_NAMES + (i * NAME) as i16, NAME as i16));
        Some(self.0.read()?.iter().map(|e| Lent { by: parse(e), names: names(e) }).collect())
    }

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
        let me = std::env::current_exe().unwrap();
        assert_eq!(Some(mine[0].exe), Id::of(&me));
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
        // Looking like `touch`, and like a change.
        fs::write(home.join("x/.profile"), "a").unwrap();
        fs::OpenOptions::new().write(true).open(home.join("x/.profile")).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(9));
        fs::OpenOptions::new().append(true).open(home.join("x/.profile")).unwrap();
        let all = writes.read().unwrap();
        let mine: Vec<bool> = all.iter().filter(|o| o.names[0] == ".profile").map(|o| o.changes).collect();
        assert_eq!(mine.last(), Some(&true), "{mine:?}");
        assert!(mine.len() >= 2, "{mine:?}");
        crate::kernel::stop(dir).unwrap();
    }

    /// Needs root, as above.
    #[test]
    #[ignore]
    fn kernel_notes_rights() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        let home = Path::new("/tmp/r");
        fs::create_dir_all(home.join("sub")).unwrap();
        let mut rights = Rights::new(dir);
        rights.read();
        let set = |name: &str, mode: u32| fs::set_permissions(home.join(name), PermissionsExt::from_mode(mode)).unwrap();
        fs::write(home.join("changed"), "x").unwrap();
        fs::write(home.join("plain"), "x").unwrap();
        set("changed", 0o4755);
        set("plain", 0o755);
        set("sub", 0o2755);
        fs::rename(home.join("sub"), home.join("other")).unwrap();
        std::os::unix::fs::OpenOptionsExt::mode(fs::OpenOptions::new().write(true).create(true), 0o4755).open(home.join("made")).unwrap();
        fs::hard_link(home.join("made"), home.join("linked")).unwrap();
        fs::rename(home.join("linked"), home.join("moved")).unwrap();
        let all: Vec<_> = rights.read().iter().map(|l| l.path()).collect();
        let at = |n: &str| Some(home.join(n));
        // Two names of one file, of which one is gone.
        assert_eq!(all, [at("changed"), at("made"), None, at("moved")]);
        let given = std::process::Command::new("setcap").arg("cap_setuid+ep").arg(home.join("plain")).status();
        if given.is_ok_and(|s| s.success()) {
            assert_eq!(rights.read()[0].path(), at("plain"));
        }
        crate::kernel::stop(dir).unwrap();
    }

    /// Needs root, as above.
    #[test]
    #[ignore]
    fn kernel_notes_lost_files() {
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        // Not the kind of filesystem that `/tmp` has. The clock is set ahead, so that the files are old.
        let home = Path::new("/home/sam");
        fs::create_dir_all(home).unwrap();
        assert!(std::process::Command::new("/bin/mount").args(["-t", "ramfs", "ramfs", "/home/sam"]).status().unwrap().success());
        fs::create_dir_all(home.join("docs")).unwrap();
        fs::create_dir_all(home.join("app/node_modules/a/b/c/d/e")).unwrap();
        let names = ["docs/a", "docs/b", "docs/c", "docs/read", "app/node_modules/a/b/c/d/e/f", "docs/new"];
        let make = |n: &&str| {
            fs::write(home.join(n), "x").unwrap();
            std::os::unix::fs::chown(home.join(n), Some(1000), None).unwrap();
        };
        names[..5].iter().for_each(make);
        // SAFETY: a valid time.
        unsafe {
            let mut now: libc::timespec = std::mem::zeroed();
            libc::clock_gettime(libc::CLOCK_REALTIME, &mut now);
            now.tv_sec += 3600;
            assert_eq!(libc::clock_settime(libc::CLOCK_REALTIME, &now), 0);
        }
        make(&names[5]);
        fs::write(home.join("other"), "y").unwrap();
        let mut lost = Rights::lost(dir);
        lost.read();
        fs::remove_file(home.join(names[0])).unwrap();
        fs::write(home.join(names[1]), "y").unwrap();
        fs::rename(home.join("other"), home.join(names[2])).unwrap();
        fs::read(home.join(names[3])).unwrap();
        fs::remove_file(home.join(names[4])).unwrap();
        fs::remove_file(home.join(names[5])).unwrap();
        let all: Vec<_> = lost.read().iter().map(|l| (l.names[0].clone(), l.by.erased)).collect();
        assert_eq!(all, [("a".into(), true), ("b".into(), false), ("c".into(), false)]);
        crate::kernel::stop(dir).unwrap();
    }

    /// Needs root, as above.
    #[test]
    #[ignore]
    fn kernel_notes_foreign_code() {
        use std::process::Command;
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        // Any library will do, such as one that the program loads anyway.
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let library = maps.lines().filter_map(|l| l.split_whitespace().nth(5)).find(|p| p.contains("libc.so")).unwrap();
        let own = Path::new("/tmp/libown.so");
        fs::copy(library, own).unwrap();
        let mut reads = Opens::new(dir);
        reads.read();
        let mut loads = |uid: u32| {
            std::os::unix::fs::chown(own, Some(uid), None).unwrap();
            // One that loads libraries, unlike most in that machine.
            let _ = Command::new("/bin/mount").arg("-V").env("LD_PRELOAD", own).status();
            reads.read().unwrap().into_iter().filter(|o| o.load).map(|o| o.names[0].clone()).collect::<Vec<_>>()
        };
        assert_eq!(loads(1000), ["libown.so"]);
        assert!(loads(0).is_empty());
        crate::kernel::stop(dir).unwrap();
    }

    /// Needs root, as above.
    #[test]
    #[ignore]
    fn kernel_notes_lost_programs() {
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        fs::create_dir_all("/tmp/l").unwrap();
        let mut writes = Opens::writes(dir);
        writes.read();
        let mut lost = |name: &str, runs: bool, how: &dyn Fn(&Path)| {
            let at = Path::new("/tmp/l").join(name);
            fs::copy(fs::canonicalize("/bin/sleep").unwrap(), &at).unwrap();
            fs::set_permissions(&at, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
            // Under a name of its own, as some have one program for all.
            let child = runs.then(|| std::os::unix::process::CommandExt::arg0(&mut std::process::Command::new(&at), "sleep").arg("5").spawn().unwrap());
            std::thread::sleep(std::time::Duration::from_millis(200));
            let id = Id::of(&at).unwrap();
            how(&at);
            if let Some(mut c) = child {
                c.kill().unwrap();
                c.wait().unwrap();
            }
            let all = writes.read().unwrap();
            all.iter().any(|o| o.loss && Id { device: o.device, inode: o.inode } == id && o.pid == std::process::id() as i32)
        };
        let replace = |at: &Path| {
            fs::write("/tmp/l/new", "x").unwrap();
            fs::rename("/tmp/l/new", at).unwrap();
        };
        assert!(lost("a", true, &|at| fs::remove_file(at).unwrap()));
        assert!(lost("b", true, &replace));
        assert!(!lost("c", false, &|at| fs::remove_file(at).unwrap()));
        crate::kernel::stop(dir).unwrap();
    }

    #[test]
    fn names_fit() {
        assert!(FILES.iter().chain(FOLDERS).chain(STARTS).chain(START_FOLDERS).all(|n| n.len() < NAME));
    }
}
