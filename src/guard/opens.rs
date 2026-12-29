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

const FILES: &[&str] = &[
    "shadow", "gshadow", "Login Data", "Login Data For Account", "Cookies", "logins.json", "key4.db",
    "cookies.sqlite", ".git-credentials", ".netrc", "hosts.yml", "credentials.toml", ".npmrc", ".pypirc",
    "wallet.dat", ".credentials.json", "auth.json",
];
const FOLDERS: &[&str] = &[".ssh", ".aws", ".kube", "private-keys-v1.d", ".password-store", "keyrings", "gcloud", "Local Extension Settings"];
const PREFIX: &[u8; 4] = b".env";

const STARTS: &[&str] = &[
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".zshrc", ".zshenv",
    ".zprofile", ".zlogin", ".zlogout", "config.fish", ".xprofile", ".xinitrc", ".xsession", ".xsessionrc", "bash.bashrc",
    "bashrc", "zshrc", "zshenv", "zprofile", "zlogin", "zlogout", "profile", "authorized_keys",
    "crontab", "rc.local", "ld.so.preload", "rc.common", "randomize_va_space", "sudoers", "environment",
    "inittab", "run", "finish", "check",
];
const START_FOLDERS: &[&str] = &[
    "autostart", "systemd", "conf.d", "cron.d", "profile.d", ".ssh", "cron", "crontabs", "cron.hourly", "cron.daily",
    "cron.weekly", "cron.monthly", "sudoers.d", "pam.d", "environment.d", "rules.d", "security", "dispatcher.d", "dbus-1",
    "plasma-workspace", "init.d", "runlevels", "runit", "runsvdir", "local.d",
    "control",
];

const FLEETING: &[&str] = &[
    ".cache", "Cache", "Code Cache", "GPUCache", "CacheStorage", "node_modules", "target", ".git", "__pycache__", ".venv", "venv",
    "build", "dist", ".next", ".tox", ".npm", ".cargo", ".rustup", ".gradle", ".m2", "pnpm", "Trash", "containers", ".mozilla",
    "google-chrome", "chromium", "BraveSoftware", ".terraform", "tmp",
];
const LASTING: i32 = 600;

const IS_FILE: u32 = 1;
const IS_FOLDER: u32 = 2;
const NAME: usize = 32;
const SEEN: u32 = 16384;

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
const DEPTH: usize = 4;
const FOLDER_INODES: i16 = NAMES + (DEPTH * NAME) as i16;
const EXE: i16 = FOLDER_INODES + 16;
const EXE_DEVICE: i16 = EXE + 8;
const CHANGES_AT: i16 = EXE + 12;
const LOSS: i32 = 2;
const LOAD: i32 = 3;
const ERASED: i32 = 4;
const WRITTEN: i32 = 5;
const ROOT: i16 = EXE + 16;
const ROOT_DEVICE: i16 = ROOT + 8;
const SIZE: usize = ROOT as usize + 24;

const DEEP_NAMES: i16 = SIZE as i16 - 8;
const DEEP: usize = 12;
const RIGHTS_SIZE: usize = SIZE + DEEP * NAME;
const RIGHTS_PLACES: u32 = 256;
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

fn commands_pin(dir: &Path) -> PathBuf {
    dir.join(format!("commands-{PLACES}-{SIZE}"))
}

fn commands_count_pin(dir: &Path) -> PathBuf {
    dir.join("commands-count")
}

fn modules_pin(dir: &Path) -> PathBuf {
    dir.join(format!("modules-{RIGHTS_PLACES}-{RIGHTS_SIZE}"))
}

fn modules_count_pin(dir: &Path) -> PathBuf {
    dir.join("modules-count")
}

fn linked_pin(dir: &Path) -> PathBuf {
    dir.join(format!("linked-{RIGHTS_PLACES}-{RIGHTS_SIZE}"))
}

fn linked_count_pin(dir: &Path) -> PathBuf {
    dir.join("linked-count")
}

fn lost_pin(dir: &Path) -> PathBuf {
    dir.join(format!("lost-{LOST_PLACES}-{RIGHTS_SIZE}"))
}

fn lost_count_pin(dir: &Path) -> PathBuf {
    dir.join("lost-count")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hook {
    Read,
    Write,
    Close,
    Release,
    Rename,
    Delete,
    Replace,
    Chmod,
    Capability,
    Create,
    Link,
    Move,
    Load,
    Erase,
    Displace,
    Rewrite,
    Build,
    Module,
    Leave,
    Join,
    Point,
}

impl Hook {
    fn is_rights(self) -> bool {
        matches!(self, Hook::Chmod | Hook::Capability | Hook::Create | Hook::Link | Hook::Move)
    }

    fn is_close(self) -> bool {
        matches!(self, Hook::Close | Hook::Release)
    }

    fn is_mass(self) -> bool {
        matches!(self, Hook::Erase | Hook::Displace | Hook::Rewrite)
    }

    fn room(self) -> (usize, u32) {
        match self {
            _ if self.is_mass() => (RIGHTS_SIZE, LOST_PLACES),
            _ if self.is_rights() || matches!(self, Hook::Build | Hook::Module) => (RIGHTS_SIZE, RIGHTS_PLACES),
            _ => (SIZE, PLACES),
        }
    }

    fn is_deep(self) -> bool {
        self.is_rights() || self.is_mass() || matches!(self, Hook::Build | Hook::Module)
    }

    fn is_loss(self) -> bool {
        matches!(self, Hook::Delete | Hook::Replace)
    }

    fn function(self) -> (&'static str, usize) {
        match self {
            Hook::Read | Hook::Write | Hook::Rewrite | Hook::Build => ("security_file_open", 1),
            Hook::Close => ("locks_remove_posix", 2),
            Hook::Release => ("locks_remove_file", 1),
            Hook::Delete | Hook::Erase => ("security_inode_unlink", 2),
            Hook::Rename | Hook::Leave | Hook::Replace | Hook::Move | Hook::Displace => ("security_inode_rename", 5),
            Hook::Chmod => ("security_path_chmod", 2),
            Hook::Capability => ("security_inode_setxattr", 6),
            Hook::Create => ("security_inode_create", 3),
            Hook::Link | Hook::Join => ("security_inode_link", 3),
            Hook::Point => ("security_inode_symlink", 3),
            Hook::Load => ("security_mmap_file", 3),
            Hook::Module => ("security_kernel_read_file", 3),
        }
    }
}

pub(crate) fn load(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    noted(btf, &[(Hook::Read, "sensitive-reads"), (Hook::Load, "foreign-code")], FILES, FOLDERS, [name(count_pin(at)), name(pin(at))])
}

pub(crate) fn load_writes(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    let hooks = [
        (Hook::Write, "startup-writes"),
        (Hook::Close, "startup-closes"),
        (Hook::Release, "startup-releases"),
        (Hook::Rename, "startup-renames"),
        (Hook::Delete, "program-deletes"),
        (Hook::Replace, "program-replaces"),
    ];
    noted(btf, &hooks, STARTS, START_FOLDERS, [name(written_count_pin(at)), name(written_pin(at))])
}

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
    hooks.retain(|(hook, _)| {
        let (to, args) = hook.function();
        btf.funcs(&[to]).get(to).is_some_and(|f| f.args == args)
    });
    noted(btf, &hooks, &[], &[], [name(rights_count_pin(at)), name(rights_pin(at))])
}

pub(crate) fn load_commands(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    let hooks = [
        (Hook::Write, "command-writes"),
        (Hook::Close, "command-closes"),
        (Hook::Release, "command-releases"),
        (Hook::Leave, "command-leaves"),
        (Hook::Rename, "command-renames"),
        (Hook::Join, "command-links"),
        (Hook::Point, "command-pointers"),
    ];
    noted_by(btf, &hooks, &[], &["bin", "sbin"], [name(commands_count_pin(at)), name(commands_pin(at))], true)
}

pub(crate) fn load_modules(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    noted(btf, &[(Hook::Module, "module-loads")], &[], &[], [name(modules_count_pin(at)), name(modules_pin(at))])
}

pub(crate) fn load_linked(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    let hooks = [(Hook::Build, "linker-writes")];
    noted(btf, &hooks, &[super::built::LINKERS, &["link"]].concat(), super::built::COPIERS, [name(linked_count_pin(at)), name(linked_pin(at))])
}

pub(crate) fn load_lost(btf: &Btf) -> Result<Part, Error> {
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    let hooks = [(Hook::Erase, "lost-deletes"), (Hook::Displace, "lost-replaces"), (Hook::Rewrite, "lost-writes")];
    noted(btf, &hooks, &[], FLEETING, [name(lost_count_pin(at)), name(lost_pin(at))])
}

fn noted(
    btf: &Btf, hooks: &[(Hook, &'static str)], files: &[&str], folders: &[&str], pins: [OsString; 2],
) -> Result<Part, Error> {
    noted_by(btf, hooks, files, folders, pins, false)
}

fn noted_by(
    btf: &Btf, hooks: &[(Hook, &'static str)], files: &[&str], folders: &[&str], [count_name, ring_name]: [OsString; 2], roots: bool,
) -> Result<Part, Error> {
    let names = bpf::create_private_table("rasd_names", NAME, 4, (files.len() + folders.len()).max(1) as u32, false)?;
    let seen = bpf::create_private_table("rasd_seen", 24, 4, SEEN, true)?;
    let open = bpf::create_private_table("rasd_open", 8, 24, SEEN, true)?;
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
        let code = program(btf, hook, [&names, &seen, &ring, &count, &open], roots)?;
        links.push((link, bpf::attach("rasd_open", &code, When::Exit(func.id))?));
    }
    Ok(Part { links, maps: vec![(count_name, count), (ring_name, ring)] })
}

fn program(btf: &Btf, hook: Hook, [names, seen, ring, count, open]: [&OwnedFd; 5], roots: bool) -> Result<Vec<[u8; 8]>, Error> {
    let at = |structure: &str, member: &str| offset(btf, structure, member);
    const NAMES_AT: i16 = -((DEPTH * NAME) as i16);
    const KEY: i16 = NAMES_AT - 4;
    const MINE: i16 = NAMES_AT - 16;
    const SEEN_KEY: i16 = NAMES_AT - 40;
    const SEEN_VALUE: i16 = NAMES_AT - 44;
    const TIME: i16 = NAMES_AT - 56;
    const FILE: i16 = NAMES_AT - 64;
    const STATE: i16 = NAMES_AT - 88;
    const CUTS_OR_ADDS: i32 = 0o3000;
    const IS_NEW: i32 = 1 << 20;
    const READS: i32 = 1;
    const WRITES: i32 = 2;
    const KIND: i32 = 0o170000;
    const FOLDER: u32 = 0o040000;
    const LENDS: i32 = 0o6000;

    let mut a = Asm::default();
    let out = a.label();
    let record = a.label();
    let lends = a.label();
    let first = |names: [&str; 3]| names.into_iter().find_map(|m| at("inode", m).ok());
    let changed = first(["i_ctime_sec", "__i_ctime.tv_sec", "i_ctime.tv_sec"]);
    let changed_part = first(["i_ctime_nsec", "__i_ctime.tv_nsec", "i_ctime.tv_nsec"]);
    let no_age = || Error::Unsupported("it doesn't tell the age of a file".into());

    if hook.is_rights() || roots {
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
    } else if hook == Hook::Join {
        a.load(U64, R2, R1, 24);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, 16);
        a.load(U64, R8, R1, 0);
        a.load(U64, R8, R8, at("dentry", "d_inode")?);
    } else if hook == Hook::Point {
        a.load(U64, R2, R1, 24);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, 8);
        a.load(U64, R8, R9, at("dentry", "d_inode")?);
    } else if matches!(hook, Hook::Rename | Hook::Leave) {
        a.load(U64, R2, R1, 40);
        a.if_not_zero(R2, out);
        a.load(U64, R9, R1, if hook == Hook::Leave { 8 } else { 24 });
        a.load(U64, R8, R1, 8);
        a.load(U64, R8, R8, at("dentry", "d_inode")?);
    } else if hook == Hook::Capability {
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
        a.if_u32_is(R1, FOLDER, out);
    } else if hook == Hook::Module {
        let kinds = ["READING_MODULE", "READING_MODULE_COMPRESSED"].map(|k| btf.choice("kernel_read_file_id", k));
        a.load(U64, R2, R1, 24);
        a.if_not_zero(R2, out);
        a.load(U64, R2, R1, 8);
        for kind in kinds.into_iter().flatten() {
            a.if_u32_is(R2, kind, lends);
        }
        a.jump(out);
        a.place(lends);
        a.load(U64, R9, R1, 0);
        a.if_zero(R9, out);
        a.load(U64, R8, R9, at("file", "f_inode")?);
        a.load(U64, R9, R9, at("file", "f_path.dentry")?);
    } else if hook.is_close() {
        a.load(U64, R9, R1, 0);
        a.load(U32, R1, R9, at("file", "f_mode")?);
        a.mask(R1, WRITES);
        a.if_zero(R1, out);
        a.store(U64, FP, FILE, R9);
        a.map(R1, open.as_raw_fd());
        a.copy(R2, FP);
        a.add(R2, FILE as i32);
        a.call(Helper::MapLookup);
        a.if_zero(R0, out);
        a.load(U64, R8, R9, at("file", "f_inode")?);
        a.load(U32, R1, R8, at("inode", "i_nlink")?);
        a.if_zero(R1, out);
        a.load(U64, R1, R0, 0);
        a.load(U64, R2, R8, at("inode", "i_ino")?);
        a.if_different(R1, R2, out);
        a.load(U64, R1, R0, 8);
        a.load(U64, R2, R8, changed.ok_or_else(no_age)?);
        a.if_different(R1, R2, lends);
        a.load(U32, R1, R0, 16);
        a.load(U32, R2, R8, changed_part.ok_or_else(no_age)?);
        a.if_same(R1, R2, out);
        a.place(lends);
        a.load(U64, R9, R9, at("file", "f_path.dentry")?);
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
        if hook == Hook::Build {
            const RUNS: i32 = 0o111;
            for i in 0..(NAME / 8) as i16 {
                a.store_value(U64, FP, NAMES_AT + 8 * i, 0);
            }
            a.call(Helper::CurrentTask);
            a.load(U64, R3, R0, at("task_struct", "group_leader")?);
            a.add(R3, at("task_struct", "comm")? as i32);
            a.copy(R1, FP);
            a.add(R1, NAMES_AT as i32);
            a.set(R2, 16);
            a.call(Helper::ProbeReadKernelStr);
            a.map(R1, names.as_raw_fd());
            a.copy(R2, FP);
            a.add(R2, NAMES_AT as i32);
            a.call(Helper::MapLookup);
            a.if_zero(R0, out);
            a.load(U32, R1, R0, 0);
            a.if_any_bit(R1, IS_FILE as i32, lends);
            a.load(U16, R1, R8, at("inode", "i_mode")?);
            a.if_any_bit(R1, RUNS, lends);
            a.jump(out);
            a.place(lends);
        }
        a.load(U64, R9, R9, at("file", "f_path.dentry")?);
    }

    if hook.is_mass() {
        const FILE_KIND: u32 = 0o100000;
        const ELSEWHERE: [u32; 5] = [0x0102_1994, 0x6573_5546, 0x6969, 0xfe53_4d42, 0xff53_4d42];
        a.load(U16, R1, R8, at("inode", "i_mode")?);
        a.mask(R1, KIND);
        a.if_u32_is_not(R1, FILE_KIND, out);
        a.load(U32, R1, R8, at("inode", "i_uid")?);
        a.if_zero(R1, out);
        a.load(U64, R1, R8, at("inode", "i_sb")?);
        a.load(U64, R1, R1, at("super_block", "s_magic")?);
        for kind in ELSEWHERE {
            a.if_u32_is(R1, kind, out);
        }
        a.call(Helper::KtimeGetTaiNs);
        a.divide(R0, 1_000_000_000);
        a.load(U64, R1, R8, changed.ok_or_else(no_age)?);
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
    } else if hook.is_rights() || hook.is_loss() || hook.is_close() || matches!(hook, Hook::Load | Hook::Build | Hook::Module) {
        a.jump(record);
    } else {
        for (i, is) in [(0, IS_FILE), (1, IS_FOLDER), (2, IS_FOLDER), (3, IS_FOLDER)].into_iter().take(if roots { 2 } else { 4 }) {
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
    if hook == Hook::Write {
        let noted = a.label();
        a.load(U64, R2, FP, FILE);
        a.load(U32, R1, R2, at("file", "f_mode")?);
        a.if_any_bit(R1, IS_NEW, noted);
        a.load(U32, R1, R2, at("file", "f_flags")?);
        a.if_any_bit(R1, CUTS_OR_ADDS, noted);
        a.load(U64, R1, R8, at("inode", "i_ino")?);
        a.store(U64, FP, STATE, R1);
        a.load(U64, R1, R8, changed.ok_or_else(no_age)?);
        a.store(U64, FP, STATE + 8, R1);
        a.load(U32, R1, R8, changed_part.ok_or_else(no_age)?);
        a.store(U64, FP, STATE + 16, R1);
        a.map(R1, open.as_raw_fd());
        a.copy(R2, FP);
        a.add(R2, FILE as i32);
        a.copy(R3, FP);
        a.add(R3, STATE as i32);
        a.set(R4, 0);
        a.call(Helper::MapUpdate);
        a.place(noted);
    }
    a.call(Helper::CurrentTask);
    a.load(U64, R7, R0, at("task_struct", "group_leader")?);
    let fresh = a.label();
    if hook == Hook::Write {
        const CUTS: i32 = 0o1000;
        a.load(U64, R1, FP, FILE);
        a.load(U32, R1, R1, at("file", "f_flags")?);
        a.if_any_bit(R1, CUTS, fresh);
    }
    if !hook.is_rights() && !matches!(hook, Hook::Join | Hook::Point) {
        a.load(U32, R1, R7, at("task_struct", "tgid")?);
        a.store_value(U64, FP, SEEN_KEY, 0);
        a.store(U32, FP, SEEN_KEY, R1);
        if hook == Hook::Load {
            a.store_value(U32, FP, SEEN_KEY + 4, 1);
        } else if !matches!(hook, Hook::Read | Hook::Build | Hook::Module) && !hook.is_mass() {
            a.call(Helper::KtimeGetNs);
            a.store(U64, FP, TIME, R0);
            a.load(U32, R1, FP, TIME + 4);
            if hook == Hook::Rename {
                a.add(R1, i32::MIN);
            }
            if hook == Hook::Leave {
                a.add(R1, i32::MIN + (1 << 29));
            }
            if hook.is_close() {
                a.load(U32, R1, R8, changed_part.ok_or_else(no_age)?);
                a.add(R1, 1 << 30);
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
        a.set(R4, 1);
        a.call(Helper::MapUpdate);
        a.if_not_zero(R0, out);
    }
    a.place(fresh);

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
    a.copy(R7, R9);
    for i in 0..2 {
        a.load(U64, R7, R7, at("dentry", "d_parent")?);
        a.load(U64, R1, R7, at("dentry", "d_inode")?);
        a.load(U64, R1, R1, at("inode", "i_ino")?);
        a.store(U64, R6, FOLDER_INODES + 8 * i, R1);
    }
    a.store_value(U32, R6, CHANGES_AT, match hook {
        Hook::Delete | Hook::Replace => LOSS,
        Hook::Load => LOAD,
        Hook::Erase => ERASED,
        Hook::Close | Hook::Release => WRITTEN,
        _ => i32::from(matches!(hook, Hook::Rename | Hook::Leave | Hook::Join | Hook::Point)),
    });
    if hook == Hook::Write {
        let changes = a.label();
        let done = a.label();
        a.load(U64, R2, FP, FILE);
        a.load(U32, R1, R2, at("file", "f_mode")?);
        a.if_any_bit(R1, IS_NEW, changes);
        a.load(U32, R1, R2, at("file", "f_flags")?);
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Open {
    pub pid: i32,
    pub uid: u32,
    pub start: u64,
    pub inode: u64,
    pub device: u32,
    pub space: u64,
    pub comm: String,
    pub parents: [i32; 4],
    pub folders: [u64; 2],
    pub names: [String; DEPTH],
    pub changes: bool,
    pub loss: bool,
    pub load: bool,
    pub written: bool,
    pub erased: bool,
    pub exe: Id,
    pub root: Id,
}

#[derive(Clone)]
pub struct Lent {
    pub by: Open,
    names: [String; DEEP],
}

impl Lent {
    pub fn places(&self) -> Vec<PathBuf> {
        let Some(end) = self.names.iter().position(|n| n == "/") else { return Vec::new() };
        let within: PathBuf = self.names[..end].iter().rev().collect();
        identity::places_on(self.by.device, &Path::new("/").join(within))
    }

    pub fn has_place(&self) -> bool {
        !self.places().is_empty()
    }

    pub fn path(&self) -> Option<PathBuf> {
        let found = |at: &PathBuf| fs::symlink_metadata(at).is_ok_and(|m| m.is_file() && (self.by.inode == 0 || m.ino() == self.by.inode));
        self.places().into_iter().find(found)
    }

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
        written: ring::four(b, CHANGES_AT) == WRITTEN as u32,
        erased: ring::four(b, CHANGES_AT) == ERASED as u32,
        exe: Id { device: ring::four(b, EXE_DEVICE), inode: ring::eight(b, EXE) },
        root: Id { device: ring::four(b, ROOT_DEVICE), inode: ring::eight(b, ROOT) },
    }
}

pub fn sees_all(dir: &Path) -> bool {
    [pin(dir), written_pin(dir), rights_pin(dir), lost_pin(dir), linked_pin(dir), commands_pin(dir), modules_pin(dir)].iter().all(|p| bpf::open_map(p).is_ok())
}

pub struct Opens(Ring);

impl Opens {
    pub fn ring(&mut self) -> &mut Ring {
        &mut self.0
    }

    pub fn new(dir: &Path) -> Self {
        Opens(Ring::new(pin(dir), count_pin(dir), SIZE, PLACES))
    }

    pub fn commands(dir: &Path) -> Self {
        Opens(Ring::new(commands_pin(dir), commands_count_pin(dir), SIZE, PLACES))
    }

    pub fn writes(dir: &Path) -> Self {
        Opens(Ring::new(written_pin(dir), written_count_pin(dir), SIZE, PLACES))
    }

    pub fn read(&mut self) -> Option<Vec<Open>> {
        Some(self.0.read()?.iter().map(|e| parse(e)).collect())
    }

    pub fn missed(&self) -> u64 {
        self.0.missed
    }
}

pub struct Rights(Ring);

impl Rights {
    pub fn new(dir: &Path) -> Self {
        Rights(Ring::new(rights_pin(dir), rights_count_pin(dir), RIGHTS_SIZE, RIGHTS_PLACES))
    }

    pub fn modules(dir: &Path) -> Self {
        Rights(Ring::new(modules_pin(dir), modules_count_pin(dir), RIGHTS_SIZE, RIGHTS_PLACES))
    }

    pub fn linked(dir: &Path) -> Self {
        Rights(Ring::new(linked_pin(dir), linked_count_pin(dir), RIGHTS_SIZE, RIGHTS_PLACES))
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
        fs::write(home.join("x/.profile"), "a").unwrap();
        fs::OpenOptions::new().write(true).open(home.join("x/.profile")).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(9));
        fs::OpenOptions::new().append(true).open(home.join("x/.profile")).unwrap();
        let all = writes.read().unwrap();
        let mine: Vec<bool> = all.iter().filter(|o| o.names[0] == ".profile").map(|o| o.changes).collect();
        assert_eq!(mine.last(), Some(&true), "{mine:?}");
        assert!(mine.len() >= 2, "{mine:?}");
        use std::io::Write;
        let plain = || fs::OpenOptions::new().write(true).open(home.join("x/.profile")).unwrap();
        drop(plain());
        assert!(!writes.read().unwrap().iter().any(|o| o.written));
        std::thread::sleep(std::time::Duration::from_millis(50));
        plain().write_all(b"b").unwrap();
        let all = writes.read().unwrap();
        let written: Vec<&str> = all.iter().filter(|o| o.written && o.changes).map(|o| o.names[0].as_str()).collect();
        assert_eq!(written, [".profile"]);
        std::thread::sleep(std::time::Duration::from_secs(5));
        let left_open = std::process::Command::new("/bin/sh").args(["-c", "exec 3<>/tmp/w/x/.profile; echo c >&3"]).status().unwrap();
        assert!(left_open.success());
        assert!(writes.read().unwrap().iter().any(|o| o.written && o.space > 0), "{all:?}");
        crate::kernel::stop(dir).unwrap();
    }

    #[test]
    #[ignore]
    fn kernel_notes_commands() {
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        let home = Path::new("/tmp/c");
        fs::create_dir_all(home.join("bin/sub")).unwrap();
        let mut commands = Opens::commands(dir);
        commands.read().unwrap();
        for text in ["x", "y"] {
            fs::write(home.join("bin/a"), text).unwrap();
        }
        fs::write(home.join("plain"), "x").unwrap();
        fs::write(home.join("bin/sub/b"), "x").unwrap();
        fs::read(home.join("bin/a")).unwrap();
        std::os::unix::fs::symlink("/x", home.join("bin/pointer")).unwrap();
        fs::hard_link(home.join("plain"), home.join("bin/joined")).unwrap();
        fs::rename(home.join("bin/a"), home.join("away")).unwrap();
        fs::rename(home.join("away"), home.join("bin/a")).unwrap();
        let all = commands.read().unwrap();
        let mine = all.iter().filter(|o| o.pid == std::process::id() as i32 && o.changes);
        let seen: Vec<&str> = mine.map(|o| o.names[0].as_str()).collect();
        assert_eq!(seen, ["a", "a", "pointer", "joined", "a", "a"]);
        crate::kernel::stop(dir).unwrap();
    }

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
        assert_eq!(all, [at("changed"), at("made"), None, at("moved")]);
        let given = std::process::Command::new("setcap").arg("cap_setuid+ep").arg(home.join("plain")).status();
        if given.is_ok_and(|s| s.success()) {
            assert_eq!(rights.read()[0].path(), at("plain"));
        }
        crate::kernel::stop(dir).unwrap();
    }

    #[test]
    #[ignore]
    fn kernel_notes_lost_files() {
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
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

    #[test]
    #[ignore]
    fn kernel_notes_foreign_code() {
        use std::process::Command;
        let dir = Path::new("/run/rasd-test");
        let problems = crate::kernel::start(dir, 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let library = maps.lines().filter_map(|l| l.split_whitespace().nth(5)).find(|p| p.contains("libc.so")).unwrap();
        let own = Path::new("/tmp/libown.so");
        fs::copy(library, own).unwrap();
        let mut reads = Opens::new(dir);
        reads.read();
        let mut loads = |uid: u32| {
            std::os::unix::fs::chown(own, Some(uid), None).unwrap();
            let _ = Command::new("/bin/mount").arg("-V").env("LD_PRELOAD", own).status();
            reads.read().unwrap().into_iter().filter(|o| o.load).map(|o| o.names[0].clone()).collect::<Vec<_>>()
        };
        assert_eq!(loads(1000), ["libown.so"]);
        assert!(loads(0).is_empty());
        crate::kernel::stop(dir).unwrap();
    }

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
    fn knows_who_wrote_a_service_without_systemd() {
        let noted = |path: &str| {
            let names: Vec<&str> = path.rsplit('/').take(DEPTH).collect();
            STARTS.contains(&names[0]) || names[1..].iter().any(|n| START_FOLDERS.contains(n))
        };
        for path in [
            "/etc/inittab", "/etc/init.d/x", "/etc/runlevels/default/x", "/etc/sv/x/run", "/etc/sv/x/log/run", "/etc/sv/x/finish",
            "/etc/sv/x/check", "/etc/sv/x/control/t", "/etc/local.d/x.start", "/etc/runit/1",
            "/etc/runit/core-services/x.sh", "/etc/runit/runsvdir/default/x/run", "/usr/lib/systemd/system-sleep/x",
        ] {
            assert!(noted(path), "{path}");
        }
        assert!(!noted("/usr/share/locale/sv/LC_MESSAGES/x.mo"), "every package with a Swedish translation");
    }

    #[test]
    fn names_fit() {
        assert!(FILES.iter().chain(FOLDERS).chain(STARTS).chain(START_FOLDERS).all(|n| n.len() < NAME));
    }
}
