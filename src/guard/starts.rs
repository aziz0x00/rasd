use crate::kernel::asm::*;
use crate::kernel::bpf::{self, When};
use crate::kernel::btf::Btf;
use crate::kernel::ring::{self, Ring};
use crate::kernel::{Error, Part, note_file, offset};
use super::identity::Id;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

const PLACES: u32 = 4096;

const NUMBER: i16 = 0;
const PID: i16 = 8;
const UID: i16 = 12;
const START: i16 = 16;
const PARENT: i16 = 24;
const LINKS: i16 = 28;
const PARENT_NAME: i16 = 32;
const NAME_LEN: i16 = 16;
const FILE_SYSTEM: i16 = 48;
const FOLDER: i16 = 56;
const PARENT_LINKS: i16 = 64;
const SPACE: i16 = 68;
const PATH: i16 = 72;
const PATH_LEN: i16 = 176;
const FILE: i16 = PATH + PATH_LEN;
const FILE_DEVICE: i16 = FILE + 8;
const USERS: i16 = FILE + 12;
const ROOT: i16 = FILE + 16;
const ROOT_DEVICE: i16 = ROOT + 8;
const INTERPRETED: i16 = ROOT + 12;
const ARGS: i16 = ROOT + 16;
const ARG_LEN: i16 = 80;
const PIPES: i16 = ARGS + 2 * ARG_LEN;
const NUMBER_AGAIN: i16 = PIPES + 16;
const SIZE: usize = NUMBER_AGAIN as usize + 8;

fn pin(dir: &Path) -> PathBuf {
    dir.join(format!("starts-{PLACES}-{SIZE}"))
}

fn count_pin(dir: &Path) -> PathBuf {
    dir.join("starts-count")
}

pub(crate) fn load(btf: &Btf) -> Result<Part, Error> {
    let tracepoint = btf
        .tracepoint("sched_process_exec")
        .ok_or_else(|| Error::Unsupported("it doesn't tell when a program starts".into()))?;
    let ring = bpf::create_array("rasd_starts", SIZE, PLACES)?;
    let count = bpf::create_array("rasd_count", 8, 1)?;
    let code = program(btf, &ring, &count)?;
    let link = bpf::attach("rasd_start", &code, When::Tracepoint(tracepoint))?;
    let name = |p: PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    Ok(Part { links: vec![("program-starts", link)], maps: vec![(name(count_pin(at)), count), (name(pin(at)), ring)] })
}

fn program(btf: &Btf, ring: &OwnedFd, count: &OwnedFd) -> Result<Vec<[u8; 8]>, Error> {
    let at = |structure: &str, member: &str| offset(btf, structure, member);
    const KEY: i16 = -4;
    const MINE: i16 = -16;
    let mut a = Asm::default();
    let out = a.label();
    let find = |a: &mut Asm, map: &OwnedFd| {
        a.map(R1, map.as_raw_fd());
        a.copy(R2, FP);
        a.add(R2, KEY as i32);
        a.call(Helper::MapLookup);
        a.if_zero(R0, out);
    };

    a.load(U64, R9, R1, 0);
    a.load(U64, R8, R1, 16);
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
    a.copy(R7, R0);
    a.load(U64, R1, FP, MINE);
    a.store(U64, R7, NUMBER, R1);

    a.load(U32, R1, R9, at("task_struct", "tgid")?);
    a.store(U32, R7, PID, R1);
    a.load(U64, R1, R9, at("task_struct", "start_boottime")?);
    a.store(U64, R7, START, R1);
    a.call(Helper::CurrentUidGid);
    a.store(U32, R7, UID, R0);
    a.load(U64, R1, R9, at("task_struct", "nsproxy")?);
    a.load(U64, R1, R1, at("nsproxy", "pid_ns_for_children")?);
    a.load(U32, R1, R1, at("pid_namespace", "ns.inum")?);
    a.store(U32, R7, SPACE, R1);
    a.load(U64, R1, R9, at("task_struct", "fs")?);
    a.load(U64, R1, R1, at("fs_struct", "pwd.dentry")?);
    a.load(U64, R1, R1, at("dentry", "d_sb")?);
    a.load(U64, R1, R1, at("super_block", "s_magic")?);
    a.store(U64, R7, FOLDER, R1);
    a.load(U64, R3, R9, at("task_struct", "real_parent")?);
    a.load(U64, R3, R3, at("task_struct", "group_leader")?);
    a.load(U64, R1, R3, at("task_struct", "mm")?);
    a.load(U64, R1, R1, at("mm_struct", "exe_file")?);
    a.load(U64, R1, R1, at("file", "f_inode")?);
    a.load(U32, R1, R1, at("inode", "i_nlink")?);
    a.store(U32, R7, PARENT_LINKS, R1);
    a.load(U32, R1, R3, at("task_struct", "tgid")?);
    a.store(U32, R7, PARENT, R1);
    a.add(R3, at("task_struct", "comm")? as i32);
    a.copy(R1, R7);
    a.add(R1, PARENT_NAME as i32);
    a.set(R2, NAME_LEN as i32);
    a.call(Helper::ProbeReadKernel);

    a.load(U64, R1, R9, at("task_struct", "cred")?);
    a.load(U64, R1, R1, at("cred", "user_ns")?);
    a.load(U32, R1, R1, at("user_namespace", "ns.inum")?);
    a.store(U32, R7, USERS, R1);
    a.load(U64, R6, R9, at("task_struct", "fs")?);
    a.load(U64, R6, R6, at("fs_struct", "root.dentry")?);
    note_file(&mut a, btf, R6, R7, [ROOT, ROOT_DEVICE])?;
    a.load(U64, R1, R8, at("linux_binprm", "filename")?);
    a.load(U64, R2, R8, at("linux_binprm", "interp")?);
    let itself = a.label();
    a.store_value(U32, R7, INTERPRETED, 0);
    a.if_same(R1, R2, itself);
    a.store_value(U32, R7, INTERPRETED, 1);
    a.place(itself);
    a.load(U64, R6, R8, at("linux_binprm", "file")?);
    a.load(U64, R6, R6, at("file", "f_path.dentry")?);
    note_file(&mut a, btf, R6, R7, [FILE, FILE_DEVICE])?;
    a.load(U64, R1, R8, at("linux_binprm", "file")?);
    a.load(U64, R1, R1, at("file", "f_inode")?);
    a.load(U32, R2, R1, at("inode", "i_nlink")?);
    a.store(U32, R7, LINKS, R2);
    a.load(U64, R1, R1, at("inode", "i_sb")?);
    a.load(U64, R1, R1, at("super_block", "s_magic")?);
    a.store(U64, R7, FILE_SYSTEM, R1);
    a.load(U64, R3, R8, at("linux_binprm", "filename")?);
    a.copy(R1, R7);
    a.add(R1, PATH as i32);
    a.set(R2, PATH_LEN as i32);
    a.call(Helper::ProbeReadKernelStr);

    // They lie one after the other, and the settings of the environment after them. Those may hold
    // passwords, so nothing is read past the end.
    let [first, second] = [ARGS, ARGS + ARG_LEN];
    let read = a.label();
    for slot in [first, second] {
        a.store_value(U64, R7, slot, 0);
    }
    a.load(U64, R6, R9, at("task_struct", "mm")?);
    a.load(U64, R6, R6, at("mm_struct", "arg_start")?);
    for (to, slot) in [(FP, MINE - ARG_LEN), (R7, first), (R7, second)] {
        a.copy(R1, to);
        a.add(R1, slot as i32);
        a.set(R2, ARG_LEN as i32);
        a.copy(R3, R6);
        a.call(Helper::ProbeReadUserStr);
        a.if_not_positive(R0, read);
        a.add_other(R6, R0);
        a.if_u32_is(R0, ARG_LEN as u32, read);
        a.load(U64, R1, R9, at("task_struct", "mm")?);
        a.load(U64, R1, R1, at("mm_struct", "arg_end")?);
        a.if_same(R6, R1, read);
    }
    a.place(read);

    const FILES: i16 = MINE - 16;
    const PLACE: i16 = FILES - 8;
    const KIND: i32 = 0o170000;
    const PIPE: u32 = 0o010000;
    let last = a.label();
    for slot in [PIPES, PIPES + 8] {
        a.store_value(U64, R7, slot, 0);
    }
    let probe = |a: &mut Asm, to: i16, len: i32, from: i16| {
        a.add(R3, from as i32);
        a.copy(R1, FP);
        a.add(R1, to as i32);
        a.set(R2, len);
        a.call(Helper::ProbeReadKernel);
        a.if_not_zero(R0, last);
    };
    a.load(U64, R3, R9, at("task_struct", "files")?);
    a.load(U64, R3, R3, at("files_struct", "fdt")?);
    a.load(U64, R3, R3, at("fdtable", "fd")?);
    probe(&mut a, FILES, 16, 0);
    for i in 0..2 {
        let next = a.label();
        a.load(U64, R3, FP, FILES + 8 * i);
        a.if_zero(R3, next);
        probe(&mut a, PLACE, 8, at("file", "f_inode")?);
        a.load(U64, R3, FP, PLACE);
        a.copy(R6, R3);
        a.store_value(U64, FP, PLACE, 0);
        probe(&mut a, PLACE, 2, at("inode", "i_mode")?);
        a.load(U32, R1, FP, PLACE);
        a.mask(R1, KIND);
        a.if_u32_is_not(R1, PIPE, next);
        a.copy(R3, R6);
        probe(&mut a, PLACE, 8, at("inode", "i_ino")?);
        a.load(U64, R1, FP, PLACE);
        a.store(U64, R7, PIPES + 8 * i, R1);
        a.place(next);
    }
    a.place(last);

    a.load(U64, R1, FP, MINE);
    a.store(U64, R7, NUMBER_AGAIN, R1);
    a.place(out);
    a.set(R0, 0);
    a.exit();
    Ok(a.finish())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub pid: i32,
    pub uid: u32,
    pub start: u64,
    pub parent: i32,
    pub parent_name: String,
    pub path: String,
    pub deleted: bool,
    pub parent_deleted: bool,
    pub file_system: u64,
    pub folder: u64,
    pub space: u64,
    pub file: Id,
    pub users: u32,
    pub root: Id,
    pub interpreted: bool,
    pub args: [String; 2],
    pub pipes: [Option<u64>; 2],
}

fn parse(b: &[u8; SIZE]) -> Start {
    let four = |at: i16| ring::four(b, at);
    let eight = |at: i16| ring::eight(b, at);
    let text = |at: i16, len: i16| ring::text(b, at, len);
    Start {
        pid: four(PID) as i32,
        uid: four(UID),
        start: eight(START),
        parent: four(PARENT) as i32,
        parent_name: text(PARENT_NAME, NAME_LEN),
        path: text(PATH, PATH_LEN),
        deleted: four(LINKS) == 0,
        parent_deleted: four(PARENT_LINKS) == 0,
        file_system: eight(FILE_SYSTEM),
        folder: eight(FOLDER),
        space: four(SPACE) as u64,
        file: Id { device: four(FILE_DEVICE), inode: eight(FILE) },
        users: four(USERS),
        root: Id { device: four(ROOT_DEVICE), inode: eight(ROOT) },
        interpreted: four(INTERPRETED) != 0,
        args: [0, 1].map(|i| text(ARGS + i * ARG_LEN, ARG_LEN)),
        pipes: [0, 8].map(|i| Some(eight(PIPES + i)).filter(|p| *p != 0)),
    }
}

pub struct Starts(Ring);

impl Start {
    pub fn script(&self, shell: bool) -> Option<(&str, bool)> {
        let text = |a: &str| a.starts_with('-') && !a.starts_with("--") && a.contains(if shell { &['c'][..] } else { &['c', 'm', 'e', 'p'] });
        let at = self.args.iter().take_while(|a| !text(a)).position(|a| !a.is_empty() && !a.starts_with('-'))?;
        let whole = self.args[at].len() < ARG_LEN as usize - 1;
        whole.then(|| (self.args[at].as_str(), at == 0))
    }
}

impl Starts {
    pub fn ring(&mut self) -> &mut Ring {
        &mut self.0
    }

    pub fn new(dir: &Path) -> Self {
        Starts(Ring::new(pin(dir), count_pin(dir), SIZE, PLACES))
    }

    pub fn read(&mut self) -> Option<Vec<Start>> {
        Some(self.0.read()?.iter().filter_map(|e| Some(parse(e.first_chunk()?))).collect())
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
        b[PATH as usize..][..4].copy_from_slice(b"./x\0");
        let s = parse(&b);
        assert_eq!((s.pid, s.path.as_str(), s.deleted), (42, "./x", true));
        let script = |shell, a: &str, b: &str| Start { args: [a.into(), b.into()], ..parse(&[0; SIZE]) }.script(shell).map(|(s, sure)| (s.to_string(), sure));
        assert_eq!(script(false, "x.py", "-c"), Some(("x.py".into(), true)));
        assert_eq!(script(false, "-u", "x.py"), Some(("x.py".into(), false)));
        assert_eq!(script(true, "-e", "x.sh"), Some(("x.sh".into(), false)));
        assert_eq!([script(false, "-c", "x.py"), script(true, "-lc", "x"), script(true, "", ""), script(false, &"a".repeat(79), "")], [None, None, None, None]);
        b[PATH as usize..FILE as usize].fill(b'a');
        assert_eq!(parse(&b).path.len(), PATH_LEN as usize);
    }
}
