//! Notes every program that starts, inside the kernel, so that none is too short to be seen and
//! root's are seen as well.
//!

use crate::kernel::asm::*;
use crate::kernel::bpf::{self, When};
use crate::kernel::btf::Btf;
use crate::kernel::ring::{self, Ring};
use crate::kernel::{Error, Part, offset};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// Places in the circle, about 1 MB. A power of two.
const PLACES: u32 = 4096;

// The layout of an entry. The number is written first and once more last.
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
const NUMBER_AGAIN: i16 = PATH + PATH_LEN;
const SIZE: usize = NUMBER_AGAIN as usize + 8;

/// The size is part of the name, so that a program built for another one doesn't open it.
fn pin(dir: &Path) -> PathBuf {
    dir.join(format!("starts-{PLACES}-{SIZE}"))
}

fn count_pin(dir: &Path) -> PathBuf {
    dir.join("starts-count")
}

/// Starts noting programs.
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

    // The task, and what it is about to run.
    a.load(U64, R9, R1, 0);
    a.load(U64, R8, R1, 16);
    a.store_value(U32, FP, KEY, 0);
    find(&mut a, count);
    a.set(R1, 1);
    a.atomic_fetch_add(R0, 0, R1);
    a.copy(R2, R1);
    a.mask(R2, PLACES as i32 - 1);
    a.store(U32, FP, KEY, R2);
    // Numbers start at one, so that an unused place is none.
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
    // Which processes it can see. Containers have a view of their own.
    a.load(U64, R1, R9, at("task_struct", "nsproxy")?);
    a.load(U64, R1, R1, at("nsproxy", "pid_ns_for_children")?);
    a.load(U32, R1, R1, at("pid_namespace", "ns.inum")?);
    a.store(U32, R7, SPACE, R1);
    // The folder it works in, which a relative path starts from.
    a.load(U64, R1, R9, at("task_struct", "fs")?);
    a.load(U64, R1, R1, at("fs_struct", "pwd.dentry")?);
    a.load(U64, R1, R1, at("dentry", "d_sb")?);
    a.load(U64, R1, R1, at("super_block", "s_magic")?);
    a.store(U64, R7, FOLDER, R1);
    a.load(U64, R3, R9, at("task_struct", "real_parent")?);
    a.load(U64, R3, R3, at("task_struct", "group_leader")?);
    // Reading through a missing pointer gives zero here, as for parents inside the kernel.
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

    a.load(U64, R1, FP, MINE);
    a.store(U64, R7, NUMBER_AGAIN, R1);
    a.place(out);
    a.set(R0, 0);
    a.exit();
    Ok(a.finish())
}

/// A program that started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub pid: i32,
    pub uid: u32,
    /// Nanoseconds after boot at which its process was made.
    pub start: u64,
    pub parent: i32,
    pub parent_name: String,
    /// As it was given to the kernel, so it can be relative. For a script, the script.
    pub path: String,
    /// Whether the file had been deleted, or never had a name. For a script, this and the file
    /// system are those of the program that runs it.
    pub deleted: bool,
    /// The same for the parent's file.
    pub parent_deleted: bool,
    /// The kernel's number for the kind of file system.
    pub file_system: u64,
    /// The same for the folder that a relative path starts from.
    pub folder: u64,
    /// The number of the group of processes that it can see.
    pub space: u64,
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
    }
}

/// Reads what the kernel noted.
pub struct Starts(Ring);

impl Starts {
    pub fn new(dir: &Path) -> Self {
        Starts(Ring::new(pin(dir), count_pin(dir), SIZE))
    }

    /// The programs that started since the last call, or `None` if the kernel doesn't note them.
    /// The first call returns what is still there, back to the start of the system at best.
    pub fn read(&mut self) -> Option<Vec<Start>> {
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
        b[PATH as usize..][..4].copy_from_slice(b"./x\0");
        let s = parse(&b);
        assert_eq!((s.pid, s.path.as_str(), s.deleted), (42, "./x", true));
        // A name that fills its place has no end mark.
        b[PATH as usize..NUMBER_AGAIN as usize].fill(b'a');
        assert_eq!(parse(&b).path.len(), PATH_LEN as usize);
    }
}
