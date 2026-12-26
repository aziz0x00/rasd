//! Rasd's part inside the kernel, and its setup. Setting it up takes root once. After that no
//! privileged program keeps running: the kernel does the work, and the chosen user can read the
//! results but not change them.

pub(crate) mod asm;
pub(crate) mod bpf;
pub(crate) mod btf;
pub(crate) mod ring;

use btf::Btf;
use std::ffi::{CString, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::Path;

/// Where the results are found once `rasd-setup` has run.
pub const DIR: &str = "/run/rasd/kernel";

/// Programs that run in the kernel, and the tables they fill for the user.
pub(crate) struct Part {
    pub links: Vec<(&'static str, OwnedFd)>,
    pub maps: Vec<(OsString, OwnedFd)>,
}

/// Where this kernel keeps a member of a structure.
pub(crate) fn offset(btf: &Btf, structure: &str, member: &str) -> Result<i16, Error> {
    btf.offset(structure, member).ok_or_else(|| Error::Unsupported(format!("it has no {structure}.{member}")))
}

/// Notes which file the entry `dentry` of a folder leads to, at `inode` and `device` in the entry that
/// `entry` points to. Uses R1.
pub(crate) fn note_file(a: &mut asm::Asm, btf: &Btf, dentry: asm::Reg, entry: asm::Reg, [inode, device]: [i16; 2]) -> Result<(), Error> {
    use asm::*;
    let at = |structure: &str, member: &str| offset(btf, structure, member);
    a.load(U64, R1, dentry, at("dentry", "d_inode")?);
    a.load(U64, R1, R1, at("inode", "i_ino")?);
    a.store(U64, entry, inode, R1);
    a.load(U64, R1, dentry, at("dentry", "d_sb")?);
    a.load(U32, R1, R1, at("super_block", "s_dev")?);
    a.store(U32, entry, device, R1);
    Ok(())
}

/// Why the setup, or a part of it, failed.
#[derive(Debug)]
pub enum Error {
    NotRoot,
    /// This kernel lacks something, described here.
    Unsupported(String),
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotRoot => write!(f, "this needs root"),
            Error::Unsupported(what) => write!(f, "this kernel can't do it: {what}"),
            Error::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// Sets everything up for `uid` to read, replacing whatever was set up at `dir` before. The parts
/// don't need each other, so one that fails is only returned, unless all of them do.
pub fn start(dir: &Path, uid: u32) -> Result<Vec<String>, Error> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::NotRoot);
    }
    let types = fs::read("/sys/kernel/btf/vmlinux")
        .map_err(|e| Error::Unsupported(format!("its type information can't be read: {e}")))?;
    let btf = Btf::parse(types)
        .ok_or_else(|| Error::Unsupported("its type information is in a newer format".into()))?;
    let (mut parts, mut failed, mut last) = (Vec::new(), Vec::new(), None);
    for (what, part) in [
        ("Network use per app", crate::net::kernel::load(&btf)),
        ("Seeing every program start", crate::guard::starts::load(&btf)),
        ("Seeing keys and passwords being read", crate::guard::opens::load(&btf)),
        ("Seeing who changes startup files", crate::guard::opens::load_writes(&btf)),
        ("Seeing files that lend root's rights", crate::guard::opens::load_rights(&btf)),
        ("Seeing files lost in masses", crate::guard::opens::load_lost(&btf)),
    ] {
        match part {
            Ok(p) => parts.push(p),
            Err(e) => {
                failed.push(format!("{what} doesn't work: {e}"));
                last = Some(e);
            }
        }
    }
    if let Some(e) = last.filter(|_| parts.is_empty()) {
        return Err(e);
    }

    stop(dir)?;
    if let Some(parent) = dir.parent().filter(|p| !p.exists()) {
        fs::create_dir_all(parent)?;
        // Whatever the umask says, the user has to get through.
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
    }
    fs::create_dir_all(dir)?;
    mount(dir)?;
    let pinned = parts.iter().try_for_each(|part| {
        for (name, link) in &part.links {
            bpf::pin(link, &dir.join(name))?;
        }
        for (name, map) in &part.maps {
            let at = dir.join(name);
            bpf::pin(map, &at)?;
            fs::set_permissions(&at, fs::Permissions::from_mode(0o400))?;
            chown(&at, Some(uid), None)?;
        }
        io::Result::Ok(())
    });
    if let Err(e) = pinned {
        let _ = stop(dir);
        return Err(e.into());
    }
    Ok(failed)
}

/// Undoes the setup. The kernel frees everything once its names are gone.
pub fn stop(dir: &Path) -> Result<(), Error> {
    // Only ever unmount what `start` mounted.
    while is_mounted(dir) {
        let at = CString::new(dir.as_os_str().as_bytes()).map_err(io::Error::from)?;
        // SAFETY: the path is NUL-terminated.
        if unsafe { libc::umount2(at.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn is_mounted(dir: &Path) -> bool {
    const BPF_FS: u64 = 0xcafe_4a11;
    let Ok(at) = CString::new(dir.as_os_str().as_bytes()) else { return false };
    // SAFETY: the path is NUL-terminated, and an all-zero `statfs` is valid to be filled in.
    let kind = unsafe {
        let mut s: libc::statfs = std::mem::zeroed();
        if libc::statfs(at.as_ptr(), &mut s) != 0 {
            return false;
        }
        s.f_type as u64 & 0xffff_ffff
    };
    let device = |p: &Path| fs::metadata(p).map(|m| m.dev()).ok();
    kind == BPF_FS && device(dir) != dir.parent().and_then(device)
}

/// Mounts a bpf file system of our own, because the usual one is closed to everyone but root.
fn mount(dir: &Path) -> io::Result<()> {
    let at = CString::new(dir.as_os_str().as_bytes())?;
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    // SAFETY: all strings are NUL-terminated.
    let r = unsafe {
        libc::mount(c"rasd".as_ptr(), at.as_ptr(), c"bpf".as_ptr(), flags, c"mode=0711".as_ptr().cast())
    };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
