//! Lets the kernel count network use per app and note every program that starts, for one user to
//! read. This is the only part of Rasd that needs root. It sets things up and exits.

use rasd::kernel::{self, DIR};
use std::error::Error;
use std::ffi::CString;
use std::path::Path;

const HELP: &str = "\
Usage: rasd-setup start <user>   Count network use per app and note program starts, for this user
       rasd-setup stop           Stop both

Both need root. Nothing keeps running afterwards except small programs inside the kernel.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["start", user] => start(user),
        ["stop"] => kernel::stop(Path::new(DIR)).map_err(Into::into),
        _ => {
            print!("{HELP}");
            return;
        }
    };
    if let Err(e) = result {
        eprintln!("rasd-setup: {e}");
        std::process::exit(1);
    }
}

fn start(user: &str) -> Result<(), Box<dyn Error>> {
    let name = CString::new(user)?;
    // SAFETY: the name is NUL-terminated, and the result is read before any other call could
    // change it.
    let uid = unsafe { libc::getpwnam(name.as_ptr()).as_ref().map(|p| p.pw_uid) };
    let uid = uid.ok_or_else(|| format!("there is no user {user}"))?;
    for problem in kernel::start(Path::new(DIR), uid)? {
        eprintln!("rasd-setup: {problem}");
    }
    Ok(())
}
