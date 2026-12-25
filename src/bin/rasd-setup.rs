//! Lets the kernel count network use per app and note every program that starts, for one user to
//! read. This is the only part of Rasd that needs root. It sets things up and exits.

use rasd::kernel::{self, DIR};
use std::error::Error;
use std::path::Path;
use std::process::Command;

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
    let uid = uid(user).ok_or_else(|| format!("there is no user {user}"))?;
    for problem in kernel::start(Path::new(DIR), uid)? {
        eprintln!("rasd-setup: {problem}");
    }
    Ok(())
}

/// Asks the C library's own program for users that aren't in the file. A static build can't ask the
/// library itself.
fn uid(user: &str) -> Option<u32> {
    let find = |text: &str| {
        let mut lines = text.lines().map(|l| l.split(':').collect::<Vec<_>>());
        lines.find(|l| l.first() == Some(&user))?.get(2)?.parse().ok()
    };
    find(&std::fs::read_to_string("/etc/passwd").unwrap_or_default()).or_else(|| {
        let out = Command::new("/usr/bin/getent").args(["passwd", "--", user]).output().ok()?;
        find(&String::from_utf8_lossy(&out.stdout))
    })
}
