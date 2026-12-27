use rasd::kernel::{self, DIR};
use rasd::ways::firewall;
use std::error::Error;
use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

const HELP: &str = "\
Usage: rasd-setup start <user>   Count network use per app and note program starts, for this user
       rasd-setup stop           Stop both
       rasd-setup firewall <user>  Leave the firewall's rules for this user to read

All need root. Nothing keeps running afterwards except small programs inside the kernel.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["start", user] => start(user),
        ["firewall", user] => firewall(user),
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

fn firewall(user: &str) -> Result<(), Box<dyn Error>> {
    let group = group(user).ok_or_else(|| format!("there is no user {user}"))?;
    let rules = Path::new(firewall::RULES);
    let written = (|| -> Result<(), Box<dyn Error>> {
        let text = firewall::list()?;
        let dir = rules.parent().ok_or("no folder")?;
        std::fs::create_dir_all(dir)?;
        for dir in dir.ancestors().take(2) {
            std::fs::set_permissions(dir, Permissions::from_mode(0o755))?;
        }
        let new = rules.with_extension("new");
        let _ = std::fs::remove_file(&new);
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o400).open(&new)?;
        file.write_all(text.as_bytes())?;
        std::os::unix::fs::fchown(&file, None, Some(group))?;
        file.set_permissions(Permissions::from_mode(0o440))?;
        std::fs::rename(&new, rules)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(rules);
    }
    written
}

fn uid(user: &str) -> Option<u32> {
    account(user, 2)
}

fn group(user: &str) -> Option<u32> {
    account(user, 3)
}

fn account(user: &str, field: usize) -> Option<u32> {
    let find = |text: &str| {
        let mut lines = text.lines().map(|l| l.split(':').collect::<Vec<_>>());
        lines.find(|l| l.first() == Some(&user))?.get(field)?.parse().ok()
    };
    find(&std::fs::read_to_string("/etc/passwd").unwrap_or_default()).or_else(|| {
        let out = Command::new("/usr/bin/getent").args(["passwd", "--", user]).output().ok()?;
        find(&String::from_utf8_lossy(&out.stdout))
    })
}
