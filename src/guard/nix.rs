//! Whether a program in Nix's store came from a cache that root trusts.
//!
//! Anybody can add a file to the store or build one into it, and the store then says that root owns
//! it. What came from a cache is signed. Nix checks that itself, but takes two other things for as
//! good: what was built here, and what is named by its own contents. Both can be anything. A
//! signature can be made up as well, as anybody can add one, so its presence says nothing either.

use super::startup::run;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const STORE: &str = "/nix/store/";

/// Where Nix itself is, as root put it there. A search could find somebody else's.
const PROGRAMS: &[&str] = &["/usr/bin/nix", "/run/current-system/sw/bin/nix", "/nix/var/nix/profiles/default/bin/nix"];

/// What was found. What is signed stays so.
static KNOWN: Mutex<Option<HashMap<String, (bool, Instant)>>> = Mutex::new(None);
/// Until when to believe anything else, as Nix can also fail to answer, or be slow to.
const AGAIN: Duration = Duration::from_secs(300);

/// `None` if Nix can't be asked.
pub fn is_signed(path: &str) -> Option<bool> {
    let name = path.strip_prefix(STORE)?.split('/').next().filter(|n| !n.is_empty() && !n.starts_with('.'))?;
    let top = format!("{STORE}{name}");
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    let known = known.get_or_insert_default();
    if let Some((signed, at)) = known.get(&top)
        && (*signed || at.elapsed() < AGAIN)
    {
        return Some(*signed);
    }
    let nix = PROGRAMS.iter().find(|p| fs::metadata(p).is_ok_and(|m| m.uid() == 0))?;
    // Settings of the user, who could trust any key there, are left out.
    let ask = |args: &[&str]| {
        let start = ["-i", "NIX_USER_CONF_FILES=/dev/null", "HOME=/", nix, "--extra-experimental-features", "nix-command"];
        run("env", &[&start, args].concat()).filter(|r| r.0).map(|r| r.1)
    };
    // Older ones have one format only, and newer ones want to be told which.
    let info = ask(&["path-info", "--json", "--json-format", "1", &top]).or_else(|| ask(&["path-info", "--json", &top]));
    // One more than none asks for a signature also of what was built here.
    let signed = info.is_some_and(|i| names_no_contents(&i)) && ask(&["store", "verify", "--no-contents", "--sigs-needed", "1", &top]).is_some();
    known.retain(|_, (signed, at)| *signed || at.elapsed() < AGAIN);
    known.insert(top, (signed, Instant::now()));
    Some(signed)
}

/// Whether a path isn't named by its own contents, which needs no signature.
fn names_no_contents(info: &str) -> bool {
    let info: String = info.chars().filter(|c| !c.is_whitespace()).collect();
    info.contains("\"narHash\"") && info.match_indices("\"ca\":").all(|(i, k)| info[i + k.len()..].starts_with("null"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_what_is_named_by_its_contents() {
        assert!(names_no_contents("warning: x\n{\"/nix/store/a\":{\"ca\": null,\"narHash\":\"sha256-x\"}}"));
        assert!(names_no_contents("{\"/nix/store/a\":{\"narHash\":\"sha256-x\"}}"));
        assert!(!names_no_contents("{\"/nix/store/a\":{\"ca\":\"fixed:r:sha256:0\",\"narHash\":\"sha256-x\"}}"));
        assert!(!names_no_contents("{\"/nix/store/a\":{\"ca\":{\"method\":\"nar\"},\"narHash\":\"sha256-x\"}}"));
        assert!(!names_no_contents("{\"/nix/store/a\":null}") && !names_no_contents("error: no daemon"));
        assert_eq!(is_signed("/usr/bin/x"), None);
    }
}
