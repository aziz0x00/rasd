use super::startup::run;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const STORE: &str = "/nix/store/";

const PROGRAMS: &[&str] = &["/usr/bin/nix", "/run/current-system/sw/bin/nix", "/nix/var/nix/profiles/default/bin/nix"];

static KNOWN: Mutex<Option<HashMap<String, (bool, Instant)>>> = Mutex::new(None);
const AGAIN: Duration = Duration::from_secs(300);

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
    let ask = |args: &[&str]| {
        let start = ["-i", "NIX_USER_CONF_FILES=/dev/null", "HOME=/", nix, "--extra-experimental-features", "nix-command"];
        run("env", &[&start, args].concat()).filter(|r| r.0).map(|r| r.1)
    };
    let info = ask(&["path-info", "--json", "--json-format", "1", &top]).or_else(|| ask(&["path-info", "--json", &top]));
    let signed = info.is_some_and(|i| names_no_contents(&i)) && ask(&["store", "verify", "--no-contents", "--sigs-needed", "1", &top]).is_some();
    known.retain(|_, (signed, at)| *signed || at.elapsed() < AGAIN);
    known.insert(top, (signed, Instant::now()));
    Some(signed)
}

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
