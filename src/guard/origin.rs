//! Where a program came from, as far as something on this computer says so. It is shown with an
//! alert to help judge it, and never decides anything: whatever put the file there can say what it
//! likes about it.

use super::json::walk;
use std::ffi::CString;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const MAX_FILE: u64 = 1 << 20;
const MAX_NAME: usize = 80;

/// What an alert about a file in `text` or about `files` should end with, if anything is known.
pub fn note<'a>(files: impl IntoIterator<Item = &'a str>, text: &'a str) -> Option<String> {
    let named = text.split_whitespace().map(|w| w.trim_end_matches([',', ':', ';', '.', ')'])).filter(|w| w.starts_with('/'));
    let mut all = files.into_iter().chain(named.take(3)).filter(|f| !f.starts_with("/usr/"));
    all.find_map(|f| {
        let name = f.rsplit('/').next()?;
        Some(format!(" ({} {})", clean(name), of(Path::new(f))?))
    })
}

fn of(path: &Path) -> Option<String> {
    if let Some(url) = attribute(path, c"user.xdg.origin.url") {
        return Some(format!("was downloaded from {}", host(&url)));
    }
    let text = path.to_str()?;
    if let Some((cargo, name)) = text.split_once("/.cargo/bin/") {
        return crate_of(&read(&Path::new(cargo).join(".cargo/.crates2.json"))?, name);
    }
    if let Some((_, rest)) = text.rsplit_once("/node_modules/") {
        let mut parts = rest.split('/').filter(|p| !p.starts_with('.'));
        let first = parts.next()?;
        let name = if first.starts_with('@') { format!("{first}/{}", parts.next()?) } else { first.into() };
        return Some(format!("lies in the folder of the npm package {}", clean(&name)));
    }
    if let Some((_, rest)) = text.rsplit_once("/site-packages/") {
        let name = rest.split('/').next()?.trim_end_matches(".py");
        return Some(format!("lies in the folder of the Python package {}", clean(name)));
    }
    // Only the nearest, and not one that holds a whole home, which says nothing about a file.
    let home = |d: &Path| d == Path::new("/root") || d.parent() == Some(Path::new("/home"));
    let dir = path.ancestors().skip(1).take(12).take_while(|d| !home(d)).find(|d| d.join(".git").exists())?;
    let config = read(&dir.join(".git/config"))?;
    let url = config.split_once("[remote \"origin\"]")?.1.split('[').next()?.lines().find_map(|l| l.trim().strip_prefix("url"))?;
    let url = url.trim_start().strip_prefix('=')?.trim();
    Some(format!("lies in a copy of {}", repository(url)))
}

/// The crate that cargo put a program there from.
fn crate_of(list: &str, program: &str) -> Option<String> {
    let mut found = None;
    walk(list, &mut |way, value| {
        if let [installs, one, bins, ..] = way
            && installs == "installs"
            && bins == "bins"
            && value == program
        {
            found = Some(one.clone());
        }
    });
    // `name version (source)`.
    let found = found?;
    let mut words = found.splitn(3, ' ');
    let (name, _, source) = (words.next()?, words.next()?, words.next()?);
    let from = match source.trim_matches(['(', ')']).split_once('+') {
        Some(("registry" | "sparse", _)) => format!("the crate {}", clean(name)),
        Some(("git", url)) => repository(url),
        _ => "a folder on this computer".into(),
    };
    Some(format!("has the name of a program that cargo installed from {from}"))
}

/// The server of an address, without names, keys or what was asked of it.
fn host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |u| u.1);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    clean(host.rsplit('@').next().unwrap_or_default())
}

/// The server and path of a repository.
fn repository(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |u| u.1).split(['?', '#']).next().unwrap_or_default();
    // Also as `user@server:path`.
    let rest = rest.rsplit('@').next().unwrap_or_default().replacen(':', "/", 1);
    clean(rest.trim_end_matches('/').trim_end_matches(".git"))
}

fn clean(text: &str) -> String {
    text.chars().filter(|c| c.is_ascii_graphic()).take(MAX_NAME).collect()
}

fn read(path: &Path) -> Option<String> {
    // A pipe in place of the file would otherwise hold the guard up for good.
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path);
    let file = file.ok().filter(|f| f.metadata().is_ok_and(|m| m.is_file()))?;
    let mut text = String::new();
    file.take(MAX_FILE).read_to_string(&mut text).ok()?;
    Some(text)
}

fn attribute(path: &Path, name: &std::ffi::CStr) -> Option<String> {
    let path = CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut value = [0u8; 1024];
    // SAFETY: both names end with a zero, and the length is that of the buffer.
    let length = unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
    let value = value.get(..usize::try_from(length).ok().filter(|l| *l > 0)?)?;
    Some(String::from_utf8_lossy(value).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn said_by_what_is_around_a_file() {
        let dir = std::env::current_dir().unwrap().join(format!("target/origin-{}", std::process::id()));
        fs::create_dir_all(dir.join("x/.git")).unwrap();
        fs::write(dir.join("x/.git/config"), "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://u:key@github.com/a/b.git\n").unwrap();
        let tool = dir.join("x/tool");
        let tool = tool.to_str().unwrap();
        let text = format!("{tool}, which no package installed, ran");
        assert_eq!(note([], &text).unwrap(), " (tool lies in a copy of github.com/a/b)");
        fs::remove_dir_all(dir).unwrap();

        assert_eq!(note(["/h/p/node_modules/@a/b/bin/x"], "").unwrap(), " (x lies in the folder of the npm package @a/b)");
        let list = r#"{"installs":{"tool 1.0 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":["t"]}}}"#;
        assert_eq!(crate_of(list, "t").unwrap(), "has the name of a program that cargo installed from the crate tool");
        assert_eq!(repository("git@github.com:a/b.git"), "github.com/a/b");
        assert_eq!(host("https://u:p@example.com/a?token=1"), "example.com");
    }
}
