//! `rasd sources`: the ways in which other people's code gets onto this computer, how far Rasd
//! looks at each, and the settings that would keep new code out until others have looked at it.

use crate::guard::json::walk;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// What runs, or could, and how far Rasd follows it: the source, the checks that must be on (by
/// the names that `rasd alerts` shows), what they catch, and what gets past.
const SOURCES: [(&str, &[&str], &str, &str); 10] = [
    ("Language packages", &["Packages"], "build and install scripts that download, unpack hidden code or read keys; code that Python runs at each start", "harm in the package's ordinary code; found after the scripts could run"),
    ("AUR", &["Installs"], "new downloads, servers, sudo, ready-made programs and maintainers, before the build", "harm in what the package downloads"),
    ("Official packages", &["Packages", "Startup"], "install scripts that download; new package sources", "a bad package with a good signature, like xz"),
    ("Scripts from the web", &["Piped scripts"], "what curl or wget feeds to a shell, before it runs", "eval and source; scripts saved to a file; a harmful program that a normal-looking script installs"),
    ("Extensions", &["Extensions"], "ones from outside the store, new powers, hidden code in updates of editor extensions", "theft in plain-looking code"),
    ("Containers", &["Containers"], "containers with power over this computer", "what an image does inside; Podman; Flatpak"),
    ("Apps that update themselves", &["Connections", "Startup"], "new programs that no package installed, and what they add to startup", "a bad update from the maker"),
    ("Files in a project", &["Projects"], "what starts when a folder is opened, git hooks, .envrc", "Makefiles, tests, build settings"),
    ("AI tools and CI", &["AI tools"], "new commands and MCP servers in settings", "instructions hidden in text; what a server does; GitHub Actions, which run elsewhere"),
    ("Firmware and drivers", &["Kernel modules", "Firmware"], "modules that no package installed; changed firmware versions", "firmware that lies about its version"),
];

/// A package manager that can wait until a release has been out for some days.
struct Wait {
    program: &'static str,
    /// The first version that knows the setting. Older ones ignore it without a word.
    since: (u32, u32),
    /// The version from which it is written in another way.
    until: (u32, u32),
    files: &'static [&'static str],
    key: &'static str,
    /// What to write, with the section that it belongs to.
    lines: &'static [&'static str],
}

const LATER: (u32, u32) = (u32::MAX, 0);

const WAITS: &[Wait] = &[
    Wait { program: "npm", since: (11, 10), until: LATER, files: &[".npmrc"], key: "min-release-age", lines: &["min-release-age=7"] },
    Wait { program: "pnpm", since: (10, 16), until: (11, 0), files: &[".config/pnpm/rc"], key: "minimum-release-age", lines: &["minimum-release-age=10080"] },
    Wait { program: "pnpm", since: (11, 0), until: LATER, files: &[".config/pnpm/config.yaml"], key: "minimumReleaseAge", lines: &["minimumReleaseAge: 10080"] },
    Wait { program: "bun", since: (1, 3), until: LATER, files: &[".bunfig.toml"], key: "minimumReleaseAge", lines: &["[install]", "minimumReleaseAge = 604800"] },
    Wait { program: "uv", since: (0, 10), until: LATER, files: &[".config/uv/uv.toml"], key: "exclude-newer", lines: &["exclude-newer = \"7 days\""] },
    Wait { program: "pip", since: (26, 1), until: LATER, files: &[".config/pip/pip.conf", ".pip/pip.conf"], key: "uploaded-prior-to", lines: &["[install]", "uploaded-prior-to = P7D"] },
    Wait { program: "cargo", since: (1, 100), until: LATER, files: &[".cargo/config.toml", ".cargo/config"], key: "global-min-publish-age", lines: &["[registry]", "global-min-publish-age = \"7 days\""] },
];

/// The first two numbers of what `<program> --version` says.
fn version(text: &str) -> Option<(u32, u32)> {
    let word = text.split_whitespace().find(|w| w.starts_with(|c: char| c.is_ascii_digit()) && w.contains('.'))?;
    let mut n = word.split('.').map(|p| p.parse().ok());
    Some((n.next()??, n.next()??))
}

fn installed(program: &str) -> Option<(u32, u32)> {
    let mut c = Command::new("timeout");
    // In a folder without settings of a project.
    c.args(["5", program, "--version"]).current_dir("/").stdin(Stdio::null()).stderr(Stdio::null());
    version(&String::from_utf8_lossy(&c.output().ok().filter(|o| o.status.success())?.stdout))
}

/// Whether a line of the file sets this to something other than nothing.
fn sets(file: &Path, key: &str) -> bool {
    let text = fs::read_to_string(file).unwrap_or_default();
    text.lines().filter_map(|l| l.split_once(['=', ':'])).any(|(k, v)| {
        let v = v.split(" #").next().unwrap_or(v).trim().trim_matches(['"', '\'']);
        let none = v.is_empty() || v == "false" || v.split(' ').next().is_some_and(|n| n.bytes().all(|b| b == b'0'));
        k.trim().trim_matches(['"', '\'']) == key && !none
    })
}

/// The number that an editor's setting has, if it is there.
fn number(file: &Path, key: &str) -> Option<f64> {
    let text = fs::read_to_string(file).ok()?;
    let line = text.lines().find(|l| l.trim_start().starts_with(&format!("\"{key}\"")))?;
    line.split_once(':')?.1.trim().trim_end_matches(',').trim().parse().ok()
}

/// Where a program looks for one of its files, which can be below another folder than `.config`.
fn place(program: &str, file: &str, home: &Path, config: Option<&Path>) -> PathBuf {
    match (config, file.strip_prefix(".config/")) {
        (Some(c), Some(rest)) => c.join(rest),
        // It doesn't look in the home folder then.
        (Some(c), None) if program == "bun" => c.join(file),
        _ => home.join(file),
    }
}

/// `config` is the folder for settings, if the user has set one. `checks` are the names and states of the guard's checks, or none while it doesn't run.
pub fn show(out: &mut String, checks: &[(String, String)], home: &Path, config: Option<&Path>) {
    let on = |name: &str| checks.iter().any(|(c, s)| c == name && !s.starts_with("off"));
    *out += "Where other people's code comes from, and what Rasd sees of it\n";
    for (i, (source, needs, sees, misses)) in SOURCES.iter().enumerate() {
        let off: Vec<&str> = needs.iter().copied().filter(|n| !on(n)).collect();
        let state = if off.is_empty() { String::new() } else { format!("  (off: {})", off.join(", ")) };
        *out += &format!("\n{:>2}  {source}{state}\n      sees    {sees}\n      misses  {misses}\n", i + 1);
    }
    *out += "\nWaiting some days before using a new release\n\
        Most bad releases are found and removed within hours. No check here helps as much.\n\n";
    let mut none = true;
    for w in WAITS {
        let Some(v) = installed(w.program) else { continue };
        if v >= w.until || w.program == "pnpm" && w.since == (11, 0) && v < w.since {
            continue;
        }
        none = false;
        let file = w.files.iter().map(|f| place(w.program, f, home, config)).find(|f| sets(f, w.key));
        let state = match (v >= w.since, file) {
            (true, Some(_)) => "waits".to_string(),
            (true, None) => {
                let lines: String = w.lines.iter().map(|l| format!("\n              {l}")).collect();
                let file = place(w.program, w.files[0], home, config);
                let file = file.strip_prefix(home).map_or(file.display().to_string(), |f| format!("~/{}", f.display()));
                format!("no wait set. In {file}:{lines}")
            }
            (false, set) => {
                let ignored = if set.is_some() { ", and ignores the setting" } else { "" };
                format!("version {}.{} can't wait{ignored}. {}.{} can", v.0, v.1, w.since.0, w.since.1)
            }
        };
        *out += &format!("  {:<8}{state}\n", w.program);
    }
    // An older VS Code ignores the setting.
    let old = ["/opt/visual-studio-code/resources/app", "/usr/lib/code", "/usr/share/code/resources/app"]
        .iter()
        .find_map(|d| {
            let mut found = None;
            walk(&fs::read_to_string(Path::new(d).join("package.json")).ok()?, &mut |way, value| {
                if way == ["version"] {
                    found = version(value);
                }
            });
            found
        })
        .filter(|v| *v < (1, 125));
    for (name, dir, key, default) in [
        ("VS Code", ".config/Code/User", "extensions.autoUpdateDelay", "waits a few hours"),
        ("Cursor", ".config/Cursor/User", "extensions.installCooldownHours", "may not wait"),
    ] {
        let dir = place(name, dir, home, config);
        if !dir.is_dir() {
            continue;
        }
        none = false;
        let state = match number(&dir.join("settings.json"), key) {
            _ if name == "VS Code" && old.is_some() => "can't wait with extensions before version 1.125".into(),
            Some(h) if h > 0.0 => format!("waits {h} hours with extensions"),
            Some(_) => format!("doesn't wait with extensions: \"{key}\" is 0"),
            None => format!("{default} with extensions. For three days: \"{key}\": 72"),
        };
        *out += &format!("  {name:<8}{state}\n");
    }
    if none {
        *out += "  none of the package managers that Rasd knows is here\n";
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_versions() {
        for (text, want) in [
            ("11.10.0\n", Some((11, 10))),
            ("cargo 1.100.0 (c980f4866 2026-06-30)", Some((1, 100))),
            ("pip 26.1 from /usr/lib/python3 (python 3.14)", Some((26, 1))),
            ("uv 0.10.4", Some((0, 10))),
            ("none", None),
        ] {
            assert_eq!(version(text), want, "{text}");
        }
        assert!((1, 100) > (1, 97) && (0, 10) > (0, 9));
    }

    #[test]
    fn reads_settings() {
        let file = std::env::temp_dir().join(format!("rasd-sources-{}", std::process::id()));
        for (text, want) in [
            ("min-release-age=7", true),
            ("\"min-release-age\": 7 # days", true),
            ("min-release-age=0", false),
            ("min-release-age-exclude=7", false),
            ("# min-release-age=7", false),
            ("min-release-age = \"0 days\"", false),
        ] {
            fs::write(&file, text).unwrap();
            assert_eq!(sets(&file, "min-release-age"), want, "{text}");
        }
        let _ = fs::remove_file(file);
        let at = |program, file, config: Option<&str>| place(program, file, Path::new("/h"), config.map(Path::new));
        assert_eq!(at("bun", ".bunfig.toml", None), Path::new("/h/.bunfig.toml"));
        assert_eq!(at("bun", ".bunfig.toml", Some("/c")), Path::new("/c/.bunfig.toml"));
        assert_eq!(at("uv", ".config/uv/uv.toml", Some("/c")), Path::new("/c/uv/uv.toml"));
        assert_eq!(at("npm", ".npmrc", Some("/c")), Path::new("/h/.npmrc"));
    }

    #[test]
    fn every_check_has_a_name_that_exists() {
        // The names that the guard gives its checks, so that none here is forever off.
        let known = ["Installs", "Connections", "Startup", "Kernel modules", "Packages", "Projects", "AI tools", "Extensions", "Containers", "Firmware", "Piped scripts"];
        assert!(SOURCES.iter().flat_map(|s| s.1).all(|n| known.contains(n)));
    }
}
