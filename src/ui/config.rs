//! The optional settings file, `~/.config/rasd/config.toml`. It only knows a few lines of the
//! form `name = value`, and leaves everything else in the file alone.

use super::theme;
use std::path::{Path, PathBuf};
use std::{fs, io};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub theme: &'static str,
    /// Whether pages fade into one another.
    pub motion: bool,
    /// Whether `rasd setup` was gone through: `done`, `skipped`, or empty.
    pub setup: &'static str,
}

/// What the settings are called.
pub const NAMES: [(&str, &str); 2] = [("theme", "colors"), ("motion", "fades and moving text")];
/// Settings of an older version, which don't do anything any more.
const RETIRED: [&str; 4] = ["meters", "heat", "panels", "timeline"];

impl Default for Config {
    fn default() -> Self {
        Config { theme: theme::NAMES[0], motion: true, setup: "" }
    }
}

pub fn path() -> Option<PathBuf> {
    let var = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let dir = var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|d| d.join(".config")))?;
    Some(dir.join("rasd/config.toml"))
}

/// The name and the value of a line that sets something.
fn setting(line: &str) -> Option<(&str, &str)> {
    let line = line.split('#').next()?;
    let (name, value) = line.split_once('=')?;
    Some((name.trim(), value.trim().trim_matches('"')))
}

impl Config {
    /// Reads settings, and returns the first mistake along with the rest.
    pub fn parse(text: &str) -> (Self, Option<String>) {
        let (mut config, mut wrong) = (Config::default(), None);
        for (i, line) in text.lines().enumerate() {
            if line.split('#').next().is_none_or(|l| l.trim().is_empty()) {
                continue;
            }
            let ok = setting(line).is_some_and(|(name, value)| config.set(name, value));
            if !ok && wrong.is_none() {
                wrong = Some(format!("config.toml line {}: unknown setting: {}", i + 1, line.trim()));
            }
        }
        (config, wrong)
    }

    fn set(&mut self, name: &str, value: &str) -> bool {
        if name == "theme" {
            let known = theme::NAMES.iter().find(|n| **n == value);
            self.theme = known.copied().unwrap_or(self.theme);
            return known.is_some();
        }
        if name == "motion" {
            self.motion = value.parse().unwrap_or(self.motion);
            return value.parse::<bool>().is_ok();
        }
        if name == "setup" {
            let known = ["done", "skipped"].into_iter().find(|n| *n == value);
            self.setup = known.unwrap_or_default();
            return known.is_some();
        }
        RETIRED.contains(&name)
    }

    pub fn values(&self) -> [(&'static str, String); 3] {
        let text = |t: &str| format!("\"{t}\"");
        [("theme", text(self.theme)), ("motion", self.motion.to_string()), ("setup", text(self.setup))]
    }

    /// Puts one setting into `text`, and leaves all else as it is: what this version doesn't
    /// know, and what another window or an editor changed in the meantime.
    fn update(&self, text: &str, name: &str) -> String {
        let find = |c: &Config| c.values().into_iter().find(|v| v.0 == name).map(|v| v.1);
        let (Some(value), usual) = (find(self), find(&Config::default())) else { return text.into() };
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        // The last one counts when a name is there twice.
        match lines.iter_mut().rev().find(|l| setting(l).is_some_and(|s| s.0 == name)) {
            Some(line) if setting(line).is_some_and(|s| s.1 == value.trim_matches('"')) => {}
            Some(line) => {
                let note = line.find('#').map(|i| format!("  {}", &line[i..])).unwrap_or_default();
                *line = format!("{name} = {value}{note}");
            }
            None if Some(&value) != usual.as_ref() => lines.push(format!("{name} = {value}")),
            None => {}
        }
        lines.into_iter().map(|l| l + "\n").collect()
    }

    /// Saves the setting called `name`.
    pub fn save(&self, path: &Path, name: &str) -> io::Result<()> {
        // A link is followed, so that a file kept elsewhere stays there. One that leads nowhere
        // is an error, because that place may only be missing for now.
        let path = match fs::symlink_metadata(path) {
            Ok(_) => fs::canonicalize(path)?,
            Err(_) => path.into(),
        };
        let (old, mode) = match fs::read_to_string(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (String::new(), None),
            text => (text?, Some(fs::metadata(&path)?.permissions())),
        };
        let new = self.update(&old, name);
        if new == old {
            return Ok(());
        }
        if mode.is_some() {
            // Moving another file over it would also replace a file that is read-only.
            fs::OpenOptions::new().write(true).open(&path)?;
        } else if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        // Written next to it and then moved, so that a full disk can't empty the file.
        let tmp = path.with_extension("toml.tmp");
        let written = fs::write(&tmp, new)
            .and_then(|()| mode.map_or(Ok(()), |m| fs::set_permissions(&tmp, m)))
            .and_then(|()| fs::rename(&tmp, &path));
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn keeps_what_it_does_not_know() {
        let text = "# mine\ntheme = \"solar\" # cold\n\nfuture = 3\nheat = false\nmotion = false\n";
        let (mut config, wrong) = Config::parse(text);
        assert_eq!((config.theme, config.motion), ("terminal", false));
        assert!(wrong.unwrap().starts_with("config.toml line 2: "));
        assert!(Config::parse("heat = false\n").1.is_none());
        assert_eq!(config.update(text, "motion"), text);
        (config.theme, config.motion) = ("paper", true);
        let text = config.update(&config.update(text, "theme"), "motion");
        assert_eq!(text, "# mine\ntheme = \"paper\"  # cold\n\nfuture = 3\nheat = false\nmotion = true\n");
        assert_eq!(Config::parse(&text).0, config);
        assert_eq!(Config::default().update("", "theme"), "");
        config.motion = false;
        assert_eq!(config.update("", "motion"), "motion = false\n");
    }

    #[test]
    fn respects_the_file() {
        let dir = std::env::temp_dir().join(format!("rasd-config-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (file, link) = (dir.join("real.toml"), dir.join("link.toml"));
        symlink(&file, &link).unwrap();
        let config = Config { theme: "nord", ..Config::default() };
        assert!(config.save(&link, "theme").is_err() && !file.exists());
        fs::write(&file, "").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        config.save(&link, "theme").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "theme = \"nord\"\n");
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        fs::remove_dir_all(&dir).unwrap();
    }
}
