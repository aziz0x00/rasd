use super::theme::{self, Custom, Palette, Theme};
use std::path::{Path, PathBuf};
use std::{fs, io};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub theme: &'static str,
    pub motion: bool,
    pub setup: &'static str,
    pub custom: Option<Custom>,
}

pub const NAMES: [(&str, &str); 2] = [("theme", "colors"), ("motion", "fades and moving text")];
const RETIRED: [&str; 4] = ["meters", "heat", "panels", "timeline"];

impl Default for Config {
    fn default() -> Self {
        Config { theme: theme::NAMES[0], motion: true, setup: "", custom: None }
    }
}

pub fn path() -> Option<PathBuf> {
    let var = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let dir = var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|d| d.join(".config")))?;
    Some(dir.join("rasd/config.toml"))
}

fn bare(line: &str) -> &str {
    let mut quoted = false;
    let comment = line.find(|c| {
        quoted ^= c == '"';
        c == '#' && !quoted
    });
    &line[..comment.unwrap_or(line.len())]
}

fn table(line: &str) -> Option<&str> {
    bare(line).trim().strip_prefix('[')?.strip_suffix(']')
}

fn hex(value: &str) -> Option<u32> {
    let digits = value.strip_prefix('#').filter(|d| d.len() == 6 && d.bytes().all(|b| b.is_ascii_hexdigit()))?;
    u32::from_str_radix(digits, 16).ok()
}

fn setting(line: &str) -> Option<(&str, &str)> {
    let (name, value) = bare(line).split_once('=')?;
    Some((name.trim(), value.trim().trim_matches('"')))
}

impl Config {
    pub fn parse(text: &str) -> (Self, Option<String>) {
        let (mut config, mut wrong) = (Config::default(), None);
        let lines = || text.lines().enumerate().filter(|l| !bare(l.1).trim().is_empty());
        let mut report = |i: usize, what: &str, line: &str| {
            let first = wrong.get_or_insert((i, String::new()));
            if i <= first.0 {
                *first = (i, format!("config.toml line {}: {what}: {}", i + 1, line.trim()));
            }
        };
        let mut section = None;
        for (i, line) in lines() {
            if let Some(header) = table(line) {
                let name = header.strip_prefix("themes.").map(str::trim).filter(|n| {
                    !n.is_empty() && n.chars().all(|c| c.is_alphanumeric() || "-_".contains(c)) && !theme::NAMES.contains(n)
                });
                let ours = name.filter(|_| config.custom.is_none());
                if let Some(name) = ours {
                    config.custom = Some(Custom { name: name.to_string().leak(), base: theme::NAMES[0], colors: [None; 8] });
                } else if name.is_some() {
                    report(i, "only one custom theme can be set", line);
                } else {
                    report(i, "not a new theme name", line);
                }
                section = Some(ours.is_some());
                continue;
            }
            let pair = setting(line);
            let mut custom = config.custom;
            match (section, pair, &mut custom) {
                (Some(false), ..) => {}
                (Some(true), Some(("base", value)), Some(custom)) => match theme::NAMES.iter().find(|n| **n == value) {
                    Some(base) => custom.base = base,
                    None => report(i, "not a built-in theme", line),
                },
                (Some(true), Some((name, value)), Some(custom)) => match theme::COLORS.iter().position(|c| *c == name) {
                    Some(slot) => match hex(value) {
                        Some(color) => custom.colors[slot] = Some(color),
                        None => report(i, "not a color like \"#1e90ff\"", line),
                    },
                    None => report(i, "unknown setting", line),
                },
                (None, Some(("theme", _)), _) => {}
                (None, Some((name, value)), _) if config.set(name, value) => {}
                _ => report(i, "unknown setting", line),
            }
            if section == Some(true) {
                config.custom = custom;
            }
        }
        for (i, line) in lines().take_while(|l| table(l.1).is_none()) {
            if let Some(("theme", value)) = setting(line) && !config.set("theme", value) {
                report(i, "unknown theme", line);
            }
        }
        (config, wrong.map(|w| w.1))
    }

    pub fn themes(&self) -> impl Iterator<Item = &'static str> + use<> {
        theme::NAMES.into_iter().chain(self.custom.map(|c| c.name))
    }

    pub fn look(&self, name: &str, own: Option<Palette>) -> Option<Theme> {
        match self.custom.filter(|c| c.name == name) {
            Some(custom) => Theme::changed(custom.base, own, custom.colors),
            None => Theme::named(name, own),
        }
    }

    fn set(&mut self, name: &str, value: &str) -> bool {
        if name == "theme" {
            let known = self.themes().find(|n| *n == value);
            self.theme = known.unwrap_or(self.theme);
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

    fn update(&self, text: &str, name: &str) -> String {
        let find = |c: &Config| c.values().into_iter().find(|v| v.0 == name).map(|v| v.1);
        let (Some(value), usual) = (find(self), find(&Config::default())) else { return text.into() };
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        let mut top = lines.iter().position(|l| table(l).is_some()).unwrap_or(lines.len());
        match lines[..top].iter_mut().rev().find(|l| setting(l).is_some_and(|s| s.0 == name)) {
            Some(line) if setting(line).is_some_and(|s| s.1 == value.trim_matches('"')) => {}
            Some(line) => {
                let comment = &line[bare(line).len()..];
                let note = if comment.is_empty() { String::new() } else { format!("  {comment}") };
                *line = format!("{name} = {value}{note}");
            }
            None if Some(&value) != usual.as_ref() => {
                while top > 0 && lines[top - 1].trim().is_empty() {
                    top -= 1;
                }
                lines.insert(top, format!("{name} = {value}"));
            }
            None => {}
        }
        lines.into_iter().map(|l| l + "\n").collect()
    }

    pub fn save(&self, path: &Path, name: &str) -> io::Result<()> {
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
            fs::OpenOptions::new().write(true).open(&path)?;
        } else if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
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
    fn takes_a_theme_of_your_own() {
        let text = "theme = \"dusk\"\n\n[themes.dusk] # mine\nbase = \"nord\"\nbackground = \"#101418\" # deep\n";
        let (mut config, wrong) = Config::parse(text);
        assert_eq!((config.theme, wrong), ("dusk", None));
        let (look, nord) = (config.look("dusk", None).unwrap(), Theme::named("nord", None).unwrap());
        assert_eq!((look.back, look.text, look.res[0]), (0x101418, nord.text, nord.res[0]));
        assert_eq!(config.themes().last(), Some("dusk"));
        config.motion = false;
        let saved = config.update(text, "motion");
        assert_eq!(saved, text.replace("\"dusk\"\n", "\"dusk\"\nmotion = false\n"));
        assert_eq!(Config::parse(&saved).0, config);

        let own = Some([0x000000, 0xffffff, 1, 2, 3, 4, 5, 6]);
        let plain = Config::parse("[themes.a]\ncpu = \"#ff0000\"\n").0;
        assert!(plain.look("a", own).unwrap().own);
        let painted = Config::parse("[themes.a]\ntext = \"#ff0000\"\n").0;
        assert!(!painted.look("a", own).unwrap().own);

        let (config, wrong) = Config::parse("theme = \"a\"\n[themes.a]\ncpu = \"red\"\ndisk = \"#00ff00\"\n");
        assert!(wrong.unwrap().starts_with("config.toml line 3: not a color"));
        assert_eq!((config.theme, config.custom.unwrap().colors[2], config.custom.unwrap().colors[4]), ("a", None, Some(0x00ff00)));
        for bad in ["[themes.nord]\nmotion = false\n", "[themes.a b]\n", "[themes.a]\n[themes.b]\n", "[themes.a]\nbase = \"x\"\n"] {
            let (config, wrong) = Config::parse(bad);
            assert!(wrong.is_some() && config.motion, "{bad}");
        }
        assert_eq!(Config::parse("theme = \"gone\"\n").0.theme, "terminal");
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
