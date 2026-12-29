use super::{Finding, startup};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

const COPIES: &str = "copies";
const LIST: &str = "list";
const BIGGEST: u64 = 16 << 20;
const FILES: usize = 400;
const RUNS: usize = 20;

fn walk(path: &Path, depth: u32, out: &mut BTreeSet<PathBuf>) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if out.len() >= FILES {
        return;
    }
    if !meta.is_dir() {
        out.insert(path.into());
    } else if depth < 3 {
        for e in fs::read_dir(path).into_iter().flatten().flatten() {
            walk(&e.path(), depth + 1, out);
        }
    }
}

fn places(home: &Path, findings: &[Finding], programs: &[String]) -> BTreeSet<PathBuf> {
    let mut all = BTreeSet::new();
    let words = findings.iter().flat_map(|f| f.text.split_whitespace()).chain(programs.iter().map(String::as_str));
    for word in words {
        let word = word.trim_matches(|c: char| "()[]\"'`,:;.".contains(c));
        let path = match word.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None => word.into(),
        };
        if path.is_absolute() && !path.starts_with("/usr") && !path.starts_with("/proc") && !path.is_dir() {
            walk(&path, 0, &mut all);
        }
    }
    let (folders, files): (Vec<_>, Vec<_>) = startup::AT_HOME.iter().map(|p| home.join(p.0)).partition(|p| p.is_dir());
    for path in files.iter().chain(&folders) {
        walk(path, 0, &mut all);
    }
    all
}

fn folder(dir: &Path, id: &str) -> PathBuf {
    dir.join(COPIES).join(id)
}

pub fn keep(dir: &Path, id: &str, findings: &[Finding], programs: &[String]) -> io::Result<()> {
    let into = folder(dir, id);
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&into)?;
    let mut list = String::new();
    let home = PathBuf::from(env::var_os("HOME").unwrap_or_default());
    for (i, path) in places(&home, findings, programs).into_iter().enumerate() {
        let Some(name) = path.to_str().filter(|p| !p.contains(['\t', '\n'])) else { continue };
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if crate::evidence::closed(&path) {
            continue;
        }
        if meta.is_symlink() {
            let Ok(target) = fs::read_link(&path) else { continue };
            symlink(target, into.join(i.to_string()))?;
        } else if !meta.is_file() || meta.len() > BIGGEST || fs::copy(&path, into.join(i.to_string())).is_err() {
            continue;
        }
        list += &format!("{i}\t{name}\n");
    }
    super::write_private(&into.join(LIST), &list)?;
    let mut old: Vec<PathBuf> = fs::read_dir(dir.join(COPIES))?.flatten().map(|e| e.path()).collect();
    old.sort();
    for path in old.iter().take(old.len().saturating_sub(RUNS)) {
        let _ = fs::remove_dir_all(path);
    }
    Ok(())
}

fn same(a: &Path, b: &Path) -> bool {
    let link = |p: &Path| fs::read_link(p).ok();
    match (link(a), link(b)) {
        (None, None) => {
            let mode = |p: &Path| fs::symlink_metadata(p).ok().map(|m| m.permissions().mode());
            mode(a).is_some() && mode(a) == mode(b) && fs::read(a).ok() == fs::read(b).ok()
        }
        (a, b) => a == b,
    }
}

fn differing(dir: &Path, id: &str) -> Vec<(PathBuf, PathBuf)> {
    let from = folder(dir, id);
    let list = fs::read_to_string(from.join(LIST)).unwrap_or_default();
    let pairs = list.lines().filter_map(|l| l.split_once('\t')).map(|(i, path)| (from.join(i), PathBuf::from(path)));
    pairs.filter(|(copy, path)| !same(copy, path)).collect()
}

pub fn changed(dir: &Path, id: &str) -> Vec<String> {
    differing(dir, id).into_iter().map(|(_, path)| super::plain(&path.display().to_string())).collect()
}

pub fn drop_copies(dir: &Path, id: &str) {
    let _ = fs::remove_dir_all(folder(dir, id));
}

pub fn restore(dir: &Path, id: &str) -> Result<String, String> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit() || c == '-') || !folder(dir, id).join(LIST).is_file() {
        return Err(format!("there are no copies named {id}"));
    }
    let (mut back, mut failed) = (Vec::new(), Vec::new());
    for (copy, path) in differing(dir, id) {
        let put = || -> io::Result<()> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let beside = path.with_file_name(format!(".rasd-restore-{}", std::process::id()));
            let _ = fs::remove_file(&beside);
            match fs::read_link(&copy) {
                Ok(target) => symlink(target, &beside)?,
                Err(_) => drop(fs::copy(&copy, &beside)?),
            }
            fs::rename(&beside, &path)
        };
        let name = super::plain(&path.display().to_string());
        match put() {
            Ok(()) => back.push(name),
            Err(e) => failed.push(format!("{name}: {e}")),
        }
    }
    if !failed.is_empty() {
        return Err(format!("couldn't put back {}", failed.join("; ")));
    }
    Ok(match back.is_empty() {
        true => "Those files are already as they were.".into(),
        false => format!("Put back as before: {}", back.join(", ")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_folder_crowds_out_no_shell_file() {
        let home = env::temp_dir().join(format!("rasd-undo-full-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".config/autostart")).unwrap();
        (0..FILES + 9).for_each(|i| fs::write(home.join(format!(".config/autostart/{i}.desktop")), "").unwrap());
        fs::write(home.join(".bashrc"), "").unwrap();
        fs::write(home.join(".xsessionrc"), "").unwrap();
        let all = places(&home, &[], &[]);
        let _ = fs::remove_dir_all(&home);
        assert!(all.contains(&home.join(".bashrc")) && all.contains(&home.join(".xsessionrc")));
        assert_eq!(all.len(), FILES);
    }

    #[test]
    fn puts_back_what_was_changed_and_removed() {
        let dir = env::temp_dir().join(format!("rasd-undo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("work")).unwrap();
        let (changed_file, removed) = (dir.join("work/a.service"), dir.join("work/b.service"));
        fs::write(&changed_file, "one").unwrap();
        fs::write(&removed, "two").unwrap();
        let text = format!("New service: {}, which starts {}", changed_file.display(), removed.display());
        keep(&dir, "7", &[Finding { ts: 1, check: "Startup".into(), text }], &[]).unwrap();
        fs::write(&changed_file, "bad").unwrap();
        fs::remove_file(&removed).unwrap();
        let all = changed(&dir, "7");
        assert!(all.contains(&changed_file.display().to_string()) && all.contains(&removed.display().to_string()));
        assert!(restore(&dir, "7").unwrap().starts_with("Put back"));
        assert_eq!(fs::read_to_string(&changed_file).unwrap(), "one");
        assert_eq!(fs::read_to_string(&removed).unwrap(), "two");
        assert!(restore(&dir, "../x").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
