//! Files that look like keys and open nothing. No program has a reason to read them, so one that
//! does is looking for keys.

use std::collections::HashSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Where each lies in the home folder, and what is in it. The keys are made up.
const BAITS: [(&str, &str); 2] = [
    (
        ".ssh/id_rsa.old",
        "-----BEGIN OPENSSH PRIVATE KEY-----\n\
         b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\n\
         NhAAAAAwEAAQAAAQEAx3Kq9dV2mW8yZrT5nQeH4cJpLs7aBfUoG1iXvNtRwEkYhM0zDqSj\n\
         -----END OPENSSH PRIVATE KEY-----\n",
    ),
    (
        ".aws/credentials.bak",
        "[default]\naws_access_key_id = AKIAQ3ZT7KWM4XN9PLRD\n\
         aws_secret_access_key = h8Vn2QkLr5TzXw9cBm4JpYd7GsFa1UeNo6RiCtPv\nregion = us-east-1\n",
    ),
];

fn all(home: &Path) -> impl Iterator<Item = (PathBuf, &'static str)> {
    BAITS.iter().map(|(at, text)| (home.join(at), *text))
}

/// Those that are in place, and still as they were made.
pub fn placed(home: &Path) -> Vec<PathBuf> {
    let ours = |(at, text): &(PathBuf, &str)| super::log::read_file(at).is_ok_and(|t| t == text.as_bytes());
    all(home).filter(ours).map(|b| b.0).collect()
}

/// Whether any seems to be in place, going by their sizes: reading them is what gets told of.
pub fn seem_placed(home: &Path) -> bool {
    all(home).any(|(at, text)| fs::metadata(at).is_ok_and(|m| m.len() == text.len() as u64))
}

/// Whether a file of this name in a folder of that name is a bait's place.
pub fn is_place(folder: &str, name: &str) -> bool {
    BAITS.iter().any(|(at, _)| at.split_once('/') == Some((folder, name)))
}

/// The numbers of their files.
pub fn inodes(home: &Path) -> HashSet<u64> {
    placed(home).iter().filter_map(|p| fs::metadata(p).ok()).map(|m| m.ino()).collect()
}

/// Puts them in place, where nothing else is. Returns those that are there now.
pub fn place(home: &Path) -> io::Result<Vec<PathBuf>> {
    for (at, text) in all(home) {
        if let Some(folder) = at.parent() {
            DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
        }
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&at) {
            Ok(mut f) => f.write_all(text.as_bytes())?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(placed(home))
}

/// Takes away those that are still as they were made.
pub fn remove(home: &Path) -> io::Result<()> {
    placed(home).iter().try_for_each(fs::remove_file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_and_removes() {
        let home = std::env::temp_dir().join(format!("rasd-bait-{}", std::process::id()));
        fs::create_dir_all(home.join(".aws")).unwrap();
        fs::write(home.join(".aws/credentials.bak"), "mine").unwrap();
        assert_eq!(place(&home).unwrap(), [home.join(".ssh/id_rsa.old")]);
        assert_eq!(inodes(&home).len(), 1);
        remove(&home).unwrap();
        assert!(placed(&home).is_empty() && home.join(".aws/credentials.bak").exists());
        let _ = fs::remove_dir_all(home);
    }
}
