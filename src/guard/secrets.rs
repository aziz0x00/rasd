//! Which files hold keys and passwords, and which programs have a reason to read them.

use super::managers;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Ssh,
    Cloud,
    Token,
    Browser,
    Vault,
    Wallet,
    Hashes,
    /// An `.env` file. Every project has one, and every tool reads it, so it only counts if an
    /// odd program or an installer does.
    Env,
}

impl Kind {
    pub fn what(self) -> &'static str {
        match self {
            Kind::Ssh => "SSH keys",
            Kind::Cloud => "cloud keys",
            Kind::Token => "sign-in tokens",
            Kind::Browser => "browser logins",
            Kind::Vault => "stored passwords",
            Kind::Wallet => "a wallet",
            Kind::Hashes => "password hashes",
            Kind::Env => "an .env file",
        }
    }
}

/// Folders that browsers keep their profiles in.
const BROWSERS: &[&str] = &[
    "google-chrome", "google-chrome-beta", "chromium", "Brave-Browser", "Brave-Browser-Beta", "microsoft-edge",
    "vivaldi", "opera", "thorium", "firefox", "librewolf", ".mozilla", ".zen", "zen",
];

/// What a file holds, by its name and the names of the folders it is in, going up.
pub fn classify(names: &[String; 4]) -> Option<Kind> {
    let [name, up, up2, up3] = names.each_ref().map(String::as_str);
    let above = [up, up2, up3];
    let in_browser = || above.iter().any(|f| BROWSERS.contains(f));
    let public = name.ends_with(".pub") || name.starts_with("known_hosts") || name.starts_with("authorized_keys");
    Some(match name {
        _ if (up == ".ssh" || up2 == ".ssh") && !public && !matches!(name, "config" | "environment" | "rc") => Kind::Ssh,
        "credentials" | "credentials.bak" if up == ".aws" => Kind::Cloud,
        _ if up == "cache" && up3 == ".aws" || above.contains(&"gcloud") && (name.ends_with(".db") || name.ends_with("credentials.json")) => Kind::Cloud,
        "config" if up == ".kube" => Kind::Cloud,
        ".git-credentials" | ".netrc" | ".npmrc" | ".pypirc" => Kind::Token,
        "hosts.yml" if up == "gh" => Kind::Token,
        "credentials.toml" if up == ".cargo" => Kind::Token,
        "Login Data" | "Login Data For Account" | "Cookies" | "cookies.sqlite" | "logins.json" | "key4.db" if in_browser() => Kind::Browser,
        _ if up == "private-keys-v1.d" || up == "keyrings" && up2 == "share" || above[..2].contains(&".password-store") && name.ends_with(".gpg") => Kind::Vault,
        "wallet.dat" => Kind::Wallet,
        "shadow" | "gshadow" if up == "etc" => Kind::Hashes,
        _ if name == ".env" || name.starts_with(".env.") && !["example", "sample", "template", "dist"].iter().any(|e| name.ends_with(e)) => {
            Kind::Env
        }
        _ => return None,
    })
}

/// Programs that copy or search everything, and whose job that is.
const ANY: &[&str] = &["syncthing", "restic", "borg", "baloo_file", "tracker-extract", "localsearch-ext", "clamscan", "clamd"];
/// Tools that back up or search whole folders when somebody asks them to.
const COPIERS: &[&str] = &["cp", "tar", "rsync", "rclone", "zip", "grep", "rg"];
/// Tools that move text and files around. That one of them read a secret says nothing about the
/// next time, so they are never learned as usual.
pub const GENERIC: &[&str] = &[
    "cat", "cp", "mv", "dd", "tar", "zip", "gzip", "zstd", "xz", "base64", "xxd", "od", "head", "tail", "grep", "rg", "sed",
    "awk", "find", "curl", "wget", "nc", "ncat", "socat", "openssl", "sh", "bash", "dash", "zsh", "fish", "rsync", "rclone",
];
const BROWSER: &[&str] = &[
    "chrome", "chromium", "brave", "brave-browser", "firefox", "firefox-esr", "librewolf", "zen", "zen-bin", "msedge",
    "vivaldi-bin", "opera", "thorium", "chrome_crashpad_handler", "gnome-keyring-daemon",
];

fn usual(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Ssh => &[
            "ssh", "ssh-add", "ssh-agent", "ssh-keygen", "ssh-copy-id", "sftp-server", "sshd", "sshd-session",
            "sshd-auth", "git", "gpg-agent", "gcr-ssh-agent", "gnome-keyring-daemon", "ksshaskpass", "seahorse",
        ],
        Kind::Cloud => &["aws", "gcloud", "gcloud.py", "kubectl", "helm", "k9s", "terraform", "tofu", "az", "doctl", "eksctl", "docker"],
        // Package managers as well, which `signs_in` knows.
        Kind::Token => &["git", "git-credential-store", "gh", "twine", "ftp"],
        Kind::Browser => BROWSER,
        Kind::Vault => &["gnome-keyring-daemon", "gpg", "gpg2", "gpg-agent", "keyboxd", "pass", "kwalletd5", "kwalletd6", "seahorse"],
        Kind::Wallet => &["bitcoind", "bitcoin-qt"],
        Kind::Hashes => &[
            "sudo", "su", "doas", "login", "passwd", "chage", "useradd", "usermod", "userdel", "groupadd", "groupmod",
            "chpasswd", "vipw", "pwck", "grpck", "pwconv", "newusers", "unix_chkpwd", "unix2_chkpwd", "sshd", "sshd-session",
            "sshd-auth", "polkit-agent-helper-1", "hyprlock", "swaylock", "gdm-session-worker", "lightdm", "sddm-helper",
            "crond", "pacman", "systemd-tmpfiles", "systemd-sysusers", "systemd-userdbd", "systemd-userwork", "systemd-homed", "systemd-logind", "accounts-daemon",
        ],
        Kind::Env => &[],
    }
}

/// Where packages put programs.
fn is_packaged(path: &str) -> bool {
    ["/usr/", "/opt/", "/bin/", "/sbin/", "/nix/store/", "/gnu/store/", "/var/lib/flatpak/", "/app/", "/snap/"]
        .iter()
        .any(|d| path.starts_with(d))
}

pub fn file_name(path: &str) -> &str {
    path.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(path)
}

/// Whether reading this is what the program at `path`, which calls itself `comm`, is for.
pub fn is_usual(kind: Kind, path: &str, comm: &str) -> bool {
    let (name, of) = (file_name(path), usual(kind));
    // A program can call itself what it likes, so that only counts for those that run in Node,
    // and give themselves their name.
    let comm = comm.split(' ').next().unwrap_or_default();
    let in_node = (name == "node" || name.ends_with(".js") || name.ends_with(".cjs")) && ["npm", "pnpm", "yarn"].contains(&comm);
    // Rust's tools lie in the home folder, where `rustup` puts them.
    let cargo = kind == Kind::Token && name == "cargo" && path.contains("/.rustup/toolchains/");
    let signs_in = |n: &str| kind == Kind::Token && managers::ALL.iter().any(|m| m.signs_in && m.names.iter().any(|one| one.split(' ').next() == Some(n)));
    cargo || is_packaged(path) && (ANY.contains(&name) || of.contains(&name) || signs_in(name) || in_node && signs_in(comm))
}

/// Whether this is a program that copies or searches everything.
pub fn reads_all(path: &str) -> bool {
    is_packaged(path) && ANY.contains(&file_name(path))
}

/// Whether this is a tool that copies or searches what it is told to, a whole folder at a time.
pub fn is_copier(path: &str) -> bool {
    is_packaged(path) && COPIERS.contains(&file_name(path))
}

/// Rasd reads them as well, to scan and to tell what is what. Only the programs that lie beside
/// this one count, and copies of them.
pub fn is_own(path: &str) -> bool {
    let (path, name) = (Path::new(path), file_name(path));
    let here = std::env::current_exe().ok();
    let Some(here) = here.as_deref().and_then(Path::parent) else { return false };
    ["rasd", "rasd-recorder"].contains(&name)
        && (path.parent() == Some(here) || std::fs::read(path).is_ok_and(|a| std::fs::read(here.join(name)).is_ok_and(|b| a == b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(path: &str) -> Option<Kind> {
        let mut parts = path.rsplit('/');
        classify(&std::array::from_fn(|_| parts.next().unwrap_or_default().to_string()))
    }

    #[test]
    fn knows_secrets() {
        for (path, kind) in [
            ("/home/a/.ssh/id_ed25519", Some(Kind::Ssh)),
            ("/home/a/.ssh/work/key", Some(Kind::Ssh)),
            ("/home/a/.ssh/id_ed25519.pub", None),
            ("/home/a/.ssh/known_hosts.old", None),
            ("/home/a/.ssh/config", None),
            ("/home/a/.aws/credentials", Some(Kind::Cloud)),
            ("/home/a/.aws/config", None),
            ("/home/a/.aws/sso/cache/a.json", Some(Kind::Cloud)),
            ("/home/a/.local/share/keyrings/login.keyring", Some(Kind::Vault)),
            ("/usr/share/pacman/keyrings/archlinux.gpg", None),
            ("/home/a/.config/gh/hosts.yml", Some(Kind::Token)),
            ("/home/a/x/hosts.yml", None),
            ("/home/a/.config/BraveSoftware/Brave-Browser/Default/Cookies", Some(Kind::Browser)),
            ("/home/a/.config/google-chrome/Profile 1/Network/Cookies", Some(Kind::Browser)),
            ("/home/a/.mozilla/firefox/x.default/logins.json", Some(Kind::Browser)),
            ("/home/a/.config/Code/Cookies", None),
            ("/home/a/.password-store/web/bank.gpg", Some(Kind::Vault)),
            ("/etc/shadow", Some(Kind::Hashes)),
            ("/home/a/x/shadow", None),
            ("/home/a/w/.env", Some(Kind::Env)),
            ("/home/a/w/.env.example", None),
            ("/home/a/w/.envrc", None),
        ] {
            assert_eq!(of(path), kind, "{path}");
        }
    }

    #[test]
    fn knows_who_reads_them() {
        assert!(is_usual(Kind::Ssh, "/usr/bin/ssh", "ssh"));
        assert!(!is_usual(Kind::Ssh, "/home/a/bin/ssh", "ssh"));
        assert!(!is_usual(Kind::Ssh, "/usr/bin/cat", "cat"));
        assert!(!is_usual(Kind::Cloud, "/usr/bin/ssh", "ssh"));
        assert!(is_usual(Kind::Browser, "/opt/brave-bin/brave", "brave"));
        assert!(is_usual(Kind::Token, "/usr/lib/node_modules/npm/bin/npm-cli.js", "npm install x"));
        assert!(is_usual(Kind::Token, "/usr/bin/node", "npm install x"));
        // A name that a program gave itself.
        assert!(!is_usual(Kind::Ssh, "/usr/bin/python3.13", "ssh"));
        assert!(!is_usual(Kind::Ssh, "/usr/bin/scp", "scp"));
        assert!(is_usual(Kind::Vault, "/usr/bin/gnome-keyring-daemon", "gnome-keyring-d"));
        assert!(is_usual(Kind::Ssh, "/usr/bin/syncthing", "syncthing"));
    }
}
