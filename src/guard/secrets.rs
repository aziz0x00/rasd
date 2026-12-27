use super::identity::is_packaged;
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

const BROWSERS: &[&str] = &[
    "google-chrome", "google-chrome-beta", "chromium", "Brave-Browser", "Brave-Browser-Beta", "microsoft-edge",
    "vivaldi", "opera", "thorium", "firefox", "librewolf", ".mozilla", ".zen", "zen",
];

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

const ANY: &[&str] = &["syncthing", "restic", "borg", "baloo_file", "tracker-extract", "localsearch-ext", "clamscan", "clamd"];
const COPIERS: &[&str] = &["cp", "tar", "rsync", "rclone", "zip", "grep", "rg"];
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

pub fn file_name(path: &str) -> &str {
    path.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(path)
}

pub fn is_usual(kind: Kind, path: &str, comm: &str) -> bool {
    let (name, of) = (file_name(path), usual(kind));
    let comm = comm.split(' ').next().unwrap_or_default();
    let in_node = (name == "node" || name.ends_with(".js") || name.ends_with(".cjs")) && ["npm", "pnpm", "yarn"].contains(&comm);
    let cargo = kind == Kind::Token && name == "cargo" && path.contains("/.rustup/toolchains/");
    let signs_in = |n: &str| kind == Kind::Token && managers::ALL.iter().any(|m| m.signs_in && m.names.iter().any(|one| one.split(' ').next() == Some(n)));
    cargo || is_packaged(path) && (ANY.contains(&name) || of.contains(&name) || signs_in(name) || in_node && signs_in(comm))
}

pub fn reads_all(path: &str) -> bool {
    is_packaged(path) && ANY.contains(&file_name(path))
}

pub fn is_copier(path: &str) -> bool {
    is_packaged(path) && COPIERS.contains(&file_name(path))
}

pub fn is_own(path: &str) -> bool {
    let (path, name) = (Path::new(path), file_name(path));
    let here = std::env::current_exe().ok();
    let Some(here) = here.as_deref().and_then(Path::parent) else { return false };
    ["rasd", "rasd-recorder"].contains(&name)
        && (path.parent() == Some(here) || super::log::read_file(path).is_ok_and(|a| super::log::read_file(&here.join(name)).is_ok_and(|b| a == b)))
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
        assert!(!is_usual(Kind::Ssh, "/usr/bin/python3.13", "ssh"));
        assert!(!is_usual(Kind::Ssh, "/usr/bin/scp", "scp"));
        assert!(is_usual(Kind::Vault, "/usr/bin/gnome-keyring-daemon", "gnome-keyring-d"));
        assert!(is_usual(Kind::Ssh, "/usr/bin/syncthing", "syncthing"));
    }
}
