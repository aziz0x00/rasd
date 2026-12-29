use super::identity::is_packaged;
use super::{json, managers};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Ssh,
    Cloud,
    Token,
    Agent,
    Browser,
    Extensions,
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
            Kind::Agent => "AI tool sign-ins",
            Kind::Browser => "browser logins",
            Kind::Extensions => "browser wallets and extension data",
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

const CONTAINERS: &[&str] = &[
    "docker", "docker-buildx", "docker-compose", "podman", "podman-remote", "podman-desktop", "buildah", "skopeo", "nerdctl", "crane",
    "cosign", "oras", "helm", "trivy", "syft", "grype",
];
const EDITORS: &[&str] = &["code", "code-insiders", "codium", "codium-insiders", "cursor", "windsurf"];
const POSTGRES: &[&str] = &[
    "psql", "pg_dump", "pg_dumpall", "pg_restore", "pg_isready", "pg_basebackup", "pg_receivewal", "pg_recvlogical", "pgbench", "createdb",
    "dropdb", "createuser", "dropuser", "clusterdb", "reindexdb", "vacuumdb", "pgcli",
];
const MYSQL: &[&str] = &[
    "mysql", "mysqldump", "mysqladmin", "mysqlcheck", "mysqlimport", "mysqlshow", "mysqlslap", "mysqlbinlog", "mysql_upgrade", "mysqld",
    "mariadb", "mariadb-dump", "mariadb-admin", "mariadb-check", "mariadb-import", "mariadb-show", "mariadb-slap", "mariadb-binlog",
    "mariadb-upgrade", "mariadb-backup", "mariadbd", "mycli", "mydumper",
];
const KWALLET: &[&str] = &["ksecretd", "kwalletd5", "kwalletd6", "kwalletmanager5"];
const THUNDERBIRD: &[&str] = &["thunderbird", "thunderbird-bin", "betterbird", "betterbird-bin"];

type Kept = (&'static str, Kind, &'static [&'static str]);

pub const AT_HOME: &[Kept] = &[
    (".aws/credentials", Kind::Cloud, &[]),
    (".kube/config", Kind::Cloud, &[]),
    (".git-credentials", Kind::Token, &[]),
    (".config/git/credentials", Kind::Token, &[]),
    (".netrc", Kind::Token, &[]),
    (".npmrc", Kind::Token, &[]),
    (".pypirc", Kind::Token, &[]),
    (".config/gh/hosts.yml", Kind::Token, &[]),
    (".cargo/credentials.toml", Kind::Token, &[]),
    (".cargo/credentials", Kind::Token, &[]),
    (".docker/config.json", Kind::Token, CONTAINERS),
    (".config/containers/auth.json", Kind::Token, CONTAINERS),
    (".pgpass", Kind::Token, POSTGRES),
    (".my.cnf", Kind::Token, MYSQL),
    (".config/rclone/rclone.conf", Kind::Token, &["rclone"]),
    (".claude/.credentials.json", Kind::Agent, &[]),
    (".codex/auth.json", Kind::Agent, &[]),
    (".local/share/opencode/auth.json", Kind::Agent, &[]),
    (".local/share/kwalletd/*.kwl", Kind::Vault, KWALLET),
    (".thunderbird/*/logins.json", Kind::Vault, THUNDERBIRD),
    (".thunderbird/*/key4.db", Kind::Vault, THUNDERBIRD),
];

fn kept(names: &[String; 4]) -> Option<&'static Kept> {
    let is = |(part, name): (&str, &String)| part == name || part.strip_prefix('*').is_some_and(|end| name.ends_with(end));
    AT_HOME.iter().find(|k| {
        let inside = [".config/", ".local/share/"].iter().find_map(|top| k.0.strip_prefix(top)).unwrap_or(k.0);
        inside.rsplit('/').zip(names).all(is)
    })
}

pub fn of(path: &Path) -> Option<Kind> {
    let mut parts = path.iter().rev();
    classify(&std::array::from_fn(|_| parts.next().unwrap_or_default().to_string_lossy().into_owned()))
}

pub fn classify(names: &[String; 4]) -> Option<Kind> {
    if let Some(k) = kept(names) {
        return Some(k.1);
    }
    let [name, up, up2, up3] = names.each_ref().map(String::as_str);
    let above = [up, up2, up3];
    let in_browser = || above.iter().any(|f| BROWSERS.contains(f));
    let public = name.ends_with(".pub") || name.starts_with("known_hosts") || name.starts_with("authorized_keys");
    Some(match name {
        _ if (up == ".ssh" || up2 == ".ssh") && !public && !matches!(name, "config" | "environment" | "rc") => Kind::Ssh,
        "credentials.bak" if up == ".aws" => Kind::Cloud,
        _ if up == "cache" && up3 == ".aws" || above.contains(&"gcloud") && (name.ends_with(".db") || name.ends_with("credentials.json")) => Kind::Cloud,
        _ if up2 == "Local Extension Settings" => Kind::Extensions,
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

const NODE_MANAGERS: &[&str] = &[
    "/npm/bin/npm-cli.js", "/npm/bin/npx-cli.js", "/pnpm/bin/pnpm.cjs", "/pnpm/bin/pnpm.mjs", "/yarn/bin/yarn.js",
    "/corepack/dist/npm.js", "/corepack/dist/pnpm.js", "/corepack/dist/yarn.js",
];

const ANY: &[&str] = &["syncthing", "restic", "borg", "baloo_file", "tracker-extract", "localsearch-ext", "clamscan", "clamd"];
const COPIERS: &[&str] = &["cp", "tar", "rsync", "rclone", "zip", "grep", "rg"];
pub const GENERIC: &[&str] = &[
    "cat", "cp", "mv", "dd", "tar", "zip", "gzip", "zstd", "xz", "base64", "xxd", "od", "head", "tail", "grep", "rg", "sed",
    "awk", "find", "curl", "wget", "nc", "ncat", "socat", "openssl", "sh", "bash", "dash", "zsh", "fish", "rsync", "rclone",
];
const BROWSER: &[&str] = &[
    "chrome", "chromium", "chromium-browser", "brave", "brave-browser", "firefox", "firefox-esr", "librewolf", "zen", "zen-bin", "msedge",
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
        Kind::Agent => &["claude", "codex", "opencode"],
        Kind::Browser | Kind::Extensions => BROWSER,
        Kind::Vault => &["gnome-keyring-daemon", "gpg", "gpg2", "gpg-agent", "keyboxd", "pass", "seahorse"],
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

pub fn may_be_empty([name, up, ..]: &[String; 4]) -> bool {
    matches!((up.as_str(), name.as_str()), (_, ".npmrc" | ".pypirc" | ".netrc" | ".my.cnf") | (".docker", "config.json") | ("containers", "auth.json"))
}

pub fn holds_secret(name: &str, text: &str) -> bool {
    if name == ".netrc" {
        return text.split_whitespace().any(|w| matches!(w, "password" | "passwd" | "account"));
    }
    let signs_in = |value: &str| value.split("://").skip(1).any(|at| at.split(['/', ' ']).next().is_some_and(|host| host.contains('@')));
    if name.ends_with(".json") {
        let mut holds = false;
        let whole = json::walk(text, &mut |way, value| {
            let is = |key: &String| ["auth", "identitytoken", "registrytoken", "password", "httpheaders"].iter().any(|k| key.eq_ignore_ascii_case(k));
            holds |= signs_in(value) || !value.is_empty() && way.iter().rev().take(2).any(is);
        });
        return holds || !whole && !text.trim().is_empty();
    }
    text.lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])).any(|line| {
        if signs_in(line) {
            return true;
        }
        let split = if name == ".pypirc" { line.split_once(['=', ':']) } else { line.split_once('=') };
        let (key, value) = split.unwrap_or((line, ""));
        let key = key.trim().to_ascii_lowercase();
        let mysql = name == ".my.cnf";
        let short = mysql && key.trim_start_matches("loose").trim_start_matches(['-', '_']).starts_with("pass");
        let place = mysql && (key.ends_with("ssl-key") || key.ends_with("ssl_key"));
        let named = ["_auth", "password", "token", "secret"].iter().any(|k| key.contains(k)) || key.ends_with("key");
        let secret = short || named && !place;
        let value = value.trim().trim_matches(['"', '\'']);
        let elsewhere = value.starts_with("${") && value.find('}') == Some(value.len() - 1);
        secret && (name == ".pypirc" || !value.is_empty() && (mysql || !elsewhere))
    })
}

pub fn file_name(path: &str) -> &str {
    path.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(path)
}

pub fn is_usual(kind: Kind, path: &str) -> bool {
    let (name, of) = (file_name(path), usual(kind));
    let manager = kind == Kind::Token && NODE_MANAGERS.iter().any(|m| path.ends_with(m));
    let cargo = kind == Kind::Token && name == "cargo" && path.contains("/.rustup/toolchains/");
    let signs_in = |n: &str| kind == Kind::Token && managers::ALL.iter().any(|m| m.signs_in && m.names.iter().any(|one| one.split(' ').next() == Some(n)));
    cargo || is_packaged(path) && (ANY.contains(&name) || of.contains(&name) || signs_in(name) || manager)
}

pub fn is_usual_for(names: &[String; 4], kind: Kind, path: &str) -> bool {
    let name = file_name(path);
    match kept(names) {
        Some((_, _, own)) if !own.is_empty() => is_packaged(path) && (own.contains(&name) || ANY.contains(&name)),
        _ => is_usual(kind, path),
    }
}

pub fn is_editor_for(names: &[String; 4], path: &str) -> bool {
    kept(names).is_some_and(|(_, _, own)| *own == CONTAINERS) && is_packaged(path) && EDITORS.contains(&file_name(path))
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
    use super::super::opens;

    fn names(path: &str) -> [String; 4] {
        let mut parts = path.rsplit('/');
        std::array::from_fn(|_| parts.next().unwrap_or_default().to_string())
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
            ("/home/a/.claude/.credentials.json", Some(Kind::Agent)),
            ("/home/a/.codex/auth.json", Some(Kind::Agent)),
            ("/home/a/.local/share/opencode/auth.json", Some(Kind::Agent)),
            ("/home/a/.claude/settings.json", None),
            ("/home/a/w/auth.json", None),
            ("/home/a/.config/chromium/Default/Local Extension Settings/abc/000003.log", Some(Kind::Extensions)),
            ("/home/a/.docker/config.json", Some(Kind::Token)),
            ("/home/a/.docker/contexts/meta/abc/meta.json", None),
            ("/home/a/w/config.json", None),
            ("/home/a/.config/containers/auth.json", Some(Kind::Token)),
            ("/run/user/1000/containers/auth.json", Some(Kind::Token)),
            ("/home/a/.config/containers/registries.conf", None),
            ("/home/a/.config/git/credentials", Some(Kind::Token)),
            ("/home/a/w/credentials", None),
            ("/home/a/.cargo/credentials", Some(Kind::Token)),
            ("/home/a/.pgpass", Some(Kind::Token)),
            ("/home/a/.my.cnf", Some(Kind::Token)),
            ("/etc/my.cnf", None),
            ("/home/a/.config/rclone/rclone.conf", Some(Kind::Token)),
            ("/home/a/.var/app/org.example.App/config/rclone/rclone.conf", Some(Kind::Token)),
            ("/home/a/.local/share/kwalletd/kdewallet.kwl", Some(Kind::Vault)),
            ("/home/a/.local/share/kwalletd/kdewallet.salt", None),
            ("/home/a/.thunderbird/x.default/logins.json", Some(Kind::Vault)),
            ("/home/a/.thunderbird/x.default/key4.db", Some(Kind::Vault)),
            ("/home/a/.thunderbird/x.default/prefs.js", None),
        ] {
            let names = names(path);
            assert_eq!(classify(&names), kind, "{path}");
            assert!(kind.is_none() || opens::picks(&names), "the kernel part doesn't tell of {path}");
        }
        for (at, kind, _) in AT_HOME {
            let names = names(&format!("/home/a/{}", at.replace('*', "x")));
            assert!(classify(&names) == Some(*kind) && opens::picks(&names), "{at}");
        }
    }

    #[test]
    fn knows_who_reads_them() {
        for (file, path, is) in [
            (".docker/config.json", "/usr/share/code/code", true),
            (".config/containers/auth.json", "/usr/share/codium/codium", true),
            (".docker/config.json", "/home/a/VSCode/code", false),
            (".docker/config.json", "/usr/share/code/bin/cat", false),
            (".pgpass", "/usr/share/code/code", false),
            (".aws/credentials", "/usr/share/code/code", false),
            (".ssh/id_rsa", "/usr/share/code/code", false),
        ] {
            assert_eq!(is_editor_for(&names(&format!("/home/a/{file}")), path), is, "{path} {file}");
        }
        assert!(is_usual(Kind::Ssh, "/usr/bin/ssh"));
        assert!(!is_usual(Kind::Ssh, "/home/a/bin/ssh"));
        assert!(!is_usual(Kind::Ssh, "/usr/bin/cat"));
        assert!(!is_usual(Kind::Cloud, "/usr/bin/ssh"));
        assert!(is_usual(Kind::Browser, "/opt/brave-bin/brave"));
        assert!(is_usual(Kind::Browser, "/usr/lib64/chromium-browser/chromium-browser"));
        assert!(is_usual(Kind::Token, "/usr/lib/node_modules/npm/bin/npm-cli.js"));
        assert!(!is_usual(Kind::Token, "/usr/bin/node"));
        assert!(!is_usual(Kind::Token, "/home/a/w/node_modules/x/npm/bin/npm-cli.js"));
        assert!(is_usual(Kind::Agent, "/usr/bin/codex"));
        assert!(!is_usual(Kind::Agent, "/home/a/bin/claude"));
        assert!(!is_usual(Kind::Agent, "/usr/bin/cat"));
        assert!(!is_usual(Kind::Ssh, "/usr/bin/python3.13"));
        assert!(!is_usual(Kind::Ssh, "/usr/bin/scp"));
        assert!(is_usual(Kind::Vault, "/usr/bin/gnome-keyring-daemon"));
        assert!(is_usual(Kind::Ssh, "/usr/bin/syncthing"));
    }

    #[test]
    fn knows_which_settings_hold_a_secret() {
        for (name, text, holds) in [
            (".npmrc", "min-release-age=7\n", false),
            (".npmrc", "# _authToken=x\nregistry=https://r.example/\n", false),
            (".npmrc", "//r.example/:_authToken=${NPM_TOKEN}\n", false),
            (".npmrc", "//r.example/:_authToken=abc\n", true),
            (".npmrc", "_auth = \"YTpi\"\n", true),
            (".npmrc", "//r.example/:_password=YTpi\n", true),
            (".npmrc", "proxy=http://a:b@proxy.example:80\n", true),
            (".pypirc", "[distutils]\nindex-servers =\n    pypi\n[pypi]\nusername = a\n", false),
            (".pypirc", "[pypi]\npassword: abc\n", true),
            (".pypirc", "[pypi]\npassword =\n  abc\n", true),
            (".netrc", "machine a.example login anonymous\n", false),
            (".netrc", "machine a.example\n  login a\n  password b\n", true),
            (".my.cnf", "[client]\nuser = a\n#password = b\n", false),
            (".my.cnf", "[client]\nuser = a\npassword = b\n", true),
            ("config.json", r#"{"auths": {"https://a.example/v1/": {}}, "credsStore": "secretservice", "currentContext": "work"}"#, false),
            ("config.json", r#"{"auths": {"https://a.example/v1/": {"auth": "YTpi"}}}"#, true),
            ("config.json", r#"{"auths": {"a.example": {"auth": "", "identitytoken": "abc"}}}"#, true),
            ("config.json", r#"{"HttpHeaders": {"Authorization": "Basic YTpi"}}"#, true),
            ("config.json", r#"{"proxies": {"default": {"httpProxy": "http://a:b@proxy.example:80"}}}"#, true),
            (".my.cnf", "[client]\npass = b\n", true),
            (".my.cnf", "[client]\nloose_password=${b}\n", true),
            (".my.cnf", "[client]\npassword\nssl-key = /a/b.pem\n", false),
            (".my.cnf", "[mysqld]\nreport-password = b\n", true),
            (".my.cnf", "[mysqld]\nwsrep_sst_auth = a:b\n", true),
            (".my.cnf", "[mysqld]\ns3-secret-key = b\n", true),
            ("config.json", "auth = YTpi\n", true),
            ("config.json", r#"{"auths": {"a.example": {"Auth": "YTpi"}}}"#, true),
            ("config.json", r#"{"HttpHeaders": {"X-Meta-Token": "abc"}}"#, true),
            ("config.json", r#"{"auths": {"a.example": {"auth" "YTpi"}}}"#, true),
            ("config.json", "", false),
            ("auth.json", r#"{"auths": {}}"#, false),
            ("auth.json", r#"{"auths": {"a.example": {"auth": "YTpi"}}}"#, true),
        ] {
            assert_eq!(holds_secret(name, text), holds, "{text}");
        }
    }
}
