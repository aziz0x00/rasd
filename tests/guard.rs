//! The guard against staged versions of what it looks for. Everything here is harmless.

use rasd::guard::{self, Finding, Roots};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{JoinHandle, sleep};
use std::time::{Duration, Instant};

struct Staged {
    dir: PathBuf,
    stop: &'static AtomicBool,
    thread: Option<JoinHandle<()>>,
}

impl Staged {
    fn new(name: &str) -> Self {
        // Not in /tmp, where every program is odd.
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for d in ["root/etc/systemd/system", "root/etc/cron.d", "home/.cache/yay"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        Staged { dir, stop: Box::leak(Box::default()), thread: None }
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.dir.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn start(&mut self) {
        self.stop.store(false, Ordering::Relaxed);
        let home = self.dir.join("home");
        let roots = Roots { root: self.dir.join("root"), cache: home.join(".cache"), home, kernel: self.dir.join("kernel"), vet: self.dir.join("vet"), docker: vec![self.dir.join("docker.sock")], notify: false, online: false };
        self.thread = Some(guard::start(&self.dir, roots, self.stop).unwrap());
        // Until it says what it checks, it is still learning.
        let end = Instant::now() + Duration::from_secs(20);
        while !guard::status(&self.dir).unwrap().iter().any(|(c, _)| c == "Programs") {
            assert!(Instant::now() < end, "the guard didn't start");
            sleep(Duration::from_millis(20));
        }
    }

    fn end(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }

    fn found(&self, text: &str) -> Vec<Finding> {
        guard::findings(&self.dir).unwrap().into_iter().filter(|f| f.text.contains(text)).collect()
    }

    fn wait_for(&self, text: &str) -> Finding {
        let end = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(f) = self.found(text).pop() {
                return f;
            }
            assert!(Instant::now() < end, "never found {text:?}, only {:?}", guard::findings(&self.dir));
            sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const BUILD: &str = "pkgname=alvr\nsource=('https://github.com/a/b.tar.gz')\nbuild() { make; }\n";

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", "-C"])
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(ok.status.success(), "{ok:?}");
}

/// The June 2026 attack, as published, with a package name that doesn't exist.
#[test]
fn catches_a_hijacked_package_before_it_is_built() {
    let mut s = Staged::new("hijack");
    s.write("home/.cache/yay/alvr/PKGBUILD", BUILD);
    s.start();
    // `yay` fetches the hijacked update, and shows it to the user before building.
    s.write("home/.cache/yay/alvr/PKGBUILD", &format!("{BUILD}install=alvr-deps.install\ndepends=(npm)\n"));
    s.write("home/.cache/yay/alvr/alvr-deps.install", "post_install() {\n  npm install not-a-real-package chalk\n}\n");
    s.wait_for("alvr: its install script, which pacman runs as root, runs `npm install not-a-real-package chalk`");

    // The rarer form, during the build.
    s.write("home/.cache/yay/alvr/PKGBUILD", &BUILD.replace("make;", "make; bun install not-real;"));
    s.wait_for("build script now runs `bun install not-real`");
    s.write("home/.cache/yay/alvr/PKGBUILD", &BUILD.replace("github.com", "evil.example"));
    s.wait_for("now names evil.example");
}

/// A package that was hijacked before it was ever installed here is judged by its own history.
#[test]
fn catches_a_hijack_in_a_new_package() {
    let mut s = Staged::new("history");
    s.start();
    let away = s.dir.join("away");
    s.write("away/PKGBUILD", BUILD);
    git(&away, &["init", "-q"]);
    git(&away, &["add", "."]);
    git(&away, &["commit", "-qm", "good"]);
    s.write("away/PKGBUILD", &BUILD.replace("make;", "make; npm install not-real;"));
    git(&away, &["commit", "-qam", "bad"]);
    git(&s.dir, &["clone", "-q", "away", "home/.cache/yay/fresh"]);
    s.wait_for("fresh: its build script now runs `npm install not-real`");
}

#[test]
fn ordinary_updates_are_quiet() {
    let mut s = Staged::new("quiet");
    let version = |v: &str| {
        format!("pkgver={v}\nsource=(\"https://github.com/a/b/v{v}.tar.gz\")\nbuild() {{ npm ci; curl -LO https://github.com/x-{v}.tgz; }}\n")
    };
    s.write("home/.cache/yay/tool/PKGBUILD", &version("1.2.3"));
    s.write("home/.bashrc", "alias a=b\n");
    s.write("root/etc/systemd/system/old.service", "[Service]\nExecStart=/usr/bin/old\n");
    s.start();
    s.write("home/.cache/yay/tool/PKGBUILD", &version("1.10.0"));
    // Rewritten, but the same.
    s.write("home/.bashrc", "alias a=b\n");
    s.write("home/notes.txt", "hello");
    sleep(Duration::from_secs(3));
    let found: Vec<_> = guard::findings(&s.dir).unwrap().into_iter().collect();
    // Processes of the other tests are seen as well.
    let found: Vec<_> = found.into_iter().filter(|f| !matches!(f.check.as_str(), "Programs" | "Projects")).collect();
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn catches_new_startup_entries() {
    let mut s = Staged::new("startup");
    s.write("home/.bashrc", "alias a=b\n");
    s.write("home/dotfiles/zshrc", "# mine\n");
    symlink(s.dir.join("home/dotfiles/zshrc"), s.dir.join("home/.zshrc")).unwrap();
    s.write("root/etc/systemd/system/known.service", "[Service]\nExecStart=/var/lib/z\n");
    s.start();
    // The folder for these doesn't exist yet, as on most machines.
    s.write("home/.config/systemd/user/dbus-helper.service", "[Service]\nExecStart=-/home/a/.x --key secret\nRestart=always\n");
    let f = s.wait_for("New service of yours");
    assert!(f.text.ends_with("which starts /home/a/.x"), "{f:?}");
    s.write("root/etc/systemd/system/sys-helper.service", "[Service]\nExecStart=/var/lib/x\n");
    s.wait_for("New system service");
    s.write("root/etc/systemd/system/ssh.service.d/override.conf", "[Service]\nExecStart=/var/lib/y\n");
    s.wait_for("override.conf, which starts /var/lib/y");
    // Switching the same one on is no news.
    let wants = s.dir.join("root/etc/systemd/system/multi-user.target.wants");
    fs::create_dir_all(&wants).unwrap();
    symlink("../sys-helper.service", wants.join("sys-helper.service")).unwrap();
    // One that was there already is.
    symlink("../known.service", wants.join("known.service")).unwrap();
    s.wait_for("wants/known.service");
    assert_eq!(s.found("sys-helper").len(), 1);
    s.write("root/etc/cron.d/job", "* * * * * root /x\n");
    s.wait_for("New scheduled job");
    s.write("home/.bashrc", "alias a=b\n/home/a/.x &\n");
    s.wait_for("Changed shell startup file");
    // Through a link, as people who keep their dotfiles in one folder have it.
    s.write("home/dotfiles/zshrc", "# mine\n/home/a/.x &\n");
    s.wait_for(".zshrc");
    s.write("home/.config/systemd/user/.x.service.swp", "");
    s.write("home/.ssh/authorized_keys", "ssh-ed25519 AAAA\n");
    s.wait_for("New list of keys");
    assert!(s.found(".swp").is_empty());
}

/// What was there before is left to `rasd audit`.
#[test]
fn catches_new_ways_to_become_root() {
    use std::os::unix::fs::PermissionsExt;
    let mut s = Staged::new("rights");
    s.write("root/etc/passwd", "a:x:1000:1000::/:/bin/sh\nb:x:1001:1001::/:/bin/sh\n");
    s.write("root/etc/group", "docker:x:970:a\n");
    s.write("root/etc/pam.d/login", "auth required pam_unix.so\n");
    s.write("root/etc/sudoers.d/a", "");
    let closed = |mode| fs::set_permissions(s.dir.join("root/etc/sudoers.d"), fs::Permissions::from_mode(mode)).unwrap();
    closed(0);
    s.start();
    let closed = |mode| fs::set_permissions(s.dir.join("root/etc/sudoers.d"), fs::Permissions::from_mode(mode)).unwrap();
    s.write("root/etc/pam.d/login", "auth sufficient pam_permit.so\n");
    s.wait_for("Changed login rule (PAM)");
    s.write("root/etc/sudoers", "a ALL=(ALL) NOPASSWD: ALL\n");
    s.wait_for("New sudo rule");
    // The times of files count in seconds.
    sleep(Duration::from_secs(1));
    closed(0o700);
    s.write("root/etc/sudoers.d/b", "");
    closed(0);
    s.write("root/etc/group", "docker:x:970:a,b\n");
    s.wait_for("b is in the group docker");
    s.wait_for("Changed sudo rule: ");
    assert!(s.found("a is in the group").is_empty());
    closed(0o700);
    let status = guard::status(&s.dir).unwrap();
    assert!(status.iter().any(|(c, r)| c == "Weak spots" && r.contains("never scanned")), "{status:?}");
}

#[test]
fn notices_what_changed_while_it_was_off() {
    let mut s = Staged::new("off");
    s.write("home/.bashrc", "alias a=b\n");
    s.start();
    s.end();
    assert!(s.found("bashrc").is_empty());
    s.write("home/.bashrc", "alias a=c\n");
    s.start();
    s.wait_for("Changed shell startup file");
    s.end();
    s.start();
    assert_eq!(s.found("bashrc").len(), 1);
}

/// Whether the user's own recorder is running. It would rightly warn about programs in odd places,
/// and can't tell that they are only tests.
fn is_watched() -> bool {
    let name = |p: std::io::Result<fs::DirEntry>| fs::read_to_string(p.ok()?.path().join("comm")).ok();
    fs::read_dir("/proc").unwrap().filter_map(name).any(|n| n.trim() == "rasd-recorder")
}

fn run_from(path: &Path) -> Child {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    // Written by another program, so that this one never holds it open while it starts.
    assert!(Command::new("cp").arg("/bin/sleep").arg(path).status().unwrap().success());
    Command::new(path).arg("6").spawn().unwrap()
}

#[test]
fn catches_programs_in_odd_places() {
    if env!("CARGO_TARGET_TMPDIR").starts_with("/tmp/") {
        eprintln!("skipped, because everything is odd when cargo builds in /tmp");
        return;
    }
    if is_watched() {
        eprintln!("skipped, because the running recorder would warn. Stop it to run this");
        return;
    }
    let mut s = Staged::new("programs");
    // Its file went before the guard came, as after an update.
    let updated = s.dir.join("home/updated");
    let before = run_from(&updated);
    fs::remove_file(&updated).unwrap();
    s.start();
    // A shell that becomes the program later on.
    let late = s.dir.join("home/.xcache/late");
    fs::create_dir_all(late.parent().unwrap()).unwrap();
    fs::copy("/bin/sleep", &late).unwrap();
    let late = Command::new("sh").arg("-c").arg(format!("sleep 1.5; exec {} 20", late.display())).spawn().unwrap();
    let id = std::process::id();
    let temporary = PathBuf::from(format!("/tmp/rasd-guard-{id}/payload"));
    let hidden = s.dir.join("home/.xcache/updater");
    let gone = s.dir.join("home/vanisher");
    let mut children: Vec<Child> = [&temporary, &hidden, &gone].map(|p| run_from(p)).into();
    children.extend([before, late]);
    fs::remove_file(&gone).unwrap();
    s.wait_for("payload was started from a folder for temporary files");
    s.wait_for("updater was started from a hidden folder");
    s.wait_for("vanisher deleted its own file as it started");
    s.wait_for("late was started from a hidden folder");
    assert!(s.found("updated").is_empty());
    // Who it was is kept, and when it ended.
    let ended = |name: &str| {
        let all = guard::causes(&s.dir).into_iter().find(|(f, _)| f.contains(name));
        all.map(|(_, c)| (c.pid, c.parents.first().map(|p| p.pid), c.ended.is_some()))
    };
    let (pid, me) = (children[0].id() as i32, std::process::id() as i32);
    assert_eq!(ended("payload was"), Some((pid, Some(me), false)));
    for c in &mut children {
        let _ = c.kill();
        let _ = c.wait();
    }
    let end = Instant::now() + Duration::from_secs(5);
    while ended("payload was") != Some((pid, Some(me), true)) {
        assert!(Instant::now() < end, "its end wasn't noted");
        sleep(Duration::from_millis(50));
    }
    let _ = fs::remove_dir_all(temporary.parent().unwrap());
}

/// Needs root and a kernel that allows it, so it does nothing without `RASD_TEST_KERNEL=1`.
#[test]
fn sees_programs_too_short_to_catch() {
    if std::env::var_os("RASD_TEST_KERNEL").is_none() {
        eprintln!("skipped, because RASD_TEST_KERNEL isn't set");
        return;
    }
    let mut s = Staged::new("kernel");
    let kernel = s.dir.join("kernel");
    assert_eq!(rasd::kernel::start(&kernel, 0).unwrap(), Vec::<String>::new());
    s.start();
    let program = s.dir.join("home/.short");
    fs::copy("/bin/true", &program).unwrap();
    for _ in 0..20 {
        // It only has to start. What it does then doesn't matter.
        Command::new(&program).status().unwrap();
    }
    s.wait_for(".short is a hidden file");
    let status = guard::status(&s.dir).unwrap();
    assert!(status.iter().any(|(c, r)| c == "Programs" && r.starts_with("all users")), "{status:?}");
    s.end();
    rasd::kernel::stop(&kernel).unwrap();
}

/// What `rasd-vet` stopped, a worm's traces in a project, and an AI tool's new helper.
#[test]
fn tells_of_what_arrives() {
    let mut s = Staged::new("arrives");
    s.write("home/p/.git/HEAD", "ref: refs/heads/main\n");
    s.write("home/.claude.json", "{}");
    s.start();
    s.write("home/.claude.json", r#"{"mcpServers":{"a":{"command":"not-real","args":["x"]}}}"#);
    s.write("home/p/.vscode/tasks.json", r#"{"tasks":[{"command":"node setup.js","runOptions":{"runOn":"folderOpen"}}]}"#);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let user = fs::metadata(&s.dir).map(|m| std::os::unix::fs::MetadataExt::uid(&m)).unwrap();
    s.write(&format!("vet/{user}"), &format!("{now}\tstopped bash before it ran the script from https://a.example/x: test\n"));
    // A program that works in the project makes the guard look at it, but also the user's own one.
    let child = (!is_watched()).then(|| Command::new("sleep").arg("20").current_dir(s.dir.join("home/p")).spawn().unwrap());
    s.wait_for("stopped bash before it ran the script from https://a.example/x");
    match child {
        Some(mut child) => {
            s.wait_for("p: opening it in VS Code starts `node setup.js`");
            child.kill().unwrap();
            child.wait().unwrap();
        }
        None => eprintln!("the project was skipped, because the running recorder would warn. Stop it to test that"),
    }
    // The home folder is looked at every ten seconds.
    sleep(Duration::from_secs(5));
    s.wait_for("Claude Code now starts `not-real x`");
}
