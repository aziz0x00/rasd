use crate::kernel::ring::Ring;
use super::Guard;
use super::built::{Builds, Family};
use super::cause::Suspect;
use super::connect;
use super::identity::{Id, is_container, is_elsewhere, is_packaged};
use super::opens::{Open, Opens};
use super::programs::{self, oddity, without_numbers};
use super::secrets::{self, Kind, classify, file_name};
use super::story::{self, Stories, Tale};
use super::{bait, ways};
use crate::time;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const CHECK: &str = "Secrets";

const LEARNING: i64 = 8 * 3600;
const NOTE_EVERY: i64 = 600;
const BAITS_EVERY: f64 = 60.0;
const APART: &[&str] = &[
    "systemd", "init", "login", "ghostty", ".ghostty-wrappe", "kitty", "alacritty", "foot", "wezterm-gui", "konsole",
    "gnome-terminal-", "xterm", "ptyxis", "tmux: server", "screen", "zellij", "sshd", "sshd-session", "Hyprland",
    "gnome-shell", "plasmashell", "sway", "i3", "niri", "rofi", "wofi", "fuzzel", "walker", "uwsm",
];
pub(super) const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "ksh", "nu"];
const BUSY: &[&str] = &["pacman", "apt", "apt-get", "dpkg", "dnf", "zypper", "makepkg"];

const LOADED: usize = 1024;

pub type Recent = VecDeque<(u64, Suspect)>;

pub(super) fn noted(recent: &Recent, pid: i32) -> Option<&Suspect> {
    recent.iter().rev().find(|r| r.1.pid == pid).map(|r| &r.1)
}

pub(super) fn chain(pid: i32, known: &[i32], recent: &Recent) -> Vec<i32> {
    let mut all = vec![pid];
    all.extend(known.iter().copied().take_while(|p| *p > 1));
    while all.len() < 32 {
        let Some(last) = all.last().copied() else { break };
        let next = programs::parent(last).or_else(|| noted(recent, last)?.parent.as_ref().map(|p| p.0));
        match next {
            Some(p) if p > 1 && !all.contains(&p) => all.push(p),
            _ => break,
        }
    }
    all
}

// Anyone can have an editor run a script as plain Node. Only the editor itself, and what it
// started that way, counts as the editor.
fn is_itself(path: &str, parents: &[i32]) -> bool {
    for pid in parents {
        let same = programs::exe(*pid).is_some_and(|p| p.trim_end_matches(" (deleted)") == path);
        let Some(env) = fs::read(format!("/proc/{pid}/environ")).ok().filter(|e| same && !e.is_empty()) else { return false };
        if !env.split(|b| *b == 0).any(|v| v.starts_with(b"ELECTRON_RUN_AS_NODE=")) {
            return true;
        }
    }
    false
}

fn terminal(pid: i32) -> bool {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(')').and_then(|s| s.1.split_whitespace().nth(4)).is_some_and(|tty| tty != "0")
}

pub(super) fn typed_into(pid: i32, name: &str) -> bool {
    let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut args = line.split(|b| *b == 0).skip(1).filter(|a| !a.is_empty());
    const FIRST: [&[u8]; 4] = [b"--rcfile", b"--init-file", b"--init-command", b"-C"];
    let mut only_options = true;
    while let Some(a) = args.next() {
        only_options &= a.starts_with(b"-") && a != b"-c";
        if FIRST.contains(&a) {
            args.next();
        }
    }
    SHELLS.contains(&name) && only_options && terminal(pid)
}

fn over_ssh(chain: &[i32]) -> bool {
    chain.iter().any(|p| programs::name(*p).starts_with("sshd"))
}

pub(super) fn root_of(chain: &[i32], whole_login: bool) -> i32 {
    let apart = |(i, pid): (usize, &i32)| {
        let name = programs::name(*pid);
        APART.contains(&name.as_str()) || typed_into(*pid, &name) && !(whole_login && over_ssh(&chain[i + 1..]))
    };
    let at = chain.iter().enumerate().position(apart);
    match at {
        Some(at) => chain[at.saturating_sub(1)],
        None => chain.last().copied().unwrap_or(0),
    }
}

fn is_packaging(chain: &[i32]) -> bool {
    chain.iter().any(|p| BUSY.contains(&programs::name(*p).as_str()))
}

pub(super) fn opener(o: &Open, recent: &Recent) -> Option<String> {
    let is_it = |s: &Suspect| s.file == Some(o.exe);
    let exact = recent.iter().rev().find(|r| (r.1.pid, r.0) == (o.pid, o.start) && is_it(&r.1));
    if let Some(path) = exact.and_then(|r| r.1.path.clone()) {
        return Some(script_or(path, o, recent));
    }
    let runs_it = |pid: i32| Id::of_process(pid) == Some(o.exe);
    if programs::is_same(o.pid, o.start) && runs_it(o.pid) {
        return programs::exe(o.pid).map(|path| script_or(path, o, recent));
    }
    let above = || o.parents.iter().copied().take_while(|p| *p > 1);
    let copied = above().find(|p| runs_it(*p)).and_then(programs::exe);
    let copied = copied.or_else(|| above().find_map(|p| noted(recent, p).filter(|s| is_it(s))?.path.clone()));
    let other = || recent.iter().rev().filter(|r| is_it(&r.1)).find_map(|r| r.1.path.clone().filter(|p| Id::of(Path::new(p)) == Some(o.exe)));
    copied.or_else(other).or_else(|| (!o.comm.is_empty()).then(|| format!("…/{}", o.comm)))
}

fn script_or(path: String, o: &Open, recent: &Recent) -> String {
    if !connect::runs_scripts(&path) {
        return path;
    }
    let given = recent.iter().rev().find(|r| (r.1.pid, r.0) == (o.pid, o.start)).and_then(|r| r.1.script.clone());
    let Some((script, sure)) = given.or_else(|| Some((connect::script_of(o.pid)?, false))) else { return path };
    let same = |r: &(u64, Suspect)| {
        let before = r.1.path.as_deref().filter(|p| (r.1.pid, r.0) == (o.pid, o.start) && is_packaged(p));
        let folder = before.and_then(|p| Path::new(p).parent()?.parent());
        folder.is_some_and(|f| f.components().count() > 2 && Path::new(&script).starts_with(f))
    };
    if sure || !is_packaged(&script) || recent.iter().any(same) { script } else { path }
}

fn identity(pid: i32, recent: &Recent) -> Option<String> {
    let path = noted(recent, pid).and_then(|s| s.path.clone()).or_else(|| programs::exe(pid))?;
    let runs_others = connect::runs_scripts(&path);
    Some(runs_others.then(|| connect::script_of(pid)).flatten().unwrap_or(path))
}

pub struct Reads {
    opens: Opens,
    stories: Stories,
    kernel: PathBuf,
    home: PathBuf,
    baits: HashSet<u64>,
    baits_due: f64,
    new: Option<Vec<Open>>,
    loaded: VecDeque<Open>,
    copied: Vec<Copied>,
    others: VecDeque<(i32, u64)>,
    watched: i64,
}

struct Copied {
    since: f64,
    pid: i32,
    key: String,
    text: String,
    by: Suspect,
}

impl Reads {
    pub fn new(kernel: &Path, home: &Path) -> Self {
        Reads {
            opens: Opens::new(kernel),
            stories: Stories::default(),
            kernel: kernel.into(),
            home: home.into(),
            baits: HashSet::new(),
            baits_due: 0.0,
            new: None,
            loaded: VecDeque::new(),
            copied: Vec::new(),
            others: VecDeque::new(),
            watched: 0,
        }
    }

    pub fn take(&mut self) {
        self.new = self.opens.read();
    }

    pub fn look(&mut self, g: &mut Guard, space: Option<u64>, recent: &Recent, builds: &Builds, passed: i64) {
        if time::awake() >= self.baits_due {
            self.baits = bait::inodes(&self.home);
            self.baits_due = time::awake() + BAITS_EVERY;
        }
        let Some(all) = self.new.take() else {
            return g.log.status(CHECK, "off: needs rasd-setup".into());
        };
        let before = g.log.memory.get("state", "reading").and_then(|t| t.parse::<i64>().ok()).unwrap_or(0);
        self.watched += passed;
        let learning = before + self.watched < LEARNING;
        if before < LEARNING && (!learning || self.watched >= NOTE_EVERY) {
            g.log.memory.set("state", "reading", &(before + self.watched).to_string());
            self.watched = 0;
        }
        let user = unsafe { libc::getuid() };
        for o in all {
            if o.load {
                self.loaded.push_back(o);
                self.loaded.drain(..self.loaded.len().saturating_sub(LOADED));
                continue;
            }
            let here = space.is_none_or(|own| own == o.space) || !is_container(o.root);
            if here || o.uid == user && self.at_home(&o).is_some() {
                self.judge(g, &o, recent, builds, learning);
            }
        }
        self.settle(g, 2.0);
        let mut text = "keys and passwords read by programs that don't usually".to_string();
        if !self.baits.is_empty() {
            text += "; bait files in place";
        }
        if learning {
            text += &format!("; learning, {} h left", (LEARNING - before - self.watched + 3599) / 3600);
        }
        if self.opens.missed() > 0 {
            text += &format!("; {} missed", self.opens.missed());
        }
        g.log.status(CHECK, text);
    }

    pub fn settle(&mut self, g: &mut Guard, after: f64) {
        let (done, rest) = std::mem::take(&mut self.copied).into_iter().partition(|c| time::awake() - c.since >= after);
        self.copied = rest;
        for c in done {
            let bait = c.key.starts_with("bait ");
                    g.strongly(bait, |g| g.blaming(c.by, |g| g.report(CHECK, &format!("copied {}", c.key), c.text)));
        }
    }

    fn at_home(&self, o: &Open) -> Option<PathBuf> {
        let mut at = PathBuf::from(&o.names[0]);
        o.names[1..].iter().find_map(|folder| {
            at = Path::new(folder).join(&at);
            Some(self.home.join(&at)).filter(|p| fs::metadata(p).is_ok_and(|m| m.ino() == o.inode))
        })
    }

    fn holds_nothing(&self, o: &Open) -> bool {
        const MOST: u64 = 1 << 16;
        let name = o.names[0].as_str();
        if !secrets::may_be_empty(&o.names) {
            return false;
        }
        let is_it = |p: &PathBuf| fs::metadata(p).is_ok_and(|m| m.ino() == o.inode && m.is_file() && m.len() <= MOST);
        let near = || {
            let cwd = fs::read_link(format!("/proc/{}/cwd", o.pid)).ok()?;
            cwd.ancestors().map(|folder| folder.join(name)).find(is_it)
        };
        let on_top = || Some(self.home.join(name)).filter(is_it);
        let Some(path) = self.at_home(o).filter(is_it).or_else(near).or_else(on_top) else { return false };
        fs::read_to_string(path).is_ok_and(|text| !secrets::holds_secret(name, &text))
    }

    fn foreign(&self, o: &Open, kind: Option<Kind>) -> Option<String> {
        let above = |l: &Open| kind != Some(Kind::Browser) && o.parents.contains(&l.pid);
        let is_in = |l: &&Open| l.exe == o.exe && ((l.pid, l.start) == (o.pid, o.start) || above(l));
        self.loaded.iter().rev().find(is_in).map(|l| format!("{}/{}", l.names[1], l.names[0]))
    }

    fn judge(&mut self, g: &mut Guard, o: &Open, recent: &Recent, builds: &Builds, learning: bool) {
        let baited = self.baits.contains(&o.inode) && bait::is_place(&o.names[1], &o.names[0]);
        let kind = classify(&o.names);
        if !baited {
            self.copied.retain(|c| c.pid != o.pid && !o.parents.contains(&c.pid));
            self.others.push_back((o.pid, o.start));
            self.others.drain(..self.others.len().saturating_sub(LOADED));
        }
        if kind.is_none() && !baited {
            return;
        }
        let parents = chain(o.pid, &o.parents, recent);
        let Some(path) = opener(o, recent) else {
            return;
        };
        let path = path.trim_end_matches(" (deleted)").to_string();
        let foreign = self.foreign(o, kind);
        if (secrets::is_own(&path) || g.allowed(&path)) && foreign.is_none() {
            return;
        }
        let file = format!("{}/{}", o.names[1], o.names[0]);
        let suspect = noted(recent, o.pid).cloned().unwrap_or_else(|| Suspect::of(o.pid));
        let above = noted(recent, o.pid).and_then(|s| s.parent.clone()).or_else(|| parents.get(1).map(|p| (*p, programs::name(*p))));
        let family = Family::of(above, recent);
        let installer = family.stranger().map(String::from);
        let key = ways::steady(&path);
        let started = installer.as_ref().map(|i| format!(", started by {i},")).unwrap_or_default();

        if baited {
            let usual = secrets::reads_all(&path) || matches!(file_name(&path), "ssh-add" | "gnome-keyring-daemon");
            if !usual || foreign.is_some() {
                let text = format!("{path}{started} read {file}, a fake key. If that wasn't you searching your files, stop it");
                if secrets::is_copier(&path) && installer.is_none() {
                    if names_it(&suspect, &o.names[0]) && !self.others.contains(&(o.pid, o.start)) {
                        self.copied.push(Copied { since: time::awake(), pid: o.pid, key: format!("bait {key}"), text: text.clone(), by: suspect });
                    }
                    g.note(CHECK, &format!("bait {key}"), text);
                    self.join(g, &parents, &path, Kind::Ssh, &file, secrets::is_copier(&path), recent);
                } else {
                    g.strongly(true, |g| {
                        g.blaming(suspect, |g| {
                            g.would_pause(CHECK, &text);
                            g.report(CHECK, &format!("bait {key}"), text)
                        })
                    });
                }
            }
            return;
        }
        let Some(kind) = kind else { return };
        if self.holds_nothing(o) {
            return;
        }
        if foreign.is_none() && secrets::is_editor_for(&o.names, &path) && is_itself(&path, &parents) {
            return;
        }
        let packaging = || is_packaging(&parents);
        if secrets::is_usual_for(&o.names, kind, &path) || kind == Kind::Hashes && packaging() {
            let Some(code) = foreign.filter(|_| kind != Kind::Agent) else { return };
            let text = format!("{path}, into which {code} was loaded, read {} ({file})", kind.what());
            g.blaming(suspect, |g| {
                g.would_pause(CHECK, &text);
                g.report(CHECK, &format!("loaded {key} {code} {}", kind.what()), text)
            });
            return;
        }
        let disguised = is_elsewhere(&path) && !is_container(o.root);
        let odd = disguised || oddity(&path).is_some() && !suspect.built && !builds.is_own(&path, || Family::of(None, recent));
        if odd || installer.is_some() && kind != Kind::Env {
            let why = if disguised { Some("only passes itself off as that") } else { oddity(&path) };
            let why = why.filter(|_| odd).map(|w| format!(", which {w},")).unwrap_or_default();
            let text = format!("{path}{why}{started} read {} ({file})", kind.what());
            g.blaming(suspect, |g| {
                if installer.is_some() {
                    g.would_pause(CHECK, &text);
                }
                g.report(CHECK, &format!("read {key} {}", kind.what()), text)
            });
            return;
        }
        if kind == Kind::Env {
            return;
        }
        let known = format!("{} {}", without_numbers(&path), kind.what());
        if g.log.memory.get("reads", &known).is_some() {
            return;
        }
        if learning && !secrets::GENERIC.contains(&file_name(&path)) && !connect::is_interpreter(&path) {
            g.log.memory.set("reads", &known, "before");
            return;
        }
        g.note(CHECK, &known, format!("{path} read {} ({file})", kind.what()));
        let itself = || !is_packaged(&path) && !secrets::GENERIC.contains(&file_name(&path)) && Id::of(Path::new(&path)) == Some(o.exe);
        let own = matches!(kind, Kind::Agent | Kind::Extensions) && itself();
        self.join(g, &parents, &path, kind, &file, own || secrets::is_copier(&path), recent);
    }

    #[allow(clippy::too_many_arguments)]
    fn join(&mut self, g: &mut Guard, parents: &[i32], path: &str, kind: Kind, file: &str, only_kept: bool, recent: &Recent) {
        let root = root_of(parents, false);
        let name = identity(root, recent).unwrap_or_else(|| path.into());
        let tale = self.stories.read(root, &name, over_ssh(parents), kind, file, only_kept, time::awake());
        tell(g, root, tale);
    }

    pub fn saw_start(&mut self, g: &mut Guard, pid: i32, parent: i32, path: &str, recent: &Recent) {
        if !story::is_looker(path) {
            return;
        }
        let chain = chain(pid, &[parent], recent);
        if chain.iter().any(|p| BUSY.contains(&programs::name(*p).as_str())) {
            return;
        }
        let root = root_of(&chain, true);
        let Some(name) = identity(root, recent) else { return };
        if g.allowed(&name) || secrets::is_own(&name) {
            return;
        }
        let installed = Family::of(chain.get(1).map(|p| (*p, programs::name(*p))), recent).installer().is_some();
        let odd = installed || oddity(&name).is_some() || over_ssh(&chain);
        let tale = self.stories.looked(root, &name, odd, file_name(path), time::awake());
        tell(g, root, tale);
    }

    pub fn ring(&mut self) -> &mut Ring {
        self.opens.ring()
    }

    pub fn missed(&self) -> u64 {
        self.opens.missed()
    }

    pub fn saw_wiped(&mut self) {
        self.stories.wiped = Some(time::awake());
    }

    pub fn look_at_talkers(&mut self, g: &mut Guard, recent: &Recent) {
        let quiet = self.stories.quiet_ones();
        if quiet.is_empty() {
            return;
        }
        for (pid, to, parents) in connect::talkers(&self.kernel) {
            let all = chain(pid, &parents, recent);
            if let Some(root) = all.iter().find(|p| quiet.contains(p)) {
                let tale = self.stories.talks(*root, to, time::awake());
                tell(g, *root, tale);
            }
        }
    }
}

fn names_it(who: &Suspect, name: &str) -> bool {
    let whole = fs::read(format!("/proc/{}/cmdline", who.pid)).unwrap_or_default();
    let whole = String::from_utf8_lossy(&whole);
    whole.split('\0').chain(who.args.iter().map(String::as_str)).any(|a| file_name(a) == name)
}

fn tell(g: &mut Guard, root: i32, tale: Option<Tale>) {
    let Some(tale) = tale else { return };
    let key = format!("story {}", ways::steady(&tale.key));
    match tale.alert {
        true => g.strongly(true, |g| {
            g.blaming(Suspect::of(root), |g| {
                if tale.pause {
                    g.would_pause(CHECK, &tale.text);
                }
                g.report(CHECK, &key, tale.text)
            })
        }),
        false => g.note(CHECK, &key, tale.text),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Told {
        found: Vec<String>,
        noted: Vec<String>,
        if_sent: bool,
    }

    fn home(name: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!("rasd-home-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        home
    }

    fn reads(name: &str, home: &Path, program: &str, files: &[&str]) -> Told {
        let mut g = Guard::for_test(name);
        g.log.memory.set("state", "reading", "999999");
        let exe = Id { device: 1, inode: 1 };
        let suspect = Suspect { pid: i32::MAX, path: Some(program.into()), file: Some(exe), ..Default::default() };
        let recent = Recent::from([(1, suspect)]);
        let builds = Builds::new(&g);
        let mut r = Reads::new(Path::new("/nonexistent"), home);
        let open = |file: &&str| {
            let path = home.join(file);
            let mut parts = path.to_str().unwrap().rsplit('/');
            let inode = fs::metadata(&path).map_or(1, |m| m.ino());
            let names = std::array::from_fn(|_| parts.next().unwrap_or_default().to_string());
            Open { pid: i32::MAX, start: 1, inode, exe, root: Id::of(Path::new("/")).unwrap(), names, ..Default::default() }
        };
        r.new = Some(files.iter().map(open).collect());
        r.look(&mut g, None, &recent, &builds, 0);
        let to = "9.9.9.9:443".parse().unwrap();
        let if_sent = r.stories.quiet_ones().into_iter().any(|root| r.stories.talks(root, to, time::awake()).is_some_and(|t| t.alert));
        Told { found: g.found(), noted: g.noted(), if_sent }
    }

    #[test]
    fn knows_who_reads_each_file() {
        let home = home("readers");
        for (file, what, usual) in [
            (".docker/config.json", "sign-in tokens", ["/usr/bin/docker", "/usr/libexec/docker/cli-plugins/docker-buildx", "/usr/bin/podman"]),
            (".config/containers/auth.json", "sign-in tokens", ["/usr/bin/podman", "/usr/bin/buildah", "/usr/bin/skopeo"]),
            (".config/git/credentials", "sign-in tokens", ["/usr/bin/git", "/usr/lib/git-core/git", "/usr/lib/git-core/git-credential-store"]),
            (".pgpass", "sign-in tokens", ["/usr/bin/psql", "/usr/lib/postgresql/17/bin/pg_dump", "/usr/bin/pg_restore"]),
            (".my.cnf", "sign-in tokens", ["/usr/bin/mariadb", "/usr/bin/mysql", "/usr/bin/mysqldump"]),
            (".config/rclone/rclone.conf", "sign-in tokens", ["/usr/bin/rclone", "/snap/rclone/1/bin/rclone", "/usr/local/bin/rclone"]),
            (".local/share/kwalletd/kdewallet.kwl", "stored passwords", ["/usr/bin/ksecretd", "/usr/bin/kwalletd6", "/usr/bin/kwalletd5"]),
            (".thunderbird/x.default/logins.json", "stored passwords", ["/usr/lib64/thunderbird/thunderbird", "/usr/lib/thunderbird/thunderbird-bin", "/opt/thunderbird/thunderbird"]),
            (".thunderbird/x.default/key4.db", "stored passwords", ["/usr/lib64/thunderbird/thunderbird", "/usr/lib/thunderbird/thunderbird-bin", "/opt/thunderbird/thunderbird"]),
        ] {
            for program in usual.into_iter().chain(["/usr/bin/restic", "/usr/bin/syncthing"]) {
                let t = reads("reads-usual", &home, program, &[file]);
                assert!(t.found.is_empty() && t.noted.is_empty() && !t.if_sent, "{program} {file}: {:?} {:?}", t.found, t.noted);
            }
            let borrowed = format!("/home/a/bin/{}", file_name(usual[0]));
            for program in ["/usr/bin/python3.13", "/usr/bin/vim", "/usr/bin/curl", "/usr/bin/ssh", &borrowed] {
                let t = reads("reads-others", &home, program, &[file]);
                assert!(t.found.is_empty() && t.if_sent, "{program} {file}: {:?}", t.found);
                assert!(t.noted.iter().any(|n| n.starts_with(&format!("{program} read {what} ("))), "{program} {file}: {:?}", t.noted);
            }
            let odd = reads("reads-odd", &home, "/tmp/x/cat", &[file]);
            assert!(odd.found.iter().any(|f| f.contains(&format!("read {what} ("))), "{file}: {:?}", odd.found);
            let copied = reads("reads-copied", &home, "/usr/bin/cp", &[file]);
            assert!(copied.found.is_empty() && !copied.if_sent && copied.noted.len() == 1, "{file}: {:?}", copied.noted);
        }
        for (program, file) in [
            ("/usr/bin/gh", ".docker/config.json"),
            ("/usr/bin/podman", ".git-credentials"),
            ("/usr/bin/psql", ".netrc"),
            ("/usr/bin/my_print_defaults", ".my.cnf"),
            ("/usr/bin/gpg", ".local/share/kwalletd/kdewallet.kwl"),
            ("/usr/lib/thunderbird/thunderbird", ".local/share/keyrings/login.keyring"),
        ] {
            assert_eq!(reads("reads-strict", &home, program, &[file]).noted.len(), 1, "{program} {file}");
        }
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn an_editor_is_no_cover_for_a_script() {
        let sleeps = |env: &[(&str, &str)]| std::process::Command::new("sleep").arg("60").envs(env.iter().copied()).spawn().unwrap();
        let (mut itself, mut script) = (sleeps(&[]), sleeps(&[("ELECTRON_RUN_AS_NODE", "1")]));
        let ids = [itself.id() as i32, script.id() as i32];
        let path = programs::exe(ids[0]).unwrap();
        while ids.iter().any(|p| programs::exe(*p).as_ref() != Some(&path)) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let me = std::process::id() as i32;
        let is = |parents: &[i32]| is_itself(&path, parents);
        let told = [is(&[ids[0], me]), is(&[ids[1], ids[0], me]), is(&[ids[1], me, ids[0]]), is(&[ids[1]]), is(&[i32::MAX, ids[0]]), is(&[])];
        for child in [&mut itself, &mut script] {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert_eq!(told, [true, true, false, false, false, false]);
    }

    #[test]
    fn a_copy_of_all_settings_stays_quiet() {
        let home = home("settings");
        let all = [".docker/config.json", ".config/containers/auth.json", ".config/git/credentials", ".config/rclone/rclone.conf", ".pgpass", ".my.cnf", ".netrc"];
        let t = reads("reads-settings", &home, "/usr/bin/cp", &all);
        assert!(t.found.is_empty() && !t.if_sent && t.noted.len() == 1, "{:?} {:?}", t.found, t.noted);
        let t = reads("reads-sweep", &home, "/usr/bin/python3.13", &[".docker/config.json", ".local/share/kwalletd/kdewallet.kwl"]);
        assert_eq!(t.found, ["/usr/bin/python3.13 read sign-in tokens (.docker/config.json) and stored passwords (kwalletd/kdewallet.kwl). If you didn't expect that, stop it and change what it read"]);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn passes_over_files_without_a_secret() {
        let home = home("empty");
        for d in [".docker", ".config/containers", ".codex"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        for (file, text, noted) in [
            (".docker/config.json", r#"{"auths": {"a.example": {}}, "credsStore": "secretservice"}"#, 0),
            (".docker/config.json", r#"{"auths": {"a.example": {"auth": "YTpi"}}}"#, 1),
            (".config/containers/auth.json", r#"{"auths": {}}"#, 0),
            (".config/containers/auth.json", r#"{"auths": {"a.example": {"auth": "YTpi"}}}"#, 1),
            (".codex/auth.json", r#"{"OPENAI_API_KEY": "made-up"}"#, 1),
            (".my.cnf", "[client]\nuser = a\n", 0),
            (".my.cnf", "[client]\npassword = a\n", 1),
        ] {
            fs::write(home.join(file), text).unwrap();
            assert_eq!(reads("reads-empty", &home, "/usr/bin/python3.13", &[file]).noted.len(), noted, "{file} {text}");
        }
        fs::remove_dir_all(home).unwrap();
    }
}
