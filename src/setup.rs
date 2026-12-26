//! What `rasd setup` can turn on and off: what each part is for, whether it is on, and the commands
//! that change it. `ui::setup` asks about them on the screen, and [`plain`] in text.
//!
//! A new part goes into [`parts`]. Everything else follows from what it says there.

use crate::agent::{self, Choice};
use crate::audit;
use crate::guard::defend;
use crate::guard::{bait, opens, pause};
use crate::kernel;
use crate::net::counters::Counters;
use crate::store::{Store, default_dir};
use crate::time;
use crate::vet;
use crate::ways::firewall;
use std::io::IsTerminal;
use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::process::CommandExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PROGRAMS: [&str; 4] = ["rasd", "rasd-recorder", "rasd-setup", "rasd-vet"];
const RECORDER: &str = include_str!("../contrib/rasd-recorder.service");
const STEADY: &str = include_str!("../contrib/rasd-guard@.service");
const KERNEL: &str = include_str!("../contrib/rasd-setup@.service");
const RULES_SERVICE: &str = include_str!("../contrib/rasd-firewall@.service");
const RULES_TIMER: &str = include_str!("../contrib/rasd-firewall@.timer");
/// Where the copies that belong to root are put. They are never taken as the newest.
const ROOTS_BIN: &str = "/usr/local/bin";
const STEADY_UNIT: &str = "/etc/systemd/system/rasd-guard@.service";
/// Where the guard that is hard to stop has its programs. It is not on the path, so that `rasd` is
/// always the person's own, which updates reach.
const STEADY_BIN: &str = "/usr/local/lib/rasd";
const VET: &str = include_str!("../contrib/rasd-vet.service");
const NAMES: &str = include_str!("../contrib/49-rasd.rules");
const RULE: &str = "/etc/polkit-1/rules.d/49-rasd.rules";
/// All that root's parts put anywhere, for when one of them is off but left something.
const LEFT: [&str; 12] = [
    "/etc/systemd/system/rasd-setup@.service",
    "/etc/systemd/system/rasd-firewall@.service",
    "/etc/systemd/system/rasd-firewall@.timer",
    STEADY_UNIT,
    "/etc/systemd/system/rasd-vet.service",
    STEADY_BIN,
    "/usr/local/bin/rasd-setup",
    "/usr/local/bin/rasd-vet",
    "/usr/local/bin/rasd-recorder",
    "/usr/local/bin/rasd",
    "/etc/rasd",
    RULE,
];
const RESOLVED: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    On,
    Off,
    /// On, but from an older version of Rasd. Turning it on again brings it up to date.
    Old,
    /// On, and nothing that can be changed here.
    Fixed(String),
    /// Can't be had on this computer, and why.
    Missing(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Work {
    Run(Vec<String>),
    /// Starts something that goes on by itself, also when the terminal is closed.
    Start(Vec<String>),
    /// Writes a file, and makes its folder.
    Write(String, String),
}

impl Work {
    fn run(command: &[&str]) -> Work {
        Work::Run(command.iter().map(|s| s.to_string()).collect())
    }

    /// What it does, line by line, with what a file gets. Comments are left out of files.
    pub fn lines(&self) -> (String, Vec<String>) {
        let inside = match self {
            Work::Write(_, text) => text.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with(['#', '/'])).map(String::from).collect(),
            _ => Vec::new(),
        };
        (self.text(), inside)
    }

    /// How it is shown to people.
    pub fn text(&self) -> String {
        match self {
            Work::Run(command) | Work::Start(command) => command.iter().map(|w| quote(w)).collect::<Vec<_>>().join(" "),
            Work::Write(path, _) => format!("write {}", quote(path)),
        }
    }

    /// The same for a shell.
    fn script(&self) -> String {
        match self {
            Work::Run(_) => self.text(),
            Work::Start(_) => format!("setsid -f {} >/dev/null 2>&1", self.text()),
            Work::Write(path, text) => {
                let folder = Path::new(path).parent().map_or_else(String::new, |f| f.display().to_string());
                format!("mkdir -p {} && printf %s {} > {}", quote(&folder), quote(text), quote(path))
            }
        }
    }

    /// Keeps what is about to be written into the guard's settings, so that the guard can tell
    /// its own setup from somebody else's change.
    fn keep(&self) {
        let Work::Write(path, text) = self else { return };
        if path == agent::SETTINGS
            && let Some(dir) = crate::store::default_dir()
        {
            // Without it the guard only tells of one change too many.
            let _ = fs::create_dir_all(&dir).and_then(|()| fs::write(dir.join(agent::WRITTEN), text));
        }
    }

    fn do_it(&self) -> Result<(), String> {
        self.keep();
        match self {
            Work::Write(path, text) => {
                let path = Path::new(path);
                let made = path.parent().map_or(Ok(()), fs::create_dir_all);
                made.and_then(|()| fs::write(path, text)).map_err(|e| format!("{}: {e}", path.display()))
            }
            Work::Start(command) => {
                let mut start = Command::new(&command[0]);
                start.args(&command[1..]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
                // SAFETY: setsid may be called between fork and exec.
                unsafe {
                    start.pre_exec(|| {
                        libc::setsid();
                        Ok(())
                    })
                };
                let started = start.spawn().map(|mut child| {
                    // Or it stays as a zombie for as long as Rasd is open.
                    std::thread::spawn(move || child.wait());
                });
                started.map_err(|e| format!("{}: {e}", command[0]))
            }
            Work::Run(command) => {
                let out = Command::new(&command[0]).args(&command[1..]).stdin(Stdio::null()).output();
                let out = out.map_err(|e| format!("{}: {e}", command[0]))?;
                match out.status.success() {
                    true => Ok(()),
                    false => Err(last_line(&out.stderr).unwrap_or_else(|| format!("{} didn't succeed", command[0]))),
                }
            }
        }
    }
}

fn last_line(text: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(text);
    text.lines().map(str::trim).rfind(|l| !l.is_empty()).map(String::from)
}

/// A word as a shell needs it.
fn quote(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+=:@,%".contains(c);
    match !word.is_empty() && word.chars().all(plain) {
        true => word.into(),
        false => format!("'{}'", word.replace('\'', "'\\''")),
    }
}

pub struct Part {
    /// Used in messages between the parts of a script, so only letters.
    pub id: &'static str,
    pub name: &'static str,
    /// What it brings, in a few words.
    pub gives: &'static str,
    pub question: &'static str,
    pub what: &'static str,
    /// What it takes, in a few words each.
    pub needs: &'static [&'static str],
    /// What is missing if it stays off.
    pub without: &'static str,
    pub root: bool,
    /// Whether it is of no use without the programs that the first part installs.
    pub runs: bool,
    /// What most people want.
    pub usual: bool,
    pub state: State,
    pub on: Vec<Work>,
    pub off: Vec<Work>,
}

impl Part {
    pub fn is_on(&self) -> bool {
        matches!(self.state, State::On | State::Old | State::Fixed(_))
    }

    pub fn can_change(&self) -> bool {
        matches!(self.state, State::On | State::Old | State::Off)
    }

    pub fn work(&self, on: bool) -> &[Work] {
        if on { &self.on } else { &self.off }
    }
}

pub struct Place {
    home: PathBuf,
    user: String,
    /// Where the program that runs now is.
    here: PathBuf,
    /// Where the programs are once this is done.
    bin: PathBuf,
}

fn on_path(dir: &Path) -> bool {
    env::var_os("PATH").is_some_and(|p| env::split_paths(&p).any(|d| d == dir))
}

/// The folder whose programs are set up. That is the one of the copy that runs, unless it is root's:
/// that one may lack some of them or be older, so that the person's own install is taken, if any.
fn source(here: &Path, home: &Path) -> PathBuf {
    if here != Path::new(ROOTS_BIN) {
        return here.into();
    }
    let complete = |d: &PathBuf| PROGRAMS.iter().all(|p| d.join(p).is_file());
    let changed = |d: &PathBuf| fs::metadata(d.join("rasd")).and_then(|m| m.modified()).ok();
    [".cargo/bin", ".local/bin"].map(|d| home.join(d)).into_iter().filter(complete).max_by_key(changed).unwrap_or_else(|| here.into())
}

/// Whether the guard that is hard to stop runs another version than this one.
pub fn guard_is_old() -> bool {
    let unit = fs::read_to_string(STEADY_UNIT).unwrap_or_default();
    let theirs = unit.lines().find_map(|l| l.strip_prefix("ExecStart="));
    let mine = env::current_exe().ok().map(|p| p.with_file_name("rasd-recorder"));
    mine.zip(theirs).is_some_and(|(a, b)| fs::read(a).ok().zip(fs::read(b).ok()).is_some_and(|(a, b)| a != b))
}

/// Copies a program that root is to run, unless it is that very file already.
fn copy_for_root(from: &str, to: &str) -> Option<Work> {
    let same = fs::canonicalize(from).ok().zip(fs::canonicalize(to).ok()).is_some_and(|(a, b)| a == b);
    (!same).then(|| Work::run(&["install", "-Dm755", from, to]))
}

/// What a failure means and what to do now. `why` is the error itself, which is shown with it.
pub fn explain(id: &str, why: &str) -> String {
    let unit = match id {
        "recorder" => "--user -u rasd-recorder",
        "network" => "-u 'rasd-setup@*'",
        "firewall" => "-u 'rasd-firewall@*'",
        "steady" => "-u 'rasd-guard@*'",
        "vet" => "-u rasd-vet",
        _ => "-e",
    };
    let has = |words: &[&str]| words.iter().any(|w| why.contains(w));
    match () {
        _ if has(&["root wasn't given"]) => "Root wasn't given, so nothing changed. Run rasd setup again and type your password.".into(),
        _ if has(&["neither sudo nor doas"]) => "Install sudo or doas, then run rasd setup again.".into(),
        _ if has(&["programs weren't installed"]) => "It was not tried. Fix Programs first, then run rasd setup again.".into(),
        _ if has(&["No space left"]) => "The disk is full. Free some space, then run rasd setup again.".into(),
        _ if has(&["Read-only file system", "Permission denied"]) => "It may not write there. Check that folder, then run rasd setup again.".into(),
        _ if has(&["cannot stat", "No such file"]) => "A file it needs is missing. Install Rasd again, then run rasd setup.".into(),
        _ if has(&["Job for", "Failed to ", "Unit "]) => format!("Its service didn't start. journalctl {unit} says why."),
        _ => "A command failed. Run rasd setup again. If it fails the same way, report this error.".into(),
    }
}

fn succeeds(command: &[&str]) -> bool {
    let quiet = Command::new(command[0]).args(&command[1..]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    quiet.is_ok_and(|s| s.success())
}

/// Whether the recorder runs for this user.
fn is_recording() -> bool {
    default_dir().is_some_and(|dir| Store::open(dir).is_recording())
}

impl Place {
    pub fn find() -> Result<Place, String> {
        // SAFETY: reads who runs this.
        if unsafe { libc::geteuid() } == 0 {
            return Err("Run rasd setup as yourself. It asks for root where it needs it".into());
        }
        let home = PathBuf::from(env::var_os("HOME").filter(|h| !h.is_empty()).ok_or("HOME isn't set")?);
        let user = env::var("USER").or_else(|_| env::var("LOGNAME")).map_err(|_| "USER isn't set")?;
        // It ends up in a rule and in commands that root reads.
        if user.is_empty() || user.starts_with('-') || !user.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
            return Err(format!("Unexpected user name {user:?}"));
        }
        let exe = env::current_exe().map_err(|e| e.to_string())?;
        let runs = exe.parent().ok_or("Can't tell where rasd is")?;
        let here = source(runs, &home);
        let bin = if here != runs || on_path(&here) { here.clone() } else { home.join(".local/bin") };
        Ok(Place { home, user, here, bin })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    /// What to type so that the shell finds the programs, if it doesn't yet.
    pub fn path_hint(&self) -> Option<String> {
        if on_path(&self.bin) || !self.bin.join("rasd").exists() {
            return None;
        }
        let dir = self.bin.display();
        Some(match env::var("SHELL").is_ok_and(|s| s.ends_with("/fish")) {
            true => format!("fish_add_path {dir}"),
            false => format!("export PATH=\"{dir}:$PATH\""),
        })
    }

    #[cfg(test)]
    pub fn made_up() -> Place {
        let [home, here, bin] = ["/nowhere", "/nowhere/unpacked", "/nowhere/bin"].map(PathBuf::from);
        Place { home, user: "sam".into(), here, bin }
    }

    /// Whether the installed program is the one that comes with this.
    fn is_same(&self, name: &str) -> bool {
        let [a, b] = [&self.here, &self.bin].map(|d| d.join(name));
        let size = |p: &Path| fs::metadata(p).map(|m| m.len()).ok();
        size(&a).is_some() && size(&a) == size(&b) && fs::read(a).ok() == fs::read(b).ok()
    }

    /// Whether the recorder runs since before its program was replaced. Which file it runs can't be
    /// asked, as it keeps that to itself.
    fn recorder_is_old(&self) -> bool {
        let shown = Command::new("systemctl").args(["--user", "show", "--timestamp=unix", "-P", "ExecMainStartTimestamp", "rasd-recorder"]).output();
        let since = shown.ok().and_then(|o| String::from_utf8_lossy(&o.stdout).trim().strip_prefix('@')?.parse::<i64>().ok());
        let placed = fs::metadata(self.bin.join("rasd-recorder")).map(|m| m.ctime()).ok();
        since.zip(placed).is_some_and(|(since, placed)| placed > since)
    }

    fn recorder_unit(&self) -> PathBuf {
        let config = env::var_os("XDG_CONFIG_HOME").filter(|c| !c.is_empty());
        config.map_or_else(|| self.home.join(".config"), PathBuf::from).join("systemd/user/rasd-recorder.service")
    }

    /// Whether the programs are where the other parts take them from.
    pub fn is_installed(&self) -> bool {
        PROGRAMS.iter().all(|p| self.bin.join(p).exists())
    }

    /// Everything that can be set up, in the order in which it is asked.
    pub fn parts(&self) -> Vec<Part> {
        let bin = |name: &str| self.bin.join(name).display().to_string();
        let systemd = Path::new("/run/systemd/system").exists();
        let without_systemd = || State::Missing("This computer doesn't use systemd".into());

        let programs = {
            let here = |name: &str| self.here.join(name).display().to_string();
            let mut on = vec!["install".to_string(), "-Dm755".into(), "-t".into(), self.bin.display().to_string()];
            on.extend(PROGRAMS.map(here));
            let mut on = vec![Work::Run(on)];
            if is_recording() && succeeds(&["systemctl", "--user", "is-active", "rasd-recorder"]) {
                // So that it is the new one that runs.
                on.push(Work::run(&["systemctl", "--user", "restart", "rasd-recorder"]));
            }
            let missing = PROGRAMS.iter().find(|p| !self.here.join(p).exists());
            Part {
                id: "programs",
                name: "Programs",
                gives: "type rasd anywhere",
                question: "Install the programs?",
                what: "Copies Rasd into your home, so that you can type rasd anywhere. It replaces an older version.",
                needs: &["12 MB in ~/.local/bin"],
                without: "Rasd only runs from the folder it is in now, and the rest can't be set up.",
                root: false,
                runs: false,
                usual: true,
                state: match missing {
                    _ if self.here == self.bin || PROGRAMS.iter().all(|p| self.is_same(p)) => State::Fixed(format!("Installed in {}", self.bin.display())),
                    Some(name) => State::Missing(format!("{name} isn't next to rasd in {}", self.here.display())),
                    None if self.is_installed() => State::Old,
                    None => State::Off,
                },
                on,
                off: Vec::new(),
            }
        };

        let recorder = {
            let unit = self.recorder_unit().display().to_string();
            // systemd reads % and quotes in this line as its own.
            let text = RECORDER.replace("%h/.cargo/bin/rasd-recorder", &format!("\"{}\"", bin("rasd-recorder").replace('%', "%%")));
            let enabled = systemd && succeeds(&["systemctl", "--user", "is-enabled", "rasd-recorder"]);
            let steady = systemd && succeeds(&["systemctl", "is-enabled", &format!("rasd-guard@{}", self.user)]);
            Part {
                id: "recorder",
                name: "History and alerts",
                gives: "the past of every app, and the guard",
                question: "Record in the background?",
                what: "A small recorder notes once a second what each app uses, and keeps it for years. It also runs the \
                       guard, which tells you when something risky happens.",
                needs: &["5 MB of memory", "1% of one CPU thread", "70 MB of disk in 20 years"],
                without: "Rasd shows what happens now, but has no past and no alerts.",
                root: false,
                runs: true,
                usual: true,
                state: match is_recording() {
                    _ if steady => State::Fixed("It runs as a service that only root can stop".into()),
                    true if enabled && self.recorder_is_old() => State::Old,
                    true if enabled => State::On,
                    true => State::Fixed("A recorder that you started yourself is running".into()),
                    false if systemd => State::Off,
                    false => without_systemd(),
                },
                on: vec![
                    Work::Write(unit, text),
                    Work::run(&["systemctl", "--user", "daemon-reload"]),
                    Work::run(&["systemctl", "--user", "enable", "rasd-recorder"]),
                    Work::run(&["systemctl", "--user", "restart", "rasd-recorder"]),
                ],
                off: vec![Work::run(&["systemctl", "--user", "disable", "--now", "rasd-recorder"])],
            }
        };

        let last = default_dir().and_then(|dir| audit::last(&dir));
        let scan = Part {
            id: "scan",
            name: "First scan",
            gives: "weak spots and odd things that are here already",
            question: "Scan the system once?",
            what: "The guard tells what changes from now on. This looks at what is here already: accounts, SSH, private keys, \
                   startup files, programs with root's rights and system files that were changed. It only reads.",
            needs: &["a minute or more in the background"],
            without: "What is wrong already isn't told. You can scan at any time with rasd audit.",
            root: false,
            runs: true,
            usual: true,
            state: match last {
                Some((ts, found)) => State::Fixed(format!("Scanned {}: {found}. rasd audit last shows it", time::format(ts))),
                None => State::Off,
            },
            on: vec![Work::Start([&bin("rasd"), "audit", "--brief"].map(String::from).into())],
            off: Vec::new(),
        };

        let timer = format!("rasd-firewall@{}.timer", self.user);
        let timed = systemd && succeeds(&["systemctl", "is-enabled", &timer]);
        // The same program serves the network per app part.
        let helper = "/usr/local/bin/rasd-setup";
        // Held against the one that comes with this, which the first part installs before these run.
        let current = [self.here.join("rasd-setup"), bin("rasd-setup").into()].iter().find_map(|p| fs::read(p).ok()).is_none_or(|b| fs::read(helper).is_ok_and(|a| a == b));

        // The firewall part runs the same program, so it stays while that one is on.
        let mut remove = vec!["rm", "-f", "/etc/systemd/system/rasd-setup@.service"];
        remove.extend((!timed).then_some(helper));

        let network = {
            let unit = "/etc/systemd/system/rasd-setup@.service";
            let service = format!("rasd-setup@{}", self.user);
            let counters = Counters::new(kernel::DIR);
            let on = counters.is_on();
            let other = !on && counters.is_for_another();
            // An older version's part in the kernel tells less.
            let old = on && (!opens::sees_all(Path::new(kernel::DIR)) || !current);
            Part {
                id: "network",
                name: "Network per app",
                gives: "which app sends and receives what, and who reads your keys",
                question: if old { "Update Rasd's part in the kernel?" } else { "Count network use per app?" },
                what: "Only the kernel sees which app sends what, every program that starts, and who reads files with keys or changes what starts programs. \
                       A few small eBPF programs keep note there. They are loaded each time the computer starts, and nothing keeps running as root.",
                needs: &["4 KB of kernel memory per process"],
                without: "There is no network use per app, the guard misses programs that end within a second, and it doesn't \
                          see keys being read.",
                root: true,
                runs: true,
                usual: true,
                state: match () {
                    _ if on && !old => State::On,
                    _ if old => State::Old,
                    _ if other => State::Missing("It counts for another user of this computer".into()),
                    _ if !systemd => without_systemd(),
                    _ if !Path::new("/sys/kernel/btf/vmlinux").exists() => State::Missing("This kernel has no BTF, which it needs".into()),
                    _ => State::Off,
                },
                // Owned by root, so that nothing running as the user can replace a program that root runs.
                on: copy_for_root(&bin("rasd-setup"), helper).into_iter().chain([
                    Work::Write(unit.into(), KERNEL.into()),
                    Work::run(&["systemctl", "daemon-reload"]),
                    Work::run(&["systemctl", "enable", &service]),
                    Work::run(&["systemctl", "restart", &service]),
                ]).collect(),
                off: vec![
                    Work::run(&["systemctl", "disable", "--now", &service]),
                    Work::run(&remove),
                ],
            }
        };

        let firewall = {
            let service = "/etc/systemd/system/rasd-firewall@.service";
            let timer_unit = "/etc/systemd/system/rasd-firewall@.timer";
            Part {
                id: "firewall",
                name: "Firewall",
                gives: "whether others can reach your open ports",
                question: "Tell which ports the firewall blocks?",
                what: "Only root can read the firewall's rules. A timer reads them once a minute, leaves them for you to \
                       read, and exits. Rasd then shows each open port as open or blocked. It changes no rule.",
                needs: &["your password", "one short program as root each minute"],
                without: "Open ports show as unknown, as nothing tells whether the firewall lets others in.",
                root: true,
                runs: true,
                usual: true,
                state: match () {
                    _ if !systemd => without_systemd(),
                    _ if timed && current => State::On,
                    _ if timed => State::Old,
                    _ => State::Off,
                },
                on: copy_for_root(&bin("rasd-setup"), helper).into_iter().chain([
                    Work::Write(service.into(), RULES_SERVICE.into()),
                    Work::Write(timer_unit.into(), RULES_TIMER.into()),
                    Work::run(&["systemctl", "daemon-reload"]),
                    Work::run(&["systemctl", "enable", &timer]),
                    Work::run(&["systemctl", "restart", &timer]),
                    Work::run(&["systemctl", "start", &format!("rasd-firewall@{}.service", self.user)]),
                ]).collect(),
                off: vec![
                    Work::run(&["systemctl", "disable", "--now", &timer]),
                    Work::run(&["rm", "-f", service, timer_unit, firewall::RULES]),
                ],
            }
        };

        let steady = {
            let unit = STEADY_UNIT;
            let service = format!("rasd-guard@{}", self.user);
            let [recorder, rasd] = ["rasd-recorder", "rasd"].map(|p| format!("{STEADY_BIN}/{p}"));
            // Where older versions put them, on the path, where they hid the newer `rasd`. They stay
            // if that is where the person's own programs are.
            let before: Vec<String> = ["rasd-recorder", "rasd"].map(|p| format!("{ROOTS_BIN}/{p}")).into_iter().filter(|_| self.bin != Path::new(ROOTS_BIN)).collect();
            let remove = |files: &[&String]| (!files.is_empty()).then(|| Work::Run(["rm", "-f"].into_iter().chain(files.iter().map(|f| f.as_str())).map(String::from).collect()));
            let enabled = systemd && succeeds(&["systemctl", "is-enabled", &service]);
            let same = fs::read(bin("rasd-recorder")).ok().is_none_or(|b| fs::read(&recorder).is_ok_and(|a| a == b));
            let user = format!("--machine={}@.host", self.user);
            Part {
                id: "steady",
                name: "Hard to stop",
                gives: "a guard that only root can turn off",
                question: if enabled { "Update the guard that runs as a service?" } else { "Make the guard hard to stop?" },
                what: "Malware that runs as you could switch the recorder off, or put another program in its place. This runs \
                       a copy that belongs to root as a system service, still under your name. It starts again if it is \
                       killed or frozen, and its alerts also go to a journal that only root can change.",
                needs: &["your password, also for each update"],
                without: "The guard can tell that it was switched off, but not keep it from happening.",
                root: true,
                runs: true,
                usual: false,
                state: match () {
                    _ if !systemd => without_systemd(),
                    _ if enabled && same => State::On,
                    _ if enabled => State::Old,
                    _ => State::Off,
                },
                on: [copy_for_root(&bin("rasd-recorder"), &recorder), copy_for_root(&bin("rasd"), &rasd)].into_iter().flatten().chain([
                    Work::Write(unit.into(), STEADY.into()),
                    // It fails where there was none, which is as good.
                    Work::run(&["sh", "-c", &format!("systemctl --user {} disable --now rasd-recorder || true", quote(&user))]),
                    Work::run(&["systemctl", "daemon-reload"]),
                    Work::run(&["systemctl", "enable", &service]),
                    Work::run(&["systemctl", "restart", &service]),
                ]).chain(remove(&before.iter().collect::<Vec<_>>())).collect(),
                off: [Work::run(&["systemctl", "disable", "--now", &service])]
                    .into_iter()
                    .chain(remove(&[&unit.to_string(), &recorder, &rasd].into_iter().chain(&before).collect::<Vec<_>>()))
                    .chain([Work::run(&["sh", "-c", &format!("systemctl --user {} enable --now rasd-recorder || true", quote(&user))])])
                    .collect(),
            }
        };

        let bait = Part {
            id: "bait",
            name: "Bait files",
            gives: "a fake key that gives away whoever looks for keys",
            question: "Put two fake keys in your home folder?",
            what: "~/.ssh/id_rsa.old and ~/.aws/credentials.bak look like keys and open nothing. Nothing has a reason to \
                   read them, so the guard tells at once of a program that does. It needs the network per app part.",
            needs: &["two small files"],
            without: "A thief of keys is only noticed by what they read and where they send it.",
            root: false,
            runs: true,
            usual: true,
            state: match bait::seem_placed(&self.home) {
                true => State::On,
                false => State::Off,
            },
            on: vec![Work::run(&[&bin("rasd"), "bait", "on"])],
            off: vec![Work::run(&[&bin("rasd"), "bait", "off"])],
        };

        let names = {
            let process = std::process::id().to_string();
            let check = ["pkcheck", "--action-id", "org.freedesktop.resolve1.subscribe-query-results", "--process", &process];
            Part {
                id: "names",
                name: "Names of hosts",
                gives: "github.com next to its address",
                question: "Show names instead of addresses?",
                what: "Connections show addresses. With this, the recorder hears which names your computer looks up, and \
                       shows github.com next to its address. The rule lets every program that runs as you hear them.",
                needs: &["one polkit rule, written by root"],
                without: "Connections only show addresses.",
                root: true,
                runs: true,
                usual: false,
                state: match () {
                    _ if !Path::new(RESOLVED).exists() => State::Missing("It needs systemd-resolved, which isn't running".into()),
                    // Older ones don't have the folder, and read no rules like this one.
                    _ if Path::new(RULE).parent().is_some_and(|d| matches!(d.try_exists(), Ok(false))) => {
                        State::Missing("It needs polkit 0.106 or later, which isn't installed".into())
                    }
                    _ if succeeds(&check) => State::On,
                    _ => State::Off,
                },
                on: vec![Work::Write(RULE.into(), NAMES.replace("\"USER\"", &format!("\"{}\"", self.user)))],
                off: vec![Work::run(&["rm", "-f", RULE])],
            }
        };

        let vet = {
            let unit = "/etc/systemd/system/rasd-vet.service";
            Part {
                id: "vet",
                name: "Downloaded scripts",
                gives: "stops curl … | bash if it's malware",
                question: "Check curl … | bash before it runs?",
                what: "Holds a shell that is about to run what curl or wget sends, reads the whole script, and stops it if \
                       it does what malware does. The rest of Rasd only warns. This is the one part that stops something.",
                needs: &["a service that keeps running as root", "2.5 MB of memory"],
                without: "The guard still tells you about piped downloads that it reads in packages.",
                root: true,
                runs: true,
                usual: false,
                state: match () {
                    _ if vet::is_on(Path::new(vet::DIR)) => State::On,
                    _ if !systemd => without_systemd(),
                    _ => State::Off,
                },
                on: copy_for_root(&bin("rasd-vet"), "/usr/local/bin/rasd-vet").into_iter().chain([
                    Work::Write(unit.into(), VET.into()),
                    Work::run(&["systemctl", "daemon-reload"]),
                    Work::run(&["systemctl", "enable", "rasd-vet"]),
                    Work::run(&["systemctl", "restart", "rasd-vet"]),
                ]).collect(),
                off: vec![
                    Work::run(&["systemctl", "disable", "--now", "rasd-vet"]),
                    Work::run(&["rm", "-f", unit, "/usr/local/bin/rasd-vet"]),
                ],
            }
        };
        let pausing = {
            let switch = pause::SWITCH;
            Part {
                id: "pause",
                name: "Pause and ask",
                gives: "stops what encrypts or deletes your files",
                question: "Pause a program that destroys many files?",
                what: "A program that deletes or encrypts 100 or more of your older files within a minute is paused with all \
                       that it started, and Rasd asks whether it may go on. What you delete by hand, package managers and \
                       system services are never paused. It needs the network per app part.",
                needs: &["one file, written by root"],
                without: "The guard only warns. rasd alerts paused shows what it would have paused.",
                root: true,
                runs: true,
                usual: false,
                state: if pause::is_on() { State::On } else { State::Off },
                on: vec![Work::Write(switch.into(), pause::ON.into())],
                off: vec![Work::run(&["rm", "-f", switch])],
            }
        };
        let mut all = vec![programs, recorder, scan, network, firewall, bait, steady, names, vet, pausing, self.agent()];
        // A copy of Rasd that came without one of the programs can't set up what needs it.
        for part in all.iter_mut().filter(|p| matches!(p.state, State::Off | State::Old)) {
            let needs: &[&str] = match part.id {
                "network" | "firewall" => &["rasd-setup"],
                "steady" => &["rasd", "rasd-recorder"],
                "vet" => &["rasd-vet"],
                _ => &[],
            };
            if let Some(lost) = needs.iter().find(|n| ![&self.here, &self.bin].iter().any(|d| d.join(n).exists())) {
                part.state = State::Missing(format!("{lost} isn't installed. Install Rasd again, then run rasd setup"));
            }
        }
        all
    }

    /// Who can be chosen to look at alerts: a program of your own if one is set, the installed
    /// agents, and nobody.
    pub fn offers(&self) -> Vec<Offer> {
        let now = Choice::current();
        let settings = agent::read_settings();
        let offer = |name: String, current: bool, choice: Choice| Offer {
            name,
            current,
            nobody: matches!(choice, Choice::Nothing),
            own: None,
            work: vec![Work::Write(agent::SETTINGS.into(), choice.written_into(&settings))],
        };
        let mut all = Vec::new();
        for (a, program) in agent::found(&self.home) {
            let session = match &now {
                Choice::Agent { agent, session, .. } if agent.id == a.id => Some(session.clone()),
                _ => None,
            };
            let choice = Choice::Agent { agent: a, program, session: session.clone().flatten() };
            all.push(offer(a.name.into(), session.is_some(), choice));
        }
        // A command of your own is typed in. One that is set already can be kept or changed.
        let set = matches!(now, Choice::Command(_));
        let mut own = offer("Your command".into(), set, now.clone());
        own.own = Some(if set { now.text() } else { String::new() });
        if !set {
            own.work = Vec::new();
        }
        all.push(own);
        let nobody = !all.iter().any(|o| o.current);
        all.push(offer("Nobody".into(), nobody, Choice::Nothing));
        all
    }

    /// The part that lets an agent look at alerts.
    fn agent(&self) -> Part {
        let offers = self.offers();
        let now = offers.iter().find(|o| o.current);
        Part {
            id: "agent",
            name: "Your agent",
            gives: "investigates each alert for you",
            question: "Let an agent look at alerts?",
            what: "An AI agent can investigate each alert, and tell you whether it is harmful and how to recover. \
                   What it looks at goes to the company behind its model.",
            needs: &["one setting, written by root"],
            without: "Alerts are shown and listed. rasd agent can set this up later.",
            root: true,
            runs: true,
            usual: false,
            state: match now {
                Some(o) if !o.nobody => State::On,
                _ => State::Off,
            },
            on: offers.iter().find(|o| !o.nobody && !o.work.is_empty()).map_or_else(Vec::new, |o| o.work.clone()),
            off: offers.last().map_or_else(Vec::new, |o| o.work.clone()),
        }
    }
}

/// One of those that can look at alerts, and what choosing it does.
pub struct Offer {
    pub name: String,
    /// Whether it is the one that is set.
    pub current: bool,
    pub nobody: bool,
    /// For a command of your own: the one that is set, or nothing yet.
    pub own: Option<String>,
    /// Empty until a command of your own is typed.
    pub work: Vec<Work>,
}

/// Whether a choice to turn a part on is made needless by another: the guard that is hard to stop
/// is the recorder too, and the one of your own would be told of as a new service.
pub fn covered<'a>(id: &str, chosen: impl IntoIterator<Item = (&'a str, bool)>) -> bool {
    id == "recorder" && chosen.into_iter().any(|c| c == ("steady", true))
}

/// Does what needs no root, one after the other, up to the first that fails.
pub fn work(all: &[Work]) -> Result<(), String> {
    all.iter().try_for_each(Work::do_it)
}

/// What asks for the password.
pub fn asker() -> Option<&'static str> {
    let dirs: Vec<PathBuf> = env::var_os("PATH").map(|p| env::split_paths(&p).collect()).unwrap_or_default();
    ["sudo", "doas"].into_iter().find(|name| dirs.iter().any(|d| d.join(name).exists()))
}

/// One script for all parts that need root, so that the password is asked for once. A part that fails
/// doesn't keep the others from being done.
fn script(jobs: &[(&str, &[Work])]) -> String {
    let mut out = String::from("umask 022\n");
    for (id, works) in jobs {
        let lines: String = works.iter().map(|w| format!("{} &&\n", w.script())).collect();
        out += &format!("why=$( {{ {lines}:; }} 2>&1 >/dev/null ) && echo 'rasd {id} ok' || echo \"rasd {id} failed $(echo \"$why\" | tail -n1)\"\n");
    }
    out
}

/// Does what needs root. The terminal has to be free for the password.
pub fn work_as_root(jobs: &[(&str, &[Work])]) -> Vec<Result<(), String>> {
    jobs.iter().flat_map(|j| j.1).for_each(Work::keep);
    let all = |why: &str| jobs.iter().map(|_| Err(why.to_string())).collect();
    let Some(asker) = asker() else { return all("neither sudo nor doas is installed") };
    // In the arguments, and not as input, as the password may come from there.
    let out = Command::new(asker).args(["sh", "-c", &script(jobs)]).stderr(Stdio::inherit()).stdin(Stdio::inherit()).output();
    let text = match out {
        Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
        Err(e) => return all(&format!("{asker}: {e}")),
    };
    let find = |id: &str| text.lines().find_map(|l| l.strip_prefix(&format!("rasd {id} ")).map(String::from));
    let result = |(id, _): &(&str, &[Work])| match find(id).as_deref() {
        Some("ok") => Ok(()),
        Some(why) => Err(why.trim_start_matches("failed").trim().to_string()).map_err(|w| if w.is_empty() { "a command failed, and didn't say why".into() } else { w }),
        None => Err("root wasn't given".into()),
    };
    jobs.iter().map(result).collect()
}

/// What setup asks when an agent is picked, and the answer that it suggests is yes.
pub const DEFEND: &str = "May it freeze programs and set new files aside when it finds an attack?";

/// Whether this writes the choice of an agent, which is then asked about.
pub fn names_agent(work: &[Work]) -> bool {
    work.iter().any(|w| matches!(w, Work::Write(_, text) if text.lines().any(|l| l.starts_with("agent "))))
}

/// Writes into a choice whether the agent may act.
pub fn defending(work: &mut [Work], yes: bool) {
    for w in work {
        let Work::Write(_, text) = w else { continue };
        let mut kept: String = text.lines().filter(|l| l.trim() != defend::SWITCH).map(|l| format!("{l}\n")).collect();
        if yes {
            kept += &format!("{}\n", defend::SWITCH);
        }
        *text = kept;
    }
}

/// What keeps a choice of who looks at alerts.
pub fn keeping(choice: &Choice) -> Vec<Work> {
    vec![Work::Write(agent::SETTINGS.into(), choice.written_into(&agent::read_settings()))]
}

/// Keeps another choice of agent, without the rest of the setup.
pub fn choose_agent(choice: &Choice, defend: Option<bool>) -> Result<(), String> {
    let mut work = keeping(choice);
    if let Some(yes) = defend {
        defending(&mut work, yes);
    }
    work_as_root(&[("agent", &work)]).remove(0)
}

/// The same questions as text, for a terminal without a full screen, and for scripts: each line of
/// input answers one. Without an answer, nothing changes.
pub fn plain() -> Result<(), Box<dyn Error>> {
    let place = Place::find()?;
    let parts = place.parts();
    println!("Rasd works without any of this. Each part adds something, and you choose which.");
    let mut chosen: Vec<(&Part, bool)> = Vec::new();
    // The choice of an agent, with the answer to whether it may act.
    let mut agent_work = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        let now = match p.state {
            State::Old => ", on now, from an older version",
            _ if p.is_on() => ", on now",
            _ => "",
        };
        println!("\n{}/{}  {}{now}", i + 1, parts.len(), p.name);
        if let State::Fixed(why) | State::Missing(why) = &p.state {
            println!("     {why}.");
            continue;
        }
        if p.runs && !place.is_installed() && !chosen.iter().any(|c| c.0.id == "programs") {
            println!("     It needs the programs to be installed first.");
            continue;
        }
        println!("     {}\n     It takes: {}.\n     Without it: {}", p.what, p.needs.join(", "), p.without);
        if p.id == "agent" {
            println!("     rasd agent picks another, and rasd agent run <program> sets your own.");
        }
        let keep = p.is_on() && p.state != State::Old;
        // No agent is installed, and there is nothing to write without a command.
        if p.work(!keep).is_empty() {
            continue;
        }
        for w in p.work(!keep) {
            println!("     {} {}", if p.root { "#" } else { "$" }, w.text());
        }
        let question = if keep { "Turn it off?" } else { p.question };
        if ask(question, !keep && p.usual)? {
            if p.id == "agent" && !keep {
                agent_work = p.work(true).to_vec();
                if names_agent(&agent_work) {
                    // Only an answer that somebody types counts, not what a script feeds in.
                    defending(&mut agent_work, io::stdin().is_terminal() && ask(DEFEND, true)?);
                }
            }
            chosen.push((p, !keep));
        }
    }
    println!();
    let mut failed = 0;
    let mut tell = |p: &Part, on: bool, done: Result<(), String>| {
        failed += done.is_err() as usize;
        match done {
            Ok(()) => println!("{}: {}", p.name, if on { "on" } else { "off" }),
            Err(why) => println!("{}: failed. {}\n     {why}", p.name, explain(p.id, &why)),
        }
    };
    let ids: Vec<(&str, bool)> = chosen.iter().map(|c| (c.0.id, c.1)).collect();
    chosen.retain(|c| !(c.1 && covered(c.0.id, ids.iter().copied())));
    // The guard takes what is there when it starts as known, so that it comes last.
    let (first, chosen): (Vec<_>, Vec<_>) = chosen.into_iter().partition(|c| c.0.id == "programs");
    let (root, last): (Vec<_>, Vec<_>) = chosen.into_iter().partition(|c| c.0.root);
    for (p, on) in first {
        tell(p, on, work(p.work(on)));
    }
    if !root.is_empty() {
        let of = |p: &Part, on: bool| -> Vec<Work> { if p.id == "agent" && on { agent_work.clone() } else { p.work(on).to_vec() } };
        let works: Vec<Vec<Work>> = root.iter().map(|(p, on)| of(p, *on)).collect();
        let jobs: Vec<(&str, &[Work])> = root.iter().zip(&works).map(|((p, _), w)| (p.id, w.as_slice())).collect();
        for ((p, on), done) in root.iter().zip(work_as_root(&jobs)) {
            tell(p, *on, done);
        }
    }
    for (p, on) in last {
        tell(p, on, work(p.work(on)));
    }
    if let Some(hint) = place.path_hint() {
        println!("\nYour shell doesn't find rasd yet. Add this to its settings:\n  {hint}");
    }
    match failed {
        0 => Ok(()),
        n => Err(format!("{n} of them failed; run rasd setup again once that is fixed").into()),
    }
}

/// Turns everything off and takes the programs away, after asking once. The history stays.
pub fn remove() -> Result<(), Box<dyn Error>> {
    let place = Place::find()?;
    let parts = place.parts();
    let off = |p: &&Part| p.is_on() && !p.off.is_empty();
    let left: Vec<&str> = LEFT.into_iter().filter(|f| Path::new(f).exists()).collect();
    let sweep = [Work::Run(["rm", "-rf"].iter().chain(&left).map(|f| f.to_string()).collect()), Work::run(&["systemctl", "daemon-reload"])];
    // The settings go as a whole, with who looks at alerts.
    let mut root: Vec<(&str, &[Work])> = parts.iter().filter(off).filter(|p| p.root && p.id != "agent").map(|p| (p.id, p.work(false))).collect();
    if !left.is_empty() {
        root.push(("files", &sweep));
    }
    let unit = place.recorder_unit();
    let mut own = Vec::new();
    // Turning off the guard that is hard to stop brings this one back, so that it goes after it.
    if unit.exists() {
        own.push(Work::run(&["systemctl", "--user", "disable", "--now", "rasd-recorder"]));
        own.push(Work::run(&["rm", "-f", &unit.display().to_string()]));
    }
    own.extend(parts.iter().filter(off).filter(|p| p.id == "bait").flat_map(|p| p.work(false).to_vec()));
    let programs: Vec<String> = PROGRAMS.iter().map(|p| place.bin.join(p)).filter(|p| p.exists()).map(|p| p.display().to_string()).collect();
    if !programs.is_empty() {
        // Cargo keeps a list of what it installed.
        let cargos = place.home.join(".cargo/bin");
        if place.bin != cargos {
            own.push(Work::Run(["rm", "-f"].map(String::from).into_iter().chain(programs).collect()));
        }
        if cargos.join("rasd").exists() {
            own.push(Work::run(&["cargo", "uninstall", "rasd"]));
        }
        // The licenses, which the release puts there.
        let shared = place.home.join(".local/share/rasd");
        if shared.exists() {
            own.push(Work::run(&["rm", "-r", &shared.display().to_string()]));
        }
    }
    if root.is_empty() && own.is_empty() {
        println!("Nothing of Rasd is installed. Delete {} to be rid of it.", place.here.display());
        return Ok(());
    }
    println!("This turns everything off and removes Rasd:");
    root.iter().flat_map(|j| j.1).for_each(|w| println!("  # {}", w.text()));
    own.iter().for_each(|w| println!("  $ {}", w.text()));
    if !ask("Remove Rasd?", false)? {
        return Ok(());
    }
    let mut failed: Vec<String> = Vec::new();
    if !root.is_empty() {
        failed.extend(work_as_root(&root).into_iter().filter_map(Result::err));
    }
    // Without root nothing else goes, or what is left would run without its programs.
    if failed.is_empty() {
        failed.extend(own.iter().filter_map(|w| work(std::slice::from_ref(w)).err()));
    }
    if !failed.is_empty() {
        return Err(format!("not all of it is gone; run rasd remove again once this is fixed:\n  {}", failed.join("\n  ")).into());
    }
    println!("Rasd is removed.");
    if let Some(dir) = default_dir().filter(|d| d.exists()) {
        println!("Its history stays, until you delete it: rm -r {}", quote(&dir.display().to_string()));
    }
    Ok(())
}

/// Enter means the capital letter. No answer at all, as without a terminal, means no.
pub fn ask(question: &str, usual: bool) -> io::Result<bool> {
    print!("     {question} {} ", if usual { "[Y/n]" } else { "[y/N]" });
    io::stdout().flush()?;
    let mut answer = String::new();
    if io::stdin().lock().read_line(&mut answer)? == 0 {
        println!();
        return Ok(false);
    }
    Ok(match answer.trim() {
        "" => usual,
        a => a.eq_ignore_ascii_case("y") || a.eq_ignore_ascii_case("yes"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_part_of_a_script_stands_alone() {
        let fine = [Work::run(&["echo", "it's $HOME"]), Work::run(&["true"])];
        let bad = [Work::run(&["ls", "/no such/place"]), Work::run(&["touch", "/no such/other"])];
        let text = script(&[("a", &bad), ("b", &fine)]);
        let out = Command::new("sh").args(["-c", &text]).output().unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("rasd a failed ls:") && lines[0].contains("/no such/place"), "{out}");
        assert_eq!(lines[1..], ["rasd b ok"]);
    }

    #[test]
    fn a_file_arrives_as_it_is() {
        // Not named after the process, as another test looks for that in commands.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
        let path = env::temp_dir().join(format!("rasd-written {:x}", now.as_nanos()));
        for text in [NAMES, VET, "100% 'a' \\n \"$x\"\n"] {
            let write = Work::Write(path.display().to_string(), text.into());
            assert!(Command::new("sh").args(["-c", &write.script()]).status().unwrap().success());
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn roots_copy_takes_the_programs_from_the_persons_install() {
        let home = env::current_dir().unwrap().join(format!("target/tmp/source {}", std::process::id()));
        let cargo = home.join(".cargo/bin");
        fs::create_dir_all(&cargo).unwrap();
        assert_eq!(source(Path::new(ROOTS_BIN), &home), Path::new(ROOTS_BIN));
        for name in PROGRAMS {
            fs::write(cargo.join(name), "").unwrap();
        }
        assert_eq!(source(Path::new(ROOTS_BIN), &home), cargo);
        // Any other copy installs itself.
        assert_eq!(source(Path::new("/nowhere"), &home), Path::new("/nowhere"));
        let program = cargo.join("rasd").display().to_string();
        assert_eq!(copy_for_root(&program, &program), None);
        assert!(copy_for_root(&program, "/nowhere/rasd").is_some());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn the_files_have_what_is_replaced() {
        assert!(RECORDER.contains("%h/.cargo/bin/rasd-recorder") && NAMES.contains("\"USER\""));
    }
}
