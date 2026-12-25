//! What `rasd setup` can turn on and off: what each part is for, whether it is on, and the commands
//! that change it. `ui::setup` asks about them on the screen, and [`plain`] in text.
//!
//! A new part goes into [`parts`]. Everything else follows from what it says there.

use crate::agent::{self, Choice};
use crate::audit;
use crate::guard::{bait, opens};
use crate::kernel;
use crate::net::counters::Counters;
use crate::store::{Store, default_dir};
use crate::time;
use crate::vet;
use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PROGRAMS: [&str; 4] = ["rasd", "rasd-recorder", "rasd-setup", "rasd-vet"];
const RECORDER: &str = include_str!("../contrib/rasd-recorder.service");
const STEADY: &str = include_str!("../contrib/rasd-guard@.service");
const KERNEL: &str = include_str!("../contrib/rasd-setup@.service");
const VET: &str = include_str!("../contrib/rasd-vet.service");
const NAMES: &str = include_str!("../contrib/49-rasd.rules");
const RULE: &str = "/etc/polkit-1/rules.d/49-rasd.rules";
const RESOLVED: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    On,
    Off,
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

    fn do_it(&self) -> Result<(), String> {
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
        matches!(self.state, State::On | State::Fixed(_))
    }

    pub fn can_change(&self) -> bool {
        matches!(self.state, State::On | State::Off)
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
        let here = exe.parent().ok_or("Can't tell where rasd is")?.to_path_buf();
        let bin = if on_path(&here) { here.clone() } else { home.join(".local/bin") };
        Ok(Place { home, user, here, bin })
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
                    None => State::Off,
                },
                on,
                off: Vec::new(),
            }
        };

        let recorder = {
            let config = env::var_os("XDG_CONFIG_HOME").filter(|c| !c.is_empty());
            let config = config.map_or_else(|| self.home.join(".config"), PathBuf::from);
            let unit = config.join("systemd/user/rasd-recorder.service").display().to_string();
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

        let network = {
            let unit = "/etc/systemd/system/rasd-setup@.service";
            let service = format!("rasd-setup@{}", self.user);
            let counters = Counters::new(kernel::DIR);
            let on = counters.is_on();
            let other = !on && counters.is_for_another();
            // An older version's part in the kernel tells less.
            let old = on && !opens::is_on(Path::new(kernel::DIR));
            Part {
                id: "network",
                name: "Network per app",
                gives: "which app sends and receives what, and who reads your keys",
                question: if old { "Update Rasd's part in the kernel?" } else { "Count network use per app?" },
                what: "Only the kernel sees which app sends what, every program that starts, and who reads files with keys. \
                       A few small eBPF programs keep note there. They are loaded each time the computer starts, and nothing keeps running as root.",
                needs: &["4 KB of kernel memory per process"],
                without: "There is no network use per app, the guard misses programs that end within a second, and it doesn't \
                          see keys being read.",
                root: true,
                runs: true,
                usual: true,
                state: match () {
                    _ if on && !old => State::On,
                    _ if other => State::Missing("It counts for another user of this computer".into()),
                    _ if !systemd => without_systemd(),
                    _ if !Path::new("/sys/kernel/btf/vmlinux").exists() => State::Missing("This kernel has no BTF, which it needs".into()),
                    _ => State::Off,
                },
                on: vec![
                    // Owned by root, so that nothing running as the user can replace a program that root runs.
                    Work::run(&["install", "-Dm755", &bin("rasd-setup"), "/usr/local/bin/rasd-setup"]),
                    Work::Write(unit.into(), KERNEL.into()),
                    Work::run(&["systemctl", "daemon-reload"]),
                    Work::run(&["systemctl", "enable", &service]),
                    Work::run(&["systemctl", "restart", &service]),
                ],
                off: vec![
                    Work::run(&["systemctl", "disable", "--now", &service]),
                    Work::run(&["rm", "-f", unit, "/usr/local/bin/rasd-setup"]),
                ],
            }
        };

        let steady = {
            let unit = "/etc/systemd/system/rasd-guard@.service";
            let service = format!("rasd-guard@{}", self.user);
            let [recorder, rasd] = ["/usr/local/bin/rasd-recorder", "/usr/local/bin/rasd"];
            let enabled = systemd && succeeds(&["systemctl", "is-enabled", &service]);
            let same = fs::read(bin("rasd-recorder")).ok().is_none_or(|b| fs::read(recorder).is_ok_and(|a| a == b));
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
                    _ => State::Off,
                },
                on: vec![
                    Work::run(&["install", "-Dm755", &bin("rasd-recorder"), recorder]),
                    Work::run(&["install", "-Dm755", &bin("rasd"), rasd]),
                    Work::Write(unit.into(), STEADY.into()),
                    // It fails where there was none, which is as good.
                    Work::run(&["sh", "-c", &format!("systemctl --user {} disable --now rasd-recorder || true", quote(&user))]),
                    Work::run(&["systemctl", "daemon-reload"]),
                    Work::run(&["systemctl", "enable", &service]),
                    Work::run(&["systemctl", "restart", &service]),
                ],
                off: vec![
                    Work::run(&["systemctl", "disable", "--now", &service]),
                    Work::run(&["rm", "-f", unit, recorder, rasd]),
                    Work::run(&["sh", "-c", &format!("systemctl --user {} enable --now rasd-recorder || true", quote(&user))]),
                ],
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
                on: vec![
                    Work::run(&["install", "-Dm755", &bin("rasd-vet"), "/usr/local/bin/rasd-vet"]),
                    Work::Write(unit.into(), VET.into()),
                    Work::run(&["systemctl", "daemon-reload"]),
                    Work::run(&["systemctl", "enable", "rasd-vet"]),
                    Work::run(&["systemctl", "restart", "rasd-vet"]),
                ],
                off: vec![
                    Work::run(&["systemctl", "disable", "--now", "rasd-vet"]),
                    Work::run(&["rm", "-f", unit, "/usr/local/bin/rasd-vet"]),
                ],
            }
        };
        vec![programs, recorder, scan, network, bait, steady, names, vet, self.agent(0)]
    }

    /// The agents to choose from. The one that is chosen comes first.
    fn agents(&self) -> Vec<(&'static agent::Agent, PathBuf)> {
        let mut all = agent::found(&self.home);
        if let Choice::Agent { agent, .. } = Choice::current() {
            all.sort_by_key(|a| a.0.id != agent.id);
        }
        all
    }

    pub fn agent_count(&self) -> usize {
        self.agents().len()
    }

    /// The part that lets an agent look at alerts, for the `n`th one that is installed.
    pub fn agent(&self, n: usize) -> Part {
        let now = Choice::current();
        let found = self.agents().into_iter().nth(n);
        let settings = agent::read_settings();
        let write = |c: &Choice| vec![Work::Write(agent::SETTINGS.into(), c.written_into(&settings))];
        let mut part = Part {
            id: "agent",
            name: "Your agent",
            gives: "looks at each alert for you",
            question: "Let an agent look at alerts?",
            what: "An AI agent can read each alert, and say whether it is harmful and what to do.",
            needs: &["one setting, written by root"],
            without: "Alerts are shown and listed. rasd agent can set this up later.",
            root: true,
            runs: true,
            usual: false,
            state: State::Missing("No agent that Rasd knows is installed. rasd agent run <program> sets your own".into()),
            on: Vec::new(),
            off: write(&Choice::Nothing),
        };
        if let Choice::Command(_) = now {
            part.state = State::Fixed(format!("Alerts are passed to {}. rasd agent changes that", now.text()));
        } else if let Some((a, program)) = found {
            (part.question, part.what, part.gives) = (a.question, a.what, a.name);
            // One that can't be limited is never suggested.
            part.usual = a.limited;
            part.state = match &now {
                Choice::Agent { agent, .. } if agent.id == a.id => State::On,
                _ => State::Off,
            };
            part.on = write(&Choice::Agent { agent: a, program, session: None });
        }
        part
    }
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

/// Keeps another choice of agent, without the rest of the setup.
pub fn choose_agent(choice: &Choice) -> Result<(), String> {
    let text = choice.written_into(&agent::read_settings());
    let jobs = [Work::Write(agent::SETTINGS.into(), text)];
    work_as_root(&[("agent", &jobs)]).remove(0)
}

/// The same questions as text, for a terminal without a full screen, and for scripts: each line of
/// input answers one. Without an answer, nothing changes.
pub fn plain() -> Result<(), Box<dyn Error>> {
    let place = Place::find()?;
    let parts = place.parts();
    println!("Rasd works without any of this. Each part adds something, and you choose which.");
    let mut chosen: Vec<(&Part, bool)> = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        println!("\n{}/{}  {}{}", i + 1, parts.len(), p.name, if p.is_on() { ", on now" } else { "" });
        if let State::Fixed(why) | State::Missing(why) = &p.state {
            println!("     {why}.");
            continue;
        }
        if p.runs && !place.is_installed() && !chosen.iter().any(|c| c.0.id == "programs") {
            println!("     It needs the programs to be installed first.");
            continue;
        }
        println!("     {}\n     It takes: {}.\n     Without it: {}", p.what, p.needs.join(", "), p.without);
        let others: Vec<&str> = place.agents().iter().skip(1).map(|a| a.0.id).collect();
        if p.id == "agent" && !others.is_empty() {
            println!("     Also here: {}. rasd agent <name> picks one of them.", others.join(", "));
        }
        let keep = p.is_on();
        for w in p.work(!keep) {
            println!("     {} {}", if p.root { "#" } else { "$" }, w.text());
        }
        let question = if keep { "Turn it off?" } else { p.question };
        if ask(question, !keep && p.usual)? {
            chosen.push((p, !keep));
        }
    }
    println!();
    let mut failed = 0;
    let mut tell = |p: &Part, on: bool, done: Result<(), String>| {
        failed += done.is_err() as usize;
        match done {
            Ok(()) => println!("{}: {}", p.name, if on { "on" } else { "off" }),
            Err(why) => println!("{}: failed, {why}", p.name),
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
        let jobs: Vec<(&str, &[Work])> = root.iter().map(|(p, on)| (p.id, p.work(*on))).collect();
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

/// Enter means the capital letter. No answer at all, as without a terminal, means no.
fn ask(question: &str, usual: bool) -> io::Result<bool> {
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
    fn the_files_have_what_is_replaced() {
        assert!(RECORDER.contains("%h/.cargo/bin/rasd-recorder") && NAMES.contains("\"USER\""));
    }
}
