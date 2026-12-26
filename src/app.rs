//! Decides which app a process belongs to.
//!
//! No single signal is enough. systemd units are exact when the desktop makes one per app, but
//! compositors often start everything inside their own unit, and a terminal's unit holds every
//! command typed in it. So the rules below run from the most to the least specific, and each
//! answer records which rule produced it.

/// What the rules need to know about one process.
#[derive(Clone, Debug, Default)]
pub struct Info {
    pub ppid: i32,
    pub tty: i32,
    /// From [`program_name`].
    pub name: String,
    /// Whether a shell runs it, so it is a script or the shell itself.
    pub shell: bool,
    /// The process's cgroup v2 path.
    pub cgroup: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Kernel,
    Container,
    /// The command typed in a terminal, with everything it started.
    Terminal,
    /// A systemd unit made for one desktop app.
    AppUnit,
    Service,
    /// No unit helps, so the topmost ancestor below the session names the app.
    Ancestry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// `firefox`, `service:sshd`, `container:1f2e3d4c5b6a` or `kernel`. Containers get their name
    /// later, from [`crate::container`].
    pub key: String,
    pub via: Via,
}

const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "fish", "dash", "ksh", "ash", "nu", "xonsh", "elvish",
];

/// Commands that only run another command.
pub(crate) const WRAPPERS: &[&str] = &[
    "sudo", "doas", "su", "env", "nohup", "time", "timeout", "nice", "ionice", "setsid", "stdbuf",
    "systemd-run", "uwsm", "uwsm-app", "login",
];

/// Programs whose children in a terminal are separate commands.
const TERMINALS: &[&str] = &[
    "kitty", "foot", "footclient", "alacritty", "ghostty", "konsole", "wezterm", "wezterm-gui",
    "gnome-terminal", "gnome-terminal-server", "kgx", "ptyxis", "ptyxis-agent", "xterm", "st",
    "urxvt", "tilix", "terminator", "xfce4-terminal", "rio", "tmux", "screen", "zellij", "sshd",
    "sshd-session",
];

/// Commands that hand something over to another app and take no part in it.
const OPENERS: &[&str] = &["xdg-open", "gio", "gio-launch-desktop", "gtk-launch", "kde-open", "dex"];

/// Programs that start other apps, so their children are apps of their own.
const LAUNCHERS: &[&str] = &[
    "systemd", "init", "hyprland", "start-hyprland", "sway", "niri", "river", "labwc", "wayfire",
    "weston", "cosmic-comp", "cosmic-session", "gnome-shell", "gnome-session-binary",
    "gnome-session-service", "kwin_wayland", "kwin_wayland_wrapper", "kwin_x11", "plasmashell",
    "startplasma-wayland", "startplasma-x11", "xorg", "xinit", "startx", "i3", "bspwm", "sxhkd",
    "awesome", "openbox", "dwm", "qtile", "xmonad", "xfce4-session", "xfce4-panel", "xfwm4",
    "cinnamon", "cinnamon-session-binary", "mate-session", "mate-panel", "marco", "lxqt-session",
    "lxqt-panel", "budgie-panel", "budgie-wm", "budgie-desktop", "pantheon-session", "gala",
    "rofi", "wofi", "fuzzel", "tofi", "bemenu-run", "dmenu_run", "walker", "waybar", "quickshell",
    "sddm", "sddm-helper", "gdm-session-worker", "greetd", "lightdm", "ly",
];

const INTERPRETERS: &[&str] = &["node", "nodejs", "ruby", "perl", "php", "lua"];

fn listed(list: &[&str], name: &str) -> bool {
    list.contains(&name)
}

pub fn is_shell(exe: Option<&str>, comm: &str) -> bool {
    listed(SHELLS, file_name(exe, comm))
}

/// The program's file name, or the command name if the file is unknown or is one program that
/// plays many, such as busybox.
fn file_name<'a>(exe: Option<&'a str>, comm: &'a str) -> &'a str {
    let Some(exe) = exe else { return comm };
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    match exe.rsplit('/').next().unwrap_or(exe) {
        "busybox" | "toybox" | "coreutils" => comm,
        name => name,
    }
}

/// Names the program a process runs. `first_arg` is only called for interpreters, whose first
/// argument is the script they run. No other argument is ever read, because arguments can hold
/// passwords.
pub fn program_name(
    exe: Option<&str>,
    comm: &str,
    first_arg: impl FnOnce() -> Option<String>,
) -> String {
    let mut name = file_name(exe, comm).to_string();
    // NixOS wraps programs as `.firefox-wrapped`.
    if let Some(inner) = name.strip_prefix('.').and_then(|n| n.strip_suffix("-wrapped")) {
        name = inner.to_string();
    }
    if is_version(&name)
        && let Some(exe) = exe
    {
        // Self-updating programs live in paths like `claude/versions/2.1.3`.
        let folder = exe.rsplit('/').skip(1);
        name = folder
            .filter(|p| !p.is_empty())
            .find(|p| !is_version(p) && !matches!(*p, "versions" | "releases" | "bin"))
            .unwrap_or(&name)
            .to_string();
    }
    let lower = name.to_lowercase();
    let interpreter = listed(INTERPRETERS, &lower)
        || listed(SHELLS, &lower)
        || lower.starts_with("python")
        || lower.starts_with("electron");
    if interpreter
        && let Some(arg) = first_arg()
        && !arg.starts_with('-')
        && !arg.contains("://")
    {
        let mut parts = arg.trim_end_matches('/').rsplit('/');
        let mut script = parts.next().unwrap_or("");
        if matches!(script, "app.asar" | "app" | "main.js" | "index.js" | "cli.js" | "__main__.py")
        {
            // A generic entry point is named by the folder it sits in.
            script = parts
                .find(|p| !matches!(*p, "" | "." | "resources" | "dist" | "bin" | "lib" | "src"))
                .unwrap_or(script);
        }
        if !script.is_empty() && script != "." {
            name = script.to_string();
        }
    }
    clean(&name)
}

fn is_version(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_digit())
        && name.contains('.')
        && name.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
}

/// Lowercases a name and removes anything that could act on the terminal that shows it. Any
/// process can choose its own name.
fn clean(name: &str) -> String {
    let name: String = name
        .chars()
        .map(|c| if c.is_control() || is_invisible(c) { '?' } else { c })
        .take(64)
        .collect::<String>()
        .to_lowercase();
    if name.is_empty() { "?".into() } else { name }
}

fn is_invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Applies the rules to one process. `info` looks up any process by id.
pub fn resolve<'a>(pid: i32, info: impl Fn(i32) -> Option<&'a Info>) -> Option<Group> {
    let me = info(pid)?;
    if pid == 2 || me.ppid == 2 {
        return Some(Group { key: "kernel".into(), via: Via::Kernel });
    }
    let unit = unit(&me.cgroup);
    if let Unit::Container(id) = unit {
        return Some(Group { key: format!("container:{}", clean(&id)), via: Via::Container });
    }
    // Before services, because a terminal can run as one.
    if on_terminal(me) {
        return Some(Group { key: terminal_job(me, &info), via: Via::Terminal });
    }
    if let Unit::Service(name) = unit {
        return Some(Group { key: format!("service:{}", clean(&name)), via: Via::Service });
    }
    let root = session_root(me, &info);
    // Browsers move only their main process into a unit, so children look at their root's too.
    let app = match (unit, self::unit(&root.cgroup)) {
        (Unit::App(app), _) | (_, Unit::App(app)) => clean(&app),
        _ => return Some(Group { key: root.name.clone(), via: Via::Ancestry }),
    };
    // A terminal's unit also holds background programs that its commands left behind. And every
    // browser built on Chromium calls its unit Chromium.
    if listed(TERMINALS, &app) || app == "chromium" {
        return Some(Group { key: root.name.clone(), via: Via::Ancestry });
    }
    Some(Group { key: app, via: Via::AppUnit })
}

/// Whether the process is attached to a pseudo-terminal, as opposed to a console or nothing.
fn on_terminal(info: &Info) -> bool {
    (136..=143).contains(&((info.tty >> 8) & 0xfff))
}

/// The outermost command that is neither a shell nor a wrapper: `cargo` for a compiler that
/// `cargo` started from a shell.
fn terminal_job<'a>(me: &'a Info, info: &impl Fn(i32) -> Option<&'a Info>) -> String {
    let mut job = None;
    for p in chain(me, info) {
        let above = !std::ptr::eq(p, me);
        if !on_terminal(p) || above && (listed(TERMINALS, &p.name) || listed(OPENERS, &p.name)) {
            break;
        }
        if !listed(SHELLS, &p.name) && !listed(WRAPPERS, &p.name) {
            job = Some(&p.name);
        }
    }
    job.unwrap_or(&me.name).clone()
}

/// The topmost ancestor that was started by the session itself: by a launcher, a script, a
/// service or a terminal.
fn session_root<'a>(me: &'a Info, info: &impl Fn(i32) -> Option<&'a Info>) -> &'a Info {
    let mut root = me;
    for p in chain(me, info).skip(1) {
        if p.shell
            || listed(LAUNCHERS, &p.name)
            || listed(OPENERS, &p.name)
            || matches!(unit(&p.cgroup), Unit::Service(_))
            || (listed(TERMINALS, &p.name) && on_terminal(root))
        {
            break;
        }
        if !listed(WRAPPERS, &p.name) {
            root = p;
        }
    }
    root
}

/// A process and its ancestors, excluding init. Bounded, because ids can be reused mid-scan.
fn chain<'a>(
    me: &'a Info,
    info: &impl Fn(i32) -> Option<&'a Info>,
) -> impl Iterator<Item = &'a Info> {
    std::iter::successors(Some(me), move |p| if p.ppid > 1 { info(p.ppid) } else { None }).take(64)
}

#[derive(Debug, PartialEq, Eq)]
enum Unit {
    Container(String),
    App(String),
    Service(String),
    /// A login session, or a unit that holds many apps.
    Shared,
}

/// Reads a cgroup path. The deepest unit wins, except that anything in a container is that
/// container.
fn unit(cgroup: &str) -> Unit {
    if let Some(id) = cgroup.split('/').find_map(container) {
        return Unit::Container(id);
    }
    for part in cgroup.rsplit('/') {
        let part = unescape(part);
        if let Some(name) = part.strip_suffix(".scope") {
            return scope(name);
        }
        if let Some(name) = part.strip_suffix(".service") {
            return service(name);
        }
    }
    Unit::Shared
}

fn container(part: &str) -> Option<String> {
    let name = part.strip_suffix(".scope").unwrap_or(part);
    let id = name.rsplit('-').next()?;
    if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(id[..12].to_string());
    }
    let machine = name
        .strip_prefix("machine-")
        .filter(|_| part.ends_with(".scope"))
        .or_else(|| part.strip_suffix(".service")?.strip_prefix("systemd-nspawn@"))
        .or_else(|| name.strip_prefix("lxc.payload."))?;
    Some(unescape(machine))
}

fn scope(name: &str) -> Unit {
    if name.starts_with("app-ghostty-surface-transient-") {
        // Ghostty makes one of these per tab, and doesn't follow the naming rule below.
        return Unit::App("ghostty".into());
    }
    if let Some(app) = name.strip_prefix("app-") {
        // app[-<launcher>]-<id>-<random>. Dashes inside an id are escaped, and were turned into
        // DASH above, so splitting is safe.
        let mut parts: Vec<&str> = app.split('-').collect();
        if parts.len() > 1 {
            parts.pop();
        }
        return Unit::App(app_id(parts.last().unwrap_or(&"")));
    }
    if let Some(snap) = name.strip_prefix("snap.") {
        return Unit::App(snap.split('.').next().unwrap_or(snap).to_string());
    }
    Unit::Shared
}

fn service(name: &str) -> Unit {
    let (name, instance) = name.split_once('@').unwrap_or((name, ""));
    if let Some(app) = name.strip_prefix("app-") {
        return Unit::App(app_id(app.rsplit('-').next().unwrap_or(app)));
    }
    if name.starts_with("dbus-:") {
        // Named after a bus address, which says less than the program does.
        return Unit::Shared;
    }
    let name = name.replace(DASH, "-");
    let holds_apps = name == "user"
        || name == "wayland-wm"
        || name == "org.gnome.Shell"
        || (name == "org.gnome" && instance.starts_with("Shell"))
        || listed(LAUNCHERS, &name.to_lowercase())
        || listed(LAUNCHERS, &name.trim_start_matches("plasma-").to_lowercase());
    if holds_apps { Unit::Shared } else { Unit::Service(name) }
}

/// Stands for a dash that was escaped, until the unescaped ones have been used to split.
const DASH: char = '\u{1}';

/// Undoes systemd's `\x2d` escaping.
fn unescape(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        let hex = (b == b'\\' && tail.len() >= 3 && tail[0] == b'x')
            .then(|| std::str::from_utf8(&tail[1..3]).ok())
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(code) => {
                out.push(if code == b'-' { DASH as u8 } else { code });
                rest = &tail[3..];
            }
            None => {
                out.push(b);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Shortens `org.mozilla.firefox` to `firefox`, so the app has one history however it started.
fn app_id(id: &str) -> String {
    let id = id.replace(DASH, "-");
    let id = id.strip_suffix(".desktop").unwrap_or(&id);
    if id.matches('.').count() < 2 {
        return id.to_string();
    }
    let mut parts = id.rsplit('.');
    let last = parts.next().unwrap_or(id);
    if matches!(last.to_lowercase().as_str(), "client" | "desktop" | "app") {
        parts.next().unwrap_or(last).to_string()
    } else {
        last.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const PTS: i32 = 136 << 8;
    const APPS: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-graphical.slice/";

    fn unit_key(path: &str) -> String {
        match unit(path) {
            Unit::App(a) => a,
            Unit::Service(s) => format!("service:{s}"),
            Unit::Container(c) => format!("container:{c}"),
            Unit::Shared => "shared".into(),
        }
    }

    #[test]
    fn reads_units() {
        let id = "a1b2c3d4e5f6".to_string() + &"0".repeat(52);
        let user = "/user.slice/user-1000.slice/user@1000.service";
        for (path, want) in [
            (format!("{APPS}app-Hyprland-firefox-1a2b3c4d.scope"), "firefox"),
            (format!("{APPS}app-Hyprland-org.mozilla.firefox-1a2b.scope"), "firefox"),
            (format!("{APPS}app-Hyprland-code\\x2doss-1a2b.scope"), "code-oss"),
            (format!("{APPS}app-Hyprland-com.spotify.Client@99.service"), "spotify"),
            (format!("{user}/app.slice/app-org.kde.amarok.service"), "amarok"),
            (format!("{user}/app.slice/app-flatpak-org.gimp.GIMP-3921.scope"), "GIMP"),
            (format!("{user}/app.slice/app-nm\\x2dapplet@autostart.service"), "nm-applet"),
            (format!("{user}/app.slice/dbus-:1.2-org.gnome.Nautilus@0.service"), "shared"),
            (format!("{user}/app.slice/snap.spotify.spotify-1a2b.scope"), "spotify"),
            (format!("{user}/app.slice/app-ghostty-surface-transient-1722.scope"), "ghostty"),
            (format!("{user}/session.slice/pipewire.service"), "service:pipewire"),
            (format!("{user}/session.slice/wayland-wm@hyprland.desktop.service"), "shared"),
            (format!("{user}/session.slice/org.gnome.Shell@wayland.service"), "shared"),
            (format!("{user}/session.slice/plasma-kwin_wayland.service"), "shared"),
            (format!("{user}/init.scope"), "shared"),
            ("/user.slice/user-1000.slice/session-2.scope".into(), "shared"),
            ("/system.slice/systemd-journald.service".into(), "service:systemd-journald"),
            ("/system.slice/system-getty.slice/getty@tty1.service".into(), "service:getty"),
            (format!("/system.slice/docker-{id}.scope"), "container:a1b2c3d4e5f6"),
            (format!("/docker/{id}/init.scope"), "container:a1b2c3d4e5f6"),
            (format!("{user}/user.slice/libpod-{id}.scope/container"), "container:a1b2c3d4e5f6"),
            ("/machine.slice/systemd-nspawn@arch.service".into(), "container:arch"),
            ("/".into(), "shared"),
        ] {
            assert_eq!(unit_key(&path), want, "{path}");
        }
    }

    /// (pid, parent, on a terminal, program, cgroup)
    fn keys(procs: &[(i32, i32, bool, &str, &str)]) -> HashMap<i32, String> {
        let map: HashMap<i32, Info> = procs
            .iter()
            .map(|&(pid, ppid, term, name, cgroup)| {
                let tty = if term { PTS + pid } else { 0 };
                let shell = listed(SHELLS, name) || name.ends_with(".sh");
                (pid, Info { ppid, tty, name: name.into(), shell, cgroup: cgroup.into() })
            })
            .collect();
        map.keys().map(|&p| (p, resolve(p, |q| map.get(&q)).unwrap().key)).collect()
    }

    #[test]
    fn splits_a_terminal_into_its_commands() {
        let kitty = format!("{APPS}app-Hyprland-kitty-1.scope");
        let k = keys(&[
            (10, 1, false, "kitty", &kitty),
            (11, 10, true, "zsh", &kitty),
            (12, 11, true, "cargo", &kitty),
            (13, 12, true, "rustc", &kitty),
            (14, 11, true, "sudo", &kitty),
            (15, 14, true, "pacman", &kitty),
            (16, 10, false, "kitten", &kitty),
            // Left running after its command ended.
            (17, 1, false, "java", &kitty),
            (18, 11, true, "zsh", &kitty),
            // A second terminal started from the first.
            (20, 11, true, "foot", &kitty),
            (21, 20, true, "bash", &kitty),
            (22, 21, true, "make", &kitty),
        ]);
        for (pid, want) in [
            (10, "kitty"), (11, "zsh"), (12, "cargo"), (13, "cargo"), (14, "sudo"),
            (15, "pacman"), (16, "kitty"), (17, "java"), (18, "zsh"), (20, "foot"), (22, "make"),
        ] {
            assert_eq!(k[&pid], want, "pid {pid}");
        }
    }

    #[test]
    fn separates_apps_started_by_the_compositor() {
        let wm = "/user.slice/user-1000.slice/user@1000.service/session.slice/wayland-wm@hyprland.desktop.service";
        let k = keys(&[
            (10, 1, false, "hyprland", wm),
            (11, 10, false, "firefox", wm),
            (12, 11, false, "web content", wm),
            (13, 10, false, "sh", wm),
            (14, 13, false, "mpv", wm),
            (15, 10, false, "waybar", wm),
            (16, 1, false, "discord", wm),
        ]);
        for (pid, want) in [
            (10, "hyprland"), (11, "firefox"), (12, "firefox"), (14, "mpv"), (15, "waybar"),
            (16, "discord"),
        ] {
            assert_eq!(k[&pid], want, "pid {pid}");
        }
    }

    /// The layout found on a real Hyprland laptop that doesn't use uwsm.
    #[test]
    fn follows_apps_that_move_themselves() {
        let session = "/user.slice/user-1000.slice/session-2.scope";
        let chromium = format!("{APPS}app-org.chromium.Chromium-20.scope");
        let obsidian = format!("{APPS}app-md.obsidian.Obsidian-30.scope");
        let tab = format!("{APPS}app-ghostty-surface-transient-51.scope");
        let k = keys(&[
            (10, 1, false, "hyprland", session),
            // Only the main process is in the unit, and the unit has the wrong name.
            (20, 1, false, "brave", &chromium),
            (21, 20, false, "brave", session),
            (22, 21, false, "brave", session),
            (30, 1, false, "electron43", &obsidian),
            (31, 30, false, "electron43", session),
            (40, 1, false, "open.sh", session),
            (41, 40, false, "xdg-open", session),
            (42, 41, false, "okular", session),
            (50, 10, false, "ghostty", session),
            (51, 50, true, "fish", &tab),
            (52, 51, true, "tmux", &tab),
            (53, 1, false, "tmux", &tab),
            (54, 53, true, "fish", &format!("{APPS}tmux-spawn-1.scope")),
            (55, 54, true, "build.sh", &format!("{APPS}tmux-spawn-1.scope")),
            (56, 55, true, "gcc", &format!("{APPS}tmux-spawn-1.scope")),
            (60, 1, false, "foot", &format!("{APPS}foot-server.service")),
            (61, 60, true, "bash", &format!("{APPS}foot-server.service")),
            (62, 61, true, "cargo", &format!("{APPS}foot-server.service")),
        ]);
        for (pid, want) in [
            (20, "brave"), (22, "brave"), (30, "obsidian"), (31, "obsidian"), (42, "okular"),
            (50, "ghostty"), (51, "fish"), (52, "tmux"), (53, "tmux"), (56, "build.sh"),
            (62, "cargo"),
        ] {
            assert_eq!(k[&pid], want, "pid {pid}");
        }
    }

    #[test]
    fn names_programs() {
        let name = |exe: Option<&str>, comm: &str, arg: Option<&str>| {
            program_name(exe, comm, || arg.map(String::from))
        };
        assert_eq!(name(Some("/usr/lib/firefox/firefox"), "MainThread", None), "firefox");
        assert_eq!(name(Some("/usr/bin/x (deleted)"), "x", None), "x");
        assert_eq!(name(Some("/usr/bin/python3.13"), "yt-dlp", Some("/usr/bin/yt-dlp")), "yt-dlp");
        assert_eq!(name(Some("/usr/bin/python3.13"), "python3", Some("-c")), "python3.13");
        assert_eq!(name(Some("/usr/lib/electron37/electron"), "electron", Some("/usr/lib/obsidian/app.asar")), "obsidian");
        assert_eq!(name(Some("/usr/bin/bash"), "bash", Some("./build.sh")), "build.sh");
        assert_eq!(name(Some("/nix/store/x/bin/.kitty-wrapped"), ".kitty-wrapped", None), "kitty");
        assert_eq!(name(Some("/home/u/.local/share/claude/versions/2.1.357"), "claude", None), "claude");
        assert_eq!(name(None, "evil\x1b[2J", None), "evil?[2j");
        assert_eq!(name(Some("/bin/busybox"), "grep", Some("secret")), "grep");
        assert_eq!(name(Some("/usr/bin/bash (deleted)"), "bash", Some("./x.sh")), "x.sh");
        assert!(is_shell(Some("/usr/bin/bash (deleted)"), "x.sh"));
        assert!(is_shell(Some("/bin/busybox"), "ash") && !is_shell(Some("/bin/busybox"), "vi"));
        // Arguments are never looked at for ordinary programs.
        program_name(Some("/usr/bin/mysql"), "mysql", || panic!("read arguments"));
    }
}
