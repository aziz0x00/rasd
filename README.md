<div align="center">

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo-light.svg" width="480" alt="rasd (رصد)">
  </picture>
</p>

**A system monitor and a guard for Linux laptops, in the terminal.**

See what each app uses, now or at any recorded hour.<br>
Get an alert when a program acts like malware.

The monitor is ready for daily use. The guard is a work in progress:<br>
it still [misses many attacks](#tests), so don't rely on it alone.

[Install](#install) · [Monitor](#monitor) · [Guard](#guard) · [Tests](#tests) · [Privacy](#privacy) · [Contribute](#contribute)

<p><img src="docs/pictures/demo.webp" width="100%" alt="Rasd in a terminal: processes, open ports and a year of history, then an alert that opens the program behind it"></p>

</div>

## Install

**1. Try the monitor.** For Linux on x86-64, without root:

```sh
curl -fL https://github.com/aziz0x00/rasd/releases/latest/download/rasd-x86_64-linux.tar.gz |
  tar xz -C ~
~/.local/bin/rasd
```

This unpacks the programs into `~/.local/bin` and opens the monitor. Nothing keeps running after you quit.

**2. Add history and alerts.** Press `S` in the monitor, or run `~/.local/bin/rasd setup`. Choose the parts you want. Setup shows the
commands of each, and asks for root once, through `sudo` or `doas`.

| Part | Chosen at first | What runs as root |
|---|:---:|---|
| **History and alerts:** the recorder, with the guard in it | ✓ | nothing |
| **First scan:** weak spots that are here already | ✓ | nothing |
| **Network per app:** also shows the guard short programs and who reads your keys | ✓ | a program that loads eBPF programs at each start, then ends |
| **Firewall:** which open ports others can reach | ✓ | a short program each minute, which only reads the rules |
| **Bait files:** two fake keys, `~/.ssh/id_rsa.old` and `~/.aws/credentials.bak`. The guard tells you which program reads them. Needs Network per app | ✓ | nothing |
| **Hard to stop:** only root can turn the guard off. It also runs while you are logged out | | nothing, but root owns the service |
| **Names of hosts:** `github.com` next to its address. Needs systemd-resolved and polkit | | nothing, but a polkit rule lets every program of yours see the names |
| **Downloaded scripts:** stops `curl … \| bash` when the script looks bad | | a service that keeps running |
| **Pause and ask:** freezes a program that deletes or encrypts many files. Needs Network per app | | nothing, but root writes the setting |
| **Your agent:** an AI agent looks into alerts | | nothing, but root writes the setting |

**3. From then on:**

| Command | |
|---|---|
| `rasd` | opens the monitor. `?` lists the keys |
| <code>rasd&nbsp;setup</code> | turns parts on or off. To update, install again, run it and press Update |
| <code>rasd&nbsp;status</code> | tells whether it records and counts network use |
| <code>rasd&nbsp;remove</code> | removes Rasd and keeps your history |

<details>
<summary>If something doesn't work</summary>

- **Command not found:** your shell doesn't look in `~/.local/bin` yet. Add `export PATH="$HOME/.local/bin:$PATH"` to `~/.bashrc` or
  `~/.zshrc`, or run `fish_add_path ~/.local/bin` in fish. Then open a new terminal.
- **"Root wasn't given":** the password was wrong, or your user may not use `sudo`. Debian's installer sets up `sudo` only if you give
  root no password. On openSUSE, `sudo` may ask for root's password instead of yours.
- **No notifications:** Rasd sends them with `notify-send`. It is in the package `libnotify`, called `libnotify-bin` on Debian and Ubuntu
  and `libnotify-tools` on openSUSE. Without it, alerts show only on the Alerts page.
- **No systemd:** setup can't turn on history and alerts yet. Start `rasd-recorder` yourself.
- **"This kernel has no BTF":** Network per app can't run on it. The monitor and the history can.

</details>

To build it instead, with [Rust](https://rustup.rs) 1.88 or later and a C compiler, run
`cargo install --locked --git https://github.com/aziz0x00/rasd`. The programs land in `~/.cargo/bin`.

Rasd is used daily only on Arch. Debian, Fedora, openSUSE and Alpine were tested only with an older version.

## Monitor

Open an app to see its processes, connections and files.

| | Rasd | htop 3.5 | btop 1.4 |
|---|:---:|:---:|:---:|
| Live CPU, memory, disks and network | ✓ | ✓ | ✓ |
| Process tree, filter, signals, priority | ✓ | ✓ | ✓ |
| Built-in themes | ✓ | ✓ | ✓ |
| Custom theme | ✓ | | ✓ |
| History of any hour | ✓ | | |
| Network use per app | ✓ | | |
| Open ports and their apps | ✓ | | |
| NVIDIA, AMD and Intel GPU graphs | ✓ | a meter | ✓ |
| Custom layout | planned | ✓ | ✓ |
| System calls of a process | planned | ✓ | |
| CPU cores of a process | planned | ✓ | |
| macOS and BSD | planned | ✓ | ✓ |

- **History:** every second for a day, every minute for a month, every hour for good. 20 years take about 70 MB. Which addresses each app
  talked to is kept for 90 days. Rasd records while you are logged in, or always with Hard to stop.
- **Cost:** recording takes about 5 MB of memory and 1% of one CPU thread, measured on an Intel Core i7-1255U.
- **Themes:** your terminal's colors (default), paper, gruvbox, catppuccin, nord and tokyo-night. Press `,` to change.

<details>
<summary>Make your own theme</summary>

In `~/.config/rasd/config.toml`:

```toml
theme = "mine"

[themes.mine]
base = "nord"            # any built-in theme, or leave out for your terminal's colors
background = "#101418"
cpu = "#7dcfff"          # also: text, memory, disk, past, alert, name
```

</details>

## Guard

The guard looks for what malware does: start with the computer, read keys, call out, hide. It also watches the ways in: network, open
ports, Bluetooth and USB. By default it only tells you, and blocks nothing.

```mermaid
flowchart TD
    sees("<b>What Rasd sees</b><br>programs, files,<br>network, devices")
    rules("<b>Fixed rules</b>")
    quiet("<b>Quiet list</b><br>no notification")
    stop("<b>Stopped or paused</b><br>bad web scripts,<br>mass deletion")
    alert("<b>Alert</b>")
    agent("<b>Your AI agent</b><br>looks into it")
    you("<b>You</b>")

    sees --> rules
    rules -->|"one weak sign"| quiet
    rules -->|"strong or<br>combined signs"| alert
    rules -.-> stop
    stop -.-> alert
    alert -->|"notification"| you
    alert -.-> agent
    agent -.->|"unless it is<br>a false alarm"| you

    classDef calm fill:#8b949e22,stroke:#8b949e
    classDef warn fill:#d2992233,stroke:#d29922
    classDef main fill:#2f81f733,stroke:#2f81f7,stroke-width:2px
    class sees,rules,quiet calm
    class alert,stop warn
    class agent,you main
```

Dotted lines are off until you turn them on in `rasd setup`.

- **An alert** says what happened and, where Rasd could tell, which program did it and what started that program. `rasd alerts <number>`
  shows all that is known.
- **The quiet list** holds single weak signs, which ordinary work gives all day, and what your agent learned as a false alarm.
  `rasd alerts quiet` shows it.
- **What was here before Rasd counts as known.** The first scan and `rasd audit` look at that part.
- **It learns for 8 hours.** Until Network per app has run that long, a program that goes online or reads keys for the first time counts as
  known too, unless something else about it is odd, such as running from a temporary folder.
- **At most 5 notifications a minute.** The rest are only on the Alerts page.
- **Serious alerts** always notify, at once: a bait file was read, many files were lost, an app's steps together look like theft, Rasd's
  settings were changed, the firewall, the journal or a protection of the kernel was weakened, or your login keys got a second name.

### What it covers

These counts come from Rasd's own tests, with every part of setup on except the agent, and from the network tests. The guard was tuned on
them, so they are far higher than on attacks that it hadn't seen: in the [independent set](#tests), 4 of 40 raised an alert.

| Attack | Tests with an alert | Known gaps |
|---|:---:|---|
| **Supply chain:** install scripts from npm, pip, Rust and Ruby packages that read keys or run downloads, AUR updates with suspicious commands (as `yay` or `paru` fetches them) or a new maintainer, extensions from outside the store | 21/22 | look-alike names, disguised scripts, uv and Yarn Plug'n'Play, container images. The alert can come after the keys were read |
| **New autostart:** services, timers, shell files, login keys | 50/50 | shell files changed and put back at once: quiet list |
| **New rights:** administrators, `sudo` rules, SUID | 23/23 | rights given for a moment: quiet list |
| **Network attacks:** false routers and DNS servers, port scans | 12/12 | attacks already under way on the first visit |
| **Unknown programs online,** remote shells, open ports | 13/13 | `bash -c "$(nc …)"`, renamed tunnels, misused system tools |
| **Theft** of keys, passwords, browser logins and wallets, AI sign-ins | 13/14 | renamed key files |
| **Hidden and disguised programs** | 6/9 | programs only in a temporary or hidden folder |
| **Tampering** with logs, firewall and system programs | 10/13 | new programs in system folders, emptied history and logs: quiet list |
| **Attacks on the guard** | 5/7 | malware with root |
| **Mass deletion or encryption** of files | 3/3 | fewer than 100 files a minute, network drives |
| **Wi-Fi that lost its encryption** | unit tests only | copied access points |
| **New Bluetooth and USB devices** | unit tests only | copied USB devices |

Two parts can stop something. Both are off by default:

| Part | Known gaps |
|---|---|
| Stops `curl … \| bash` when the script looks bad | it goes by fixed signs, so a careful attacker gets around it |
| Freezes a program that deletes or encrypts many files, until you answer. It leaves alone what you delete by hand, package managers and system services | up to 240 of 2,000 files lost first, all of them if tiny |

### Your agent

Optional. Claude Code, OpenCode, Codex or pi gets each alert, and answers that it is a false alarm, handled, or needs you. Choose it in
`rasd setup`. None of this is measured by the tests yet.

| It | How | Known gaps |
|---|---|---|
| looks into alerts | without tools, unless you let it act. It asks, and Rasd reads for it | at most 24 times a day. After that, alerts go straight to you |
| acts, if you allow it | runs commands, changes and deletes files and ends programs as you, without root and without asking you. Setup suggests yes | `rasd alerts restore` can undo changes only to startup and shell files and most files that an alert names. Claude and OpenCode each stopped a harmless stand-in for malware and moved it aside, in one sandboxed run each |
| learns false alarms | the same files doing the same go to the quiet list. `rasd alerts learned` shows them | never for serious alerts |
| tells you | the notification waits up to 3 minutes for its answer. Serious alerts don't wait | "handled" is the agent's word, which Rasd can't check. A fooled agent can keep an alert quiet |

A program of your own works too. It runs as you and gets each alert on its standard input. Notifications don't wait for it.

## Tests

| Set | Attacks | Alert | Quiet list | Missed | Not run | False alarms | Median time | Slowest |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Independent,** first run, the version of 2026-12-26 15:04 UTC | 40 | 4 | 5 | 31 | 0 | 0/45 | | |
| **[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team),** an older version | 125 | 30 | 6 | 68 | 21 | | | |
| **Atomic Red Team,** current version | not run yet | | | | | | | |
| **Rasd's own tests** | 154 | 144 | 9 | 1 | 0 | 2/81 | 1 s | 110 s |
| **Network** | 12 | 12 | 0 | 0 | 0 | 0/11 | 4 s | 8.5 s |

- **Independent set:** 57 of its 63 attacks took under a second, many undid themselves, and network attacks stayed inside the machine. 23 look
  like ordinary use and aren't scored. Of the 18 activities that may raise an alert, 5 did.
- **Rasd's own tests** check that nothing breaks. The people who wrote the guard wrote them and tuned it on them.
- **False alarms:** both were new services made by the user.

<details>
<summary>How the tests work</summary>

| Set | Source | Attacks | Ordinary use | Environment |
|---|---|---|---|---|
| Independent | run by OpenCode, unseen by the guard's developers | 63, of which 40 are scored | 63 activities, of which 18 may raise an alert | Arch |
| Atomic Red Team | Red Canary | 125 | | Arch |
| Rasd's own tests | this project | 154, covering 52 [MITRE ATT&CK](https://attack.mitre.org) techniques | 81 activities, such as updates, builds and backups | Arch |
| Network | this project | 12, such as false routers, address spoofing and port scans | 11 events, such as a VPN and a router restart | simulated router, laptop and attacker |

- **Machines:** QEMU/KVM virtual machines without internet, with a release build set up by `rasd setup`. Rasd's own tests turn on every part
  except the agent, also those that are off at first, and skip the 8 hours of learning. One supply chain alert comes from Downloaded
  scripts, which is off at first. The network set runs the guard alone.
- **Attacks:** each of Rasd's own does a step that real malware does, such as reading SSH keys or adding a service, with fake keys and a
  harmless payload, in a throwaway machine. The supply chain attacks use made-up packages and extensions. In the network set, three tests
  set the false DHCP server's result directly, and one uses a made-up login record.
- **An attack counts as found** if an alert names the right cause within 330 s, or 16 s in the network set.
- **A false alarm** is any alert during ordinary use.
- **Version:** Rasd's own tests and the network set ran on the version of 2026-12-27 03:15 UTC.

This project's tests are in [`bench/guest`](bench/guest) and [`tests/network.rs`](tests/network.rs). The independent attacks and those from
Atomic Red Team will be added after their next runs. [How to run and add tests](CONTRIBUTING.md#test-the-guard):

```sh
sh contrib/release.sh && bench/run arch network
```

</details>

## Design

| Choice | Reason |
|---|---|
| eBPF programs record program starts, connections, changed rights and opened key files | Polling misses processes that end within a second |
| Fixed rules on behavior, without signatures or a trained model | New malware has no signature, and each alert traces back to a rule |
| Programs identified by device and inode, as the kernel ran them | Names and paths can be forged |
| Alerts for strong or combined signs, a quiet list for single weak ones | Ordinary work gives weak signs all day |
| By default, root only in short runs: to load the eBPF programs, and to read the firewall's rules | A process that keeps root is a target |

## Privacy

- **On your computer:** Rasd keeps its data in `~/.local/state/rasd`, which other users can't read. Alerts also go to the system journal,
  which administrators can read.
- **Not in the history:** command arguments and the contents of traffic. An alert can quote a command, a path or an address.
- **Online:** Rasd only asks the AUR about your AUR packages. `aur off` in `/etc/rasd/guard.conf` stops that.
- **With an agent:** alerts, and what the agent looks at, go to the company behind its model. Rasd filters out secrets by pattern, which
  can miss some. An agent that you let act reads with its own tools, which Rasd can't filter.

## Contribute

[Report a false alarm, a missed attack or a bug](https://github.com/aziz0x00/rasd/issues/new/choose), or pick a
[first task](CONTRIBUTING.md#first-tasks). Thank you!

The name, رصد, is Arabic for observing. MIT license. The eBPF programs are MIT and GPL, as the kernel requires.
