<div align="center">

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo-light.svg" width="480" alt="rasd (رصد)">
  </picture>
</p>

**Know what your system is up to.**

See what every app uses, now or at any hour in the past.<br>
If one turns shady, your agent responds right away.

<p><img src="docs/pictures/demo.webp" width="100%" alt="rasd in a terminal: processes, open ports and a year of history, then an alert that opens the program behind it"></p>

</div>

> [!NOTE]
> The monitor is ready for daily use, but the guard is a [work in progress](#progress-so-far) and community [contributions](#contribute) are welcome.

The name, رصد, is Arabic for observing.

## Installation

See the GitHub releases page, or run:

```sh
# For Linux on x86-64 and ARM64, this unpacks the programs into `~/.local/bin`.

curl -L https://github.com/aziz0x00/rasd/releases/latest/download/rasd-$(uname -m)-linux.tar.gz |
  tar xz -C ~

# To build instead:

cargo install --locked --git https://github.com/aziz0x00/rasd
```

| Command | |
|---|---|
| `rasd` | opens the monitor, without root. `?` lists the keys, `S` for setup |
| <code>rasd&nbsp;audit</code> | runs a security audit |
| <code>rasd&nbsp;setup</code> | turns on history, the guard and your agent, and shows each command before it runs |
| <code>rasd&nbsp;remove</code> | removes rasd and keeps your history |

**To update,** install again and press Update in `rasd setup`.

## Monitor

Aims for a simpler and more intuitive experience than the available resource monitoring tools, while looking nice. Processes are grouped by app, and their resource usage is tracked over time.

☑️ available · 🕒 planned

| | rasd | htop 3.5 | btop 1.4 |
|---|:---:|:---:|:---:|
| Live CPU, memory, disks and network | ☑️ | ☑️ | ☑️ |
| Process tree, filter, signals, priority | ☑️ | ☑️ | ☑️ |
| Custom theme | ☑️ | | ☑️ |
| History of any hour | ☑️ | | |
| Network use per app | ☑️ | | |
| Open ports and their apps | ☑️ | | |
| Custom layout | 🕒 | ☑️ | ☑️ |
| NVIDIA, AMD and Intel GPU graphs | ☑️ | | ☑️ |
| System calls of a process | 🕒 | ☑️ | |
| macOS and BSD | 🕒 | ☑️ | ☑️ |

- **History:** stores every second for a day, every minute for a month, every hour for good. 20 years take about 70 MB.
- **Cost:** recording takes about 5 MB of memory and 1% of one CPU thread, measured on an Intel Core i7-1255U.
- **Themes:** your terminal's colors (default). Press `,` to change to other built-in themes, or add your own in `~/.config/rasd/config.toml`.

```toml
theme = "mine"

[themes.mine]
base = "nord"            # optionally base on a built-in theme.
background = "#101418"
cpu = "#7dcfff"          # also: text, memory, disk, past, alert, name
```

## Guard

The guard flags suspicious activity on the laptop, and through the network, open ports, Bluetooth and USB. Each alert names what
happened, which program did it and what started that program. By default, the guard blocks nothing.

**Agent (optional).** You can let your agent autonomously respond to threats by adding it in `rasd setup`.

### Progress so far

☑️ done, with an alert in every test · 🟡 partial · 🕒 planned

#### Detection

| Detects | Tests with an alert | Remaining gaps |
|---|:---:|---|
| Supply chain attacks: install scripts from npm, pip, Rust and Ruby packages that read keys or run downloads, AUR updates with suspicious commands or a new maintainer, extensions from outside the store | 🟡 21/22 | look-alike names, disguised scripts, uv and Yarn Plug'n'Play, container images; the alert can come after the keys were read |
| New autostart: services, timers, shell files, login keys | ☑️ 50/50 | shell files changed and put back at once: quiet list |
| New rights: administrators, `sudo` rules, SUID | ☑️ 23/23 | rights given for a moment: quiet list |
| Network attacks: false routers and DNS servers, port scans | ☑️ 12/12 | attacks already under way on the first visit |
| Unknown programs online, remote shells, open ports | ☑️ 13/13 | `bash -c "$(nc …)"`, renamed tunnels, misused system tools |
| Theft of keys, passwords, browser logins and wallets, AI sign-ins | 🟡 13/14 | renamed key files |
| Hidden and disguised programs | 🟡 6/9 | programs only in a temporary or hidden folder |
| Tampering with logs, firewall and system programs | 🟡 10/13 | new programs in system folders, emptied history and logs: quiet list |
| Attacks on the guard | 🟡 5/7 | malware with root |
| Wi-Fi that lost its encryption | 🟡 unit tests | copied access points |
| New Bluetooth and USB devices | 🟡 unit tests | copied USB devices |
| Mass deletion or encryption of files | ☑️ 3/3 | fewer than 100 files a minute, network drives |

#### Response

| Responds | Status | Remaining gaps |
|---|:---:|---|
| Agent investigates | ☑️ | not measured by the tests |
| Agent defends | 🟡 if you allow it | it uses its own tools as you, without root; copies for undo only of startup, shell and alerted files; Claude and OpenCode each stopped a harmless stand-in for malware and moved it aside, one sandboxed run each; not measured |
| Agent learns from false alarms | 🟡 | only the same files doing the same; never bait, the story of an app or lost files; not measured |
| Agent tells you when a real problem is resolved | 🟡 | a notification waits up to 3 minutes for the agent; a fooled agent can keep one quiet; not measured |
| Guard stops `curl … \| bash` when the script looks bad | 🟡 off by default | fixed signs, so a careful attacker gets around it |
| Guard freezes a program that deletes or encrypts many files, until you answer | 🟡 off by default | up to 240 of 2,000 files lost first, all of them if tiny |

### Methodology

#### Design

| Method | Reason |
|---|---|
| eBPF programs record program starts, connections, changed rights and opened key files | Polling misses processes that end within a second |
| Fixed rules on behavior, without signatures or a trained model | New malware has no signature, and each alert traces back to a rule |
| Programs identified by device and inode, as the kernel ran them | Names and paths can be forged |
| Alerts for strong or combined signs, a quiet list for single weak ones | Ordinary work gives weak signs all day |
| Root only to load the eBPF programs, by default | A process that keeps root is a target |

#### Tests

| Set | Source | Attacks | Ordinary use | Environment |
|---|---|---|---|---|
| Independent | run by OpenCode (DeepSeek), unseen by the guard's developers | 63, of which 23 look like ordinary use and aren't scored | 63 activities, of which 18 may raise an alert | Arch |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Red Canary | 125 | | Arch |
| rasd's own tests | this project | 154, covering 52 [MITRE ATT&CK](https://attack.mitre.org) techniques | 81 activities, such as updates, builds and backups | Arch |
| Network | this project | 12, such as false routers, address spoofing and port scans | 11 events, such as a VPN and a router restart | simulated router, laptop and attacker |

- **Machines:** QEMU/KVM virtual machines without internet, with a release build set up by `rasd setup`. The network set runs the guard
  alone.
- **Attacks:** each of rasd's own does a step that real malware does, such as reading SSH keys or adding a service, with fake keys and a
  harmless payload, in a throwaway machine. In the network set, three tests set the false DHCP server's result directly, and one uses a
  made-up login record.
- **Progress so far:** its counts come only from rasd's own tests and the network tests, so they are far higher than on the independent
  set and Atomic Red Team. The supply chain attacks use made-up packages, such as npm, pip, Rust, Ruby and AUR ones, and editor or browser
  extensions.
- **Success:** an alert that names the right cause within 330 s, or 16 s in the network set.
- **False alarm:** any alert during ordinary use.

#### Results

🕒 work in progress

| Set | Attacks | Alert | Quiet list | Missed | Not run | False alarms | Median time | Slowest |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Independent, first run, the version of 2026-12-26 15:04 UTC | 40 | 4 | 5 | 31 | 0 | 0/45 | | |
| Atomic Red Team, older version of rasd | 125 | 30 | 6 | 68 | 21 | | | |
| Atomic Red Team, current version | 🕒 | | | | | | | |
| rasd's own tests | 154 | 144 | 9 | 1 | 0 | 2/81 | 1 s | 110 s |
| Network | 12 | 12 | 0 | 0 | 0 | 0/11 | 4 s | 8.5 s |

- **rasd's own tests** check that nothing breaks. The people who wrote the guard wrote them and tuned it on them, so they score far
  higher than the public and independent ones.
- **Independent set:** 57 of the 63 attacks took under a second, many undid themselves, and network attacks stayed inside the machine. Of the
  18 activities that may raise an alert, 5 did.
- **False alarms:** 2 of the 81 ordinary activities raised an alert. Both added a new service.
- **Version:** rasd's own tests and the network set ran on the version of 2026-12-27 03:15 UTC. Debian, Fedora, openSUSE and Alpine were tested only with an older version.

This project's tests are in [`bench/guest`](bench/guest) and [`tests/network.rs`](tests/network.rs). The independent attacks and those from
Atomic Red Team will be added after their next runs. [How to run and add tests](CONTRIBUTING.md#test-the-guard):

```sh
sh contrib/release.sh && bench/run arch network
```

## Privacy

- **Not recorded in the history:** command arguments and the contents of traffic.
- **With an agent:** alerts, and what the agent looks at, go to the model provider. rasd filters out secrets by pattern, but can miss some.
- **Online:** rasd only asks the AUR about your AUR packages. `aur off` in `/etc/rasd/guard.conf` stops that.

## Contribute

Contributions to improve the experience or to enhance capability are welcome. Thank you!

[Report a false alarm, a missed attack or a bug](https://github.com/aziz0x00/rasd/issues/new/choose), or pick a
[first task](CONTRIBUTING.md#first-tasks).

MIT license. The eBPF programs are MIT and GPL, as the kernel requires.
