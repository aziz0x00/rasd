# The guard

**The guard is a work in progress.** It misses attacks, raises some false alarms, and its rules still change. It is mostly
tested on Arch. [What it can't do](#what-it-cant-do) lists the gaps that are known.

The recorder watches for a few things that malware does and ordinary use rarely does, and for
disks that hang. Every check is a fixed rule. It shows a desktop notification and keeps a list for `rasd alerts`.

One weak sign alone is no alert, as ordinary work does the same. It goes to a quiet list that `rasd alerts quiet`
shows. Signs that come together, and strong ones, are alerts.

## What it watches

- **Installs.** Reads the build scripts that yay or paru download, before you confirm the build.
  It warns when an install script downloads something, when a build script starts to, and when a
  new server appears in it. When an update to a package arrives, it also asks the AUR whether that
  package changed maintainer.
- **Programs** that run from memory or a deleted file, or that hide twice. One that only runs from a temporary or hidden
  folder is noted. It is an alert if it also runs as root, was started by an installer such as `npm` or a Cargo build
  script, or goes on the network, itself or through a program that it starts. A program whose file an update
  replaced is only noted.
- **Borrowed names.** A program counts as `/usr/bin/ssh` only if that path leads everybody to the file that
  the kernel ran. A file in Nix's store counts as one of a package only with a signature of a cache that
  root trusts, as anybody can add files there.
- **Keys and passwords.** SSH and cloud keys, sign-in tokens, browser logins, password stores,
  wallets, `/etc/shadow` and `.env` files being read. The programs that use them, such as `ssh` with
  your SSH keys or your browser with its logins, are left out. It learns for eight hours of use who else
  reads them here. After that one such read is noted, and it is an alert if the same program also
  talks to the internet, or reads a second kind, or if it runs from a temporary folder or an installer
  such as `npm` started it. Reading an `.env` file only counts in the last two cases. Keys of one kind
  that only tools such as `tar` or `rsync` read, and then talking to the internet, is noted: backups do that.
- **Bait files.** Two fake keys that open nothing, if you put them there with `rasd bait on`. A program
  that reads one is told of at once.
- **Looking around.** Eight or more commands such as `id`, `ss`, `getcap` and `crontab` within two minutes
  are noted. It is an alert if the same program also read keys, or came from an odd place, an installer
  or over SSH.
- **Startup.** New or changed services, scheduled jobs, shell startup files and login keys,
  unless an installed package put them there. An alias, a prompt or a usual folder added to `PATH` in a shell
  file runs nothing by itself, and is only noted.
- **Connections.** The first time that a program which no package installed reaches the internet. One that was compiled
  on this computer is only noted: the kernel saw a linker run just before the file was written, and you or your tools
  started it. It learns for eight hours of use before it warns. A script given to an interpreter, as in
  `python3 x.py`, counts as the interpreter.
  A program other than an interpreter that was on the disk before Rasd, and connects for the first time only later,
  is noted too. A link
  and the file that it leads to count as one program.
  A shell, or a tool such as `cat` or `tar`, that talks to the internet itself is told of whatever installed it, as
  with bash's `/dev/tcp`. So is a script that Python, Node and the like run from your home folder or a temporary one,
  if it uses an unusual port.
- **Open ports.** A TCP or UDP port that a program opens to the network, and tunnels such as
  cloudflared, ngrok or `ssh -R`, which let others in without one. People open ports by hand, so a port
  is only on the quiet list if the firewall keeps it out, if you typed the command in your own terminal,
  or if the program has opened ports before. It is an alert all the same when a shell has it open, or a
  program in a temporary or hidden folder, unless the firewall keeps it out. When the firewall starts to
  let in a port that it kept out, it is judged again.
- **Bluetooth.** A newly paired device, and an adapter that every device nearby can see for five minutes.
- **Network.** In a network you know: another router (IPv4 or IPv6, also one that takes over while
  you are connected), a new DNS server, a Wi-Fi name that lost its encryption, and a device that
  takes over the router's or a local DNS server's address. Also a port scan of this computer or by a
  program on it, and a first login from another computer.
- **USB devices** that were never plugged in before, and which of them act as a keyboard.
- **Shells run from elsewhere.** A shell that reads its commands from a connection to another
  computer is reported, whatever wired it up: its input is the connection, or a program passes the
  commands on through pipes or a terminal of its own. Logging in over SSH is not reported.
- **Where it came from.** An alert ends with what is known about that, such as the address a
  download came from, the package a file belongs to or the repository it lies in. This helps to
  judge the alert and never decides anything, as whatever put the file there can claim anything.
- **Who changed it.** With the part in the kernel, an alert about a file that starts programs or
  decides who may log in names the program that wrote it, what that was run under, up to the
  terminal or the AI agent, and the folder it works in, as in
  `written by /usr/bin/cat, under zsh ← claude ← fish ← kitty, in /home/sam/site`. Where the
  line can't be followed further, the alert says so. It is reported whoever wrote it. This also
  tells when root's shell files or login keys are written to, which the guard can't read.
- **Changes of rights and undone changes.** With the part in the kernel, a file that root gives SUID,
  SGID or capabilities, or makes with them, is looked at right away, wherever it lies. A list of login keys that was
  written to and holds what it held before is told of, and other startup files are noted.
- **Timers made on the fly**, as `systemd-run --on-active` makes them, also if they are gone within a moment.
- **Tampering.** A journal that is set to keep nothing, a firewall that stops keeping new connections out, if rasd reads its rules, and
  kernel protections that are lowered, such as address randomisation. Emptied or removed logs, journal and
  shell history are only noted, and make another sign from the same minutes count for more.
- **Packages.** What Rasd knows of each package manager is one short entry in `src/guard/managers.rs`.
  Scripts that crates, gems, npm, pnpm, yarn, bun and the system's packages (pacman, dpkg, rpm) run while
  they are built or installed, if they download, unpack hidden code or name files with keys. An npm
  update that brings an install script where there was none. Also what Python runs at each start.
- **Settings** of yours that change where packages come from, or what git, Cargo and SSH run.
- **Your commands.** A new program in `~/.local/bin`, `~/.cargo/bin`, `/usr/local/bin` and the like that goes by
  the name of one of the system's, such as `git`, as typing that may run it instead. Other new programs there
  are only noted.
- **Projects** you work in: what VS Code starts when it opens the folder, git hooks and `.envrc`.
- **AI tools.** New commands and MCP servers in the settings of Claude Code, Codex, Cursor and
  Gemini. In a project, those that turn up without a commit.
- **Extensions** of editors and browsers that come from outside the store or get new powers, and
  hidden code in those of editors.
- **Containers** that Docker makes with power over the computer, such as its files or its socket.
- **Kernel modules** that aren't among those installed for your kernel, or that no package brought.
- **Firmware** whose version changed.
- **Weak spots.** New accounts that can log in, new administrators, groups that amount to root, sudo and
  polkit rules, and login modules.
- **Root programs.** New SUID and SGID programs and capabilities, which give root's rights to whoever starts them. It
  goes through the whole disk slowly, once a day.
- **Hidden processes** that run but are missing from the system's process list.
- **Itself.** That it was killed or switched off, that its list of alerts or its program was changed,
  that its part in the kernel was turned off, and programs posing as parts of the kernel.
- **Disks** that stop answering for a while, which can look like a frozen computer.

## Passing alerts to your agent

An AI agent can investigate each alert and decide whether it is a risk. `rasd setup` asks
once, and suggests the one that you used last. To choose or change it later:

```sh
rasd agent                    # what is chosen, and what is installed
rasd agent claude             # a new session for each alert
rasd agent claude <session>   # or add to a session that you have
rasd agent run ~/bin/tell-me  # a program of your own
rasd agent off
```

Each asks for your password once, and takes effect at once.

The list of alerts then shows one verdict for each: **harmless**, **risk handled**, **unsure** or
**risk remains**, and beside the alert a short paragraph on the risk, if there is one. A verdict is
an opinion: it clears nothing and hides nothing. Beside it stands the agent's session, and
`rasd talk <number>` opens that session, so that you can ask the agent about it. It has no tools
there either. The whole answers are kept in `~/.local/state/rasd/agent.log`.

Alerts hold names and commands that an attacker may have chosen, and what an agent reads goes to the
company behind its model. So Rasd starts each agent with no tools: it can open no file and run
nothing, and that also holds in `rasd talk`. It investigates by asking Rasd, in up to six rounds of
a few questions each:

- what an alert's process and those it started are, what they are connected to and which files they
  have open (names, paths and addresses, never their arguments)
- the newest alerts
- any folder's names, or any file

Of a file it gets whether it is there, its size, owner and time, and the start of it where it is a
program, a unit file, a shell's startup file or a file in a temporary folder. Keys, password stores
and histories are left out, as are lines that look like they hold a secret. That check goes by how a
line looks, so it can miss one. Folders that hold keys aren't listed. Every question only reads, and
whatever a fooled agent writes, it gets nothing else.

Alerts of the same program that follow within half an hour go to the same session, the first three
without the ten minutes' wait.

Claude Code, OpenCode, Codex and pi can be started like this, and are the ones that Rasd knows. A
session that you name to be added to already holds what was said in it. A program of your own is not
limited: it runs as you.

With a session, the alert becomes part of it, and is still there when you work in it later with your
usual rights. A session that is open in a terminal doesn't show what was added until you resume it.

Rasd waits 20 seconds, so that one attack is one run, and runs at most once in ten minutes and 24
times a day, with up to 20 alerts each. A run is ended after 15 minutes. Alerts that the run's own
programs raise don't start it again. Alerts found while the recorder was not running aren't passed
on, and the quiet list never is.

### A command of your own

Choose **Your command** in `rasd setup`, or name it:

```sh
rasd agent run ~/bin/judge-alert --quiet
```

It runs for new alerts with what the agents get on its standard input, and the alerts' numbers as
arguments after your own. No shell runs it, so put pipes and quotes in a script. **It runs as you:
Rasd does not limit it, and it can read your files.** It is ended after 15 minutes, and whether it
fails or not, the alerts stay as they are.

It may answer on its standard output with a line for each alert, and up to two sentences below one
that is not harmless:

```
Alert 42: risk remains
The script is still there. Delete it.
```

The four verdicts are `harmless`, `risk handled`, `unsure` and `risk remains`. Other text is kept in
`agent.log` and otherwise ignored. A command that only passes alerts on, to your phone say, needs to
print nothing.

The guard watches the program, and a script that it is given as an argument, and raises an alert when
one changes. Keep them where only root writes, such as `/usr/local/bin`, so that malware running as
you can't change what they do.

A read of keys or passwords by something that `npm`, a Cargo build, `rustc`, `pip` or `makepkg` started is an
alert at once.

## Pausing

Rasd pauses nothing yet. It writes down what it would have paused, and `rasd alerts paused` shows that, with
whether it would have come in time. It is meant for the strong signs only: a read of a bait file, keys read
by what an installer started, keys used by a program that then talks to the internet, and a program that only
exists in memory going online.

## What was there already

`rasd audit` scans the system once for weak spots and odd things: programs that give root's rights, files that root runs
and others can change, accounts, sudo and login rules, SSH, private keys, open ports, and system files that differ from
their packages. It only reads, says why each finding matters, and shows how to fix it. It takes a minute or more.

| Command | |
|---|---|
| `rasd audit` | scans, and shows what it found |
| `rasd audit last` | shows the last result again |
| `rasd audit show <id>` | says why a finding matters, and how to fix it |
| `rasd audit accept <codes>` | counts findings as known; `all` accepts all of them |
| `rasd audit known`, `forget <codes>` | shows what you accepted, and takes it back |

Some of it only root can read: sudo rules, empty passwords, firewall rules, and root's jobs and SSH keys. In a terminal it
asks before it runs that part through `sudo`. The guard takes the result as what is normal, and tells what is added.

A clean scan isn't proof of a clean system. Malware with root can hide from it.

## What it can't do

- Of the files being read, it only sees keys, passwords, sign-ins and bait files. A program that
  copies your documents, or anything else of yours, is not noticed by what it reads.
- A connection over which nothing was sent isn't seen.
- A real program that loads somebody's own library, by `LD_PRELOAD` for example, loses its usual pass on
  keys. But one that is changed in memory, by whoever started it, still reads them as `ssh`, and so does one that
  loads a library which anybody put in Nix's store. Files in Guix's store are taken for those of packages.
- System programs used as intended, such as `curl` sending a file, look like ordinary use.
- What only root can read is not watched, except that the part in the kernel tells when root's shell
  files or login keys are written to, while the guard runs. A changed system
  program is found by `rasd audit`, not by the guard. Of the firewall, it only tells when that stops keeping
  new connections out, and only if you turned on the firewall part of `rasd setup`.
- A package with a name that looks like a known one is not told from any other.
- It tells, and never blocks. If you confirm a build without looking, the warning may come too
  late. Packages of programming languages are read after they arrive, when their scripts may have
  run already.
- It doesn't see attacks on the network that leave nothing here: small or firewalled port scans,
  someone reading traffic on an open Wi-Fi, a fake access point with the same name, or password and
  key guessing that never logs in. A scan of this computer is seen only by how many connections it refused,
  so Rasd can't say who it was or which ports, and one during heavy traffic to itself can be missed. `cargo test --test network` shows what it does catch, in a
  simulated network that needs no root.
- What is already there when it first runs counts as known. `rasd audit` looks at that.
- Without [`rasd-setup`](../README.md#install), it looks once a second. So it misses programs that end sooner and
  all connections, can't tell where other users' programs, including root's, run from, and doesn't see
  any file being read.
- Keys are told apart by the names of files and folders. A key with another name outside `.ssh` isn't seen,
  nor one that was copied elsewhere first and read from there, nor what a running agent or browser hands
  out. A program that takes the name of one that may read them, and lies where packages put programs,
  passes. It tells after the file was read, not before.
- A port is told of once per program, and only if it stays open for five seconds. Left out are ports that
  only this computer can reach, ports that only hear group messages, such as mDNS, and UDP ports from the
  range that the kernel picks from, which includes WireGuard's usual 51820. `rasd exposed` lists them all.
  Only root may read the firewall's rules. With the firewall part of `rasd setup`, a port that it keeps out is
  said to be blocked, but still told of. What it does with what containers publish isn't judged.
- Tunnels are recognized by the program's name and command. One that was renamed isn't, nor
  `RemoteForward` in SSH's settings, `tailscale funnel` in the background, or a program that calls out on its own.
- Pairings need BlueZ to be running. A USB device that copies the numbers of a known one is taken for it. Thunderbolt
  isn't checked, nor routers that are only reached over IPv6.
- Programs inside containers aren't checked, nor those that separate themselves in the same way.
- Who compiled a program can be forged: someone who runs a linker while writing their own program gets it noted
  instead of told. A file made by someone else while you are compiling can pass too. Signs other than the first
  connection still count.
- What Go, Cargo and makepkg build and run in `/tmp` is left out, going by their names.
- Build scripts are read, not run. Someone who tries can disguise a download from it.
- Malware with root can hide from it, and malware with your rights can stop it or edit its list.
  Findings also go to the system journal, which only root can change. `rasd setup` can make it a system
  service that only root can stop, which starts again if it is killed or frozen.

## Settings

Settings are in `/etc/rasd/guard.conf`, which only root can write, so that malware running as you
can't excuse itself. `*` stands for any part of a name:

```
allow /tmp/my-build-*
aur off
agent claude /home/you/.local/bin/claude
```

`allow` lets programs in a folder run and connect without a warning. `agent` and
`on-alert` are what [`rasd agent`](#passing-alerts-to-your-agent) writes. `aur off` stops Rasd from asking
aur.archlinux.org who maintains your packages. Otherwise it asks about all of your AUR packages once,
when it first runs, and from then on only about those that yay or paru are updating. A package that
you install later is known from its first update on.

## Where other people's code comes from

`rasd sources` goes through ten ways in which it gets here, from npm to firmware, and says for each
what Rasd sees and what it misses. It also shows which of your package managers wait some days
before they use a new release, and the line that makes them. Most bad releases are gone within
hours, so this helps more than any check.

## Reading `curl … | bash` before it runs

This part is separate, and off unless you install it. It is the only one that stops anything, and
the only one that keeps running as root.

```sh
sudo install -m 755 ~/.cargo/bin/rasd-vet /usr/local/bin/
sudo cp contrib/rasd-vet.service /etc/systemd/system/
sudo systemctl enable --now rasd-vet
```

When a shell, Python, Perl, Node, Ruby or PHP is about to run what `curl` or `wget` sends, the kernel
holds it until the whole script has arrived. `rasd-vet` reads it and lets it run, or ends it and says
why. It works in any program and through `sudo`, and also for `bash <(curl …)` and
`bash -c "$(curl …)"`. curl and the shells stay as they are.

It stops a script that opens a connection from the shell itself, pipes `base64 -d` and the like into a
shell, names one of a few well-known files with keys or passwords, has an address with a number in
place of a name (`http://93.184.216.34/`), uses a drop site such as a paste page, is longer than 4 MB,
or can't be read within 3 seconds. None of 55 well-known install scripts does any of that. A script
that downloads a harmful program in the ordinary way looks like any installer and isn't stopped, so
one that ran isn't thereby safe. With `bash -c`, nobody can tell whether the text is what was
downloaded, so without a `#!` line only code that is unpacked or spelled as numbers is stopped.

It doesn't see code that starts no new shell, such as `eval "$(curl …)"`, `source <(curl …)` and
zsh's `bash <<< "$(curl …)"`, nor `cat <(curl …) | bash`, `xargs bash -c`, `sudo sh -c "cat |
bash"`, `busybox sh`, scripts that are saved to a file first, programs outside `/usr/bin`, `/bin`
and `/usr/local/bin`, or shells inside containers. It is there for a script that somebody else has
changed. Malware that already runs here can get around it. If it ends or hangs, everything runs as
without it. It takes about 2.5 MB of memory and adds 0.1 ms to the start of a shell.
