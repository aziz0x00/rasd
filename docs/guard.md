# The guard

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="pictures/alerts-dark.svg">
  <img src="pictures/alerts-light.svg" width="100%" alt="The Alerts page: a package whose install script downloads and runs a program">
</picture>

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
  script, or goes on the network, itself or through a program that it starts.
- **Startup.** New or changed services, scheduled jobs, shell startup files and login keys,
  unless an installed package put them there.
- **Connections.** The first time that a program which no package installed reaches the internet. One that was compiled
  on this computer is only noted: the kernel saw a linker run just before the file was written, and you or your tools
  started it. It learns for eight hours of use before it warns. A script given to an interpreter, as in
  `python3 x.py`, counts as the interpreter.
  A shell, or a tool such as `cat` or `tar`, that talks to the internet itself is told of whatever installed it, as
  with bash's `/dev/tcp`. So is a script that Python, Node and the like run from your home folder or a temporary one,
  if it uses an unusual port.
- **Open ports.** A TCP or UDP port that a program opens to the network, and tunnels such as
  cloudflared, ngrok or `ssh -R`, which let others in without one.
- **Bluetooth.** A newly paired device, and an adapter that every device nearby can see for five minutes.
- **Network.** In a network you know: another router (IPv4 or IPv6, also one that takes over while
  you are connected), a new DNS server, a Wi-Fi name that lost its encryption, and a device that
  takes over the router's or a local DNS server's address. Also a port scan of this computer or by a
  program on it, and a first login from another computer.
- **USB devices** that were never plugged in before, and which of them act as a keyboard.
- **Packages.** Scripts that crates, gems, npm and pacman packages run while they are built or
  installed, if they download, unpack hidden code or name files with keys. Also what Python runs
  at each start.
- **Projects** you work in: what VS Code starts when it opens the folder, git hooks and `.envrc`.
- **AI tools.** New commands and MCP servers in the settings of Claude Code, Codex, Cursor and
  Gemini. In a project, those that turn up without a commit.
- **Extensions** of editors and browsers that come from outside the store or get new powers, and
  hidden code in those of editors.
- **Containers** that Docker makes with power over the computer, such as its files or its socket.
- **Kernel modules** that aren't among those installed for your kernel, or that no package brought.
- **Firmware** whose version changed.
- **Weak spots.** New accounts and groups that amount to root, sudo and polkit rules, and login modules.
- **Root programs.** New SUID and SGID programs and capabilities, which give root's rights to whoever starts them. It
  goes through the whole disk slowly, once a day.
- **Hidden processes** that run but are missing from the system's process list.
- **Disks** that stop answering for a while, which can look like a frozen computer.

## What was there already

`rasd audit` scans the system once for weak spots and odd things: programs that give root's rights, files that root runs
and others can change, accounts, sudo and login rules, SSH, private keys, open ports, and system files that differ from
their packages. It only reads, says why each finding matters, and shows how to fix it. It takes a minute or more.

| Command | |
|---|---|
| `rasd audit` | scans, and shows what it found |
| `rasd audit last` | shows the last result again |
| `rasd audit accept <codes>` | counts findings as known; `all` accepts all of them |
| `rasd audit known`, `forget <codes>` | shows what you accepted, and takes it back |

Some of it only root can read: sudo rules, empty passwords, firewall rules, and root's jobs and SSH keys. In a terminal it
asks before it runs that part through `sudo`. The guard takes the result as what is normal, and tells what is added.

A clean scan isn't proof of a clean system. Malware with root can hide from it.

## What it can't do

- It tells, and never blocks. If you confirm a build without looking, the warning may come too
  late. Packages of programming languages are read after they arrive, when their scripts may have
  run already.
- It doesn't see attacks on the network that leave nothing here: small or firewalled port scans,
  someone reading traffic on an open Wi-Fi, a fake access point with the same name, or password and
  key guessing that never logs in. `cargo test --test network` shows what it does catch, in a
  simulated network that needs no root.
- What is already there when it first runs counts as known. `rasd audit` looks at that.
- Without [`rasd-setup`](../README.md#install), it looks once a second. So it misses programs that end sooner and
  all connections, and can't tell where other users' programs, including root's, run from.
- A port is told of once per program, and only if it stays open for five seconds. Left out are ports that
  only this computer can reach, ports that only hear group messages, such as mDNS, and UDP ports from the
  range that the kernel picks from, which includes WireGuard's usual 51820. `rasd exposed` lists them all.
  Whether a firewall is in the way only root may know.
- Tunnels are recognized by the program's name and command. One that was renamed isn't, nor
  `RemoteForward` in SSH's settings, `tailscale funnel` in the background, or a program that calls out on its own.
- Pairings need BlueZ to be running. A USB device that copies the numbers of a known one is taken for it. Thunderbolt
  isn't checked, nor routers that are only reached over IPv6.
- Programs inside containers aren't checked, nor those that separate themselves in the same way.
- Who compiled a program can be forged: someone who runs a linker while writing their own program gets it noted
  instead of told. A file made by someone else while you are compiling can pass too. Signs other than the first
  connection still count.
- A program in a temporary folder that forks and has the copy talk and exit before the next look isn't seen connecting.
- What Go, Cargo and makepkg build and run in `/tmp` is left out, going by their names.
- Build scripts are read, not run. Someone who tries can disguise a download from it.
- Malware with root can hide from it, and malware with your rights can stop it or edit its list.
  Findings also go to the system journal, which only root can change.

## Settings

Settings are in `/etc/rasd/guard.conf`, which only root can write, so that malware running as you
can't excuse itself. `*` stands for any part of a name:

```
allow /tmp/my-build-*
aur off
```

`allow` lets programs in a folder run and connect without a warning. `aur off` stops Rasd from asking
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
