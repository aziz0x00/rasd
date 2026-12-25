# Rasd

A lightweight system monitor for Linux that remembers. Rasd (رصد) is Arabic for observing.

A small recorder runs in the background and keeps years of history. You can ask what your
computer is doing now, or what it was doing at nine in the evening on a day last year, and get an
answer per app instead of per process.

It has a full-screen interface with Vim-style keys, plain text output for scripts, and a guard that
warns about a few things that malware does.

## Try it

```sh
cargo install --path .
rasd                        # the full-screen interface; press ? for its keys
rasd now                    # what each app is using
rasd apps                   # which app each process was given to, and why

rasd-recorder &             # or use contrib/rasd-recorder.service
rasd at 2025-11-14 21       # what each app used in that hour
rasd at 2025-11-14 21:30    # or in that minute, for the last month
rasd status                 # what is recorded, and its size
rasd exposed                # open ports, tunnels, Bluetooth, the network and USB
rasd alerts                 # what the guard found, and what it can check
rasd sources                # where other people's code comes from, and what is seen of it
```

It needs no root. Without root, disk use per app is only known for your own processes.

### Network use per app, and every program start

Only the kernel sees which program sends what, and every program that starts. It takes root to have
it keep count. A small separate program does that once each time the computer starts, and exits. The
recorder and `rasd` itself stay without root.

```sh
# Owned by root, so that nothing running as you can replace a program that root runs.
sudo install -m 755 ~/.cargo/bin/rasd-setup /usr/local/bin/
sudo cp contrib/rasd-setup@.service /etc/systemd/system/
sudo systemctl enable --now rasd-setup@$USER

rasd net                    # how much each app sends and receives, and who it talks to
rasd net 2025-11-14 21      # the same for that hour, for the last 90 days
```

This needs Linux 5.19 or later with BTF, which the usual distributions have. To undo it, run
`sudo systemctl disable --now rasd-setup@$USER`.

Connections show addresses. For the domain names next to them, let the recorder hear what the
system's own resolver, systemd-resolved, answers. That takes one rule, and no program with root:

```sh
sed "s/USER/$USER/" contrib/49-rasd.rules | sudo tee /etc/polkit-1/rules.d/49-rasd.rules >/dev/null
```

The rule lets every program that runs as you hear the names that are looked up. Programs that look
names up by themselves, as browsers can, still show only addresses.

## The interface

| Page | |
|---|---|
| Home | the whole computer right now, with its temperature, graphics card, battery power and fans as far as it tells them, the apps behind it, and the selected app: its processes, its connections and each hour of its last seven days, where a cell opens the app at that hour |
| Processes | every process with its details, as a list or a tree |
| History | a day, a week, a month, a year or everything, and which apps used the most |
| Connections | open ports with their app and who can reach them, who the apps talked to today, tunnels, the network, Bluetooth and USB |
| Alerts | what the guard found, where enter opens the process, file or address behind it, and checks that stopped working |

`1` to `5` open the pages. `tab` goes from section to section, `h` `j` `k` `l` move in it, `enter`
goes in and `esc` goes out. An app opens with its processes and connections, and a process with its
parents and children, connections, threads, open files and environment, whose values stay hidden until
`enter` shows one. An address opens with the apps that talked to it in the last 90 days. `[`
`]` step through time, and `-` `+` choose a longer or shorter period. `/` filters a list, and `:` goes to anything: an app, a PID, or a time like `last fri 21`. `x` sends a
process any signal, chosen from a list or by its number, and `n` changes its priority. `space` tags
processes, so that both go to all of them. `p` pauses the list, and `/@root` shows the processes of one user. `Ctrl-O` goes
back through the screens you were on and `Ctrl-I` forth again, or alt with the arrows where the terminal
can't tell `Ctrl-I` from tab. `?` shows all keys. The mouse works too.

On Home, a row turns yellow or red when something is about to go wrong: memory, swap or storage
running out, or a disk that doesn't answer. A busy processor is no reason to worry, so it never does.
Graphs and bars get brighter the higher they reach. Yellow and red are only for the numbers of memory, swap,
storage and temperature close to their limit.
Percentages are of the whole computer. "n/a" means that it can't be known, such as network use that wasn't counted.

It uses the colors and the background of your terminal, unless you choose another theme.

Settings are optional. `,` changes them, and keeps them in `~/.config/rasd/config.toml`:

```toml
theme = "nord"     # terminal, rasd, paper, gruvbox, catppuccin, nord or tokyo-night
motion = true      # short fades
```

To try it without waiting for a history of your own, make one up:

```sh
cargo run --release --example demo -- /tmp/rasd-demo
RASD_DIR=/tmp/rasd-demo rasd
```

## What it costs

| | |
|---|---|
| Memory | 3 MB, plus 4 KB per process inside the kernel, and up to 20 MB for a moment when it rewrites a finished file |
| CPU | about 0.4% of one thread with 490 processes, and 0.5% during a Rust build |
| Disk | about 70 MB for 20 years |
| The interface, while open | 0.3 to 2.3% of one thread, depending on the page, and 8 to 12 MB |

The recorder was measured on a 4-thread cloud machine, and the interface on a laptop with 12 threads
and 470 processes. The disk figure comes from
`cargo run --release --example size`, which makes up 20 years of noisy data for a computer that is
never off.

## The guard

The recorder also watches for a few things that malware does and ordinary use rarely does, and for
disks that hang. Every check is a fixed rule. It shows a desktop notification and keeps a list for `rasd alerts`.

- **Installs.** Reads the build scripts that yay or paru download, before you confirm the build.
  It warns when an install script downloads something, when a build script starts to, and when a
  new server appears in it. When an update to a package arrives, it also asks the AUR whether that
  package changed maintainer.
- **Programs** that run from a temporary folder, a hidden folder, memory or a deleted file.
- **Startup.** New or changed services, scheduled jobs, shell startup files and login keys,
  unless an installed package put them there.
- **Connections.** The first time that a program which no package installed reaches the internet.
  It learns for eight hours of use before it warns. A script given to an interpreter, as in
  `python3 x.py`, counts as the interpreter.
- **Open ports.** A TCP or UDP port that a program opens to the network, and tunnels such as
  cloudflared, ngrok or `ssh -R`, which let others in without one.
- **Bluetooth.** A newly paired device, and an adapter that every device nearby can see for five minutes.
- **Network.** Wi-Fi without encryption, a new DNS server in a network you know, and another router
  in it, above all one that takes over while you are connected.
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
- **Hidden processes** that run but are missing from the system's process list.
- **Disks** that stop answering for a while, which can look like a frozen computer.

What it can't do matters as much:

- It tells, and never blocks. If you confirm a build without looking, the warning may come too
  late. Packages of programming languages are read after they arrive, when their scripts may have
  run already.
- What is already there when it first runs counts as known.
- Without `rasd-setup` from above, it looks once a second. So it misses programs that end sooner and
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
- What Go, Cargo and makepkg build and run in `/tmp` is left out, going by their names.
- Build scripts are read, not run. Someone who tries can disguise a download from it.
- Malware with root can hide from it, and malware with your rights can stop it or edit its list.
  Findings also go to the system journal, which only root can change.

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

### Where other people's code comes from

`rasd sources` goes through ten ways in which it gets here, from npm to firmware, and says for each
what Rasd sees and what it misses. It also shows which of your package managers wait some days
before they use a new release, and the line that makes them. Most bad releases are gone within
hours, so this helps more than any check.

### Reading `curl … | bash` before it runs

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

## How it works

**Apps.** Linux has no notion of an app, so Rasd combines several signals: containers, systemd
units, the terminal a command was typed in, and parent processes. `src/app.rs` holds the rules.
Containers get their name from Docker, if you may use it without root, or from Podman's files.
Otherwise they are shown by id.

**Short-lived programs.** A build starts thousands of programs that end before anyone can look at
them. Linux adds their usage to the parent that started them, and Rasd picks it up there. What
can't be tied to an app is shown as such.

**History.** Every second is kept for a day, every minute for a month, and every hour for good.
Each hour also keeps its busiest moment and the app behind it. Values are rounded to within 1.6%.
Files are plain, independent and named by date, so damage to one never affects another.

**Network use.** `rasd-setup` loads a few small programs into the kernel (`src/net/kernel.rs`). They
run when a TCP or UDP system call has sent or received data, and add its size to two small tables,
one per process and one per process and address. The user named at setup can read those tables, and
nobody but the kernel can change them. That user sees the traffic of every user and container.
Only one user at a time can be named.

Counted is what programs send and receive over TCP and UDP. Packet headers, repeated packets, ping
and traffic within the computer (`127.0.0.1`, `::1`) are left out, so the apps add up to a bit less
than the network card reports. UDP to the computer's own address on its network, and local UDP
whose sender a program doesn't ask for, can slip in. Containers and virtual networks count as network. Multipath TCP and
sending with encryption done by the kernel (kTLS) aren't counted. A connection from outside is only
recognized if it was accepted after counting began, and only for TCP.

**Program starts.** The same setup adds one more small program (`src/guard/starts.rs`), which notes
the path, user and parent of every program that starts, whoever starts it. It keeps the last 4096 in
memory, for the same user to read. Arguments are never noted.

**Privacy.** Only you can read the history. Command arguments are never stored. For scripts, the
script's file name is. Who each app talked to is stored as addresses and ports, without
contents. If you let the recorder hear domain names, it stores those of the addresses that something
talked to, and no others. The recorder deletes all of this after 90 days. The totals per app are kept.

**Memory per app** is what its processes hold for themselves. Shared libraries, files and shared
memory are left out, and memory shared by forked processes is divided among them. Linux only allows
that last step for your own processes, so without root, other users' forks can look larger.

## License

MIT. The programs that `rasd-setup` loads into the kernel are dual-licensed MIT/GPL, as the kernel
requires.
