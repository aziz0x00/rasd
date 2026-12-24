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
rasd alerts                 # what the guard found, and what it can check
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

## The interface

| Page | |
|---|---|
| Now | every app, what it uses, and its last 24 hours as a heat map |
| Usage | what used the most over a day, a week, a month, a year or all time |
| History | a calendar of the year; pick any hour, and every page shows it |
| Alerts | what the guard found, and what it can and can't watch |

`1` to `4` open the pages. `tab` goes from section to section, `h` `j` `k` `l` move in it, `enter`
opens and `esc` goes back. `[` `]` step through the hours, and `t` goes
to a time in words, like `last fri 21`. `:` goes to anything by name. The mouse works too.
Percentages are of the whole computer, while `rasd now` counts one thread as 100%.
An open app also shows its connections. Where network use wasn't counted, it says "not measured".

It uses the colors and the background of your terminal, unless you choose another theme.

Settings are optional. `,` changes them, and keeps them in `~/.config/rasd/config.toml`:

```toml
theme = "nord"     # terminal, rasd, paper, gruvbox, catppuccin, nord or tokyo-night
meters = true      # charts at the top
heat = true        # 24-hour heat maps
panels = false     # week, peaks and change
timeline = true    # history at the bottom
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
| Processor | about 0.4% of one thread with 490 processes, and 0.5% during a Rust build |
| Disk | about 70 MB for 20 years |
| The interface, while open | about 1.3% of one thread and 4 to 8 MB with three years of history |

The recorder was measured on a 4-thread cloud machine, and the interface on a laptop with 12 threads
and 470 processes. The disk figure comes from
`cargo run --release --example size`, which makes up 20 years of noisy data for a computer that is
never off.

## The guard

The recorder also watches for a few things that malware does and ordinary use rarely does. Every
check is a fixed rule. It shows a desktop notification and keeps a list for `rasd alerts`.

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
- **Kernel modules** that aren't among those installed for your kernel.
- **Hidden processes** that run but are missing from the system's process list.

What it can't do matters as much:

- It tells, and never blocks. If you confirm a build without looking, the warning may come too
  late.
- What is already there when it first runs counts as known.
- Without `rasd-setup` from above, it looks once a second. So it misses programs that end sooner and
  all connections, and can't tell where other users' programs, including root's, run from.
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
script's file name is. Who each app talked to is stored as addresses and ports, without website
names or contents, and the recorder deletes it after 90 days. The totals per app are kept.

**Memory per app** is what its processes hold for themselves. Shared libraries, files and shared
memory are left out, and memory shared by forked processes is divided among them. Linux only allows
that last step for your own processes, so without root, other users' forks can look larger.

## License

MIT. The programs that `rasd-setup` loads into the kernel are dual-licensed MIT/GPL, as the kernel
requires.
