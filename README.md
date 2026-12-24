# Rasd

A lightweight system monitor for Linux that remembers. Rasd (رصد) is Arabic for observing.

A small recorder runs in the background and keeps years of history. You can ask what your
computer is doing now, or what it was doing at nine in the evening on a day last year, and get an
answer per app instead of per process.

It has a full-screen interface with Vim-style keys, and plain text output for scripts. The log of
what is new comes later.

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
```

It needs no root. Without root, disk use per app is only known for your own processes.

### Network use per app

Only the kernel sees which program sends what, and it takes root to have it keep count. A small
separate program does that once each time the computer starts, and exits. The recorder and `rasd`
itself stay without root.

```sh
# Owned by root, so that nothing running as you can replace a program that root runs.
sudo install -m 755 ~/.cargo/bin/rasd-net /usr/local/bin/
sudo cp contrib/rasd-net@.service /etc/systemd/system/
sudo systemctl enable --now rasd-net@$USER

rasd net                    # how much each app sends and receives, and who it talks to
rasd net 2025-11-14 21      # the same for that hour, for the last 90 days
```

This needs Linux 5.19 or later with BTF, which the usual distributions have. To undo it, run
`sudo systemctl disable --now rasd-net@$USER`.

## The interface

| Page | |
|---|---|
| Now | every app, what it uses, and its last 24 hours as a heat map |
| Usage | what used the most over a day, a week, a month, a year or all time |
| History | a calendar of the year; pick any hour, and every page shows it |

`j` `k` move, `enter` opens an app and `esc` goes back. `[` `]` step through the hours, and `t` goes
to a time in words, like `last fri 21`. `:` goes to anything by name. The mouse works too.
Percentages are of the whole computer, while `rasd now` counts one thread as 100%.

Settings are optional. `,` changes them, and keeps them in `~/.config/rasd/config.toml`:

```toml
theme = "nord"     # rasd, paper, gruvbox, catppuccin, nord or tokyo-night
meters = true      # the four charts on top
heat = true        # the last 24 hours of each app
panels = false     # what is below the apps
timeline = true    # all of time, along the bottom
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

**Network use.** `rasd-net` loads a few small programs into the kernel (`src/net/kernel.rs`). They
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

**Privacy.** Only you can read the history. Command arguments are never stored. For scripts, the
script's file name is. Who each app talked to is stored as addresses and ports, without website
names or contents, and the recorder deletes it after 90 days. The totals per app are kept.

**Memory per app** is what its processes hold for themselves. Shared libraries, files and shared
memory are left out, and memory shared by forked processes is divided among them. Linux only allows
that last step for your own processes, so without root, other users' forks can look larger.

## License

MIT. The programs that `rasd-net` loads into the kernel are dual-licensed MIT/GPL, as the kernel
requires.
