# Rasd

A lightweight system monitor for Linux that remembers. Rasd (رصد) is Arabic for observing.

A small recorder runs in the background and keeps years of history. You can ask what your
computer is doing now, or what it was doing at nine in the evening on a day last year, and get an
answer per app instead of per process.

This is the foundation: recording, grouping by app, and history, with plain text output. The
full-screen interface, network use per app and the log of what is new come later.

## Try it

```sh
cargo install --path .
rasd now                    # what each app is using
rasd apps                   # which app each process was given to, and why

rasd-recorder &             # or use contrib/rasd-recorder.service
rasd at 2025-11-14 21       # what each app used in that hour
rasd at 2025-11-14 21:30    # or in that minute, for the last month
rasd status                 # what is recorded, and its size
```

It needs no root. Without root, disk use per app is only known for your own processes.

## What it costs

| | |
|---|---|
| Memory | 3 MB, plus 4 KB per process inside the kernel, and up to 20 MB for a moment when it rewrites a finished file |
| Processor | about 0.4% of one thread with 490 processes, and 0.5% during a Rust build |
| Disk | about 55 MB for 20 years |

Memory and processor use were measured on a 4-thread cloud machine. The disk figure comes from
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

**Privacy.** Only you can read the history. Command arguments are never stored. For scripts, the
script's file name is.

**Memory per app** is what its processes hold for themselves. Shared libraries, files and shared
memory are left out, and memory shared by forked processes is divided among them. Linux only allows
that last step for your own processes, so without root, other users' forks can look larger.

## License

MIT
