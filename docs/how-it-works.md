# How it works

## Apps

Linux has no notion of an app, so Rasd combines several signals: containers, systemd
units, the terminal a command was typed in, and parent processes. `src/app.rs` holds the rules.
Containers get their name from Docker, if you may use it without root, or from Podman's files.
Otherwise they are shown by id.

## Short-lived programs

A build starts thousands of programs that end before anyone can look at
them. Linux adds their usage to the parent that started them, and Rasd picks it up there. What
can't be tied to an app is shown as such.

## History

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="pictures/keep-dark.svg">
  <img src="pictures/keep-light.svg" width="100%" alt="Every second is kept for a day, every minute for a month, every hour for good">
</picture>

Every second is kept for a day, every minute for a month, and every hour for good.
Each hour also keeps its busiest moment and the app behind it. Values are rounded to within 1.6%.
Files are plain, independent and named by date, so damage to one never affects another.

## Network use

`rasd-setup` loads a few small programs into the kernel (`src/net/kernel.rs`). They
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

## Program starts

The same setup adds one more small program (`src/guard/starts.rs`), which notes
the path, user and parent of every program that starts, whoever starts it. It keeps the last 4096 in
memory, for the same user to read. Arguments are never noted.

## Privacy

Only you can read the history. Command arguments are never stored. For scripts, the
script's file name is. Who each app talked to is stored as addresses and ports, without
contents. If you let the recorder hear domain names, it stores those of the addresses that something
talked to, and no others. The recorder deletes all of this after 90 days. The totals per app are kept.

For alerts, the guard also keeps the process behind each one: its path, PID, user, app, parents, start and end.
It never keeps the arguments.

## Memory per app

Memory per app is what its processes hold for themselves. Shared libraries, files and shared
memory are left out, and memory shared by forked processes is divided among them. Linux only allows
that last step for your own processes, so without root, other users' forks can look larger.

## What it costs, and how that was measured

| | |
|---|---|
| Recorder, memory | about 5 MB, plus 4 KB per process inside the kernel, and up to 20 MB for a moment when it rewrites a finished file |
| Recorder, CPU | about 1% of one thread, averaged over 95 minutes of use |
| Interface, while open | 1 to 2.5% of one thread, depending on the page, and 5 to 9 MB |
| History | about 70 MB for 20 years |

Measured on a laptop with 12 threads and 450 processes. The history figure comes from
`cargo run --release --example size`, which makes up 20 years of noisy data for a computer that is
never off.
