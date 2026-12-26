# Rasd

**Monitors your Linux system, and guards it.**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pictures/top-dark.svg">
  <img src="docs/pictures/top-light.svg" width="100%" alt="Rasd in a terminal: the Home page, then open ports and traffic, then the alerts, then the process behind an alert">
</picture>

**Monitoring.** CPU per core, memory, swap, disks, network, temperatures and GPU, live. Every process as a list or a tree, to sort,
filter, signal and renice, with its threads, connections and open files. Rasd also adds processes up per app, and a small recorder keeps the
history: every second for a day, every minute for a month, every hour for good.

**Security.** See every open port, tunnel and connection, with the app behind it. Rasd alerts you when something risky happens, such
as a new SSH key, a program running from `/tmp`, or an install script that pipes a download into a shell.

It runs in the terminal with Vim-style keys, and covers what you'd open htop or btop for. The name, رصد, is Arabic for observing.

## Install

**1. Get the programs.** Download them (static, for any x86-64 distribution):

```sh
curl -LO https://github.com/aziz0x00/rasd/releases/latest/download/rasd-x86_64-linux.tar.gz
curl -LO https://github.com/aziz0x00/rasd/releases/latest/download/rasd-x86_64-linux.tar.gz.sha256
sha256sum -c rasd-x86_64-linux.tar.gz.sha256
tar xf rasd-x86_64-linux.tar.gz && cd rasd-x86_64-linux
```

or build them, with [Rust](https://rustup.rs) 1.88 or later and a C compiler:

```sh
cargo install --locked --git https://github.com/aziz0x00/rasd
```

**2. Open it.** It is a live monitor right away, with nothing to set up:

```sh
./rasd    # rasd, if you built it
```

**3. Set up the rest.** History, alerts and network use per app need something that runs in the background. `./rasd setup`,
or `S` inside Rasd, shows each part as a switch, with the commands it would run next to it. One button turns on
what most people want:

| Part | What it adds | Root |
|---|---|---|
| Programs | `rasd` works in any folder | no |
| History and alerts | a small recorder, which also runs the guard | no |
| First scan | the weak spots and odd things that are there already | no |
| Network per app | who sends and receives what, every program that starts, and who reads your keys | yes |
| Firewall | which open ports the firewall lets others reach | yes |
| Bait files | two fake keys that give away whoever looks for keys | no |
| Hard to stop | the guard runs as a service that only root can stop | yes |
| Names of hosts | `github.com` next to its address | yes |
| Downloaded scripts | a `curl … \| bash` that does what malware does is stopped | yes |

Each part says what it takes and which commands it runs. Nothing happens before you confirm all of it, you type your
password once, and running it again turns parts off.

`1` to `5` switch pages, `enter` goes in, `esc` goes out, `/` filters, `:` jumps to any app, PID, port or time, and `?` shows
all keys. For scripts, `rasd now`, `rasd net`, `rasd exposed` and others print plain text.

[Servers, updates, removing it, and doing it by hand](docs/install.md)

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pictures/how-dark.svg">
  <img src="docs/pictures/how-light.svg" width="100%" alt="The recorder reads /proc, /sys and the counters that rasd-setup leaves in the kernel, and writes files in your home. The rasd command shows the present from Linux and the past from those files.">
</picture>

- **Cost.** The recorder takes about 4 MB of memory and 1% of one thread. Twenty years of history take about 70 MB.
- **Privacy.** The history stays on your computer, readable only by you. Command arguments and the contents of traffic are never
  stored. Rasd goes online only to ask the AUR about your AUR packages, and you can [turn that off](docs/guard.md#settings).

## What it can't do

- The guard warns, and never blocks. It follows fixed rules and isn't an antivirus. What was there when it first ran counts as known, so [scan once](docs/guard.md#what-was-there-already). A clean scan is no proof of a clean system.
- Malware with root can hide from it, and malware running as you can stop it.
- Without the eBPF step, there is no network use per app, and programs that end within a second go unseen.
- Disk use per app is only known for your own processes.

## More

- [The interface](docs/interface.md): every page, key, filter, theme and command
- [The guard](docs/guard.md): all it watches, all it misses, and `rasd-vet`, which reads `curl … | bash` before it runs
- [How it works](docs/how-it-works.md): apps, history, network use, privacy and costs

## License

MIT. The programs that `rasd-setup` loads into the kernel are dual-licensed MIT/GPL, as the kernel requires.
The pictures show the real Rasd on a made-up computer, taken by `docs/pictures/take.py`.
