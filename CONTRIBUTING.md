# Contributing

Most useful, in this order:

1. **False alarms** and **missed attacks.**
2. **Your system.** Rasd is used daily only on Arch so far. Add yours: run it, then report or fix what breaks.
3. **Code.** Take a [first task](#first-tasks). For anything larger, open an issue first.

[Report a bug](https://github.com/aziz0x00/rasd/issues/new/choose) · With a coding agent, start it in the clone: it reads
[AGENTS.md](AGENTS.md). You stand behind what it wrote.

## Build and test

Rust 1.88 or later and a C compiler. Build inside the clone, not in `/tmp`: a guard that runs on your computer looks at programs there.

| | |
|---|---|
| `cargo run --release` | the live monitor |
| `cargo run --release --example history -- target/made-up` | makes up a history. See it with `RASD_DIR=$PWD/target/made-up cargo run --release` |
| `cargo test --lib --bins` | quick tests, no root |
| `cargo clippy --all-targets` | one old warning in `src/audit/mod.rs` is known |
| `sh tests/vm.sh` | what needs root, in a small virtual machine |

## Test the guard

**Act out attacks only in these virtual machines.** No real malware and no working exploits in this repository.

```sh
sh contrib/release.sh     # builds what the machines install
bench/run arch            # attacks and ordinary use
bench/run network         # attacks on a simulated network
```

- **Systems:** arch, debian, ubuntu, fedora, opensuse, alpine. `bench/run` alone takes all of them, and the network.
- **Needs:** x86-64 Linux with KVM, QEMU, bsdtar, curl and OpenSSH, and the static C library to build (`glibc` on Arch, `libc6-dev` on
  Debian, `glibc-static` on Fedora).
- **Takes:** 5 GB of free memory, or 2.5 GB with `--one`. 5 GB of disk for Arch, 15 GB for all. About 20 minutes for Arch, 4 for the
  network. The first run also downloads an image of about 550 MB and installs tools in it.
- **Results:** in `target/bench`. `--report` shows them again, `--keep` leaves the machine on to look around.

To add a case:

1. **The attack,** in `bench/guest/attacks.sh`. It leaves only the trace, and the name ends with its
   [ATT&CK](https://attack.mitre.org) technique: `try "<name> [T1053.003]" "<text the alert must match>" "<commands>"`
2. **Ordinary use that looks like it,** in `bench/guest/ordinary.sh`: `use "<name>" "<commands>"`. It must raise no alert.
3. Network attacks are tests in `tests/network.rs`.

## Where things are

| Where | What |
|---|---|
| `src/main.rs`, `src/bin/` | the commands, the recorder, the loader of the kernel part, and `rasd-vet` |
| `src/ui/` | the interface, a file for each page in `src/ui/pages/` |
| `src/app.rs`, `src/procfs.rs`, `src/sample.rs` | processes, and the app that each belongs to |
| `src/store.rs`, `src/codec.rs` | the history and its files |
| `src/guard/` | the guard, a file for each thing it watches |
| `src/kernel/`, `src/net/` | the eBPF programs, and network use per app |
| `src/ways/` | ports, tunnels, firewall, Bluetooth and USB |
| `src/audit/` | `rasd audit` |
| `src/setup.rs` | what `rasd setup` can turn on |
| `bench/guest/` | attacks and ordinary use for the benchmark |
| `docs/pictures/` | the demo, and the scripts that record it from the real program |

## First tasks

Before starting one, say so in an issue.

| Task | Size | Start in | Done when |
|---|---|---|---|
| **Name key thefts on the Alerts page.** They show only "Secrets" and a long sentence | small | `understand` in `src/ui/alerts.rs`. The sentences come from `src/guard/reads.rs` | the alert shows the program and a reason such as "read SSH keys", with a test |
| **Watch what starts programs without systemd:** `/etc/sv`, `/etc/runit`, `/etc/runlevels`, `/etc/conf.d`, `/etc/inittab` | small | `places` in `src/guard/startup.rs` | a new service there raises an alert, one from a package doesn't, and the benchmark has a case |
| **Make every bait file different.** The two fake keys are the same everywhere, so malware can learn them | medium | `src/guard/bait.rs` | each install makes its own, `rasd bait off` removes only those, old ones keep working |
| **Run the recorder without systemd,** OpenRC first | medium | `Place::parts` in `src/setup.rs` | setup turns it on, it survives a restart, `rasd remove` takes it away, `bench/run alpine` passes |
| **Support NixOS** with a flake and a module | medium | `src/setup.rs` | one line turns on history and the guard, and a rebuild raises no alert |
| **Try it on ARM,** or on a distribution other than Arch | unknown | an issue | the issue says what works and what doesn't |
| **Tell of look-alike package names,** such as `reqeusts` | large | an issue about the way first | the benchmark's case raises an alert, and known packages don't |

Changes are under the [MIT license](LICENSE), like the rest.
