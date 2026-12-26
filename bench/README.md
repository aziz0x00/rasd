# Benchmark of the guard

Installs a release of Rasd in throwaway virtual machines as a user would, turns every part on, and then
leaves in each the traces that attacks leave, next to a day of ordinary use. Run it before a release:

```sh
sh contrib/release.sh
bench/run            # all systems, one after another
bench/run arch       # one of them
bench/run --one arch # one machine at a time, for less memory
bench/run network    # the simulated network, which needs no virtual machine
bench/run --report   # the last results again
```

It needs QEMU with KVM, `bsdtar`, about 15 GB of disk and 5 GB of free memory, or 2.5 GB with `--one`. Each system takes an image from its
distribution, checked against the published checksum, and keeps a second one with the tools installed, in
`target/bench`. Delete that folder to start over.

Only the step that installs the tools has the internet. The tests run on a disk that is thrown away, in a
machine that reaches neither the internet nor this computer: only SSH gets in. The server that the tests talk
to is inside the machine.

Nothing harmful is used. Programs are copies of `true`, `sleep` and `curl`, keys are made up, and scripts say
hello or are never run.

| Result | |
|---|---|
| caught | an alert, and after how long |
| noted | only in the quiet list (`rasd alerts quiet`) |
| missed | nothing |
| wrong | an alert during ordinary use, or while setting up |
| skipped | the system wouldn't let the trace be made |

Add a case with `try "<name>" "<what the alert must match>" "<commands>"` in `guest/attacks.sh`, and ordinary
use with `use` in `guest/ordinary.sh`.

## Results

December 2026. About 107 traces are tried on each system; some can't be made on all. The false alarm column
counts alerts during the ordinary day.

| System | caught | noted | missed | false alarms |
|---|---|---|---|---|
| Arch | 90 | 4 | 12 | 0 |
| Debian 13 | 90 | 4 | 12 | 1 |
| Ubuntu 26.04 | 90 | 4 | 13 | 2 |
| Fedora 45 | 86 | 5 | 16 | 0 |
| openSUSE Tumbleweed | 87 | 4 | 15 | 0 |
| Alpine | 74 | 1 | 22 | 0 |
| simulated network | 10 | 0 | 0 | 0 |

Half of the alerts came within two seconds, and the slowest took 58. Before the fixes that came out of this, Arch
stood at 53 caught and 38 missed. Many rules were written after seeing which of these cases failed, so expect less
of traces that aren't in here.

The false alarm on Debian and Ubuntu is nginx, which starts by itself there and opens a port. The other on Ubuntu,
a service script told of while its package was still being installed, is fixed and didn't come back in a repeat of
the ordinary day. Alpine has no systemd, so the parts that need root can't be set up there: no connections, no
programs that end within a second, and no reading of `curl | bash`.

One of the misses on every system was the test's own: a script that opened a connection and sent nothing, which
the kernel part doesn't count. It sends something now, and was caught on Arch.

`guest/ordinary-more.sh` was written later, by someone who didn't know what the guard looks for. On Arch, Debian and
Fedora it raised five alerts in three activities: an edit of `.bashrc` and `.profile`, and two new user services with
a timer. The guard tells of these on purpose, because it can't know who made them. Nothing else was told of. No such
independent set exists for the attacks.

Each case ends with its technique in MITRE ATT&CK, and `bench/run --techniques` shows the results by that. Reading keys
and passwords (T1552, T1555), sending files with system tools (T1048) and changed system programs (T1554) aren't
covered at all, and firewall changes (T1686) are missed.

What else is missed everywhere is what a guard like this can't see (see `docs/guard.md`): files being read, system
tools used as intended, root's own files, lookalike package names, and programs that connect and are gone before
the next look. Not tried: anything with real malware, kernel rootkits, a reboot, and large real projects in the
ordinary day.
