# For coding agents

Rasd is a system monitor for the Linux terminal and a guard for personal laptops, in Rust. [CONTRIBUTING.md](CONTRIBUTING.md) has the
commands, where things are, and the first tasks.

## Rules

- **Never act out an attack on the computer you run on**, not even a harmless copy. Only in the virtual machines of `bench/run` and
  `tests/vm.sh`. They need QEMU, and `bench/run` downloads images, so ask the person first.
- **Don't run `rasd setup`, `rasd remove`, `rasd bait` or anything with `sudo`** without asking the person.
- **Build inside the repository**, never in `/tmp`.
- **Fix the general cause.** A rule for one name, path or tool is almost always the wrong fix.
- **Make no exception that an attacker could copy:** a name, a folder the person can write to, or what a program says about itself.
- **A false alarm is a bug too.** Test who does the same for good reasons.
- **No new dependency** without asking.
- **No `rustfmt`.** Keep the style of the lines around yours.
- **No comments**, unless removing one would likely cause a serious mistake.

`cargo run --release -- now` prints the monitor as text, for you to read. The interface needs a real terminal.

## The guard's code

- `src/guard/mod.rs` runs the checks, a file for each.
- `Guard::report` raises an alert. `Guard::note` puts a weak sign on the quiet list. Both tell of the same key only once.
- What a check has seen is kept between runs. The first look learns what is there and tells of nothing.
- `src/ui/alerts.rs` turns an alert's sentence into the program and what it did, for the Alerts page. Change both together.

For a new or changed check:

1. Test what it should tell, and ordinary use that looks the same.
2. Add a case to `bench/guest/attacks.sh`: `try "<name>" "<what the alert must match>" "<commands>"`. Add ordinary use to
   `bench/guest/ordinary.sh` with `use`.
3. Update the guard's table in the README if what it covers, or a gap, changes.

## Words

Short, plain English: what happened, which program did it, what to do. No filler, and no guess dressed up as a fact.

## Before you hand it over

Tests and clippy pass. Say what you changed and why, what you tried, and what you did not try.
