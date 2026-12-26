#!/bin/sh
# Builds what a release holds: static programs that run on any x86-64 Linux, and their checksum.
# Needs the static C library, which Arch has in glibc and Debian in libc6-dev. Publishes nothing.
set -eu
cd "$(dirname "$0")/.."
name=rasd-x86_64-linux
target=x86_64-unknown-linux-gnu
# Without the second flag, the programs would tell where they were built.
RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=$HOME=/build" cargo build --release --locked --bins --target $target
built="${CARGO_TARGET_DIR:-target}/$target/release"
out="${CARGO_TARGET_DIR:-target}/dist"
home="$out/home"  # As it will lie in the home folder
licenses="$home/.local/share/rasd/licenses"
rm -rf "$home"
mkdir -p "$home/.local/bin" "$licenses"
cp "$built/rasd" "$built/rasd-recorder" "$built/rasd-setup" "$built/rasd-vet" "$home/.local/bin/"
cp LICENSE "$licenses/rasd-LICENSE"
echo "The programs contain the GNU C library (LGPL 2.1 or later), https://sourceware.org/glibc.
To link them with another version of it, build them from https://github.com/aziz0x00/rasd with contrib/release.sh." >"$licenses/glibc"
# The licenses of the libraries inside, which ask to be passed on with them.
cargo metadata --locked --format-version 1 --filter-platform $target | grep -o '"manifest_path":"[^"]*registry[^"]*/Cargo.toml"' | cut -d'"' -f4 | sort -u |
    while read -r at; do
        from=$(dirname "$at")
        find "$from" -maxdepth 2 -iname 'LICENSE*' | while read -r file; do
            cp "$file" "$licenses/$(basename "$from")-$(basename "$file")"
        done
    done
cd "$out"
# Only the files, so that unpacking leaves the folders as they are.
(cd home && find .local -type f | sort) | tar --owner=0 --group=0 -C home -czf $name.tar.gz -T -
sha256sum $name.tar.gz > $name.tar.gz.sha256
tar tzf $name.tar.gz | grep -v /licenses/.
ls -lh $name.tar.gz
echo "In $out. To publish it as a draft: gh release create v$(./home/.local/bin/rasd --version | cut -d' ' -f2) --draft $name.tar.gz $name.tar.gz.sha256"
