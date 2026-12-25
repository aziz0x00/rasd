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
mkdir -p "$out/$name/contrib"
cp "$built/rasd" "$built/rasd-recorder" "$built/rasd-setup" "$built/rasd-vet" LICENSE "$out/$name/"
cp contrib/*.service contrib/*.rules "$out/$name/contrib/"
cd "$out"
tar --owner=0 --group=0 --sort=name -czf $name.tar.gz $name
sha256sum $name.tar.gz > $name.tar.gz.sha256
tar tzf $name.tar.gz
ls -lh $name.tar.gz
echo "In $out. To publish it as a draft: gh release create v$("./$name/rasd" --version | cut -d' ' -f2) --draft $name.tar.gz $name.tar.gz.sha256"
