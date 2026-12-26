#!/bin/sh
# Runs the tests that need root in a small virtual machine: this computer's own kernel, the test
# program and the libraries it needs, and nothing else. Needs qemu, cpio and a static busybox.
#
#   sh tests/vm.sh [test name]
set -eu
cd "$(dirname "$0")/.."
kernel=${KERNEL:-/usr/lib/modules/$(uname -r)/vmlinuz}
busybox=${BUSYBOX:-/usr/lib/initcpio/busybox}
program=$(cargo test --release --lib --no-run --message-format=json 2>/dev/null |
    sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)
[ -n "$program" ] || { echo "the tests don't build"; exit 1; }
root=target/vm/root
rm -rf target/vm
mkdir -p "$root/bin" "$root/proc" "$root/sys" "$root/dev" "$root/run" "$root/tmp" "$root/etc"
cp "$busybox" "$root/bin/busybox"
cp "$program" "$root/tests"
# Busybox here has no mount and no insmod.
cp /usr/bin/mount "$root/bin/mount"
cp /usr/bin/kmod "$root/bin/insmod"
echo 'root:x:0:0::/root:/bin/sh' >"$root/etc/passwd"
ldd "$program" "$busybox" /usr/bin/mount /usr/bin/kmod | grep -o '/[^ :]*[^ :]' | while read -r lib; do
    [ -f "$lib" ] && [ "$lib" != "$program" ] && [ "$lib" != "$busybox" ] || continue
    mkdir -p "$root$(dirname "$lib")"
    cp -L "$lib" "$root$lib"
done
# A network card that leads nowhere, to have somewhere to send to.
zstd -dqf "$(find /usr/lib/modules/$(uname -r) -name 'dummy.ko.zst')" -o "$root/dummy.ko"
cat >"$root/init" <<INIT
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
insmod /dummy.ko
ip link set lo up
ip link add d0 type dummy
ip addr add 10.9.9.1/24 dev d0
ip link set d0 up
ip route add default via 10.9.9.2 dev d0

/tests ${1:-kernel_} --ignored --test-threads=1 2>&1
echo "exit \$?"
poweroff -f
INIT
chmod +x "$root/init"
(cd "$root" && find . | cpio -o -H newc -R 0:0 --quiet) | gzip -1 >target/vm/initrd
timeout 120 qemu-system-x86_64 -enable-kvm -m 512 -smp 2 -nographic -no-reboot -nic none \
    -kernel "$kernel" -initrd target/vm/initrd -append "console=ttyS0 quiet loglevel=3 panic=-1" </dev/null |
    tee target/vm/log | sed -n '/^running/,$p'
grep -q '^exit 0' target/vm/log
