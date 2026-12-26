"""A made-up computer for the demo: its processes, sensors, disks, ports and devices.

demo.py starts this inside namespaces of its own, so nothing here touches the real system. It puts
made-up files over /proc, /sys, /etc, /run and /home, keeps them moving, and starts the real rasd.
"""

import fcntl
import json
import math
import os
import random
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

HZ, CORES, UID, HOME = 100, 12, 1000, "/home/aziz"
MEM = 32 << 20  # KiB
UP = 6 * 86400 + 5 * 3600  # Seconds since the start
DOCKER = "4f1c9a7be2d05c83" * 4
USER = f"/user.slice/user-{UID}.slice/user@{UID}.service"
APP = USER + "/app.slice/app-Hyprland-{}-5d1c.scope"
SERVICE = "/system.slice/{}.service"
NVIM = "nvim src/index/merge.rs"
SLOW = int(os.environ.get("STAGE_SLOW", 1))
# By program: GiB of address space, and MiB of its memory that other processes share.
SPACE = {
    "systemd": (0.02, 6), "systemd-journald": (0.05, 9), "systemd-udevd": (0.03, 4), "systemd-resolved": (0.02, 5), "NetworkManager": (0.4, 9), "sshd": (0.01, 2),
    "dockerd": (2.2, 38), "docker-proxy": (1.7, 3), "pipewire": (0.2, 7), "syncthing": (1.4, 20), "Hyprland": (1.2, 45), "waybar": (1.2, 26),
    "brave": (52.6, 120), "renderer": (1448, 96), "spotify": (52.4, 98), "ghostty": (1.5, 52), "fish": (0.2, 5), "nvim": (0.1, 9), "rust-analyzer": (2.7, 21),
    "cargo": (0.6, 24), "rustc": (1.1, 104), "cloudflared": (1.3, 14), "node": (1.3, 46), "npm": (1.1, 44), "postgres": (2.2, 14), "bash": (0.01, 3),
}


def now(clock=time.CLOCK_MONOTONIC):
    """Slowed down like in stage.c."""
    since = time.clock_gettime(time.CLOCK_MONOTONIC) - int(os.environ.get("STAGE_FROM", 0)) / 1e9
    return time.clock_gettime(clock) - since * (SLOW - 1) / SLOW


# id, parent, program, arguments, user, unit, terminal, percent of a thread, MiB, threads, started
# seconds ago, KB/s read and written, KB/s received and sent
ALL = [
    (1, 0, "/usr/lib/systemd/systemd", "/sbin/init", 0, "/init.scope", 0, 0.1, 9, 1, UP),
    (2, 0, "", "kthreadd", 0, "/", 0, 0, 0, 1, UP),
    (17, 2, "", "rcu_preempt", 0, "/", 0, 0.7, 0, 1, UP),
    (96, 2, "", "kswapd0", 0, "/", 0, 0.1, 0, 1, UP),
    (211, 2, "", "nvme0q1", 0, "/", 0, 0.6, 0, 1, UP),
    (388, 1, "/usr/lib/systemd/systemd-journald", "", 0, SERVICE.format("systemd-journald"), 0, 0.3, 14, 1, UP - 3, 0, 12),
    (402, 1, "/usr/lib/systemd/systemd-udevd", "", 0, SERVICE.format("systemd-udevd"), 0, 0, 5, 1, UP - 3),
    (561, 1, "/usr/lib/systemd/systemd-resolved", "", 0, SERVICE.format("systemd-resolved"), 0, 0.1, 6, 1, UP - 5),
    (603, 1, "/usr/bin/NetworkManager", "--no-daemon", 0, SERVICE.format("NetworkManager"), 0, 0.1, 11, 4, UP - 5),
    (610, 1, "/usr/bin/sshd", "-D", 0, SERVICE.format("sshd"), 0, 0, 3, 1, UP - 6),
    (644, 1, "/usr/bin/dockerd", "-H fd://", 0, SERVICE.format("docker"), 0, 0.2, 84, 22, UP - 6),
    (671, 644, "/usr/bin/docker-proxy", "-proto tcp -host-ip 127.0.0.1 -host-port 5432", 0, SERVICE.format("docker"), 0, 0, 4, 7, UP - 60),
    (1290, 1, "/usr/lib/systemd/systemd", "--user", UID, USER + "/init.scope", 0, 0.1, 5, 1, UP - 20),
    (1302, 1290, "/usr/bin/pipewire", "", UID, USER + "/session.slice/pipewire.service", 0, 0.4, 13, 3, UP - 20),
    (1344, 1290, "/usr/bin/syncthing", "serve --no-browser", UID, USER + "/app.slice/syncthing.service", 0, 0.6, 72, 19, UP - 20, 0, 12, 6, 3),
    (1351, 1290, "/usr/bin/Hyprland", "", UID, "/user.slice/user-1000.slice/session-1.scope", 0, 2.4, 124, 16, UP - 22),
    (1398, 1351, "/usr/bin/waybar", "", UID, "/user.slice/user-1000.slice/session-1.scope", 0, 0.5, 41, 16, UP - 24),
    (2210, 1351, "/usr/lib/brave/brave", "", UID, APP.format("brave"), 0, 6, 412, 42, 26000, 30, 160, 0, 0),
    (2241, 2210, "/usr/lib/brave/brave", "--type=gpu-process", UID, APP.format("brave"), 0, 9, 286, 24, 26000),
    (2244, 2210, "/usr/lib/brave/brave", "--type=utility --utility-sub-type=network.mojom.NetworkService", UID, APP.format("brave"), 0, 1.6, 106, 20, 26000, 0, 40, 310, 24),
    (2390, 2210, "/usr/lib/brave/brave", "--type=renderer --renderer-client-id=7", UID, APP.format("brave"), 0, 13, 523, 28, 25100),
    (2417, 2210, "/usr/lib/brave/brave", "--type=renderer --renderer-client-id=9", UID, APP.format("brave"), 0, 2.1, 272, 23, 19000),
    (2466, 2210, "/usr/lib/brave/brave", "--type=renderer --renderer-client-id=12", UID, APP.format("brave"), 0, 0.6, 161, 22, 9100),
    (3105, 1351, "/usr/bin/spotify", "", UID, APP.format("spotify"), 0, 1.8, 214, 41, 21000, 0, 20, 38, 3),
    (3127, 3105, "/usr/bin/spotify", "--type=renderer", UID, APP.format("spotify"), 0, 2.6, 226, 21, 21000),
    (4012, 1351, "/usr/bin/ghostty", "", UID, APP.format("ghostty"), 0, 2.8, 147, 19, 25500),
    (4030, 4012, "/usr/bin/fish", "", UID, APP.format("ghostty"), 34816, 0, 8, 2, 25500),
    (4044, 4030, "/usr/bin/nvim", "src/index/merge.rs", UID, APP.format("ghostty"), 34816, 3, 96, 4, 13200),
    (4061, 4044, "/usr/bin/rust-analyzer", "", UID, APP.format("ghostty"), 0, 18, 1740, 26, 13190, 60, 0),
    (4102, 4012, "/usr/bin/fish", "", UID, APP.format("ghostty"), 34817, 0, 8, 2, 24800),
    (9310, 4102, "/usr/bin/cargo", "build --release", UID, APP.format("ghostty"), 34817, 3, 64, 13, 74, 400, 60),
    (9341, 9310, "/usr/bin/rustc", "--crate-name tokio --edition=2021 src/lib.rs --crate-type lib", UID, APP.format("ghostty"), 34817, 142, 412, 14, 41, 200, 2300),
    (9358, 9310, "/usr/bin/rustc", "--crate-name regex_automata --edition=2021 src/lib.rs", UID, APP.format("ghostty"), 34817, 121, 368, 14, 33, 100, 1900),
    (9366, 9310, "/usr/bin/rustc", "--crate-name hyper --edition=2021 src/lib.rs", UID, APP.format("ghostty"), 34817, 97, 301, 14, 19, 100, 1500),
    (9381, 9310, "/usr/bin/rustc", "--crate-name rustls --edition=2021 src/lib.rs", UID, APP.format("ghostty"), 34817, 88, 254, 14, 12, 0, 900),
    (4180, 4012, "/usr/bin/fish", "", UID, APP.format("ghostty"), 34818, 0, 8, 2, 8000),
    (8120, 4180, "/usr/bin/cloudflared", "tunnel --url http://localhost:5173", UID, APP.format("ghostty"), 34818, 0.9, 31, 15, 2400, 0, 0, 4, 9),
    (8044, 4180, "/usr/bin/node", "/usr/lib/node_modules/vite/bin/vite", UID, APP.format("ghostty"), 34818, 2.2, 188, 11, 2900),
    (2905, 1, "/usr/bin/postgres", "-c shared_buffers=2GB", 70, SERVICE.format("x").replace("x.service", f"docker-{DOCKER}.scope"), 0, 6, 402, 1, UP - 58, 700, 1200),
    (2931, 2905, "/usr/bin/postgres", "checkpointer", 70, f"/system.slice/docker-{DOCKER}.scope", 0, 2, 61, 1, UP - 57, 0, 2100),
    (2934, 2905, "/usr/bin/postgres", "walwriter", 70, f"/system.slice/docker-{DOCKER}.scope", 0, 1.4, 22, 1, UP - 57, 0, 800),
    (7702, 2905, "/usr/bin/postgres", "app orders 172.18.0.4(51288) SELECT", 70, f"/system.slice/docker-{DOCKER}.scope", 0, 24, 174, 1, 1900, 2400, 0),
]
# A package that is being installed while the demo runs, and what the guard says of it.
INSTALL = [
    (9396, 4180, "/usr/bin/npm", "install", UID, APP.format("ghostty"), 34818, 4, 72, 11, 9, 300, 900, 80, 4),
    (9402, 9396, "/usr/bin/bash", "scripts/postinstall.sh", UID, APP.format("ghostty"), 34818, 6, 9, 1, 3, 40, 0, 2, 31),
]
FAR = (bytes([203, 0, 113, 9]), 4444)
CALL = "/usr/bin/bash, which has no business on the internet, connected to the internet for the first time, to 203.0.113.9:4444"
# Open ports: protocol, address, port, process
PORTS = [
    ("tcp", "0.0.0.0", 22, 610), ("tcp", "0.0.0.0", 22000, 1344), ("udp", "0.0.0.0", 21027, 1344),
    ("tcp", "127.0.0.1", 5432, 671), ("tcp", "127.0.0.1", 5173, 8044), ("tcp", "127.0.0.1", 8384, 1344),
    ("udp", "127.0.0.1", 53, 561), ("tcp", "0.0.0.0", 4173, 8044),
]
FILES = [
    ("Cargo.lock", 1), ("src/index/merge.rs", 0), ("target/release/.cargo-lock", 2),
    ("target/release/deps/libtokio-8f2c41d0.rlib", 0), ("target/release/build.log", 1),
]


def wave(seed, t, slow=9.0):
    """Between about 0.5 and 1.5, and never jumping."""
    r = random.Random(seed)
    parts = [(slow * r.uniform(0.6, 1.6) * k, r.uniform(0, 7)) for k in (1, 2.3, 0.45)]
    return 1 + sum(math.sin(t * 6.28 / p + o) * a for (p, o), a in zip(parts, (0.26, 0.18, 0.1)))


class Stage:
    def __init__(self, root):
        self.root = root
        self.start = now()
        self.ticks = {}  # Work done so far, by process
        self.io = {}
        self.net = {}
        self.open = {}
        self.swap = 0

    def put(self, path, text, size=0):
        """Writes in place, because rasd keeps some files open."""
        data = text if isinstance(text, bytes) else text.encode()
        path = self.root / path
        file = self.open.get(path)
        if file is None:
            path.parent.mkdir(parents=True, exist_ok=True)
            file = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
            if size:
                self.open[path] = file
        os.pwrite(file, data.ljust(size, b"\n"), 0)
        if not size:
            os.close(file)

    def link(self, path, to):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(to)

    def still(self):
        """Everything that stays as it is."""
        for p in ALL:
            pid, _, exe, args, user, unit, *_ = p
            d = f"proc/{pid}"
            name = (Path(exe).name if exe else args)[:15]
            self.put(f"{d}/comm", name + "\n")
            self.put(f"{d}/cgroup", f"0::{unit}\n")
            command = f"{Path(exe).name} {args}".split(" ") if exe else []
            self.put(f"{d}/cmdline", "".join(a + "\0" for a in command if a))
            if exe:
                self.link(f"{d}/exe", exe)
            self.link(f"{d}/ns/mnt", "mnt:[4026531841]")
            swap = {4061: 210_000, 2417: 96_000, 9341: 94_700}.get(pid, 0)
            self.put(f"{d}/status", f"Name:\t{name}\nUid:\t{user}\t{user}\t{user}\t{user}\nVmSwap:\t{swap} kB\n")
            (self.root / d / "fd").mkdir(parents=True, exist_ok=True)
            self.link(f"{d}/cwd", HOME + "/src/lantern" if p[6] else "/")
        d = "proc/9310"
        for fd, tty in enumerate(["/dev/pts/1"] * 3):
            self.held(d, fd, tty, 2)
        for fd, (name, how) in enumerate(FILES, 3):
            self.held(d, fd, f"{HOME}/src/lantern/{name}", how)
        self.held(d, 8, "pipe:[88121]", 0)
        self.held(d, 9, "socket:[88124]", 2)
        env = {
            "CARGO_HOME": HOME + "/.cargo", "CARGO_TERM_COLOR": "always", "EDITOR": "nvim", "HOME": HOME,
            "LANG": "en_US.UTF-8", "PATH": "/usr/bin", "REGISTRY_TOKEN": "made-up", "SHELL": "/usr/bin/fish", "USER": "aziz",
        }
        self.put(f"{d}/environ", "".join(f"{k}={v}\0" for k, v in env.items()))
        mounts = "24 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw,discard\n"
        self.put("proc/self/mountinfo", mounts)
        self.link("proc/self/ns/mnt", "mnt:[4026531841]")
        self.put("proc/net/route", "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
                 "eth0 00000000 010200C0 0003 0 0 100 00000000 0 0 0\n")
        self.put("proc/net/arp", "IP address HW type Flags HW address Mask Device\n"
                 "192.0.2.1 0x1 0x2 02:00:5e:10:00:01 * eth0\n")
        self.put("proc/sys/net/ipv4/ip_local_port_range", "32768\t60999\n")
        self.put("proc/cpuinfo", "")
        for path, text in {
            "class/hwmon/hwmon0/name": "k10temp", "class/hwmon/hwmon1/name": "board",
            "class/power_supply/BAT0/type": "Battery", "class/power_supply/BAT0/status": "Discharging",
            "class/net/eth0/device/vendor": "", "class/net/eth0/carrier_changes": "1", "class/net/eth0/ifindex": "2",
            "block/nvme0n1/device/model": "", "block/nvme0n1/queue/rotational": "0",
            "class/bluetooth/hci0/x": "", "fs/cgroup/system.slice/bluetooth.service/cgroup.procs": "",
        }.items():
            self.put(f"sys/{path}", text + "\n")
        for i, (maker, name, kind, removable) in enumerate([
            ("Keychron", "K2", "keyboard", "removable"), ("SanDisk", "Extreme", "storage", "removable"),
            ("", "Integrated Camera", "", "fixed"),
        ], 1):
            d = f"sys/devices/usb1/1-{i}"
            for file, text in {"idVendor": f"000{i}", "idProduct": "0001", "manufacturer": maker, "product": name,
                               "devnum": str(i), "bDeviceClass": "00", "removable": removable}.items():
                self.put(f"{d}/{file}", text + "\n")
            self.link(f"sys/bus/usb/devices/1-{i}", f"/sys/devices/usb1/1-{i}")
            if kind == "storage":
                self.put(f"{d}/1-{i}:1.0/bInterfaceClass", "08\n")
            if kind == "keyboard":
                self.put(f"{d}/input/input{i}/capabilities/key", "fffffffffffffffe\n")
                self.link(f"sys/class/input/input{i}", f"/sys/devices/usb1/1-{i}/input/input{i}")
        self.put("etc/passwd", f"root:x:0:0::/root:/bin/sh\naziz:x:{UID}:{UID}::{HOME}:/usr/bin/fish\npostgres:x:70:70::/:/bin/sh\n")
        self.put("run/rasd/firewall/rules", "#rasd nft\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n"
                 "\t\tct state 0x2,0x4 accept\n\t\tiif \"lo\" accept\n\t\ttcp dport { 22, 22000 } accept\n\t\tudp dport 21027 accept\n\t}\n}\n")
        self.put("etc/group", f"root:x:0:\naziz:x:{UID}:\n")
        self.put("etc/resolv.conf", "nameserver 192.0.2.1\n")
        of = lambda v: {"type": "s", "data": v}
        device = lambda name, on, icon: {"org.bluez.Device1": {
            "Address": of("02:00:00:00:00:02"), "Adapter": of("/org/bluez/hci0"), "Alias": of(name),
            "Paired": of(True), "Connected": of(on), "Icon": of(icon)}}
        known = {"type": "a", "data": [{
            "/org/bluez/hci0": {"org.bluez.Adapter1": {"Address": of("02:00:00:00:00:01")}},
            "/org/bluez/hci0/a": device("WH-1000XM4", True, "audio-headset"),
            "/org/bluez/hci0/b": device("MX Master 3", False, "input-mouse")}]}
        self.put("bin/busctl", f"#!/bin/sh\necho '{json.dumps(known)}'\n")
        (self.root / "bin/busctl").chmod(0o755)

    def held(self, d, fd, to, how):
        self.link(f"{d}/fd/{fd}", to)
        self.put(f"{d}/fdinfo/{fd}", f"pos:\t0\nflags:\t010000{how}\n")

    def listen(self):
        """Real sockets, which the kernel tells rasd about."""
        self.sockets = []
        for i, (kind, addr, port, pid) in enumerate(PORTS):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
            s.bind((addr, port))
            if kind == "tcp":
                s.listen()
            self.held(f"proc/{pid}", 20 + i, f"socket:[{os.fstat(s.fileno()).st_ino}]", 2)
            self.sockets.append(s)
        docker = socket.socket(socket.AF_UNIX)
        (self.root / "run").mkdir(exist_ok=True)
        docker.bind(str(self.root / "run/docker.sock"))
        docker.listen()
        docker.setblocking(False)
        self.docker = docker

    def answer(self):
        try:
            s, _ = self.docker.accept()
        except BlockingIOError:
            return
        with s:
            s.settimeout(0.2)
            s.recv(4096)
            s.sendall(b'HTTP/1.0 200 OK\r\n\r\n{"Name":"/postgres"}')

    def move(self, step):
        """Lets `step` seconds pass."""
        t = now() - self.start
        clock = now(time.CLOCK_BOOTTIME) + float(os.environ["STAGE_BOOT"])
        busy = [0.0] * CORES
        apps, peers = [], []
        for p in ALL:
            pid, parent, exe, args, _, _, tty, cpu, mem, threads, ago, *more = p
            read, write, got, sent = more + [0] * (4 - len(more))
            cpu *= wave(pid, t, 5 if cpu > 60 else 11)
            done = self.ticks[pid] = self.ticks.get(pid, cpu * min(ago, 4000) / 100 * HZ * 0.6) + cpu / 100 * HZ * step
            core = pid * 7 % CORES
            for i in range(CORES if cpu > 60 else 1):
                busy[(core + i) % CORES] += cpu * ((0.55, 0.2, 0.1, 0.05)[i] if i < 4 else 0.1 / (CORES - 4)) if cpu > 60 else cpu
            name = (Path(exe).name if exe else args)[:15]
            begun = self.begun.setdefault(pid, int((self.clock0 - ago) * HZ))
            space, common = SPACE.get("renderer" if "=renderer" in args else name, (0, 0))
            whole = int(mem * 256 * (0.985 + 0.015 * wave(pid + 1, t, 30)))  # In pages of 4 KiB
            common, space = int(min(common, mem * 0.8) * 256), int(space * (1 << 18))
            pages = whole - common
            state = "R" if cpu > 60 else "S"
            tail = f"0 0 0 0 0 0 0 0 0 0 0 0 0 17 {(core + int(t / 7)) % CORES} 0 0 0 0 0 0 0 0 0 0 0 0 0"
            self.put(f"proc/{pid}/stat", f"{pid} ({name}) {state} {parent} {pid} {pid} {tty} 0 0 0 0 0 0 {int(done * 0.88)} "
                     f"{int(done * 0.12)} 0 0 20 0 {threads} 0 {begun} {space * 4096} {whole} {tail}\n", 340)
            self.put(f"proc/{pid}/statm", f"{space} {whole} {common} 0 0 0 0\n", 80)
            shared, swapped = common * 4, 94_700 if pid == 9341 else 0
            self.put(f"proc/{pid}/smaps_rollup", f"Pss_Anon: {pages * 4} kB\nShared_Clean: {shared} kB\nShared_Dirty: 0 kB\n"
                     f"Private_Clean: 0 kB\nPrivate_Dirty: {pages * 4} kB\nSwap: {swapped} kB\n", 200)
            had = self.io.setdefault(pid, [read * 4e5, write * 9e5])
            for i, rate in enumerate((read, write)):
                had[i] += rate * 1024 * step * max(0, wave(pid + 7 + i, t, 6) * 1.6 - 0.6)
            self.put(f"proc/{pid}/io", f"read_bytes: {int(had[0])}\nwrite_bytes: {int(had[1])}\n", 90)
            if pid == 9341 or pid == 9310:
                for i in range(threads):
                    tid, thread = pid + i, name if not i else (f"opt cgu.{i}" if pid == 9341 else "tokio-rt-worker")
                    part = done * (0.4 if not i else 0.6 / threads * wave(i, 0))
                    self.put(f"proc/{pid}/task/{tid}/stat", f"{tid} ({thread}) {state} {parent} {pid} {pid} {tty} 0 0 0 0 0 0 "
                             f"{int(part)} 0 0 0 20 0 {threads} 0 {begun} 0 0 {tail}\n", 340)
            if got + sent:
                self.talk(pid, begun, exe, got, sent, step, t, apps, peers)
        self.table("apps-16-48", 16, 48, apps)
        self.table("peers-32-16", 32, 16, peers)
        self.machine(t, busy, step, clock)
        self.answer()

    def talk(self, pid, begun, exe, got, sent, step, t, apps, peers):
        had = self.net.setdefault(pid, [got * 3e6, sent * 3e6])
        for i, rate in enumerate((got, sent)):
            had[i] += rate * 1024 * step * max(0, wave(pid + 3, t, 7) * 1.7 - 0.7)
        key = struct.pack("=iIQ", pid, 0, begun * (10**9 // HZ))
        app = {"syncthing": "service:syncthing"}
        seat = sum(app.get(Path(exe).name, Path(exe).name).encode()) % 40 * 6  # As in history.rs
        apps.append((key, struct.pack("=QQ4i16s", int(had[0]), int(had[1]), 1, 0, 0, 0, Path(exe).name[:15].encode())))
        for i in range(5):
            if pid == 9402:
                peers.append((struct.pack("=iHBBQ", pid, FAR[1], 0, 0, begun * (10**9 // HZ)) + bytes(10) + b"\xff\xff" + FAR[0],
                              struct.pack("=QQ", int(had[0]), int(had[1]))))
                break
            addr = bytes(10) + b"\xff\xff" + bytes([203, 0, 113, seat + i])
            peer = struct.pack("=iHBBQ", pid, 443, i == 1, 0, begun * (10**9 // HZ)) + addr
            peers.append((peer, struct.pack("=QQ", int(had[0]) >> i + 1, int(had[1]) >> i + 1)))

    def table(self, name, key, value, rows):
        head = struct.pack("=III", key, value, len(rows))
        self.put(f"run/rasd/kernel/{name}", head + b"".join(r[0] for r in rows) + b"".join(r[1] for r in rows), 1)

    def machine(self, t, busy, step, clock):
        over = 0.0
        for i, b in enumerate(busy):
            over, busy[i] = max(0.0, b + over - 93), min(93.0, b + over)
        self.cores = [c + b / 100 * HZ * step for c, b in zip(self.cores, busy)]
        rows = []
        for i, c in enumerate(self.cores):
            all_ticks = (clock) * HZ
            rows.append([int(c * 0.82), int(c * 0.03), int(c * 0.13), int(all_ticks - c), 0, 0, int(c * 0.02), 0, 0, 0])
        whole = [sum(r[i] for r in rows) for i in range(10)]
        line = lambda name, r: f"{name} {' '.join(map(str, r))}\n"
        stat = line("cpu ", whole) + "".join(line(f"cpu{i}", r) for i, r in enumerate(rows))
        self.put("proc/stat", stat + "ctxt 1\nprocesses 99000\n", 1400)
        apps = sum(p[8] for p in ALL) * 1024
        cache, shared, free = 9_800_000 + int(3e5 * wave(5, t, 40)), 610_000, 0
        used = int(apps * 1.09)
        free = MEM - used - shared - cache - 420_000
        swap = 612_000
        self.put("proc/meminfo", f"MemTotal: {MEM} kB\nMemFree: {free} kB\nMemAvailable: {free + cache - 200_000} kB\nBuffers: 420000 kB\n"
                 f"Cached: {cache + shared} kB\nSwapCached: 41000 kB\nSwapTotal: {8 << 20} kB\nSwapFree: {(8 << 20) - swap} kB\n"
                 f"Shmem: {shared} kB\nSReclaimable: 0 kB\nZswap: 0 kB\n", 600)
        self.put("proc/vmstat", "pswpin 51000\npswpout 153000\n", 60)
        load = sum(busy) / 100
        self.put("proc/loadavg", f"{load:.2f} {load * 0.8:.2f} {load * 0.5:.2f} {int(load) + 1}/1184 9400\n", 60)
        self.put("proc/uptime", f"{clock:.2f} {clock * 9:.2f}\n", 40)
        read, write = (int(sum(v[i] for v in self.io.values()) / 512) for i in (0, 1))
        self.put("proc/diskstats", f" 259 0 nvme0n1 {read // 90} 0 {read} {read // 700} {write // 90} 0 {write} {write // 300} 0 1 1\n", 160)
        got, sent = (int(sum(v[i] for v in self.net.values()) * 1.04) for i in (0, 1))
        self.put("proc/net/dev", f"a\nb\n  eth0: {got} 1 0 0 0 0 0 0 {sent} 1 0 0 0 0 0 0\n", 160)
        self.put("sys/class/hwmon/hwmon0/temp1_input", f"{int(66000 + 4000 * wave(3, t, 40))}\n", 20)
        self.put("sys/class/hwmon/hwmon1/fan1_input", f"{int(2700 + 300 * wave(4, t, 40))}\n", 20)
        self.put("sys/class/drm/card1/device/gpu_busy_percent", f"{int(14 * wave(6, t))}\n", 20)
        self.put("sys/class/power_supply/BAT0/power_now", f"{int(38e6 + 5e6 * wave(8, t, 30))}\n", 20)


def alert(guard, stage):
    """Writes down a finding the way the recorder does, while Rasd is open."""
    ts = int(now(time.CLOCK_REALTIME) + float(os.environ["STAGE_CLOCK"]))
    line = f"{ts}\tConnections\t{CALL}"
    parts = ["", 9402, stage.begun[9402], ts - 3, "", UID, "bash", "npm", "/usr/bin/bash",
             9396, stage.begun[9396], "npm", 4180, stage.begun[4180], "fish", 4012, stage.begun[4012], "ghostty"]
    with open(guard / "causes", "a") as f:
        f.write(f"cause\t{line}\t" + "\t".join(map(str, parts)) + "\n")
    with open(guard / "findings", "a") as f:
        f.write(line + "\n")


def causes(guard, stage):
    """The processes behind two of the findings: one that still runs, and one that has ended."""
    parents = {p[0]: (p[1], Path(p[2]).name if p[2] else p[3]) for p in ALL}
    out = ""
    for line in (guard / "findings").read_text().splitlines():
        ts, text = int(line.split("\t")[0]), line.split("\t")[2]
        if text.startswith("cloudflared"):
            pid, start, begun, ended, path = 8120, stage.begun[8120], ts - 60, "", "/usr/bin/cloudflared"
            above = 4180
        elif "syncbot" in text:
            pid, start, begun, ended, path = 7650, stage.begun[4180] - 9_000_000, ts - 2, ts + 41, "/home/aziz/.local/bin/syncbot"
            above = 1290
        else:
            continue
        name = Path(path).name
        parts = ["", pid, start, begun, ended, UID, name, name, path]
        while above:
            parts += [above, stage.begun[above], parents[above][1]]
            above = parents[above][0]
        out += f"cause\t{line}\t" + "\t".join(map(str, parts)) + "\n"
    (guard / "causes").write_text(out)


SYSTEMCTL = """#!/bin/sh
# Stands in for systemctl. It only notes what is on, and holds the lock that a recorder would.
on=/run/units; mkdir -p $on
[ "$1" = --user ] && shift
case "$1 $2" in
is-*) [ -e $on/$2 ] ;;
"enable --now") touch $on/$3 ;;
"disable --now") rm -f $on/$3; case $3 in rasd-recorder) kill $(cat /run/recorder) ;; rasd-setup@*) mv /run/rasd /run/rasd-off ;; esac ;;
enable*) touch $on/$2 ;;
"restart rasd-recorder") mkdir -p $RASD_DIR; setsid flock -x $RASD_DIR/lock sleep 900 >/dev/null 2>&1 & echo $! > /run/recorder; sleep 0.3 ;;
"restart rasd-setup@"*) mv /run/rasd-off /run/rasd ;;
esac
"""
SUDO = """#!/bin/sh
printf '[sudo] password for aziz: ' > /dev/tty; stty -echo < /dev/tty; read -r word < /dev/tty; stty echo < /dev/tty; echo > /dev/tty
[ "$word" = no ] && exit 1
exec "$@"
"""


def fresh(root):
    """A computer on which Rasd was only just unpacked."""
    (root / "home/aziz/rasd").mkdir()
    for name in ("rasd", "rasd-recorder", "rasd-setup", "rasd-vet"):
        os.rename(root / "bin" / name, root / "home/aziz/rasd" / name)
    (root / "proc/self").mkdir(exist_ok=True)
    (root / "proc/self/exe").symlink_to("/home/aziz/rasd/rasd")
    fakes = {"systemctl": SYSTEMCTL, "sudo": SUDO, "pkcheck": "#!/bin/sh\n[ -e /etc/polkit-1/rules.d/49-rasd.rules ]\n"}
    for name, text in fakes.items():
        (root / "bin" / name).write_text(text)
        (root / "bin" / name).chmod(0o755)
    for name in ("run/systemd/system", "run/systemd/resolve/io.systemd.Resolve.Monitor", "sys/kernel/btf/vmlinux", "etc/polkit-1/rules.d", "etc/systemd/system"):
        (root / name).mkdir(parents=True, exist_ok=True)


def main():
    root, themed, size = Path("/mnt/stage"), sys.argv[1], sys.argv[2]
    demo = size == "demo"
    if demo:
        ALL.extend(INSTALL)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    s = Stage(root)
    s.begun, s.cores = {}, [random.Random(i).uniform(2e6, 6e6) for i in range(CORES)]
    s.clock0 = now(time.CLOCK_BOOTTIME) + float(os.environ["STAGE_BOOT"])
    s.still()
    s.listen()
    s.move(0.0)
    home = root / "home/aziz"
    (home / ".config/rasd").mkdir(parents=True)
    (home / ".config/rasd/config.toml").write_text(f'theme = "{themed}"\nmotion = {str(demo).lower()}\n')
    for name in ("src/lantern", ".local/state"):
        (home / name).mkdir(parents=True)
    new = size == "new"
    if new:
        fresh(root)
    else:
        os.rename(root / "history", home / ".local/state/rasd")
        causes(home / ".local/state/rasd/guard", s)
        lock = open(home / ".local/state/rasd/lock", "w")
        fcntl.flock(lock, fcntl.LOCK_EX)
    if os.fork() == 0:
        # The commands have to be found before the files of the real system are covered.
        os.environ.update(LD_PRELOAD="/mnt/stage/stage.so", HOME=HOME, USER="aziz", PATH="/mnt/stage/bin:/usr/bin" + ":/home/aziz/.local/bin" * new, STAGE_UID="1000", SHELL="/usr/bin/bash",
                          RASD_DIR=HOME + "/.local/state/rasd", TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8")
        covers = " && ".join(f"mount --bind /mnt/stage/{d} /{d}" for d in ("etc", "home", "run", "sys", "proc"))
        if new:
            covers += " && mount -t tmpfs none /usr/local && mkdir /usr/local/bin && mv /run/rasd /run/rasd-off"
        os.execvp("sh", ["sh", "-c", f"{covers} && exec {sys.argv[3]}"])
    last = now()
    end = last + 600
    while last < end:
        time.sleep(0.04)
        t = now()
        s.move(t - last)
        last = t
        if demo and (root / "alert").exists():
            (root / "alert").unlink()
            alert(home / ".local/state/rasd/guard", s)
        if os.waitpid(-1, os.WNOHANG)[0]:
            break


if __name__ == "__main__":
    main()
