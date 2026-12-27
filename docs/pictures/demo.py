#!/usr/bin/env python3

import fcntl
import json
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
NOW = datetime(2026, 12, 2, 15, 42, 20, tzinfo=timezone.utc)
COLUMNS, ROWS = 120, 34
SIZE = 1974, 1404
WARM_UP = 6.0
BACK, TEXT = "#282c34", "#b0b8c4"
COLORS = ["#282c34", "#e06c75", "#98c379", "#e5c07b", "#61afef", "#c678dd", "#56b6c2", "#dcdfe4"]
BRIGHT = ["#5d677a", *COLORS[1:]]
CONFIG = f"""
font-family = Iosevka Term
font-variation-bold = wght=600
font-size = 12
window-padding-x = 10
window-padding-y = 8
window-decoration = none
app-notifications = false
resize-overlay = never
linux-cgroup = never
gtk-single-instance = false
shell-integration = none
foreground = {TEXT}
background = {BACK}
""" + "".join(f"palette = {i}={c}\n" for i, c in enumerate(COLORS + BRIGHT))

ALERT = "alert"
KEYS = [
    (2.0, "2", "2"), *((t, "\x1b[B", "↓") for t in (3.6, 3.85, 4.1)), *((t, "\x1b[A", "↑") for t in (5.3, 5.55, 5.8)), (7.1, "\r", "Enter"),
    (9.9, "3", "3"), (12.5, "4", "4"), *((t, "-", "-") for t in (14.1, 15.1, 16.1)), *((t, "+", "+") for t in (17.1, 18.1)),
    (19.4, ALERT, ""), (21.1, "5", "5"), (23.5, "\r", "Enter"), (26.3, "1", "1"),
]
END = 28.5
SLOW = 4
RATE = 30
LABEL, DARK = 150, 0.8
LEFT, BELOW = 44, 136


def build():
    built = Path(tempfile.mkdtemp(prefix="rasd-pictures-"))
    subprocess.run(["cargo", "build", "--release", "--bins", "--example", "history"], cwd=REPO, check=True)
    bins = Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target")) / "release"
    subprocess.run(["cc", "-shared", "-fPIC", "-O1", "-o", built / "stage.so", HERE / "stage.c"], check=True)
    env = {**os.environ, "TZ": "UTC", "LD_PRELOAD": str(built / "stage.so"), "STAGE_CLOCK": str(int(NOW.timestamp() - time.time()))}
    subprocess.run([bins / "examples/history", built / "history"], check=True, env=env)
    return built, bins


def stage(built, bins):
    stage = Path(tempfile.mkdtemp(prefix="rasd-stage-")) / "stage"
    (stage / "bin").mkdir(parents=True)
    shutil.copytree(built / "history", stage / "history")
    shutil.copy(built / "stage.so", stage)
    for name in ("rasd", "rasd-recorder", "rasd-setup", "rasd-vet"):
        shutil.copy(bins / name, stage / "bin")
    shift, boot = int(NOW.timestamp() - time.time()), 6 * 86400 + 5 * 3600 - int(time.clock_gettime(time.CLOCK_BOOTTIME))
    env = f"STAGE_CLOCK={shift} STAGE_BOOT={boot} STAGE_SLOW={SLOW} STAGE_FROM={time.monotonic_ns()}"
    inside = (f"mount --bind {stage} /mnt && mkdir -p /mnt/stage; umount /mnt; mount -t tmpfs none /mnt && mkdir /mnt/stage && "
              f"mount --bind {stage} /mnt/stage && {env} "
              f"exec python3 {HERE}/stage.py terminal demo /mnt/stage/bin/rasd")
    return stage, ["unshare", "-Urmn", "sh", "-c", inside]


def record():
    built, bins = build()
    made_up, command = stage(built, bins)
    pid, fd = pty.fork()
    if pid == 0:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "DOCKER_"))}
        os.execvpe(command[0], command, {**env, "TZ": "UTC", "TERM": "xterm-256color"})
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLUMNS, 0, 0))
    color = lambda c: "rgb:" + "/".join(c[i : i + 2] * 2 for i in (1, 3, 5))
    frames, data, start, keys = [], b"", None, list(KEYS)
    while not start or time.monotonic() / SLOW < start + END:
        if start and keys and time.monotonic() / SLOW >= start + keys[0][0]:
            key = keys.pop(0)[1]
            if key == ALERT:
                (made_up / "alert").touch()
            else:
                os.write(fd, key.encode())
        if not select.select([fd], [], [], 0.001)[0]:
            continue
        data += os.read(fd, 1 << 20)
        if start is None and b"\x1b[c" in data:
            named = [("11", BACK), ("10", TEXT), *((f"4;{i}", COLORS[i]) for i in range(1, 7))]
            os.write(fd, ("".join(f"\x1b]{n};{color(c)}\x1b\\" for n, c in named) + "\x1b[?62c").encode())
            start = time.monotonic() / SLOW + WARM_UP
        while (end := data.find(b"\x1b[?2026l")) >= 0:
            frames.append((time.monotonic() / SLOW - (start or time.monotonic() / SLOW), data[: end + 8].decode("utf-8", "replace")))
            data = data[end + 8 :]
    os.kill(pid, signal.SIGKILL)
    os.close(fd)
    os.waitpid(pid, 0)
    for folder in (made_up.parent, built):
        shutil.rmtree(folder, ignore_errors=True)
    return frames


def play(folder, shots):
    size = os.get_terminal_size()
    if (size.columns, size.lines) != (COLUMNS, ROWS):
        (folder / "wrong").write_text(f"{size}")
        return
    frames = json.loads((folder / "frames").read_text())
    for i, (when, text) in enumerate(frames):
        sys.stdout.write(text)
        sys.stdout.flush()
        if when >= 0 or i + 1 == len(frames) or frames[i + 1][0] >= 0:
            time.sleep(0.06 if when >= 0 else 1)
            subprocess.run(["grim", "-l", "1", shots / f"{i:05}.png"], check=True)


def show(folder, shots):
    protocol = "/usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml"
    subprocess.run(["wayland-scanner", "server-header", protocol, folder / "xdg-shell-protocol.h"], check=True)
    flags = subprocess.run(["pkg-config", "--cflags", "--libs", "wlroots-0.20", "wayland-server", "xkbcommon", "pixman-1"],
                           check=True, capture_output=True, text=True).stdout.split()
    subprocess.run(["cc", "-O1", "-I", folder, "-o", folder / "display", HERE / "display.c", *flags], check=True)
    (folder / "config").write_text(CONFIG)
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE")}
    env.update(XDG_RUNTIME_DIR=str(folder), XDG_CONFIG_HOME=str(folder / "none"), GDK_BACKEND="wayland", GDK_DEBUG="no-portals")
    inside = f"stty raw -echo; exec python3 '{Path(__file__).resolve()}' '{folder}' '{shots}'"
    subprocess.run(["dbus-run-session", "--", folder / "display", *map(str, SIZE), "2", "ghostty", "--config-default-files=false",
                    f"--config-file={folder / 'config'}", "-e", "sh", "-c", inside], env=env, check=True, stderr=subprocess.DEVNULL, timeout=300)
    if (wrong := folder / "wrong").exists():
        sys.exit(f"The window has {wrong.read_text()}, so SIZE has to change")


class Hints:

    IN, OUT, STAY = 0.05, 0.25, 1.15

    def __init__(self):
        from PIL import ImageFont
        path, index = subprocess.run(["fc-match", "-f", "%{file}\n%{index}", "Iosevka Term:semibold"],
                                     check=True, capture_output=True, text=True).stdout.split("\n")
        self.font, self.small = (ImageFont.truetype(path, round(LABEL * size), index=int(index)) for size in (0.5, 0.28))
        self.shown = []
        for when, _, key in KEYS:
            if not key:
                continue
            if self.shown and self.shown[-1][0] == key and when - self.shown[-1][1][-1] < self.STAY:
                self.shown[-1][1].append(when)
            else:
                self.shown.append((key, [when]))

    def at(self, t):
        for i, (key, presses) in enumerate(self.shown):
            begin = presses[0] - self.IN
            end = presses[-1] + self.STAY
            if i + 1 < len(self.shown):
                end = min(end, self.shown[i + 1][1][0] - self.IN)
            if begin < t < end:
                there = min((t - begin) / self.IN, (end - t) / self.OUT, 1.0)
                return key, round(there, 2), max(1, sum(p <= t for p in presses))
        return None

    def draw(self, window, what):
        from PIL import Image, ImageDraw
        key, there, count = what
        wide, high = max(LABEL, round(self.font.getlength(key) + LABEL * 0.6)), LABEL
        shape = Image.new("L", (wide * 4, high * 4))
        ImageDraw.Draw(shape).rounded_rectangle((0, 0, wide * 4 - 1, high * 4 - 1), LABEL * 0.6, fill=round(255 * DARK))
        label = Image.new("RGBA", (wide, high), "#0b0d11")
        label.putalpha(shape.resize((wide, high), Image.LANCZOS))
        pen = ImageDraw.Draw(label)
        pen.text((wide / 2, high / 2 + LABEL * 0.18), key, font=self.font, fill="#ffffff", anchor="ms")
        if count > 1:
            pen.text((wide - LABEL * 0.09, high * 0.36), f"×{count}", font=self.small, fill="#ffffff", anchor="rs")
        label.putalpha(label.getchannel("A").point(lambda a: round(a * there)))
        window = window.convert("RGBA")
        window.alpha_composite(label, (LEFT, SIZE[1] - BELOW - high))
        return window.convert("RGB")


def pack(folder, shots, out):
    from PIL import Image, ImageDraw
    times = [t for t, _ in json.loads((folder / "frames").read_text())]
    big = Image.new("L", (SIZE[0] * 4, SIZE[1] * 4))
    ImageDraw.Draw(big).rounded_rectangle((0, 0, big.width - 1, big.height - 1), 96, fill=255)
    corners = big.resize(SIZE, Image.LANCZOS)
    hints = Hints()
    windows = [(round(max(0.0, times[int(n.stem)]) * 1000), n) for n in sorted(shots.glob("*.png"))]
    kept, starts, w = [], [], 0
    for tick in range(round(END * RATE)):
        t = tick * 1000 / RATE
        while w + 1 < len(windows) and windows[w + 1][0] <= t + 1:
            w += 1
        now = windows[w][1], hints.at(t / 1000)
        if not kept or now[1] != kept[-1][1] or now[0].read_bytes() != kept[-1][0].read_bytes():
            kept.append(now)
            starts.append(round(t))
    lengths = [b - a for a, b in zip(starts, [*starts[1:], round(END * 1000)])]

    def pictures():
        last = None
        for name, hint in kept:
            if name != last:
                window, last = Image.open(name).convert("RGB"), name
            whole = hints.draw(window, hint) if hint else window.copy()
            whole.putalpha(corners)
            yield whole

    rest = pictures()
    next(rest).save(out, save_all=True, append_images=rest, duration=lengths, loop=0, lossless=True, quality=80, method=4,
                    kmin=0, kmax=0)
    print(f"{out.name}: {len(kept)} frames, {out.stat().st_size >> 10} KB")


def main():
    if len(sys.argv) > 1:
        return play(*map(Path, sys.argv[1:]))
    folder = Path(tempfile.mkdtemp(prefix="rasd-demo-", dir=os.environ.get("XDG_RUNTIME_DIR")))
    shots = Path(tempfile.mkdtemp(prefix="rasd-demo-"))
    try:
        (folder / "frames").write_text(json.dumps(record()))
        show(folder, shots)
        pack(folder, shots, HERE / "demo.webp")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        shutil.rmtree(shots, ignore_errors=True)


if __name__ == "__main__":
    main()
