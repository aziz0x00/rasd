#!/usr/bin/env python3
"""Takes the pictures in the README: python3 docs/pictures/take.py [name ...]

They show the real program, on a computer that stage.py makes up. This needs a C compiler, tmux,
util-linux, iproute2, fontTools for Python, and Iosevka's font collections in FONTS. Letters go into
the pictures as outlines, so nobody needs the font to see them.
"""

import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTCollection

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
FONTS = Path(os.environ.get("FONTS", "/usr/share/fonts/TTF"))
NOW = datetime(2026, 12, 2, 15, 42, 20, tzinfo=timezone.utc)
THEMES = {"dark": ("rasd", "#10191b", "#e3ebe6"), "light": ("paper", "#fbf7ec", "#2c3634")}
W, H = 8.0, 20.0  # One cell, with the proportions of Iosevka
PAD = 14


class Glyphs:
    """Letters as outlines, so that the pictures look the same everywhere."""

    def __init__(self):
        self.fonts = []
        self.lock = Lock()  # Fonts are read bit by bit, and pictures are drawn side by side.
        for file, name in (("Iosevka-Regular.ttc", "Iosevka Term"), ("Iosevka-SemiBold.ttc", "Iosevka Term Semibold")):
            font = next(f for f in TTCollection(FONTS / file).fonts if f["name"].getDebugName(4) == name)
            self.fonts.append((name, font.getBestCmap(), font.getGlyphSet()))

    def path(self, char, bold):
        font, names, shapes = self.fonts[bold]
        name = names.get(ord(char))
        if name is None:
            sys.exit(f"{font} has no {char!r}")
        pen = SVGPathPen(shapes, ntos=lambda v: str(round(v)))
        with self.lock:
            shapes[name].draw(pen)
            return pen.getCommands(), W / shapes[name].width


GLYPHS = Glyphs()


def cells(line):
    """The characters of a line that tmux wrote, each with its colors and whether it is bold."""
    out, fg, bg, bold = [], None, None, False
    for code, char in re.findall(r"\x1b\[([\d;]*)m|(.)", line):
        if char:
            out.append((char, fg, bg, bold))
            continue
        n = [int(v or 0) for v in code.split(";")]
        while n:
            v = n.pop(0)
            if v == 0:
                fg, bg, bold = None, None, False
            elif v == 1:
                bold = True
            elif v in (38, 48) and n[:1] == [2]:
                color, n = "#%02x%02x%02x" % tuple(n[1:4]), n[4:]
                fg, bg = (color, bg) if v == 38 else (fg, color)
            elif v == 39:
                fg = None
            elif v == 49:
                bg = None
    return out


def block(char):
    """Where a block character is filled: left, top, width and height, as parts of the cell."""
    n = ord(char)
    if 0x2581 <= n <= 0x2588:
        return 0, 1 - (n - 0x2580) / 8, 1, (n - 0x2580) / 8
    if 0x2589 <= n <= 0x258F:
        return 0, 0, (0x2590 - n) / 8, 1
    return {"▀": (0, 0, 1, 0.5), "▐": (0.5, 0, 0.5, 1), "─": (0, 0.47, 1, 0.06), "━": (0, 0.43, 1, 0.14),
            "╸": (0, 0.43, 0.5, 0.14), "╺": (0.5, 0.43, 0.5, 0.14), "│": (0.45, 0, 0.1, 1)}.get(char)


def num(v):
    return f"{v:.2f}".rstrip("0").rstrip(".")


class Picture:
    def __init__(self, columns, rows, look, title):
        self.size = columns * W + 2 * PAD, rows * H + 2 * PAD
        _, self.back, self.text = THEMES[look]
        self.look, self.title = look, title
        self.used, self.body, self.css = {}, [], []

    def glyph(self, char, bold):
        key = char, bold
        if key not in self.used:
            self.used[key] = f"{'b' if bold else 'a'}{ord(char):x}"
        return self.used[key]

    def line(self, row, y):
        out, x, runs, texts = [], 0, [], {}
        for char, fg, bg, bold in row:
            if bg and bg != self.back:
                runs.append([x, bg, 0, 0, 1, 1])
            if char != " ":
                fg = fg or self.text
                if shape := block(char):
                    runs.append([x, fg, *shape])
                else:
                    texts.setdefault(fg, []).append((x, self.glyph(char, bold)))
            x += 1
        # What touches becomes one shape, or thin lines would show between the cells.
        joined = []
        for r in sorted(runs, key=lambda r: (r[2:] != [0, 0, 1, 1],)):
            last = next((j for j in reversed(joined) if j[1:] [:1] == r[1:2] and j[3:6] == r[3:4] + [1] + r[5:] and j[0] + j[6] == r[0] and r[2] == 0 and r[4] == 1), None)
            if last:
                last[6] += 1
            else:
                joined.append(r + [1])
        for x, color, left, top, w, h, n in joined:
            # Filled parts end on whole pixels at any size, so what touches has no line in between.
            sharp = ' shape-rendering="crispEdges"' if h * H > 2 and w * W > 1 else ""
            out.append(f'<path{sharp} fill="{color}" d="M{num((x + left) * W)} {num(y + top * H)}h{num((n - 1 + w) * W)}v{num(h * H)}H{num((x + left) * W)}z"/>')
        for color, letters in texts.items():
            uses = "".join(f'<use href="#{g}" x="{num(x * W)}"/>' for x, g in letters)
            out.append(f'<g fill="{color}" transform="translate(0 {num(y + H * 0.77)})">{uses}</g>')
        return "".join(out)

    def still(self, frame):
        self.body += [self.line(row, i * H) for i, row in enumerate(frame)]

    def moving(self, frames, times):
        """Shows each frame at its time. Lines that stay the same are only there once."""
        end = times[-1]
        for i in range(max(map(len, frames))):
            versions, start = [], 0
            for f in range(1, len(frames) + 1):
                if f == len(frames) or frames[f][i] != frames[start][i]:
                    versions.append((start, f))
                    start = f
            for a, b in versions:
                art = self.line(frames[a][i], i * H)
                if not art:
                    continue
                if len(versions) == 1:
                    self.body.append(art)
                    continue
                name = f"f{a}_{b}"
                rule = f"@keyframes {name}{{0%{{visibility:{'visible' if a == 0 else 'hidden'}}}"
                if a:
                    rule += f"{num(times[a] / end * 100)}%{{visibility:visible}}"
                if b < len(frames):
                    rule += f"{num(times[b] / end * 100)}%{{visibility:hidden}}"
                rule += f"}}.{name}{{animation:{name} {num(end)}s step-end infinite;visibility:{'visible' if a == 0 else 'hidden'}}}"
                if rule not in self.css:
                    self.css.append(rule)
                self.body.append(f'<g class="{name}">{art}</g>')

    def write(self, x, y, text, color=None, bold=False, size=1.0, middle=False):
        """Text at a place in pixels, for the drawings."""
        if middle:
            x -= len(text) * W * size / 2
        uses = "".join(f'<use href="#{self.glyph(c, bold)}" x="{num(i * W)}"/>' for i, c in enumerate(text) if c != " ")
        self.body.append(f'<g fill="{color or self.text}" transform="translate({num(x)} {num(y)}) scale({size})">{uses}</g>')

    def mark(self, n, x, y):
        """A number in a circle, at a cell."""
        x, y = x * W, (y + 0.5) * H
        fill, ink = ("#e2b65f", "#10191b") if self.look == "dark" else ("#a06c00", "#ffffff")
        self.body.append(f'<circle cx="{num(x)}" cy="{num(y)}" r="10.5" fill="{fill}" stroke="{self.back}" stroke-width="3"/>')
        self.write(x, y + 5, str(n), ink, True, middle=True)

    def save(self, path):
        w, h = self.size
        letters = []
        for (char, bold), name in self.used.items():
            d, scale = GLYPHS.path(char, bold)
            letters.append(f'<path id="{name}" transform="scale({scale:.5f} {-scale:.5f})" d="{d}"/>')
        style = "".join(self.css)
        if style:
            style = f"<style>{style}@media(prefers-reduced-motion:reduce){{*{{animation:none!important}}}}</style>"
        edge = "#ffffff1f" if self.look == "dark" else "#0000001f"
        path.write_text(
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {num(w)} {num(h)}" width="{num(w)}" height="{num(h)}" role="img">'
            f"<title>{html.escape(self.title)}</title>{style}<defs>{''.join(letters)}</defs>"
            f'<rect x=".5" y=".5" width="{num(w - 1)}" height="{num(h - 1)}" rx="9" fill="{self.back}" stroke="{edge}"/>'
            f'<g transform="translate({PAD} {PAD})">{"".join(self.body)}</g></svg>\n')


class Screen:
    """The real rasd on the made-up computer, in a terminal without a window."""

    def __init__(self, look, columns, rows, command="/mnt/stage/bin/rasd", kind="-"):
        self.columns, self.rows = columns, rows
        self.dir = Path(tempfile.mkdtemp(prefix="rasd-stage-"))
        stage = self.dir / "stage"
        (stage / "bin").mkdir(parents=True)
        shutil.copytree(BUILT / "history", stage / "history")
        shutil.copy(BUILT / "stage.so", stage)
        for name in ("rasd", "rasd-recorder", "rasd-setup", "rasd-vet"):
            shutil.copy(BINS / name, stage / "bin")
        shift, boot = int(NOW.timestamp() - time.time()), 6 * 86400 + 5 * 3600 - int(time.clock_gettime(time.CLOCK_BOOTTIME))
        inside = (f"mount --bind {stage} /mnt && mkdir -p /mnt/stage; umount /mnt; mount -t tmpfs none /mnt && mkdir /mnt/stage && "
                  f"mount --bind {stage} /mnt/stage && STAGE_CLOCK={shift} STAGE_BOOT={boot} "
                  f"exec python3 {HERE}/stage.py {THEMES[look][0]} {kind} '{command}'")
        self.socket = f"rasd-{os.getpid()}-{id(self)}"
        self.tmux("-f", "/dev/null", "new-session", "-d", "-x", str(columns), "-y", str(rows),
                  "unshare", "-Urmn", "sh", "-c", inside)
        self.tmux("set", "-g", "status", "off")
        self.tmux("set", "-g", "remain-on-exit", "on")

    def tmux(self, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "DOCKER_"))}
        env.update(TZ="UTC", TERM="xterm-256color")
        return subprocess.run(["tmux", "-L", self.socket, *args], capture_output=True, text=True, env=env).stdout

    def keys(self, *keys, wait=0.5):
        for k in keys:
            self.tmux("send-keys", k)
            time.sleep(0.12)
        time.sleep(wait)

    def look(self):
        return [cells(line) for line in self.tmux("capture-pane", "-e", "-p", "-N").rstrip("\n").split("\n")]

    def text(self):
        return self.tmux("capture-pane", "-p")

    def close(self):
        self.tmux("kill-server")
        shutil.rmtree(self.dir, ignore_errors=True)


def build():
    global BUILT, BINS
    BUILT = Path(tempfile.mkdtemp(prefix="rasd-pictures-"))
    subprocess.run(["cargo", "build", "--release", "--bins", "--examples"], cwd=REPO, check=True)
    BINS = Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target")) / "release"
    subprocess.run(["cc", "-shared", "-fPIC", "-O1", "-o", BUILT / "stage.so", HERE / "stage.c"], check=True)
    env = {**os.environ, "TZ": "UTC", "LD_PRELOAD": str(BUILT / "stage.so"), "STAGE_CLOCK": str(int(NOW.timestamp() - time.time()))}
    subprocess.run([BINS / "examples/demo", BUILT / "history"], check=True, env=env)


def crop(frame, rows):
    """The first lines, and the last ones with the keys."""
    return frame[: rows - 2] + frame[-2:] if len(frame) > rows else frame


def top(s, look, name):
    """What runs, what is open, what is wrong, and the process behind it."""
    frames, times, t = [], [0.0], 0.0

    def watch(secs):
        nonlocal t
        for _ in range(secs):
            frames.append(s.look())
            t += 1
            times.append(t)
            time.sleep(1.0)

    watch(4)
    for key in ("4", "5", "Enter"):
        s.keys(key, wait=1.0)
        watch(4)
    p = Picture(s.columns, s.rows, look, "Rasd shows what runs, which ports are open and what the guard found, then opens the process behind an alert")
    p.moving(frames, times)
    p.save(REPO / f"docs/pictures/{name}-{look}.svg")


def still(title, *keys, rows=None, marks=(), wait=1.5):
    def take(s, look, name):
        for k in keys:
            if k.startswith("="):
                s.tmux("send-keys", "-l", k[1:])
                time.sleep(0.3)
            else:
                s.keys(k, wait=0.6)
        time.sleep(wait)
        frame = crop(s.look(), rows or s.rows)
        p = Picture(s.columns, len(frame), look, title)
        p.still(frame)
        for i, (x, y) in enumerate(marks, 1):
            p.mark(i, x, y)
        p.save(REPO / f"docs/pictures/{name}-{look}.svg")

    return take


# Columns, rows and what to do
SHOTS = {
    "top": (120, 34, top),
    "home": (120, 40, still("The first page of Rasd", marks=[(0.1, 2), (46.5, 2), (82.5, 2), (0.1, 12), (62.2, 13), (43.4, 38)])),
    "year": (120, 34, still("A year of history", "3", "-", "-", "-", rows=30)),
    "process": (120, 34, still("One process", ":", "=9341", "Enter", wait=45)),
    "connections": (120, 34, still("What can be reached from outside, and who the apps talked to", "4")),
    "alerts": (120, 20, still("What the guard found", "5", "j", rows=16)),
}


def main():
    names = sys.argv[1:] or [*SHOTS, "how", "keep"]
    import draw
    for look in THEMES:
        for name in names:
            if name not in SHOTS:
                getattr(draw, name)(look).save(REPO / f"docs/pictures/{name}-{look}.svg")
    names = [n for n in names if n in SHOTS]
    if not names:
        return
    build()
    jobs = [(n, l) for n in names for l in THEMES]
    # A few at a time, so that the made-up computers keep up.
    for i in range(0, len(jobs), 4):
        screens = [(Screen(l, *SHOTS[n][:2]), n, l) for n, l in jobs[i : i + 4]]
        time.sleep(7)
        with ThreadPoolExecutor() as pool:
            list(pool.map(lambda j: SHOTS[j[1]][2](j[0], j[2], j[1]), screens))
        for s, *_ in screens:
            s.close()
    shutil.rmtree(BUILT, ignore_errors=True)


if __name__ == "__main__":
    sys.modules["take"] = sys.modules["__main__"]
    main()
