"""The two drawings in the README. The numbers in them are those of src/store.rs."""

from take import Picture, num

INK = {
    "dark": dict(cpu="#53c7ba", mem="#99a6f7", disk="#dc92c4", past="#e2b65f", name="#9fce7c", dim="#a9b3b0", panel="#1b2426"),
    "light": dict(cpu="#0f8175", mem="#5262c9", disk="#a8478a", past="#a06c00", name="#4a7a1e", dim="#5f6865", panel="#f1ede1"),
}


def box(p, x, y, w, h, color, fill):
    p.body.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{color}" stroke-width="1.5"/>')


def arrow(p, points, color):
    d = "M" + "L".join(f"{num(x)} {num(y)}" for x, y in points)
    (a, b), (x, y) = points[-2:]
    dx, dy = (x > a) - (x < a), (y > b) - (y < b)
    head = f"M{num(x - 8 * dx - 5 * dy)} {num(y - 8 * dy - 5 * dx)}L{num(x)} {num(y)}L{num(x - 8 * dx + 5 * dy)} {num(y - 8 * dy + 5 * dx)}"
    p.body.append(f'<path d="{d}{head}" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>')


def how(look):
    """Who does what, and which of it needs root."""
    k = INK[look]
    p = Picture(126, 19, look, "How the parts of Rasd work together")

    def part(x, y, w, h, color, title, *lines):
        box(p, x, y, w, h, color, k["panel"])
        p.write(x + 16, y + 27, title, color, True, 1.25)
        for i, line in enumerate(lines):
            p.write(x + 16, y + 50 + i * 19, line, k["dim"])

    part(8, 14, 262, 112, k["name"], "/proc and /sys", "What Linux tells about", "processes, disks, sensors", "Read once a second")
    part(8, 236, 262, 138, k["past"], "rasd-setup", "Optional. Runs as root", "once per boot, then exits", "Leaves counters in the", "kernel: traffic and starts")
    part(372, 100, 262, 154, k["cpu"], "rasd-recorder", "Always on, without root", "Groups processes by app", "Writes the history", "Runs the guard, which", "sends you notifications")
    part(736, 14, 262, 112, k["mem"], "Files in your home", "~/.local/state/rasd", "About 70 MB in 20 years", "Only you can read them")
    part(736, 236, 262, 138, k["disk"], "rasd", "What you open", "Now: straight from Linux", "The past: from the files", "Needs no recorder to run")
    arrow(p, [(270, 70), (321, 70), (321, 150), (368, 150)], k["dim"])
    arrow(p, [(270, 305), (321, 305), (321, 204), (368, 204)], k["dim"])
    arrow(p, [(634, 150), (685, 150), (685, 70), (732, 70)], k["dim"])
    arrow(p, [(867, 126), (867, 232)], k["dim"])
    return p


def keep(look):
    """How long each kind of row is kept."""
    k = INK[look]
    p = Picture(126, 12.35, look, "Rasd keeps every second for a day, every minute for a month and every hour for good")
    left, width = 176, 700
    for i, (name, kept, end, color, gap) in enumerate([
        ("Every second", "a day", 0.16, k["cpu"], 3), ("Every minute", "a month", 0.46, k["mem"], 8), ("Every hour", "for good", 1.0, k["disk"], 20),
    ]):
        y = 26 + i * 58
        p.write(8, y + 20, name, k["dim"], size=1.15)
        bars, x = [], 0.0
        while x < end * width:
            # Made-up heights. What matters is how fine the bars are.
            tall = 10 + 20 * abs((x * 0.37 + i) % 2 - 1) * (0.6 + 0.4 * ((x * 7.3) % 5) / 5)
            fade = 1 if i < 2 else 1 - 0.75 * max(0, x / width - 0.72) / 0.28
            bars.append(f'<rect x="{num(left + x)}" y="{num(y + 32 - tall)}" width="{num(gap * 0.66)}" height="{num(tall)}" opacity="{num(fade)}"/>')
            x += gap
        p.body.append(f'<g fill="{color}">{"".join(bars)}</g>')
        p.write(left + end * width + 12, y + 20, kept, color, True, 1.15)
    y = 26 + 3 * 58 + 8
    arrow(p, [(left, y), (left + width, y)], k["dim"])
    p.write(left, y + 24, "now", k["dim"], size=1.15)
    p.write(left + width - 9 * 8, y + 24, "long ago", k["dim"], size=1.15)
    return p
