//! What can get into this computer, and who it talks to.

use super::*;
use crate::row::NET_SECS;
use crate::ui::LINKS;
use crate::ui::outside::Ways;
use crate::ways::network::Lock;
use crate::ways::firewall::Access;
use crate::ways::ports::Reach;

/// Windows from this width on have the devices on the right.
const SIDE: i32 = 92;

pub fn draw(ui: &Ui, c: &mut Canvas, mut a: Area) {
    let t = ui.theme;
    let Some(ways) = &ui.outside.ways else {
        c.put(a.x, a.y, LOADING, t.dim);
        return;
    };
    let lines = devices(ui, ways);
    if a.w >= SIDE {
        let right;
        (a, right) = a.split((a.w * 3 / 10).clamp(30, 60));
        c.region(a.x, a.y, a.w, a.tall());
        c.region(right.x, right.y, right.w, right.tall());
        side(c, right, &lines);
    } else if a.tall() >= 16 {
        let tall = (lines.len() as i32).min(a.tall() / 3);
        side(c, Area { y: a.end - tall, ..a }, &lines);
        a.end -= tall + 1;
    }
    // Both lists get their half, and what the other one doesn't need.
    let (open, talks) = (ways.ports.len().max(1) as i32 + 2, ui.all_links.len().max(1) as i32 + 1);
    let room = a.tall() - 1;
    let first = open.min((room - talks).max((room + 1) / 2));
    list(ui, c, Area { end: a.y + first, ..a }, ways);
    traffic(ui, c, a.down(first + 1));
}

/// The open ports, with those that others can reach first.
fn list(ui: &Ui, c: &mut Canvas, a: Area, ways: &Ways) {
    let t = ui.theme;
    let count = |reach| ways.ports.iter().filter(|p| p.reach == reach).count();
    let firewall = ways.firewall.map_or("unknown", |on| if on { "on" } else { "off" });
    let open = ways.ports.iter().filter(|p| p.access == Some(Access::Open)).count();
    let note = format!("firewall {firewall}   {open} open   {} local", count(Reach::Local));
    c.lit = ui.focus == 0;
    let rows = ui.port_rows();
    title(ui, c, a, 0, "Open ports", &note, (rows.len(), ways.ports.len()));
    c.lit = false;
    c.hit(a.x, a.y, 10, 1, Act::Focus(0));
    let reach_x = a.x + a.w - 9;
    let addr_x = (a.x + 11 + (a.w - 20) * 2 / 5).max(a.x + 24);
    for (x, name) in [(a.x, "port"), (a.x + 11, "app"), (addr_x, "address"), (reach_x, "reach")] {
        c.put(x, a.y + 1, name, t.dim);
    }
    let a = a.down(2);
    if rows.is_empty() {
        if ways.ports.is_empty() {
            c.put(a.x, a.y, "None", t.dim);
        } else {
            super::unmatched(ui, c, a.x, a.y, a.w);
        }
    }
    let at = rows.iter().position(|r| *r == ui.line).unwrap_or(0);
    let from = scrolled(rows.len(), a.tall(), at);
    for (&i, y) in rows.iter().skip(from).zip(a.y..a.end) {
        let p = &ways.ports[i];
        let on = i == ui.line;
        if on {
            c.fill(a.x - 1, y, a.w + 2, 1, picked(ui, 0));
        }
        let local = p.reach == Reach::Local;
        let ink = if on { t.strong } else if local { t.dim } else { t.text };
        c.put(a.x, y, if p.tcp { "tcp" } else { "udp" }, t.faint);
        c.right(a.x + 9, y, &p.port.to_string(), ink);
        let w = addr_x - a.x - 13;
        let known = p.owner.name != "unknown";
        let name = if known { t.name } else { t.faint };
        if on { c.slide(a.x + 11, y, w, &p.owner.name, name) } else { c.put(a.x + 11, y, &cut(&p.owner.name, w), name) };
        let w = reach_x - addr_x - 2;
        if on { c.slide(addr_x, y, w, &p.addr, ink) } else { c.put(addr_x, y, &cut(&p.addr, w), ink) };
        let color = match p.access {
            Some(Access::Open) => t.res[NET],
            Some(_) => t.dim,
            None => t.faint,
        };
        c.put(reach_x, y, p.word(), color);
        c.hit(a.x - 1, y, a.w + 2, 1, Act::Port(i));
    }
    mark(ui, c, a, 0);
    edges(c, a, rows.len(), from, at);
}

/// Who the apps talked to today.
fn traffic(ui: &Ui, c: &mut Canvas, a: Area) {
    let t = ui.theme;
    if a.tall() < 2 {
        return;
    }
    c.lit = ui.focus == LINKS;
    title(ui, c, a, LINKS, "Traffic", "today", (ui.links.len(), ui.all_links.len()));
    c.lit = false;
    c.hit(a.x, a.y, 7, 1, Act::Focus(LINKS));
    if ui.links.is_empty() {
        let live = ui.live.now.as_ref().is_some_and(|r| r.sys[NET_SECS] > 0);
        if !ui.all_links.is_empty() {
            return super::unmatched(ui, c, a.x, a.y + 1, a.w);
        }
        let text = if ui.history.is_listening() { LOADING } else if live { "None" } else { "Not measured. Turn it on with rasd setup, or S" };
        c.put(a.x, a.y + 1, text, t.dim);
        return;
    }
    let sent = a.x + a.w;
    let app = (a.w / 5).clamp(12, 24);
    // The kind of connection is the first to go without room.
    let kind = if a.w >= 72 { 12 } else { 0 };
    process::links(ui, c, a.down(1), |c, l, y, on| {
        let (address, what) = process::parts(&l.peer);
        let address = ui.history.names.of(l.peer.addr).map_or(address, str::to_string);
        c.bold(a.x, y, &cut(split_name(&l.app).0, app - 2), t.name);
        let w = a.w - app - kind - 27;
        let ink = if on { t.strong } else { t.text };
        if on { c.slide(a.x + app, y, w, &address, ink) } else { c.put(a.x + app, y, &cut(&address, w), ink) };
        c.put(sent - 25 - kind, y, &cut(&what, kind - 1), t.dim);
        process::traffic(c, y, [sent - 13, sent], l.bytes);
    });
}

/// A heading, or a name with what is known about it.
enum Line {
    Head(&'static str),
    Row(String, String, Rgb),
    Gap,
}

fn devices(ui: &Ui, ways: &Ways) -> Vec<Line> {
    let t = ui.theme;
    let mut all = Vec::new();
    let mut part = |title, rows: Vec<(String, String, Rgb)>| {
        if !all.is_empty() {
            all.push(Line::Gap);
        }
        all.push(Line::Head(title));
        if rows.is_empty() {
            all.push(Line::Row("None".into(), String::new(), t.dim));
        }
        all.extend(rows.into_iter().map(|r| Line::Row(r.0, r.1, r.2)));
    };
    if !ways.tunnels.is_empty() {
        let rows = ways.tunnels.iter().flat_map(|x| {
            let (from, color) = if x.public { ("internet", t.past) } else { ("server", t.text) };
            let to = x.to.iter().map(|to| ("  to".into(), to.clone(), t.text));
            [(x.program.clone(), from.into(), color)].into_iter().chain(to)
        });
        part("Tunnels", rows.collect());
    }
    if let Some(net) = &ways.network {
        let mut rows = Vec::new();
        if let Some(w) = &net.wifi {
            let (lock, color) = match w.lock {
                Lock::Open => ("open", t.past),
                Lock::Wep => ("WEP", t.past),
                Lock::Good => ("encrypted", t.text),
            };
            rows.push(("Wi-Fi".to_string(), format!("{} {lock}", crate::guard::plain(&w.name)), color));
        }
        rows.extend(net.gateway.iter().map(|g| ("Gateway".into(), g.addr.to_string(), t.text)));
        rows.extend(net.dns.iter().map(|d| ("DNS".into(), d.to_string(), t.text)));
        part("Network", rows);
        let mut rows: Vec<(String, String, Rgb)> = ways.adapters.iter().map(|(name, adapter)| {
            let (state, color) = match adapter {
                Some(a) if a.visible => ("visible", t.past),
                Some(a) if a.on => ("on", t.text),
                Some(_) => ("off", t.dim),
                None => ("no answer", t.dim),
            };
            (name.clone(), state.into(), color)
        }).collect();
        rows.extend(ways.paired.iter().map(|(name, on)| {
            (name.clone(), if *on { "connected" } else { "paired" }.into(), if *on { t.text } else { t.dim })
        }));
        part("Bluetooth", rows);
        let mut rows: Vec<(String, String, Rgb)> = Vec::new();
        if ways.usb.iter().all(|d| d.2 == Some(true)) {
            rows.push(("Nothing plugged in".into(), String::new(), t.text));
        }
        rows.extend(ways.usb.iter().map(|(name, powers, built_in)| match built_in {
            Some(true) => (name.clone(), "built in".into(), t.dim),
            _ if !powers.is_empty() => (name.clone(), powers.clone(), t.strong),
            Some(false) => (name.clone(), "plugged in".into(), t.strong),
            None => (name.clone(), "unknown".into(), t.text),
        }));
        part("USB", rows);
    }
    all
}

fn side(c: &mut Canvas, a: Area, lines: &[Line]) {
    let t = c.t;
    let hidden = lines.len() as i32 - a.tall();
    for (i, (line, y)) in lines.iter().zip(a.y..a.end).enumerate() {
        if hidden > 0 && y == a.end - 1 {
            let left = lines[i..].iter().filter(|l| matches!(l, Line::Row(..))).count();
            c.put(a.x, y, &format!("+{left}"), t.faint);
            break;
        }
        match line {
            Line::Head(title) => c.section(a.x, y, a.w, title, ""),
            Line::Row(name, value, color) => {
                let value = cut(value, a.w * 2 / 3);
                c.right(a.x + a.w, y, &value, *color);
                c.put(a.x, y, &cut(name, a.w - len(&value) - 1), if *color == t.dim { t.dim } else { t.text });
            }
            Line::Gap => {}
        }
    }
}
