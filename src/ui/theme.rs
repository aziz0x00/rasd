//! Colors: one for each resource, and the rest mixed from the text and the background.

pub type Rgb = u32;
/// Background, text, processor, memory, disk, network and warnings.
pub type Palette = [Rgb; 7];

#[derive(Clone, Copy)]
pub struct Theme {
    /// Whether the text and the background are the terminal's own. It then draws them itself, so
    /// that a picture or a transparent window stays visible behind the page.
    pub own: bool,
    pub back: Rgb,
    pub panel: Rgb,
    /// Behind windows that open over the page.
    pub band: Rgb,
    /// Behind the selected row.
    pub pick: Rgb,
    pub rule: Rgb,
    pub text: Rgb,
    pub dim: Rgb,
    pub faint: Rgb,
    pub strong: Rgb,
    /// Processor, memory, disk and network.
    pub res: [Rgb; 4],
    /// Marks a moment in the past.
    pub past: Rgb,
    pub warn: Rgb,
}

pub const NAMES: [&str; 7] = ["terminal", "rasd", "paper", "gruvbox", "catppuccin", "nord", "tokyo-night"];

const RASD: Palette = [0x10191b, 0xe3ebe6, 0x53c7ba, 0x99a6f7, 0xdc92c4, 0xe2b65f, 0xff7d69];

/// Moves the colors of a terminal away from its background until shapes in them stand out.
fn clear([back, text, colors @ ..]: Palette) -> Palette {
    let far = if light(back) > 0.5 { 0 } else { 0xffffff };
    let text = away(text, far, back, 4.5);
    let [cpu, mem, disk, net, warn] = colors.map(|c| away(c, text, back, 3.0));
    [back, text, cpu, mem, disk, net, warn]
}

/// The first step from `color` to `to` that has enough contrast on `back`.
fn away(color: Rgb, to: Rgb, back: Rgb, least: f64) -> Rgb {
    let b = light(back);
    let enough = |c: &Rgb| {
        let l = light(*c);
        (l.max(b) + 0.05) / (l.min(b) + 0.05) >= least
    };
    (0..=20).map(|i| mix(color, to, i as f64 / 20.0)).find(enough).unwrap_or(to)
}

impl Theme {
    /// `own` are the colors of the terminal, if it told them.
    pub fn named(name: &str, own: Option<Palette>) -> Option<Theme> {
        let palette = match name {
            "terminal" => own.map(clear).unwrap_or(RASD),
            "rasd" => RASD,
            "paper" => [0xfbf7ec, 0x2c3634, 0x0f8175, 0x5262c9, 0xa8478a, 0xa06c00, 0xb5301c],
            "gruvbox" => [0x282828, 0xebdbb2, 0x8ec07c, 0x83a598, 0xd3869b, 0xfabd2f, 0xfb4934],
            "catppuccin" => [0x1e1e2e, 0xcdd6f4, 0x94e2d5, 0x89b4fa, 0xf5c2e7, 0xf9e2af, 0xf38ba8],
            "nord" => [0x2e3440, 0xd8dee9, 0x88c0d0, 0x81a1c1, 0xb48ead, 0xebcb8b, 0xbf616a],
            "tokyo-night" => [0x1a1b26, 0xc0caf5, 0x7dcfff, 0x7aa2f7, 0xbb9af7, 0xe0af68, 0xf7768e],
            _ => return None,
        };
        let [back, text, cpu, mem, disk, net, warn] = palette;
        let to_text = |t| mix(back, text, t);
        let far = if light(back) > 0.5 { 0 } else { 0xffffff };
        Some(Theme {
            own: name == "terminal" && own.is_some(),
            back,
            text,
            warn,
            panel: to_text(0.05),
            band: to_text(0.11),
            pick: to_text(0.17),
            rule: to_text(0.2),
            dim: to_text(0.75),
            faint: to_text(0.55),
            strong: mix(text, far, 0.5),
            res: [cpu, mem, disk, net],
            past: net,
        })
    }

    /// Five steps from nearly the background to the full color. Nothing means no data.
    pub fn heat(&self, v: Option<f64>, color: Rgb) -> Rgb {
        let Some(v) = v else { return self.panel };
        match (v * 4.4).ceil() {
            _ if v <= 0.02 => mix(self.back, self.rule, 0.75),
            s if s <= 1.0 => mix(self.rule, color, 0.28),
            s if s <= 2.0 => mix(self.rule, color, 0.46),
            s if s <= 3.0 => mix(self.rule, color, 0.68),
            _ => color,
        }
    }

    /// Moves a text color towards the strong one until it is easy to read on `back`.
    pub fn readable(&self, color: Rgb, back: Rgb) -> Rgb {
        away(color, self.strong, back, 4.5)
    }
}

pub fn mix(a: Rgb, b: Rgb, t: f64) -> Rgb {
    [16, 8, 0].iter().fold(0, |c, shift| {
        let part = |v: Rgb| (v >> shift & 255) as f64;
        c | ((part(a) * (1.0 - t) + part(b) * t).round() as u32) << shift
    })
}

/// How bright a color looks, from 0 to 1.
fn light(c: Rgb) -> f64 {
    [(16, 0.2126), (8, 0.7152), (0, 0.0722)].iter().fold(0.0, |sum, (shift, weight)| {
        let v = (c >> shift & 255) as f64 / 255.0;
        sum + weight * if v <= 0.04 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_clear_in_any_terminal() {
        let palettes: [Palette; 6] = [
            // One Half Dark, One Half Light, Solarized Dark and Light.
            [0x282c34, 0xdcdfe4, 0x56b6c2, 0x61afef, 0xc678dd, 0xe5c07b, 0xe06c75],
            [0xfafafa, 0x383a42, 0x0997b3, 0x0184bc, 0xa626a4, 0xc18401, 0xe45649],
            [0x002b36, 0x839496, 0x2aa198, 0x268bd2, 0xd33682, 0xb58900, 0xdc322f],
            [0xfdf6e3, 0x657b83, 0x2aa198, 0x268bd2, 0xd33682, 0xb58900, 0xdc322f],
            // xterm, and white with colors that can hardly be seen.
            [0x000000, 0xe5e5e5, 0x00cdcd, 0x0000ee, 0xcd00cd, 0xcdcd00, 0xcd0000],
            [0xffffff, 0x000000, 0x00ffff, 0x5c5cff, 0xff00ff, 0xffff00, 0xff0000],
        ];
        for p in palettes {
            let t = Theme::named("terminal", Some(p)).unwrap();
            assert!(t.own && t.back == p[0]);
            for color in t.res {
                let off = |v| {
                    let (a, b) = (light(t.heat(Some(v), color)), light(t.back));
                    (a.max(b) + 0.05) / (a.min(b) + 0.05)
                };
                let steps = [0.0, 0.1, 0.3, 0.6, 1.0].map(off);
                assert!(steps.windows(2).all(|s| s[1] > s[0] * 0.99), "{:06x} on {:06x}: {steps:?}", color, t.back);
                assert!(steps[4] >= 3.0);
                let shown = [0.0, 0.1, 0.3, 0.6, 1.0].map(|v| t.heat(Some(v), color));
                let part = |c: Rgb, shift: u32| (c >> shift & 255) as i32;
                let apart = |s: &[Rgb]| [16, 8, 0].into_iter().map(|i| (part(s[0], i) - part(s[1], i)).abs()).sum::<i32>();
                assert!(shown.windows(2).all(|s| apart(s) >= 30), "{shown:06x?}");
            }
        }
        // Without an answer, the background is not known either.
        assert!(!Theme::named("terminal", None).unwrap().own);
    }
}
