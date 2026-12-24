//! Colors: one for each resource, and the rest mixed from the text and the background.

pub type Rgb = u32;

#[derive(Clone, Copy)]
pub struct Theme {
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

pub const NAMES: [&str; 6] = ["rasd", "paper", "gruvbox", "catppuccin", "nord", "tokyo-night"];

impl Theme {
    pub fn named(name: &str) -> Option<Theme> {
        // Background, text, processor, memory, disk, network and warnings.
        let [back, text, cpu, mem, disk, net, warn] = match name {
            "rasd" => [0x10191b, 0xe3ebe6, 0x53c7ba, 0x99a6f7, 0xdc92c4, 0xe2b65f, 0xff7d69],
            "paper" => [0xfbf7ec, 0x2c3634, 0x0f8175, 0x5262c9, 0xa8478a, 0xa06c00, 0xb5301c],
            "gruvbox" => [0x282828, 0xebdbb2, 0x8ec07c, 0x83a598, 0xd3869b, 0xfabd2f, 0xfb4934],
            "catppuccin" => [0x1e1e2e, 0xcdd6f4, 0x94e2d5, 0x89b4fa, 0xf5c2e7, 0xf9e2af, 0xf38ba8],
            "nord" => [0x2e3440, 0xd8dee9, 0x88c0d0, 0x81a1c1, 0xb48ead, 0xebcb8b, 0xbf616a],
            "tokyo-night" => [0x1a1b26, 0xc0caf5, 0x7dcfff, 0x7aa2f7, 0xbb9af7, 0xe0af68, 0xf7768e],
            _ => return None,
        };
        let to_text = |t| mix(back, text, t);
        let far = if light(back) > 0.5 { 0 } else { 0xffffff };
        Some(Theme {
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
            s if s <= 2.0 => mix(self.rule, color, 0.5),
            s if s <= 3.0 => mix(self.rule, color, 0.74),
            _ => color,
        }
    }

    /// Moves a text color towards the strong one until it is easy to read on `back`.
    pub fn readable(&self, color: Rgb, back: Rgb) -> Rgb {
        let b = light(back);
        (0..=20)
            .map(|i| mix(color, self.strong, i as f64 / 20.0))
            .find(|c| {
                let l = light(*c);
                (l.max(b) + 0.05) / (l.min(b) + 0.05) >= 4.5
            })
            .unwrap_or(self.strong)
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
