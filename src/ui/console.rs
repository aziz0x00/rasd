use super::theme::{Rgb, Theme};

pub fn here() -> bool {
    static HERE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *HERE.get_or_init(|| std::env::var("TERM").is_ok_and(|t| t == "linux"))
}

pub fn cell(t: &Theme, c: char, f: Rgb, b: Rgb) -> (char, u8, u8) {
    if [t.back, t.panel, t.band, t.rule].contains(&b) {
        return (glyph(c), ink(t, f), 40);
    }
    if b == t.pick {
        let f = ink(t, f);
        return (glyph(c), if f == 90 { 37 } else { f }, 44);
    }
    if c == '▀' {
        return ('█', ink(t, f), 40);
    }
    if b != t.mark() && chroma(b) < 25 {
        return (glyph(c), ink(t, f), 40);
    }
    if c != ' ' || b == t.mark() {
        return (glyph(c), 30, 40 + hue(b) % 10);
    }
    let full = t.res.into_iter().chain([t.past, t.warn]).find(|r| hue(*r) == hue(b)).unwrap_or(t.strong);
    let shade = match apart(b, t.back) / apart(full, t.back).max(1.0) {
        v if v < 0.2 => '·',
        v if v < 0.4 => '░',
        v if v < 0.6 => '▒',
        v if v < 0.85 => '▓',
        _ => '█',
    };
    (shade, if shade == '·' { 90 } else { hue(b) }, 40)
}

fn apart(a: Rgb, b: Rgb) -> f64 {
    let part = |c: Rgb, s: u32| f64::from(c >> s & 255);
    [16, 8, 0].map(|s| (part(a, s) - part(b, s)).powi(2)).iter().sum::<f64>().sqrt()
}

fn ink(t: &Theme, c: Rgb) -> u8 {
    match c {
        c if c == t.strong => 97,
        c if c == t.text || c == t.dim => 37,
        c if [t.faint, t.rule, t.panel, t.band, t.pick].contains(&c) => 90,
        c if c == t.back => 30,
        c => {
            if chroma(c) >= 40 {
                hue(c)
            } else if apart(c, t.back) > 0.65 * apart(t.text, t.back) {
                37
            } else {
                90
            }
        }
    }
}

fn chroma(c: Rgb) -> u32 {
    let [r, g, b] = [16, 8, 0].map(|s| c >> s & 255);
    r.max(g).max(b) - r.min(g).min(b)
}

fn hue(c: Rgb) -> u8 {
    let [r, g, b] = [16, 8, 0].map(|s| f64::from(c >> s & 255));
    let (most, least) = (r.max(g).max(b), r.min(g).min(b));
    let span = (most - least).max(1.0);
    let turn = if most == r {
        (g - b) / span
    } else if most == g {
        (b - r) / span + 2.0
    } else {
        (r - g) / span + 4.0
    };
    match (turn * 60.0).rem_euclid(360.0) {
        d if !(20.0..340.0).contains(&d) => 91,
        d if d < 65.0 => 93,
        d if d < 165.0 => 92,
        d if d < 205.0 => 96,
        d if d < 255.0 => 94,
        _ => 95,
    }
}

pub fn glyph(c: char) -> char {
    match c {
        '\0'..='\u{ff}' | '←'..='↓' | '─' | '│' | '┌' | '┐' | '└' | '┘' | '├' | '┤' | '┬' | '┴' | '┼' | '═' | '║' => c,
        '▀' | '▄' | '█' | '▌' | '▐' | '░' | '▒' | '▓' => c,
        '▁' | '▂' => '_',
        '▃'..='▅' => '▄',
        '▆' | '▇' => '█',
        '▏' | '▎' => '│',
        '▍' | '▋' => '▌',
        '▊' | '▉' => '█',
        '▔' => '▀',
        '━' => '═',
        '╸' | '╺' | '–' => '-',
        '●' | '•' | '⋆' | '✦' => '*',
        '○' => 'o',
        '◉' => '@',
        '✓' => '+',
        '…' => '~',
        '›' | '▸' => '>',
        '▾' | '▼' => 'v',
        '▴' | '▲' => '^',
        '⚡' => '+',
        '⏎' => '<',
        '“' | '”' => '"',
        _ => '?',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_readable_on_the_console() {
        for name in super::super::theme::NAMES {
            let t = Theme::named(name, None).unwrap();
            assert_eq!(cell(&t, 'a', t.text, t.pick), ('a', 37, 44), "{name}");
            assert_eq!((ink(&t, t.strong), ink(&t, t.text), ink(&t, t.faint)), (97, 37, 90), "{name}");
            assert_eq!(cell(&t, ' ', t.text, t.res[0]).0, '█', "{name}");
            assert_eq!(cell(&t, '▇', t.res[0], t.panel).2, 40, "{name}");
            let (full, _, back) = cell(&t, '▀', t.res[0], t.res[0]);
            assert_eq!((full, back), ('█', 40), "{name}");
        }
        assert_eq!((glyph('é'), glyph('▂'), glyph('✓'), glyph('本')), ('é', '_', '+', '?'));
    }
}
