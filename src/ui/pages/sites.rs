//! The names of one address, in few lines: hosts with many sites behind an address have long lists.

use crate::ui::canvas::{cut, len};

/// Lines of names before the rest is only counted.
const FEW: usize = 4;

/// The domain that someone registered, as far as a name tells: its last two parts, or three under
/// endings such as `co.uk`.
fn site(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.').map(|d| d.0);
    let (Some(end), Some(mut from)) = (dots.next(), dots.next()) else { return name };
    let second = &name[from + 1..end];
    if name.len() - end == 3 && ["ac", "co", "com", "edu", "gov", "net", "org"].contains(&second) {
        let Some(before) = dots.next() else { return name };
        from = before;
    }
    &name[from + 1..]
}

/// Whether a part of a name was made up by a machine, as ids are.
fn is_id(part: &str) -> bool {
    part.len() >= 16 && part.bytes().filter(u8::is_ascii_digit).count() >= 4
}

/// What stands before the site, with ids counted together instead of spelled out.
fn parts(names: &[&str], site: &str) -> Vec<String> {
    let mut parts: Vec<(String, usize)> = Vec::new();
    for name in names {
        let before = name.strip_suffix(site).unwrap_or(name).trim_end_matches('.');
        let (first, rest) = before.split_once('.').map_or((before, ""), |(f, r)| (f, r));
        let part = match () {
            _ if before.is_empty() => site.into(),
            _ if is_id(first) && rest.is_empty() => "*".into(),
            _ if is_id(first) => format!("*.{rest}"),
            _ => before.into(),
        };
        match parts.iter_mut().find(|p| p.0 == part) {
            Some(p) => p.1 += 1,
            None => parts.push((part, 1)),
        }
    }
    parts.into_iter().map(|(p, n)| if n > 1 { format!("{n} {p}") } else { p }).collect()
}

/// As many as fit in `w` columns, and how many don't.
fn joined(parts: &[String], w: i32) -> String {
    let all = parts.join(", ");
    if len(&all) <= w {
        return all;
    }
    for n in (1..parts.len()).rev() {
        let some = format!("{}, +{}", parts[..n].join(", "), parts.len() - n);
        if len(&some) <= w {
            return some;
        }
    }
    cut(&all, w)
}

/// What to show of the names, latest first, in lines of a name and what belongs to it. With `all`,
/// every name has a line of its own.
pub fn rows(names: &[&str], all: bool, w: i32) -> Vec<(String, String)> {
    let mut sites: Vec<(&str, Vec<&str>)> = Vec::new();
    for name in names {
        match sites.iter_mut().find(|s| s.0 == site(name)) {
            Some(s) => s.1.push(name),
            None => sites.push((site(name), vec![name])),
        }
    }
    if all {
        return sites.into_iter().flat_map(|s| s.1).map(|n| (n.into(), String::new())).collect();
    }
    let mut rows: Vec<(String, String)> = sites
        .iter()
        .take(FEW)
        .map(|(site, names)| match names[..] {
            [one] if !one.split('.').next().is_some_and(is_id) => (one.into(), String::new()),
            _ => ((*site).into(), joined(&parts(names, site), w - len(site) - 2)),
        })
        .collect();
    let hidden: usize = sites.iter().skip(FEW).map(|s| s.1.len()).sum();
    if hidden > 0 {
        rows.push((String::new(), format!("+{hidden} more")));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_names_by_site() {
        assert_eq!(site("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(site("example.com"), "example.com");
        assert_eq!(site("router"), "router");
        let names = [
            "api.anthropic.com",
            "0d044f88-ec61-4b93-bfbc-560f242d346d.frame.claudeusercontent.com",
            "claude.ai",
            "mcp-proxy.anthropic.com",
            "4eddff7e-5760-489c-bc1c-2bbc2090c6a8.frame.claudeusercontent.com",
            "bridge.claudeusercontent.com",
        ];
        let row = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(rows(&names, false, 80), [
            row("anthropic.com", "api, mcp-proxy"),
            row("claudeusercontent.com", "2 *.frame, bridge"),
            row("claude.ai", ""),
        ]);
        assert_eq!(rows(&names, true, 80).len(), 6);
        assert_eq!(rows(&names, false, 27)[0], row("anthropic.com", "api, +1"));
        let many = ["a.io", "b.io", "c.io", "d.io", "e.io", "f.io"];
        assert_eq!(rows(&many, false, 80).last(), Some(&row("", "+2 more")));
    }
}
