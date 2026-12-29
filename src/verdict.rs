use crate::guard;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

pub const FILE: &str = "verdicts";
const NOTE: usize = 500;
const KEPT: usize = 900;
const LINES: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    FalseAlarm,
    Handled,
    NeedsYou,
}

impl Verdict {
    pub const ALL: [Verdict; 3] = [Verdict::FalseAlarm, Verdict::Handled, Verdict::NeedsYou];

    pub fn text(self) -> &'static str {
        match self {
            Verdict::FalseAlarm => "false alarm",
            Verdict::Handled => "handled",
            Verdict::NeedsYou => "needs you",
        }
    }

    fn known(text: &str) -> Option<Verdict> {
        let text = text.trim_matches(|c: char| !c.is_ascii_alphabetic()).to_ascii_lowercase();
        let old = match text.as_str() {
            "harmless" => Some(Verdict::FalseAlarm),
            "risk handled" => Some(Verdict::Handled),
            "unsure" | "risk remains" => Some(Verdict::NeedsYou),
            _ => None,
        };
        old.or_else(|| Verdict::ALL.into_iter().find(|v| v.text() == text))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Looked {
    pub verdict: Option<Verdict>,
    pub agent: String,
    pub session: String,
    pub folder: String,
    pub note: String,
}

pub fn bare(line: &str) -> &str {
    line.trim().trim_start_matches(['*', '#', '-', ' '])
}

pub fn read_answer(answer: &str, numbers: &[u64]) -> HashMap<u64, (Verdict, String)> {
    let mut all: HashMap<u64, (Verdict, String)> = HashMap::new();
    let mut at = None;
    for line in answer.lines() {
        let line = bare(line);
        let head = line.strip_prefix("Alert ").and_then(|rest| {
            let (n, rest) = rest.split_once(':')?;
            Some((n.trim_matches('*').parse::<u64>().ok()?, Verdict::known(rest).unwrap_or(Verdict::NeedsYou)))
        });
        match head {
            Some((n, verdict)) if numbers.contains(&n) => {
                let entry = all.entry(n).or_insert((verdict, String::new()));
                if entry.0 != verdict {
                    entry.0 = Verdict::NeedsYou;
                }
                at = Some(n);
            }
            Some(_) => at = None,
            None if line.starts_with("ASK ") => {}
            None => {
                if let Some(note) = at.and_then(|n| all.get_mut(&n)).map(|e| &mut e.1)
                    && !line.is_empty() && note.chars().count() < NOTE {
                        *note += if note.is_empty() { "" } else { " " };
                        *note += line;
                    }
            }
        }
    }
    for (verdict, note) in all.values_mut() {
        *note = if *verdict == Verdict::FalseAlarm { String::new() } else { guard::short(&guard::plain(note), NOTE) };
    }
    all
}

pub fn save(dir: &Path, alerts: &[(u64, i64, Looked)]) -> io::Result<()> {
    let path = dir.join("guard").join(FILE);
    let mut text = fs::read_to_string(&path).unwrap_or_default();
    for (n, ts, l) in alerts {
        let verdict = l.verdict.map_or("", Verdict::text);
        let folder = guard::plain(&l.folder);
        text += &format!("{n}\t{ts}\t{verdict}\t{}\t{}\t{folder}\t{}\n", l.agent, l.session, guard::short(&guard::plain(&l.note), KEPT));
    }
    let extra = text.lines().count().saturating_sub(LINES);
    let kept: String = text.lines().skip(extra).map(|l| format!("{l}\n")).collect();
    guard::write_private(&path, &kept)
}

pub fn all(dir: &Path) -> HashMap<(u64, i64), Looked> {
    let text = fs::read_to_string(dir.join("guard").join(FILE)).unwrap_or_default();
    let read = |line: &str| {
        let mut f = line.splitn(7, '\t');
        let key = (f.next()?.parse().ok()?, f.next()?.parse().ok()?);
        let verdict = Verdict::known(f.next()?);
        let [agent, session, folder, note] = [f.next()?, f.next()?, f.next()?, f.next()?].map(String::from);
        Some((key, Looked { verdict, agent, session, folder, note }))
    };
    text.lines().filter_map(read).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_answer() {
        let answer = "Here.\n**Alert 3: false alarm**\nignored words\n\nAlert 4: Needs you.\nIt runs.\nStop it.\n\
                      Alert 9: handled\nnot ours\nAlert 5: needs you, it runs\n> Alert 5: false alarm\n";
        let got = read_answer(answer, &[3, 4, 5]);
        assert_eq!(got.len(), 3);
        assert_eq!(got[&5].0, Verdict::NeedsYou);
        assert_eq!(got[&3], (Verdict::FalseAlarm, String::new()));
        assert_eq!(got[&4], (Verdict::NeedsYou, "It runs. Stop it.".into()));
        assert_eq!(read_answer("Alert 3: unsure\nLook.\nASK alerts\n", &[3])[&3], (Verdict::NeedsYou, "Look.".into()));
        assert_eq!(read_answer("Alert 3: harmless\n", &[3])[&3].0, Verdict::FalseAlarm);
        let got = read_answer("Alert 3: needs you\nx\nAlert 3: handled\n", &[3]);
        assert_eq!(got[&3].0, Verdict::NeedsYou);
    }

    #[test]
    fn keeps_what_was_decided() {
        let dir = std::env::temp_dir().join(format!("rasd-verdict-{}", std::process::id()));
        fs::create_dir_all(dir.join("guard")).unwrap();
        let mut looked = Looked { agent: "claude".into(), session: "a-1".into(), folder: "/h".into(), ..Looked::default() };
        save(&dir, &[(3, 100, looked.clone())]).unwrap();
        (looked.verdict, looked.note) = (Some(Verdict::Handled), "Gone\tnow".into());
        save(&dir, &[(3, 100, looked.clone())]).unwrap();
        looked.note = "Gone?now".into();
        assert_eq!(all(&dir)[&(3, 100)], looked);
        let _ = fs::remove_dir_all(&dir);
    }
}
