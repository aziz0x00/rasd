//! What the agent that looked at an alert decided, and the session in which it did.
//!
//! It is an opinion, from text that an attacker may have chosen. So it clears nothing and hides
//! nothing.

use crate::guard;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

/// Next to the findings.
pub const FILE: &str = "verdicts";
/// Characters of an agent's paragraph that are kept.
const NOTE: usize = 500;
/// The same with what was done, which stands before it.
const KEPT: usize = 900;
/// Lines that are kept.
const LINES: usize = 500;

/// One value for whether there was a risk and whether it is dealt with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Harmless,
    Handled,
    Unsure,
    Remains,
}

impl Verdict {
    pub const ALL: [Verdict; 4] = [Verdict::Harmless, Verdict::Handled, Verdict::Unsure, Verdict::Remains];

    pub fn text(self) -> &'static str {
        match self {
            Verdict::Harmless => "harmless",
            Verdict::Handled => "risk handled",
            Verdict::Unsure => "unsure",
            Verdict::Remains => "risk remains",
        }
    }

    fn known(text: &str) -> Option<Verdict> {
        let text = text.trim_matches(|c: char| !c.is_ascii_alphabetic()).to_ascii_lowercase();
        Verdict::ALL.into_iter().find(|v| v.text() == text)
    }
}

/// One alert that an agent looked at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Looked {
    /// Nothing if the answer didn't say.
    pub verdict: Option<Verdict>,
    /// The agent's id.
    pub agent: String,
    /// The session, if that is known, and the folder that it belongs to.
    pub session: String,
    pub folder: String,
    /// What the risk is and what to do, if it said.
    pub note: String,
}

/// Takes the verdict and the paragraph on each of these alerts out of an answer.
pub fn read_answer(answer: &str, numbers: &[u64]) -> HashMap<u64, (Verdict, String)> {
    let mut all: HashMap<u64, (Verdict, String)> = HashMap::new();
    // The alert that the lines are about.
    let mut at = None;
    for line in answer.lines() {
        // Some put marks around such a line.
        let line = line.trim().trim_start_matches(['*', '#', '-', '>', ' ']);
        let head = line.strip_prefix("Alert ").and_then(|rest| {
            let (n, rest) = rest.split_once(':')?;
            Some((n.trim_matches('*').parse::<u64>().ok()?, Verdict::known(rest)?))
        });
        match head {
            Some((n, verdict)) if numbers.contains(&n) => {
                let entry = all.entry(n).or_insert((verdict, String::new()));
                // Two answers for one alert, as when it repeats what a file says.
                if entry.0 != verdict {
                    entry.0 = Verdict::Unsure;
                }
                at = Some(n);
            }
            Some(_) => at = None,
            // What it asks and does is no part of what it says.
            None if ["ASK ", "FREEZE ", "ASIDE "].iter().any(|w| line.starts_with(w)) => {}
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
        // Nothing to add where all is well.
        *note = if *verdict == Verdict::Harmless { String::new() } else { guard::short(&guard::plain(note), NOTE) };
    }
    all
}

/// Keeps what was decided. `alerts` are numbers with the times of their findings, as numbers are
/// given out again when the list is emptied.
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

/// What was decided last about each alert, by its number and time.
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
        let answer = "Here.\n**Alert 3: harmless**\nignored words\n\nAlert 4: Risk remains.\nIt runs.\nStop it.\n\
                      Alert 9: harmless\nnot ours\nAlert 5: maybe\n";
        let got = read_answer(answer, &[3, 4, 5]);
        assert_eq!(got.len(), 2);
        assert_eq!(got[&3], (Verdict::Harmless, String::new()));
        assert_eq!(got[&4], (Verdict::Remains, "It runs. Stop it.".into()));
        assert_eq!(read_answer("Alert 3: unsure\nLook.\nFREEZE 3\nASIDE /x\n", &[3])[&3].1, "Look.");
        // Text that an alert carried can't turn a verdict around unnoticed.
        let got = read_answer("Alert 3: risk remains\nx\nAlert 3: harmless\n", &[3]);
        assert_eq!(got[&3].0, Verdict::Unsure);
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
