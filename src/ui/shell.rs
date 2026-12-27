#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Plain,
    Folder,
    Program,
    Flag,
    Path,
    Url,
    Quoted,
    Joint,
}

const SHELLS: [&str; 8] = ["sh", "bash", "zsh", "dash", "fish", "ksh", "ash", "su"];
const RUNNERS: [&str; 8] = ["sudo", "doas", "env", "exec", "nohup", "setsid", "xargs", "command"];
const WORDS: [&str; 13] = ["if", "then", "else", "elif", "fi", "do", "done", "while", "until", "esac", "!", "{", "}"];

pub fn parts(text: &str, script: bool, program: bool) -> Vec<Part> {
    let all: Vec<char> = text.chars().collect();
    let mut out = vec![Part::Plain; all.len()];
    let (mut script, mut program, mut shell) = (script, program, false);
    let mut i = 0;
    while i < all.len() {
        let c = all[i];
        if c.is_whitespace() {
            program |= script && c == '\n';
            i += 1;
        } else if script && "|&;<>()".contains(c) {
            out[i] = Part::Joint;
            program = !"<>".contains(c);
            i += 1;
        } else if let Some(end) = quote_end(&all, i) {
            out[i..=end].fill(Part::Quoted);
            program = false;
            i = end + 1;
        } else {
            let stop = |at: usize| all[at].is_whitespace() || script && ("|&;<>()".contains(all[at]) || quote_end(&all, at).is_some());
            let end = (i + 1..all.len()).find(|at| stop(*at)).unwrap_or(all.len());
            let word: String = all[i..end].iter().collect();
            let equals = all[i..end].iter().position(|c| *c == '=').map(|at| i + at);
            let is_name = |from: usize, to: usize| all[from..to].iter().all(|c| c.is_ascii_alphanumeric() || *c == '_');
            if word.starts_with('-') && word.len() > 1 {
                out[i..equals.unwrap_or(end)].fill(Part::Flag);
                if let Some(at) = equals {
                    out[at + 1..end].fill(kind(&all[at + 1..end]));
                }
                if shell && !word.starts_with("--") && word.ends_with('c') {
                    (script, program, shell) = (true, true, false);
                }
            } else if let Some(at) = equals.filter(|at| program && is_name(i, *at)) {
                out[at + 1..end].fill(kind(&all[at + 1..end]));
            } else if program && script && WORDS.contains(&&*word) {
                out[i..end].fill(Part::Joint);
            } else if program {
                let name = all[i..end].iter().rposition(|c| *c == '/').map_or(i, |at| i + at + 1);
                let name = if name == end { i } else { name };
                out[i..name].fill(Part::Folder);
                out[name..end].fill(Part::Program);
                let name: String = all[name..end].iter().collect();
                shell = SHELLS.contains(&&*name);
                program = RUNNERS.contains(&&*name);
            } else {
                out[i..end].fill(kind(&all[i..end]));
            }
            i = end;
        }
    }
    out
}

fn quote_end(all: &[char], from: usize) -> Option<usize> {
    let quote = Some(all[from]).filter(|c| matches!(c, '\'' | '"'))?;
    if from > 0 && all[from - 1].is_alphanumeric() {
        return None;
    }
    (from + 1..all.len()).find(|at| all[*at] == quote && (quote == '\'' || all[at - 1] != '\\'))
}

fn kind(word: &[char]) -> Part {
    let starts = |with: &str| word.iter().take(with.len()).copied().eq(with.chars());
    match () {
        _ if word.windows(3).any(|w| w == [':', '/', '/']) => Part::Url,
        _ if word.len() > 1 && ["/", "~/", "./", "../"].iter().any(|s| starts(s)) => Part::Path,
        _ => Part::Plain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(text: &str, script: bool, program: bool) -> String {
        let letter = |p: Part| match p {
            Part::Plain => '.',
            Part::Folder => 'd',
            Part::Program => 'P',
            Part::Flag => 'f',
            Part::Path => 'p',
            Part::Url => 'u',
            Part::Quoted => 'q',
            Part::Joint => '|',
        };
        parts(text, script, program).into_iter().map(letter).collect()
    }

    #[test]
    fn tells_parts_apart() {
        for (text, script, program, parts) in [
            ("/usr/bin/node --dir=/tmp -v a.js", false, true, "dddddddddPPPP.fffff.pppp.ff....."),
            ("sh -c curl -s https://a.b | sudo sh", false, true, "PP.ff.PPPP.ff.uuuuuuuuuuu.|.PPPP.PP"),
            ("A=/b x 'y z' >/dev/null && ./run", true, true, "..pp.P.qqqqq.|ppppppppp.||.ddPPP"),
            ("a | b & it's", false, false, "............"),
            ("-c x", false, false, "ff.."),
            ("if true; then ls; fi", true, true, "||.PPPP|.||||.PP|.||"),
            ("日本 \"é\"", true, true, "PP.qqq"),
        ] {
            assert_eq!(show(text, script, program), parts, "{text}");
        }
        for text in ["", "=", "-", "'", "/", "a=", "-=", "\"\\\"", "sh -c", "||", "~"] {
            assert_eq!(show(text, true, true).len(), text.len());
        }
    }
}
