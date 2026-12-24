//! Finds the commands in a shell script without running it.
//!
//! This is not a full shell. It knows enough to tell a command from a word in a list, a comment
//! or a message, and to see through quotes, `$(...)`, `eval` and `sh -c`.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Command {
    pub words: Vec<String>,
    /// Whether it reads what the command before it wrote.
    pub piped: bool,
}

const MAX_DEPTH: usize = 16;
/// Stands for what is nested deeper than anyone would write by hand.
pub const TOO_DEEP: &str = "(code nested too deeply to read)";
/// Here-documents without an end that are looked for, since each takes a pass over the script.
const MAX_ENDLESS: usize = 64;

/// Every command in the script, including nested ones.
pub fn commands(script: &str) -> Vec<Command> {
    let mut out = Vec::new();
    lex(script, 0, &mut out);
    let values = assigned(script);
    if !values.is_empty() {
        out.iter_mut().flat_map(|c| &mut c.words).filter(|w| w.contains('$')).for_each(|w| fill_in(w, &values));
    }
    out
}

/// Variables that are given a plain word, such as `a=np`. With several values, the last counts.
fn assigned(script: &str) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    for part in script.split(['\n', ';']) {
        let part = part.trim();
        let part = part.strip_prefix("local ").or(part.strip_prefix("export ")).unwrap_or(part);
        let Some((name, value)) = part.split_once('=') else { continue };
        let value = value.trim_matches(['"', '\'']);
        let plain = |v: &str| !v.is_empty() && v.len() < 200 && !v.contains(['$', '`', '(', ' ', '"', '\'']);
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && plain(value) {
            out.retain(|v| v.0 != name);
            out.push((name, value));
        }
        if out.len() > 64 {
            out.remove(0);
        }
    }
    out
}

/// Puts the values of variables into a word. Versions stay as they are, so that an update still
/// looks like the last one.
fn fill_in(word: &mut String, values: &[(&str, &str)]) {
    let mut out = String::new();
    for (i, part) in word.split('$').enumerate() {
        if i == 0 {
            out.push_str(part);
            continue;
        }
        let braces = part.starts_with('{');
        let rest = &part[braces as usize..];
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
        let value = values.iter().find(|v| v.0 == &rest[..end]).map(|v| v.1);
        let value = value.filter(|v| !v.contains(|c: char| c.is_ascii_digit()));
        match value {
            Some(v) if !braces || rest[end..].starts_with('}') => {
                out.push_str(v);
                out.push_str(&rest[end + braces as usize..]);
            }
            _ => {
                out.push('$');
                out.push_str(part);
            }
        }
        // Values can be long, and used often.
        if out.len() > word.len() + (1 << 16) {
            return;
        }
    }
    *word = out;
}

fn lex(script: &str, depth: usize, out: &mut Vec<Command>) {
    let mut l = Lexer { s: script.as_bytes(), i: 0, out, heredocs: Vec::new(), endless: 0 };
    while l.i < l.s.len() {
        l.script(None, depth);
    }
}

struct Lexer<'a> {
    s: &'a [u8],
    i: usize,
    out: &'a mut Vec<Command>,
    /// Ends of here-documents that start after this line, and whether a shell reads them.
    heredocs: Vec<(Vec<u8>, bool)>,
    endless: usize,
}

#[derive(Default)]
struct Current {
    words: Vec<String>,
    word: Vec<u8>,
    /// Whether a word has begun, which an empty pair of quotes also does.
    open: bool,
    piped: bool,
}

impl Current {
    fn end_word(&mut self) {
        if std::mem::take(&mut self.open) {
            self.words.push(String::from_utf8_lossy(&std::mem::take(&mut self.word)).into_owned());
        }
    }

    fn push(&mut self, b: u8) {
        self.word.push(b);
        self.open = true;
    }
}

impl Lexer<'_> {
    fn peek(&self, ahead: usize) -> u8 {
        self.s.get(self.i + ahead).copied().unwrap_or(0)
    }

    /// Reads commands up to the closing byte, or to the end.
    fn script(&mut self, until: Option<u8>, depth: usize) {
        if depth > MAX_DEPTH {
            self.i = self.s.len();
            self.too_deep();
            return;
        }
        let mut c = Current::default();
        let mut parens = 0;
        while self.i < self.s.len() {
            let b = self.s[self.i];
            self.i += 1;
            match b {
                b' ' | b'\t' | b'\r' | b'>' => c.end_word(),
                b'\n' => {
                    self.end(&mut c, false, depth);
                    self.skip_heredocs(depth);
                }
                b';' | b'&' => self.end(&mut c, false, depth),
                b'|' => {
                    let or = self.peek(0) == b'|';
                    self.i += or as usize;
                    self.end(&mut c, !or, depth);
                }
                b'(' if c.word.ends_with(b"=") => {
                    // A list. Its words are data, but it can still hold `$(...)`.
                    self.list(depth);
                    c.push(b'(');
                }
                b'(' => {
                    parens += 1;
                    self.end(&mut c, false, depth);
                }
                b')' if parens > 0 => {
                    parens -= 1;
                    self.end(&mut c, false, depth);
                }
                b')' | b'`' if until == Some(b) => break,
                b')' => self.end(&mut c, false, depth),
                b'#' if !c.open => {
                    while self.i < self.s.len() && self.s[self.i] != b'\n' {
                        self.i += 1;
                    }
                }
                b'<' if self.peek(0) == b'<' && self.peek(1) == b'<' => {
                    // The next word is the input itself.
                    c.end_word();
                    self.i += 2;
                }
                b'<' if self.peek(0) == b'<' => {
                    c.end_word();
                    self.i += 1;
                    self.heredoc_start(&c);
                }
                b'<' => c.end_word(),
                _ => self.part(b, &mut c, depth),
            }
        }
        self.end(&mut c, false, depth);
    }

    /// Reads one piece of a word, which starts with `b`.
    fn part(&mut self, b: u8, c: &mut Current, depth: usize) {
        match b {
            b'\'' => {
                c.open = true;
                while self.i < self.s.len() {
                    let b = self.s[self.i];
                    self.i += 1;
                    if b == b'\'' {
                        break;
                    }
                    c.push(b);
                }
            }
            b'"' => {
                c.open = true;
                self.quoted(Some(b'"'), c, depth);
            }
            b'\\' => {
                let next = self.peek(0);
                self.i += 1;
                if next != b'\n' && next != 0 {
                    c.push(next);
                }
            }
            b'$' if self.peek(0) == b'\'' => {
                self.i += 1;
                self.escaped(c);
            }
            b'$' | b'`' => self.expansion(b, c, depth),
            _ => c.push(b),
        }
    }

    /// Reads `$'...'`, in which any byte can be written as a number.
    fn escaped(&mut self, c: &mut Current) {
        c.open = true;
        while self.i < self.s.len() {
            let b = self.s[self.i];
            self.i += 1;
            match b {
                b'\'' => return,
                b'\\' => {
                    let b = self.peek(0);
                    self.i += 1;
                    let (base, most) = match b {
                        b'x' => (16, 2),
                        b'u' => (16, 4),
                        b'U' => (16, 8),
                        b'0'..=b'7' => {
                            self.i -= 1;
                            (8, 3)
                        }
                        b'n' | b't' | b'r' => {
                            c.push(b' ');
                            continue;
                        }
                        0 => return,
                        _ => {
                            c.push(b);
                            continue;
                        }
                    };
                    let mut value = 0;
                    for _ in 0..most {
                        let Some(d) = (self.peek(0) as char).to_digit(base) else { break };
                        value = value * base + d;
                        self.i += 1;
                    }
                    let value = char::from_u32(value).unwrap_or('?');
                    value.encode_utf8(&mut [0; 4]).bytes().for_each(|b| c.push(b));
                }
                _ => c.push(b),
            }
        }
    }

    /// Reads text in which only expansions are special, up to the closing byte.
    fn quoted(&mut self, until: Option<u8>, c: &mut Current, depth: usize) {
        while self.i < self.s.len() {
            let b = self.s[self.i];
            self.i += 1;
            match b {
                _ if Some(b) == until => return,
                b'\\' => {
                    let next = self.peek(0);
                    self.i += 1;
                    if !matches!(next, b'"' | b'\\' | b'$' | b'`' | b'\n') {
                        c.push(b);
                    }
                    if next != b'\n' && next != 0 {
                        c.push(next);
                    }
                }
                b'$' | b'`' => self.expansion(b, c, depth),
                _ => c.push(b),
            }
        }
    }

    fn expansion(&mut self, b: u8, c: &mut Current, depth: usize) {
        c.push(b'$');
        let close = match (b, self.peek(0)) {
            (b'`', _) => b'`',
            (_, b'(') => {
                self.i += 1;
                b')'
            }
            (_, b'{') => {
                self.i += 1;
                c.push(b'{');
                if depth <= MAX_DEPTH {
                    self.quoted(Some(b'}'), c, depth + 1);
                } else {
                    self.too_deep();
                }
                c.push(b'}');
                return;
            }
            _ => return,
        };
        self.script(Some(close), depth + 1);
        c.word.extend_from_slice(b"(...)");
    }

    fn too_deep(&mut self) {
        if self.out.last().is_none_or(|c| c.words[0] != TOO_DEEP) {
            self.out.push(Command { words: vec![TOO_DEEP.into()], piped: false });
        }
    }

    fn list(&mut self, depth: usize) {
        let mut ignored = Current::default();
        while self.i < self.s.len() {
            let b = self.s[self.i];
            self.i += 1;
            match b {
                b')' => return,
                b' ' | b'\t' | b'\n' => ignored.end_word(),
                b'#' if !ignored.open => {
                    while self.i < self.s.len() && self.s[self.i] != b'\n' {
                        self.i += 1;
                    }
                }
                _ => self.part(b, &mut ignored, depth),
            }
        }
    }

    fn heredoc_start(&mut self, c: &Current) {
        while matches!(self.peek(0), b'-' | b' ' | b'\t') {
            self.i += 1;
        }
        let mut end = Vec::new();
        while !matches!(self.peek(0), 0 | b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b')' | b'>') {
            if !matches!(self.peek(0), b'\'' | b'"' | b'\\') {
                end.push(self.peek(0));
            }
            self.i += 1;
        }
        let shell = c.words.iter().any(|w| is_shell(w));
        self.heredocs.push((end, shell));
    }

    fn skip_heredocs(&mut self, depth: usize) {
        for (end, shell) in std::mem::take(&mut self.heredocs) {
            let start = self.i.min(self.s.len());
            let mut stop = None;
            while self.i < self.s.len() && self.endless < MAX_ENDLESS {
                let line = self.i;
                while self.i < self.s.len() && self.s[self.i] != b'\n' {
                    self.i += 1;
                }
                let text = &self.s[line..self.i];
                self.i += 1;
                if text.trim_ascii_start() == end {
                    stop = Some(line);
                    break;
                }
            }
            let Some(stop) = stop else {
                // Not a here-document after all, such as a shift in `$((1<<4))`.
                self.endless += 1;
                self.i = start;
                continue;
            };
            let body = String::from_utf8_lossy(&self.s[start..stop]).into_owned();
            if shell {
                lex(&body, depth + 1, self.out);
            } else {
                let mut inner =
                    Lexer { s: body.as_bytes(), i: 0, out: self.out, heredocs: Vec::new(), endless: 0 };
                inner.quoted(None, &mut Current::default(), depth + 1);
            }
        }
    }

    /// Ends a command, and looks inside the ones that run their arguments as a script.
    fn end(&mut self, c: &mut Current, pipes: bool, depth: usize) {
        c.end_word();
        let words = std::mem::take(&mut c.words);
        let piped = std::mem::replace(&mut c.piped, pipes);
        let words = peel(&words).to_vec();
        for words in runs(&words) {
            let name = base(&words[0]);
            let inner = if name == "eval" {
                Some(words[1..].join(" "))
            } else if is_shell(name) || matches!(name, "su" | "runuser") {
                // `-c`, or combined with other flags as in `-lc`.
                let flag = |w: &String| w.starts_with('-') && !w.starts_with("--") && w.ends_with('c');
                words.iter().position(flag).and_then(|i| words.get(i + 1)).cloned()
            } else {
                None
            };
            if let Some(inner) = inner {
                if depth < MAX_DEPTH {
                    lex(&inner, depth + 1, self.out);
                } else {
                    self.too_deep();
                }
                break;
            }
        }
        if !words.is_empty() {
            self.out.push(Command { words, piped });
        }
    }
}

/// The command, and if it only runs another, what that may be. Telling an option's value from
/// the command would take a list of every option, so each word is tried.
pub fn runs(words: &[String]) -> impl Iterator<Item = &[String]> {
    const WRAPPERS: &[&str] = &[
        "sudo", "doas", "pkexec", "env", "exec", "command", "builtin", "nohup", "setsid", "nice",
        "ionice", "time", "timeout", "stdbuf", "xargs", "runuser", "su", "setpriv", "chroot",
        "systemd-run", "unshare", "busybox", "script", "find", "parallel",
    ];
    let wraps = words.first().is_some_and(|w| WRAPPERS.contains(&base(w)));
    let tried = if wraps { words.len().min(32) } else { words.len().min(1) };
    (0..tried).map(|i| &words[i..])
}

pub fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

pub fn is_shell(word: &str) -> bool {
    matches!(base(word), "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "ash")
}

/// Drops what may stand before a command: keywords, variables and the start of a function.
fn peel(mut words: &[String]) -> &[String] {
    while let Some(w) = words.first() {
        let assignment = w.split_once('=').is_some_and(|(k, _)| {
            !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"_+[]".contains(&b))
        });
        let keyword =
            matches!(w.as_str(), "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "{" | "}");
        words = match w.as_str() {
            "function" => &words[words.len().min(2)..],
            _ if assignment || keyword => &words[1..],
            _ => break,
        };
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(script: &str) -> Vec<String> {
        commands(script).iter().map(|c| c.words.join(" ")).collect()
    }

    #[test]
    fn sees_through_disguises() {
        for script in [
            "npm i x",
            "post_install() {\n  npm i x\n}",
            "cd /tmp && npm i x || true",
            "echo \"done $(npm i x)\"",
            "a=`npm i x`",
            "x=($(npm i x))",
            "n''p\"m\" i x",
            "np\\m \\\n i x",
            "eval \"npm i x\"",
            "bash -c 'npm i x'",
            "sudo -E env A=1 bash -lc 'npm i x'",
            "su nobody -c 'npm i x'",
            "timeout 30 npm i x &>/dev/null &",
            "if ! npm i x; then :; fi",
            "bash <<EOF\nnpm i x\nEOF\n",
            "cat <<EOF\nhello $(npm i x)\nEOF\n",
            "echo ${a:-$(npm i x)}",
            "read a <<< \"$1\"\nnpm i x",
            "a=$((1<<4))\nnpm i x",
            "function f { npm i x; }",
            "sudo -u nobody npm i x",
            "sudo -u nobody bash -c 'npm i x'",
            "runuser -u nobody -- npm i x",
            "echo x | xargs npm i x",
            "$'\\x6e\\160\\u006d' i x",
            "a=np\n${a}m i x",
            "local a=\"npm\"; $a i x",
        ] {
            let got = found(script);
            assert!(got.iter().any(|c| c.ends_with("npm i x") && !c.starts_with("echo")), "{script:?} gave {got:?}");
        }
    }

    #[test]
    fn leaves_data_alone() {
        for script in [
            "# npm i x",
            "depends=('npm' curl\n  npm i x)",
            "echo 'run npm i x'",
            "cat <<'EOF'\n  npm i x\nEOF\n",
            "pkgdesc=\"npm i x\"",
        ] {
            let got = found(script);
            assert!(!got.iter().any(|c| c.starts_with("npm")), "{script:?} gave {got:?}");
        }
        assert!(commands("curl x | sh")[1].piped && !commands("curl x || sh")[1].piped);
    }

    #[test]
    fn survives_broken_input() {
        let deep = "$(".repeat(40) + "npm i x";
        assert!(commands(&deep).iter().any(|c| c.words == [TOO_DEEP]));
        commands(&"<<X\n".repeat(200_000));
        commands(&"${".repeat(500_000));
        for script in ["'", "\"$(", "`", "<<", "<<X", "${", "x=(", "\\", ")))", "a $(b `c"] {
            commands(script);
        }
        commands(&"$(".repeat(100_000));
        commands(&"${".repeat(100_000));
        commands(&"eval 'a' ".repeat(1000));
    }
}
