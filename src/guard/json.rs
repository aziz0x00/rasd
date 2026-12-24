//! Reads single values out of JSON without keeping the rest. Comments and commas at the end, as
//! editors allow in their settings, are fine. Broken text gives what could be read.

const MAX_DEPTH: usize = 32;

/// Calls `found` with the way to each value and the value. Steps into a list are its numbers.
pub fn walk(text: &str, found: &mut dyn FnMut(&[String], &str)) {
    let mut r = Reader { s: text.as_bytes(), i: 0, way: Vec::new() };
    r.value(found);
}

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
    way: Vec<String>,
}

impl Reader<'_> {
    fn peek(&mut self) -> u8 {
        loop {
            match (self.s.get(self.i).copied().unwrap_or(0), self.s.get(self.i + 1)) {
                (b' ' | b'\t' | b'\r' | b'\n' | b',', _) => self.i += 1,
                (b'/', Some(b'/')) => self.skip_to(b"\n"),
                (b'/', Some(b'*')) => self.skip_to(b"*/"),
                (b, _) => return b,
            }
        }
    }

    fn skip_to(&mut self, end: &[u8]) {
        self.i = (self.i + 2).min(self.s.len());
        while self.i < self.s.len() && !self.s[self.i..].starts_with(end) {
            self.i += 1;
        }
        self.i = (self.i + end.len()).min(self.s.len());
    }

    /// Returns whether it makes sense to go on.
    fn value(&mut self, found: &mut dyn FnMut(&[String], &str)) -> bool {
        match self.peek() {
            open @ (b'{' | b'[') if self.way.len() < MAX_DEPTH => {
                self.i += 1;
                let mut n = 0;
                loop {
                    match self.peek() {
                        0 => return false,
                        b'}' | b']' => {
                            self.i += 1;
                            return true;
                        }
                        _ => {}
                    }
                    let key = if open == b'{' {
                        let Some(key) = self.text() else { return false };
                        if self.peek() != b':' {
                            return false;
                        }
                        self.i += 1;
                        key
                    } else {
                        n += 1;
                        (n - 1).to_string()
                    };
                    self.way.push(key);
                    let on = self.value(found);
                    self.way.pop();
                    if !on {
                        return false;
                    }
                }
            }
            b'"' => {
                let Some(text) = self.text() else { return false };
                found(&self.way, &text);
                true
            }
            _ => {
                let from = self.i;
                while self.s.get(self.i).is_some_and(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b)) {
                    self.i += 1;
                }
                found(&self.way, &String::from_utf8_lossy(&self.s[from..self.i]));
                self.i > from
            }
        }
    }

    fn text(&mut self) -> Option<String> {
        if self.peek() != b'"' {
            return None;
        }
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.s.get(self.i)?;
            self.i += 1;
            match b {
                b'"' => return Some(String::from_utf8_lossy(&out).into_owned()),
                b'\\' => {
                    let b = *self.s.get(self.i)?;
                    self.i += 1;
                    match b {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' | b'b' | b'f' => out.push(b' '),
                        b'u' => {
                            let hex = self.s.get(self.i..self.i + 4)?;
                            self.i += 4;
                            let c = u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                            let c = char::from_u32(c).unwrap_or('\u{fffd}');
                            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        b => out.push(b),
                    }
                }
                b => out.push(b),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_values_with_their_way() {
        let mut got = Vec::new();
        let text = r#"{ // a comment
            "a": [{"b": "x\"\u0041\n"}, 1.5, ], /* more */ "c": {}, "d": true }"#;
        walk(text, &mut |way, value| got.push(format!("{}={value}", way.join("."))));
        assert_eq!(got, ["a.0.b=x\"A\n", "a.1=1.5", "d=true"]);
        for broken in ["", "{", "[[[", "{\"a\"", "{\"a\":\"", "\"\\u12", "nul]", "{a:1}", "/*", &"[".repeat(100_000)] {
            walk(broken, &mut |_, _| {});
        }
    }
}
