//! The terminal: raw input, and output that only sends the cells that changed.

use super::canvas::{Canvas, Cell, REST};
use super::theme::{Palette, Rgb};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Ctrl(char),
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Esc,
    Tab,
    BackTab,
    Backspace,
    /// The left button went down, moved while down, and came up.
    Press(i32, i32),
    Drag(i32, i32),
    Release(i32, i32),
    /// Lines down, or up when negative.
    Wheel(i32),
}

/// Also asks terminals that reorder lines with Arabic or Hebrew in them not to, because the numbers
/// next to a name would change places. The last two ask, in the ways of xterm and of kitty, to tell
/// Ctrl-I from Tab. A terminal that can't do so ignores them.
const ENTER: &[u8] = b"\x1b[?1049h\x1b[8l\x1b[?25l\x1b[?1002h\x1b[?1006h\x1b[>4;2m\x1b[>1u";
const LEAVE: &[u8] = b"\x1b[<u\x1b[>4;0m\x1b[8h\x1b[?1006l\x1b[?1002l\x1b[0m\x1b[?25h\x1b[?1049l";
/// How long an escape sequence may take to arrive in full. After that it was the Esc key.
const ESC_WAIT: i32 = 30;
/// Asks for the background, the text, and the colors 6, 4, 5, 3, 1 and 2. Every terminal answers the
/// last question, so nothing waits for one that doesn't know the others.
const ASK: &[u8] = b"\x1b]11;?\x1b\\\x1b]10;?\x1b\\\x1b]4;6;?\x1b\\\x1b]4;4;?\x1b\\\x1b]4;5;?\x1b\\\x1b]4;3;?\x1b\\\x1b]4;1;?\x1b\\\x1b]4;2;?\x1b\\\x1b[c";
const ASKED: [&str; 8] = ["11", "10", "4;6", "4;4", "4;5", "4;3", "4;1", "4;2"];
/// How long the answer may take, which is long enough for a connection across the world.
const ASK_WAIT: Duration = Duration::from_millis(400);

static BEFORE: OnceLock<libc::termios> = OnceLock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static RESIZED: AtomicBool = AtomicBool::new(false);
static STOPPED: AtomicBool = AtomicBool::new(false);
static PAUSED: AtomicBool = AtomicBool::new(false);
static RESUMED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(signal: libc::c_int) {
    let what = match signal {
        libc::SIGWINCH => &RESIZED,
        libc::SIGTSTP => &PAUSED,
        libc::SIGCONT => &RESUMED,
        _ => &STOPPED,
    };
    what.store(true, Relaxed);
}

pub struct Term {
    /// The last frame.
    pub shown: Vec<Cell>,
    width: i32,
    pub true_color: bool,
    asked: Option<Instant>,
    pending: Vec<u8>,
    /// The colors of the terminal, if it told them.
    pub own: Option<Palette>,
}

impl Term {
    pub fn open() -> io::Result<Self> {
        let mut t = MaybeUninit::uninit();
        // SAFETY: tcgetattr fills `t` in when it succeeds.
        let before = unsafe {
            if libc::tcgetattr(0, t.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            t.assume_init()
        };
        BEFORE.get_or_init(|| before);
        // The release build aborts on a panic, so nothing would be dropped.
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            leave();
            hook(info);
        }));
        for signal in [libc::SIGWINCH, libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGTSTP, libc::SIGCONT] {
            handle(signal, on_signal as extern "C" fn(libc::c_int) as usize);
        }
        enter()?;
        let color = std::env::var("COLORTERM").unwrap_or_default();
        let true_color = color.contains("truecolor") || color.contains("24bit");
        let mut term = Term { shown: Vec::new(), width: 0, true_color, asked: None, pending: Vec::new(), own: None };
        // The text console would print the question.
        if !matches!(std::env::var("TERM").as_deref(), Ok("linux" | "dumb") | Err(_)) {
            let mut out = io::stdout().lock();
            out.write_all(ASK)?;
            out.flush()?;
            term.asked = Some(Instant::now());
        }
        Ok(term)
    }

    /// Waits for the colors that the terminal was asked for. Keys that were pressed meanwhile are
    /// kept.
    pub fn hear(&mut self) -> io::Result<()> {
        let Some(asked) = self.asked.take() else { return Ok(()) };
        let end = asked + ASK_WAIT;
        let mut found = [None; ASKED.len()];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            // When opening took longer than that, the answer is there already.
            if !ready(left.as_millis() as i32)? {
                break;
            }
            let mut buf = [0; 1024];
            let n = io::stdin().lock().read(&mut buf)?;
            self.pending.extend_from_slice(&buf[..n]);
            if n == 0 || answers(&mut self.pending, &mut found) {
                break;
            }
        }
        if found.iter().all(Option::is_some) {
            self.own = Some(found.map(Option::unwrap_or_default));
        }
        Ok(())
    }

    pub fn size(&self) -> (i32, i32) {
        // SAFETY: an all-zero winsize is valid, and TIOCGWINSZ fills it in.
        let s = unsafe {
            let mut s: libc::winsize = std::mem::zeroed();
            libc::ioctl(1, libc::TIOCGWINSZ, &mut s);
            s
        };
        if s.ws_col == 0 || s.ws_row == 0 { (80, 24) } else { (s.ws_col as i32, s.ws_row as i32) }
    }

    /// Whether another program asked this one to end.
    pub fn stopped(&self) -> bool {
        STOPPED.load(Relaxed)
    }

    /// Makes the next frame draw everything again.
    pub fn forget(&mut self) {
        self.shown.clear();
    }

    /// Hands the terminal back to the shell until the job is resumed.
    pub fn suspend(&mut self) -> io::Result<()> {
        leave();
        // Unlike SIGSTOP, this does nothing when there is no shell that could resume it.
        handle(libc::SIGTSTP, libc::SIG_DFL);
        // SAFETY: raise has no preconditions. It returns once the job continues.
        unsafe { libc::raise(libc::SIGTSTP) };
        handle(libc::SIGTSTP, on_signal as extern "C" fn(libc::c_int) as usize);
        PAUSED.store(false, Relaxed);
        RESUMED.store(true, Relaxed);
        self.resume()
    }

    /// Gives the terminal to something else for a while, such as a question for a password. Ctrl-C ends
    /// that, and not Rasd.
    pub fn aside<T>(&mut self, what: impl FnOnce() -> T) -> io::Result<T> {
        extern "C" fn ignore(_: libc::c_int) {}
        leave();
        handle(libc::SIGINT, ignore as extern "C" fn(libc::c_int) as usize);
        let done = what();
        handle(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as usize);
        self.forget();
        enter()?;
        Ok(done)
    }

    /// Does what other programs asked for with signals: to pause, or to go on after a pause, which
    /// leaves the terminal in an unknown state.
    pub fn resume(&mut self) -> io::Result<()> {
        if PAUSED.load(Relaxed) {
            return self.suspend();
        }
        if RESUMED.swap(false, Relaxed) {
            self.forget();
            enter()?;
        }
        Ok(())
    }

    pub fn draw(&mut self, canvas: &Canvas) -> io::Result<()> {
        let mut out: Vec<u8> = Vec::with_capacity(4096);
        // The terminal shows the frame at once if it knows this, and ignores it if not.
        out.extend_from_slice(b"\x1b[?2026h");
        if self.width != canvas.w || self.shown.len() != canvas.cells.len() {
            self.shown.clear();
            out.extend_from_slice(b"\x1b[0m\x1b[2J");
        }
        let mut style: Option<(u32, u32, bool)> = None;
        let mut cursor = usize::MAX;
        for (i, cell) in canvas.cells.iter().enumerate() {
            // A wide character fills the cell after it too.
            if self.shown.get(i) == Some(cell) || cell.c == REST {
                continue;
            }
            if cursor != i || i as i32 % canvas.w == 0 {
                let (x, y) = (i as i32 % canvas.w + 1, i as i32 / canvas.w + 1);
                write!(out, "\x1b[{y};{x}H")?;
            }
            let new = (cell.f, cell.b, cell.bold);
            if style != Some(new) {
                out.extend_from_slice(if cell.bold { b"\x1b[0;1" } else { b"\x1b[0" });
                // Left out, they are the terminal's own.
                if !(canvas.t.own && cell.f == canvas.t.text) {
                    self.color(&mut out, 38, cell.f)?;
                }
                if !(canvas.t.own && cell.b == canvas.t.back) {
                    self.color(&mut out, 48, cell.b)?;
                }
                out.push(b'm');
                style = Some(new);
            }
            out.extend_from_slice(cell.c.encode_utf8(&mut [0; 4]).as_bytes());
            cursor = i + 1 + canvas.cells.get(i + 1).is_some_and(|c| c.c == REST) as usize;
        }
        let changed = style.is_some();
        out.extend_from_slice(b"\x1b[?2026l");
        if changed || self.shown.is_empty() {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&out)?;
            stdout.flush()?;
            self.shown.clone_from(&canvas.cells);
            self.width = canvas.w;
        }
        Ok(())
    }

    fn color(&self, out: &mut Vec<u8>, kind: u8, c: u32) -> io::Result<()> {
        if self.true_color {
            write!(out, ";{kind};2;{};{};{}", c >> 16, c >> 8 & 255, c & 255)
        } else {
            write!(out, ";{kind};5;{}", nearest(c))
        }
    }

    /// Puts text on the clipboard. The terminal is asked to, which also works over SSH. Not all of
    /// them do it, so on this computer the desktop is told too.
    pub fn copy(&mut self, text: &str) -> io::Result<()> {
        let mut out = io::stdout().lock();
        write!(out, "\x1b]52;c;{}\x1b\\", base64(text.as_bytes()))?;
        out.flush()?;
        let set = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        let mut tools: Vec<&[&str]> = Vec::new();
        if set("TMUX") {
            tools.push(&["tmux", "load-buffer", "-w", "-"]);
        }
        if !set("SSH_CONNECTION") {
            if set("WAYLAND_DISPLAY") {
                tools.push(&["wl-copy"]);
            } else if set("DISPLAY") {
                tools.push(if found("xclip") { &["xclip", "-selection", "clipboard"] } else { &["xsel", "-ib"] });
            }
        }
        for tool in tools {
            let child = Command::new(tool[0]).args(&tool[1..]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
            // Without the tool, the terminal is all there is.
            let Ok(mut child) = child else { continue };
            if let Some(mut to) = child.stdin.take() {
                let _ = to.write_all(text.as_bytes());
            }
            // Each leaves a part of itself behind to hold the text, and ends at once.
            child.wait()?;
        }
        Ok(())
    }

    /// Waits for keys, for as long as `wait` or until a signal arrives.
    pub fn read(&mut self, wait: Duration) -> io::Result<Vec<Key>> {
        let mut keys = Vec::new();
        let mut wait = wait.as_millis().min(60_000) as i32;
        while ready(wait)? {
            let mut buf = [0; 1024];
            let n = match io::stdin().lock().read(&mut buf) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                Err(e) => return Err(e),
            };
            self.pending.extend_from_slice(&buf[..n]);
            parse(&mut self.pending, &mut keys);
            if self.pending.is_empty() {
                return Ok(keys);
            }
            wait = ESC_WAIT;
        }
        // What is still incomplete by now stays so.
        if !self.pending.is_empty() {
            if self.pending == b"\x1b" {
                keys.push(Key::Esc);
            }
            self.pending.clear();
        }
        Ok(keys)
    }
}

impl Drop for Term {
    fn drop(&mut self) {
        leave();
    }
}

fn handle(signal: libc::c_int, how: usize) {
    // SAFETY: the handler only stores to an atomic. Without SA_RESTART, it wakes `poll`.
    unsafe {
        let mut a: libc::sigaction = std::mem::zeroed();
        a.sa_sigaction = how;
        libc::sigaction(signal, &a, std::ptr::null_mut());
    }
}

fn enter() -> io::Result<()> {
    if let Some(before) = BEFORE.get() {
        // SAFETY: `raw` is a copy of valid settings.
        unsafe {
            let mut raw = *before;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(0, libc::TCSAFLUSH, &raw) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    ACTIVE.store(true, Relaxed);
    let mut out = io::stdout().lock();
    out.write_all(ENTER)?;
    out.flush()
}

fn leave() {
    if !ACTIVE.swap(false, Relaxed) {
        return;
    }
    // SAFETY: both only use valid memory, and `write` is safe while stdout is locked elsewhere,
    // which matters because this also runs during a panic.
    unsafe {
        libc::write(1, LEAVE.as_ptr().cast(), LEAVE.len());
        if let Some(before) = BEFORE.get() {
            libc::tcsetattr(0, libc::TCSAFLUSH, before);
        }
    }
}

/// Whether there is input within `ms`. A signal ends the wait early.
fn ready(ms: i32) -> io::Result<bool> {
    if RESIZED.swap(false, Relaxed) || [&STOPPED, &PAUSED, &RESUMED].iter().any(|s| s.load(Relaxed)) {
        return Ok(false);
    }
    let mut p = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    // SAFETY: `p` is one valid pollfd.
    match unsafe { libc::poll(&mut p, 1, ms) } {
        0 => Ok(false),
        n if n > 0 => Ok(true),
        _ => match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => {
                RESIZED.store(false, Relaxed);
                Ok(false)
            }
            e => Err(e),
        },
    }
}

/// Takes the answers to [`ASK`] out of `buf`, and returns whether the last one was among them.
fn answers(buf: &mut Vec<u8>, found: &mut [Option<Rgb>; ASKED.len()]) -> bool {
    let (mut at, mut last) = (0, false);
    while at < buf.len() {
        if buf[at] != 0x1b {
            at += 1;
            continue;
        }
        let Some((_, used)) = escape(&buf[at..]) else { break };
        let text = String::from_utf8_lossy(&buf[at..at + used]).into_owned();
        if let Some(text) = text.strip_prefix("\x1b]") {
            let answer = text.trim_end_matches(['\x07', '\x1b', '\\']).rsplit_once(';');
            if let Some((name, color)) = answer
                && let Some(i) = ASKED.iter().position(|a| *a == name)
            {
                found[i] = color_of(color);
            }
            buf.drain(at..at + used);
        } else if text.starts_with("\x1b[?") && text.ends_with('c') {
            last = true;
            buf.drain(at..at + used);
        } else {
            at += used;
        }
    }
    last
}

/// Reads `rgb:28/2c/34`, with one to four digits for each part.
fn color_of(text: &str) -> Option<Rgb> {
    let parts = text.strip_prefix("rgb:").or(text.strip_prefix("rgba:"))?;
    let mut parts = parts.split('/').map(|p| {
        let most = 16u32.checked_pow(p.len() as u32).filter(|_| (1..=4).contains(&p.len()))? - 1;
        Some((u32::from_str_radix(p, 16).ok()? * 255 + most / 2) / most)
    });
    Some(parts.next()?? << 16 | parts.next()?? << 8 | parts.next()??)
}

/// Takes complete keys off the front of `buf`, and leaves an unfinished one there.
fn parse(buf: &mut Vec<u8>, keys: &mut Vec<Key>) {
    let mut at = 0;
    while at < buf.len() {
        let rest = &buf[at..];
        let Some((key, used)) = one(rest) else { break };
        keys.extend(key);
        at += used;
    }
    buf.drain(..at);
}

/// The first key and its length, or nothing if more bytes are needed.
fn one(b: &[u8]) -> Option<(Option<Key>, usize)> {
    let key = match b[0] {
        0x1b => return escape(b),
        b'\r' | b'\n' => Key::Enter,
        b'\t' => Key::Tab,
        0x7f | 0x08 => Key::Backspace,
        c @ 1..=26 => Key::Ctrl((c - 1 + b'a') as char),
        c if c < 0x20 => return Some((None, 1)),
        c if c < 0x80 => Key::Char(c as char),
        c => {
            let len = match c {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return Some((None, 1)),
            };
            if b.len() < len {
                return None;
            }
            let c = std::str::from_utf8(&b[..len]).ok().and_then(|s| s.chars().next());
            return Some((c.map(Key::Char), if c.is_some() { len } else { 1 }));
        }
    };
    Some((Some(key), 1))
}

fn escape(b: &[u8]) -> Option<(Option<Key>, usize)> {
    let plain = |c: u8| match c {
        b'A' => Some(Key::Up),
        b'B' => Some(Key::Down),
        b'C' => Some(Key::Right),
        b'D' => Some(Key::Left),
        b'H' => Some(Key::Home),
        b'F' => Some(Key::End),
        b'Z' => Some(Key::BackTab),
        _ => None,
    };
    match *b.get(1)? {
        b'O' => Some((plain(*b.get(2)?), 3)),
        b'[' => {
            let end = 2 + b[2..].iter().position(|c| (0x40..=0x7e).contains(c))?;
            let args = std::str::from_utf8(&b[2..end]).unwrap_or_default();
            let numbers: Vec<u32> = args.split(';').map(|n| n.split(':').next().unwrap_or("").parse().unwrap_or(0)).collect();
            let key = match (b[end], &numbers[..]) {
                (b'u', [code, more @ ..]) => typed(*code, more.first().copied().unwrap_or(1)),
                (b'~', [27, held, code, ..]) => typed(*code, *held),
                // With Alt, they go back and forth.
                (b'D', [_, held]) if alt(*held) => Some(Key::Ctrl('o')),
                (b'C', [_, held]) if alt(*held) => Some(Key::Ctrl('i')),
                (b'~', _) => match args.split(';').next().unwrap_or_default() {
                    "1" | "7" => Some(Key::Home),
                    "4" | "8" => Some(Key::End),
                    "5" => Some(Key::PageUp),
                    "6" => Some(Key::PageDown),
                    _ => None,
                },
                (b'M' | b'm', _) => args.strip_prefix('<').and_then(|args| mouse(args, b[end] == b'M')),
                (c, _) => plain(c),
            };
            Some((key, end + 1))
        }
        // An answer to a question, which ends with a bell or a sequence of its own.
        b']' => {
            let end = b.iter().position(|c| *c == 7).map(|i| i + 1);
            let other = b[2..].windows(2).position(|w| w == b"\x1b\\").map(|i| i + 4);
            Some((None, end.into_iter().chain(other).min()?))
        }
        // Two Esc presses, or one and then another key.
        0x1b => Some((Some(Key::Esc), 1)),
        // Alt with a key does nothing here.
        _ => Some((None, 2)),
    }
}

/// Whether Alt is held, by the number that stands for keys like it, which starts at 1.
fn alt(held: u32) -> bool {
    held.saturating_sub(1) & 2 != 0
}

/// A key that arrives as the number of its character and what is held.
fn typed(code: u32, held: u32) -> Option<Key> {
    let (shift, ctrl) = (held.saturating_sub(1) & 1 != 0, held.saturating_sub(1) & 4 != 0);
    let c = char::from_u32(code)?;
    match c {
        _ if alt(held) => None,
        '\r' | '\n' => Some(Key::Enter),
        '\t' => Some(if shift { Key::BackTab } else { Key::Tab }),
        '\x1b' => Some(Key::Esc),
        '\x7f' | '\x08' => Some(Key::Backspace),
        _ if ctrl => match c.to_ascii_lowercase() {
            'm' => Some(Key::Enter),
            'h' => Some(Key::Backspace),
            '[' => Some(Key::Esc),
            c => c.is_ascii_lowercase().then_some(Key::Ctrl(c)),
        },
        // Keys without a character have numbers in a range of their own.
        '\0'..=' ' | '\u{e000}'..='\u{f8ff}' if c != ' ' => None,
        _ if shift => Some(Key::Char(c.to_ascii_uppercase())),
        _ => Some(Key::Char(c)),
    }
}

fn mouse(args: &str, down: bool) -> Option<Key> {
    let mut n = args.split(';').map(|v| v.parse::<i32>().ok());
    let (button, x, y) = (n.next()??, n.next()??, n.next()??);
    match button {
        0 if down => Some(Key::Press(x - 1, y - 1)),
        0 => Some(Key::Release(x - 1, y - 1)),
        32 => Some(Key::Drag(x - 1, y - 1)),
        64 => Some(Key::Wheel(-1)),
        65 => Some(Key::Wheel(1)),
        _ => None,
    }
}

fn found(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for part in data.chunks(3) {
        let bits = (0..3).fold(0, |bits, i| bits << 8 | u32::from(*part.get(i).unwrap_or(&0)));
        for i in 0..4 {
            out.push(if i <= part.len() { DIGITS[(bits >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// The closest of the 256 standard colors.
fn nearest(c: u32) -> u32 {
    let rgb = [c >> 16, c >> 8 & 255, c & 255].map(|v| v as i32);
    let level = |i: i32| if i == 0 { 0 } else { 55 + 40 * i };
    let step = |v: i32| (0..6).min_by_key(|&i| (level(i) - v).abs()).unwrap_or(0);
    let cube = rgb.map(step);
    let gray = ((rgb.iter().sum::<i32>() / 3 - 3) / 10).clamp(0, 23);
    let off = |other: [i32; 3]| (0..3).map(|i| (rgb[i] - other[i]).pow(2)).sum::<i32>();
    if off([8 + 10 * gray; 3]) < off(cube.map(level)) {
        232 + gray as u32
    } else {
        (16 + 36 * cube[0] + 6 * cube[1] + cube[2]) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_keys() {
        let read = |bytes: &[u8]| {
            let (mut buf, mut keys) = (bytes.to_vec(), Vec::new());
            parse(&mut buf, &mut keys);
            (keys, buf)
        };
        let (keys, left) = read("jé\x1b[A\x1bOB\x1b[5~\x1b[Z\x04\r\x1b[<0;3;4M\x1b[<32;5;4M\x1b[<0;5;4m\x1b[<65;1;1M".as_bytes());
        assert_eq!(keys, [
            Key::Char('j'), Key::Char('é'), Key::Up, Key::Down, Key::PageUp, Key::BackTab,
            Key::Ctrl('d'), Key::Enter, Key::Press(2, 3), Key::Drag(4, 3), Key::Release(4, 3), Key::Wheel(1),
        ]);
        assert!(left.is_empty());
        for part in [&b"\x1b"[..], b"\x1b[", b"\x1b[1;", b"\xc3"] {
            assert_eq!(read(part), (vec![], part.to_vec()));
        }
        // Terminals that tell all keys apart, in both ways of writing them.
        let (keys, _) = read(b"\x1b[105;5u\x1b[27;5;105~\t\x1b[9u\x1b[9;2u\x1b[27u\x1b[99;5u\x1b[27;2;71~\x1b[103;2u\x1b[109;5u\x1b[105;69u\x1b[1;3D\x1b[1;3C\x1b[1;5C\x1b[120;3u\x1b[57441u");
        assert_eq!(keys, [
            Key::Ctrl('i'), Key::Ctrl('i'), Key::Tab, Key::Tab, Key::BackTab, Key::Esc, Key::Ctrl('c'), Key::Char('G'),
            Key::Char('G'), Key::Enter, Key::Ctrl('i'), Key::Ctrl('o'), Key::Ctrl('i'), Key::Right,
        ]);
        // Nonsense is skipped, and never gets stuck.
        assert_eq!(read(b"\xff\x00\x1b[99~\x1b[<9;9Mk").0, [Key::Char('k')]);
    }

    #[test]
    fn reads_colors() {
        let mut buf = b"j\x1b]11;rgb:2828/2c2c/3434\x1b\\\x1b[A\x1b]10;rgb:dc/df/e4\x07\x1b]4;6;rgba:5/b/c/f\x07k\x1b[?62;22c\x1b".to_vec();
        let mut found = [None; ASKED.len()];
        assert!(answers(&mut buf, &mut found));
        assert_eq!(found, [Some(0x282c34), Some(0xdcdfe4), Some(0x55bbcc), None, None, None, None, None]);
        // Keys stay, and so does what isn't complete.
        assert_eq!(buf, b"j\x1b[Ak\x1b");
        for bad in ["", "rgb:", "rgb:1/2", "rgb:12345/0/0", "rgb:x/y/z", "#ffffff"] {
            assert_eq!(color_of(bad), None);
        }
        // One that comes late is not taken for keys.
        let (mut buf, mut keys) = (b"\x1b]4;1;rgb:e0/6c/75\x1b\\q".to_vec(), Vec::new());
        parse(&mut buf, &mut keys);
        assert_eq!(keys, [Key::Char('q')]);
    }

    #[test]
    fn writes_base64() {
        for (text, as_64) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(text.as_bytes()), as_64);
        }
    }

    #[test]
    fn finds_near_colors() {
        assert_eq!((nearest(0), nearest(0xffffff), nearest(0xff0000)), (16, 231, 196));
        assert_eq!(nearest(0x101010), 233);
    }
}
