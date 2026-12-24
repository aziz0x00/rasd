//! The terminal: raw input, and output that only sends the cells that changed.

use super::canvas::{Canvas, Cell};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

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
    Click(i32, i32),
    /// Lines down, or up when negative.
    Wheel(i32),
}

const ENTER: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h";
const LEAVE: &[u8] = b"\x1b[?1006l\x1b[?1000l\x1b[0m\x1b[?25h\x1b[?1049l";
/// How long an escape sequence may take to arrive in full. After that it was the Esc key.
const ESC_WAIT: i32 = 30;

static BEFORE: OnceLock<libc::termios> = OnceLock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static RESIZED: AtomicBool = AtomicBool::new(false);
static STOPPED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(signal: libc::c_int) {
    if signal == libc::SIGWINCH { &RESIZED } else { &STOPPED }.store(true, Relaxed);
}

pub struct Term {
    shown: Vec<Cell>,
    width: i32,
    true_color: bool,
    pending: Vec<u8>,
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
        for signal in [libc::SIGWINCH, libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            // SAFETY: the handler only stores to an atomic. Without SA_RESTART, it wakes `poll`.
            unsafe {
                let mut a: libc::sigaction = std::mem::zeroed();
                a.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
                libc::sigaction(signal, &a, std::ptr::null_mut());
            }
        }
        enter()?;
        let color = std::env::var("COLORTERM").unwrap_or_default();
        let true_color = color.contains("truecolor") || color.contains("24bit");
        Ok(Term { shown: Vec::new(), width: 0, true_color, pending: Vec::new() })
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
        // SAFETY: raise has no preconditions. It returns once the job continues.
        unsafe { libc::raise(libc::SIGTSTP) };
        self.forget();
        enter()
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
            if self.shown.get(i) == Some(cell) {
                continue;
            }
            if cursor != i || i as i32 % canvas.w == 0 {
                let (x, y) = (i as i32 % canvas.w + 1, i as i32 / canvas.w + 1);
                write!(out, "\x1b[{y};{x}H")?;
            }
            let new = (cell.f, cell.b, cell.bold);
            if style != Some(new) {
                out.extend_from_slice(if cell.bold { b"\x1b[0;1" } else { b"\x1b[0" });
                self.color(&mut out, 38, cell.f)?;
                self.color(&mut out, 48, cell.b)?;
                out.push(b'm');
                style = Some(new);
            }
            out.extend_from_slice(cell.c.encode_utf8(&mut [0; 4]).as_bytes());
            cursor = i + 1;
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
    if RESIZED.swap(false, Relaxed) || STOPPED.load(Relaxed) {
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
            let key = match b[end] {
                b'~' => match args.split(';').next().unwrap_or_default() {
                    "1" | "7" => Some(Key::Home),
                    "4" | "8" => Some(Key::End),
                    "5" => Some(Key::PageUp),
                    "6" => Some(Key::PageDown),
                    _ => None,
                },
                b'M' => args.strip_prefix('<').and_then(mouse),
                c => plain(c),
            };
            Some((key, end + 1))
        }
        // Two Esc presses, or one and then another key.
        0x1b => Some((Some(Key::Esc), 1)),
        // Alt with a key does nothing here.
        _ => Some((None, 2)),
    }
}

fn mouse(args: &str) -> Option<Key> {
    let mut n = args.split(';').map(|v| v.parse::<i32>().ok());
    let (button, x, y) = (n.next()??, n.next()??, n.next()??);
    match button {
        0 => Some(Key::Click(x - 1, y - 1)),
        64 => Some(Key::Wheel(-1)),
        65 => Some(Key::Wheel(1)),
        _ => None,
    }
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
        let (keys, left) = read("jé\x1b[A\x1bOB\x1b[5~\x1b[Z\x04\r\x1b[<0;3;4M\x1b[<0;3;4m\x1b[<65;1;1M".as_bytes());
        let click = Key::Click(2, 3);
        assert_eq!(keys, [
            Key::Char('j'), Key::Char('é'), Key::Up, Key::Down, Key::PageUp, Key::BackTab,
            Key::Ctrl('d'), Key::Enter, click, Key::Wheel(1),
        ]);
        assert!(left.is_empty());
        for part in [&b"\x1b"[..], b"\x1b[", b"\x1b[1;", b"\xc3"] {
            assert_eq!(read(part), (vec![], part.to_vec()));
        }
        // Nonsense is skipped, and never gets stuck.
        assert_eq!(read(b"\xff\x00\x1b[99~\x1b[<9;9Mk").0, [Key::Char('k')]);
    }

    #[test]
    fn finds_near_colors() {
        assert_eq!((nearest(0), nearest(0xffffff), nearest(0xff0000)), (16, 231, 196));
        assert_eq!(nearest(0x101010), 233);
    }
}
