//! The file format. A file is a series of frames, and each frame holds rows as compressed
//! columns together with the app names it uses, so any frame can be read on its own and damage
//! stays local.
//!
//! Frame: `RSD`, a version byte, the length as a little-endian u32, then zstd data with its own
//! checksum. Most values keep five significant bits, which is within 1.6% of the original.
//! Encoding a decoded row gives the same bytes again, so rewriting files loses nothing more.

use crate::row::{APP_COLS, App, CPUS, MEM_TOTAL, Row, SYS_COLS};
use std::collections::HashMap;
use std::io;

pub(crate) type Magic = [u8; 4];
const MAGIC: Magic = *b"RSD\x01";
const HEADER: usize = 8;
/// No real frame is near this. It stops a damaged one from using up the memory.
const MAX_PAYLOAD: usize = 64 << 20;

/// Bits kept after the leading one.
const BITS: u32 = 5;

/// Rounds a value to a small code that keeps its order.
pub(crate) fn quantize(v: u64) -> u64 {
    let extra = (u64::BITS - v.leading_zeros()).saturating_sub(BITS + 1);
    ((extra as u64) << BITS) + (v >> extra)
}

/// Returns the middle of the range that a code stands for.
pub(crate) fn restore(code: u64) -> u64 {
    if code < 2 << BITS {
        return code;
    }
    let extra = ((code >> BITS) - 1).min((u64::BITS - BITS - 1) as u64);
    let digits = code - (extra << BITS);
    (digits << extra) | (1 << extra >> 1)
}

/// The number of threads and the amount of memory never vary, so rounding them saves nothing.
fn is_exact(sys_col: usize) -> bool {
    sys_col == CPUS || sys_col == MEM_TOTAL
}

pub(crate) fn put(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn put_signed(out: &mut Vec<u8>, v: i64) {
    put(out, ((v << 1) ^ (v >> 63)) as u64);
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    pub(crate) fn get(&mut self) -> Option<u64> {
        let mut v = 0;
        for shift in (0..64).step_by(7) {
            let b = self.bytes(1)?[0];
            v |= ((b & 0x7f) as u64) << shift;
            if b < 0x80 {
                return Some(v);
            }
        }
        None
    }

    pub(crate) fn signed(&mut self) -> Option<i64> {
        let v = self.get()?;
        Some((v >> 1) as i64 ^ -((v & 1) as i64))
    }

    /// A count of things that take at least one byte each, or one bit for `per_byte` of 8.
    pub(crate) fn count(&mut self) -> Option<usize> {
        let n = self.get()? as usize;
        (n <= MAX_PAYLOAD).then_some(n)
    }
}

/// Encodes rows into one frame. `level` is the zstd level.
pub fn encode(rows: &[Row], level: i32) -> io::Result<Vec<u8>> {
    let mut names: Vec<App> = Vec::new();
    let mut index: HashMap<App, usize> = HashMap::new();
    let all = rows.iter().flat_map(|r| r.apps.iter().map(|a| &a.0).chain(&r.peak_app));
    for app in all {
        if !index.contains_key(app) {
            index.insert(app.clone(), names.len());
            names.push(app.clone());
        }
    }
    // Where each app appears: (row, position in that row).
    let mut places: Vec<Vec<(usize, usize)>> = vec![Vec::new(); names.len()];
    for (r, row) in rows.iter().enumerate() {
        for (i, (app, _)) in row.apps.iter().enumerate() {
            places[index[app]].push((r, i));
        }
    }

    let mut p = Vec::new();
    for n in [rows.len(), SYS_COLS, APP_COLS, names.len()] {
        put(&mut p, n as u64);
    }
    for name in &names {
        put(&mut p, name.len() as u64);
        p.extend_from_slice(name.as_bytes());
    }
    let mut last = 0;
    for r in rows {
        put_signed(&mut p, r.ts.wrapping_sub(last));
        last = r.ts;
    }
    rows.iter().for_each(|r| put(&mut p, r.secs as u64));
    rows.iter().for_each(|r| put_signed(&mut p, r.peak_ts.wrapping_sub(r.ts)));
    for r in rows {
        put(&mut p, r.peak_app.as_ref().map_or(0, |a| index[a] as u64 + 1));
    }
    for c in 0..SYS_COLS {
        let mut last = 0;
        for r in rows {
            let v = if is_exact(c) { r.sys[c] } else { quantize(r.sys[c]) } as i64;
            put_signed(&mut p, v.wrapping_sub(last));
            last = v;
        }
    }
    for at in &places {
        let mut bits = vec![0u8; rows.len().div_ceil(8)];
        at.iter().for_each(|(r, _)| bits[r / 8] |= 1 << (r % 8));
        p.extend_from_slice(&bits);
    }
    for c in 0..APP_COLS {
        for at in &places {
            let mut last = 0;
            for &(r, i) in at {
                let v = quantize(rows[r].apps[i].1[c]) as i64;
                put_signed(&mut p, v - last);
                last = v;
            }
        }
    }

    seal(MAGIC, &p, level)
}

/// Compresses a payload into a frame.
pub(crate) fn seal(magic: Magic, payload: &[u8], level: i32) -> io::Result<Vec<u8>> {
    let mut z = zstd::bulk::Compressor::new(level)?;
    z.include_checksum(true)?;
    let body = z.compress(payload)?;
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn unpack(body: &[u8]) -> Option<Vec<u8>> {
    let size = zstd::zstd_safe::get_frame_content_size(body).ok()??;
    if size > MAX_PAYLOAD as u64 {
        return None;
    }
    zstd::bulk::decompress(body, size as usize).ok()
}

fn decode(payload: &[u8]) -> Option<Vec<Row>> {
    let mut p = Reader(payload);
    let (rows, sys_cols, app_cols, apps) = (p.count()?, p.count()?, p.count()?, p.count()?);
    // Every row takes at least one byte, so these can't ask for more memory than the payload.
    if rows > payload.len() || apps > payload.len() {
        return None;
    }
    let mut names: Vec<App> = Vec::with_capacity(apps);
    for _ in 0..apps {
        let n = p.count()?;
        names.push(std::str::from_utf8(p.bytes(n)?).ok()?.into());
    }
    let mut out = Vec::with_capacity(rows);
    let mut last = 0i64;
    for _ in 0..rows {
        last = last.wrapping_add(p.signed()?);
        out.push(Row {
            ts: last,
            secs: 0,
            sys: [0; SYS_COLS],
            peak_ts: 0,
            peak_app: None,
            apps: Vec::new(),
        });
    }
    for r in &mut out {
        r.secs = p.get()? as u32;
    }
    for r in &mut out {
        r.peak_ts = r.ts.wrapping_add(p.signed()?);
    }
    for r in &mut out {
        if let Some(i) = (p.get()? as usize).checked_sub(1) {
            r.peak_app = Some(names.get(i)?.clone());
        }
    }
    // Columns this version doesn't know are read and dropped. Missing ones stay zero.
    for c in 0..sys_cols {
        let mut last = 0i64;
        for r in &mut out {
            last = last.wrapping_add(p.signed()?);
            if c < SYS_COLS {
                r.sys[c] = if is_exact(c) { last as u64 } else { restore(last as u64) };
            }
        }
    }
    let mut places: Vec<Vec<(usize, usize)>> = Vec::with_capacity(apps);
    for name in &names {
        let bits = p.bytes(rows.div_ceil(8))?;
        let mut at = Vec::new();
        for (i, r) in out.iter_mut().enumerate() {
            if bits[i / 8] & (1 << (i % 8)) != 0 {
                at.push((i, r.apps.len()));
                r.apps.push((name.clone(), [0; APP_COLS]));
            }
        }
        places.push(at);
    }
    for c in 0..app_cols {
        for at in &places {
            let mut last = 0i64;
            for &(r, i) in at {
                last = last.wrapping_add(p.signed()?);
                if c < APP_COLS {
                    out[r].apps[i].1[c] = restore(last as u64);
                }
            }
        }
    }
    Some(out)
}

/// What reading a file found.
pub struct Decoded<T = Row> {
    pub rows: Vec<T>,
    pub frames: usize,
    /// Bytes that belong to no readable frame.
    pub damaged: usize,
}

/// Reads every intact frame, skipping over damage to the next one.
pub fn read(data: &[u8]) -> Decoded {
    read_frames(MAGIC, data, decode)
}

/// Reads frames of any kind, given how to decode a payload.
pub(crate) fn read_frames<T>(
    magic: Magic,
    data: &[u8],
    decode: impl Fn(&[u8]) -> Option<Vec<T>>,
) -> Decoded<T> {
    let mut out = Decoded { rows: Vec::new(), frames: 0, damaged: 0 };
    let mut at = 0;
    while at < data.len() {
        if let Some((rows, len)) = frame(magic, &data[at..], &decode) {
            out.rows.extend(rows);
            out.frames += 1;
            at += len;
        } else {
            let next = data[at + 1..].windows(magic.len()).position(|w| w == magic);
            let skipped = next.map_or(data.len() - at, |n| n + 1);
            out.damaged += skipped;
            at += skipped;
        }
    }
    out
}

fn frame<T>(
    magic: Magic,
    data: &[u8],
    decode: impl Fn(&[u8]) -> Option<Vec<T>>,
) -> Option<(Vec<T>, usize)> {
    let len = data.strip_prefix(&magic)?.first_chunk().map(|n| u32::from_le_bytes(*n))? as usize;
    let end = HEADER.checked_add(len)?;
    Some((decode(&unpack(data.get(HEADER..end)?)?)?, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample() -> Vec<Row> {
        (0..50i64)
            .map(|i| Row {
                ts: 1_700_000_000 + i * 60 - if i > 30 { 3600 } else { 0 },
                secs: 60 - (i % 3) as u32,
                sys: std::array::from_fn(|c| (i as u64 + 1) * 977 * c as u64),
                peak_ts: 1_700_000_000 + i * 60 + 7,
                peak_app: (i % 4 > 0).then(|| "firefox".into()),
                apps: (0..(i % 5) as u64)
                    .map(|a| (format!("app{a}").into(), std::array::from_fn(|c| a * c as u64 * 12345)))
                    .collect(),
            })
            .collect()
    }

    #[test]
    fn rounding_is_close_ordered_and_stable() {
        let mut last = 0;
        for v in (0..5000).chain((13..64).flat_map(|s| [(1u64 << s) - 1, 1 << s, (1 << s) + 12345])) {
            let code = quantize(v);
            let back = restore(code);
            assert!(back.abs_diff(v) as f64 <= v as f64 / 63.0, "{v} became {back}");
            assert_eq!(quantize(back), code);
            if v < 5000 {
                assert!(code >= last);
                last = code;
            }
        }
        assert_eq!(quantize(restore(quantize(u64::MAX))), quantize(u64::MAX));
    }

    #[test]
    fn rewriting_changes_nothing() {
        let once = read(&encode(&sample(), 3).unwrap());
        assert_eq!((once.rows.len(), once.frames, once.damaged), (50, 1, 0));
        let twice = read(&encode(&once.rows, 19).unwrap());
        assert_eq!(once.rows, twice.rows);
        for (a, b) in sample().iter().zip(&once.rows) {
            assert_eq!((a.ts, a.secs, a.peak_ts, &a.peak_app), (b.ts, b.secs, b.peak_ts, &b.peak_app));
            assert_eq!((a.sys[CPUS], a.sys[MEM_TOTAL]), (b.sys[CPUS], b.sys[MEM_TOTAL]));
            assert_eq!(a.apps.len(), b.apps.len());
        }
    }

    #[test]
    fn damage_stays_local() {
        let one = encode(&sample(), 3).unwrap();
        let mut file = [one.clone(), one.clone(), one.clone()].concat();
        file[one.len() + 40] ^= 0xff;
        // The last write was cut off, as after a power loss.
        file.extend_from_slice(&one[..one.len() / 2]);
        let got = read(&file);
        assert_eq!((got.rows.len(), got.frames), (100, 2));
        assert_eq!(got.damaged, one.len() + one.len() / 2);
    }

    #[test]
    fn garbage_never_panics() {
        let good = encode(&sample(), 3).unwrap();
        let payload = zstd::bulk::decompress(&good[HEADER..], MAX_PAYLOAD).unwrap();
        for i in 0..payload.len() {
            for bad in [0, 0x7f, 0xff] {
                let mut p = payload.clone();
                p[i] = bad;
                // Decoded directly, because the checksum would catch the damage.
                decode(&p);
                decode(&p[..i]);
            }
        }
    }
}
