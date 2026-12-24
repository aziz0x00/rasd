//! How talks are stored: the frames of [`crate::codec`], with another content. Each frame holds
//! hours, and each hour lists apps, peers and bytes.

use super::counters::{Peer, Talk, merge};
use crate::codec::{Decoded, Magic, Reader, put, put_signed, quantize, read_frames, restore, seal};
use crate::row::App;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAGIC: Magic = *b"RST\x01";

/// Stands for all peers that weren't kept one by one.
pub const OTHERS: Peer =
    Peer { addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED), port: 0, udp: false, incoming: false };

const UDP: u8 = 1;
const INCOMING: u8 = 2;
const V4: u8 = 4;

/// Who talked to whom in the hour that starts at a Unix time.
type Hour = (i64, Vec<Talk>);

/// Keeps `n` peers, and adds up the others for each app. A quarter of the places go to incoming
/// connections first, because one can matter without sending much.
pub fn keep_top(mut talks: Vec<Talk>, n: usize) -> Vec<Talk> {
    let size = |t: &Talk| std::cmp::Reverse(t.bytes[0].saturating_add(t.bytes[1]));
    talks.sort_by_cached_key(|t| (t.peer == OTHERS, size(t), t.app.clone(), t.peer));
    let most = (n - n / 4).min(talks.len());
    talks[most..].sort_by_key(|t| (t.peer == OTHERS, !t.peer.incoming, size(t)));
    talks.iter_mut().skip(n).for_each(|t| t.peer = OTHERS);
    merge(talks)
}

/// Sorts hours, and merges those with the same start.
pub fn tidy(mut hours: Vec<Hour>) -> Vec<Hour> {
    hours.sort_by_key(|h| h.0);
    hours
        .chunk_by(|a, b| a.0 == b.0)
        .map(|same| (same[0].0, merge(same.iter().flat_map(|h| h.1.iter().cloned()))))
        .collect()
}

pub fn encode(hours: &[Hour], level: i32) -> io::Result<Vec<u8>> {
    // Sorted, so that similar things are close together.
    let mut hours = hours.to_vec();
    hours.iter_mut().for_each(|h| h.1.sort_by(|a, b| (&a.app, a.peer).cmp(&(&b.app, b.peer))));
    let all: Vec<&Talk> = hours.iter().flat_map(|h| &h.1).collect();
    let mut names: Vec<&App> = Vec::new();
    let mut index: HashMap<&App, usize> = HashMap::new();
    for t in &all {
        index.entry(&t.app).or_insert_with(|| {
            names.push(&t.app);
            names.len() - 1
        });
    }

    let mut p = Vec::new();
    put(&mut p, names.len() as u64);
    for name in names {
        put(&mut p, name.len() as u64);
        p.extend_from_slice(name.as_bytes());
    }
    put(&mut p, hours.len() as u64);
    let mut last = 0;
    for (ts, talks) in &hours {
        put_signed(&mut p, ts.wrapping_sub(last));
        put(&mut p, talks.len() as u64);
        last = *ts;
    }
    all.iter().for_each(|t| put(&mut p, index[&t.app] as u64));
    for t in &all {
        let v4 = if t.peer.addr.is_ipv4() { V4 } else { 0 };
        p.push(v4 | if t.peer.udp { UDP } else { 0 } | if t.peer.incoming { INCOMING } else { 0 });
    }
    all.iter().for_each(|t| put(&mut p, t.peer.port as u64));
    for t in &all {
        match t.peer.addr {
            IpAddr::V4(a) => p.extend(a.octets()),
            IpAddr::V6(a) => p.extend(a.octets()),
        }
    }
    for way in [0, 1] {
        all.iter().for_each(|t| put(&mut p, quantize(t.bytes[way])));
    }
    seal(MAGIC, &p, level)
}

fn decode(payload: &[u8]) -> Option<Vec<Hour>> {
    let mut p = Reader(payload);
    let mut names: Vec<App> = Vec::new();
    for _ in 0..p.count()? {
        let n = p.count()?;
        names.push(std::str::from_utf8(p.bytes(n)?).ok()?.into());
    }
    let mut lengths = Vec::new();
    let mut last = 0i64;
    for _ in 0..p.count()? {
        last = last.wrapping_add(p.signed()?);
        lengths.push((last, p.count()?));
    }
    let total = lengths.iter().map(|l| l.1).sum::<usize>();
    // Every talk takes at least one byte, so this can't ask for more memory than the payload.
    if total > payload.len() {
        return None;
    }
    let mut talks = Vec::with_capacity(total);
    for _ in 0..total {
        talks.push(Talk { app: names.get(p.get()? as usize)?.clone(), peer: OTHERS, bytes: [0; 2] });
    }
    let flags = p.bytes(total)?;
    for (t, f) in talks.iter_mut().zip(flags) {
        t.peer.port = p.get()? as u16;
        (t.peer.udp, t.peer.incoming) = (f & UDP != 0, f & INCOMING != 0);
    }
    for (t, f) in talks.iter_mut().zip(flags) {
        t.peer.addr = if f & V4 != 0 {
            Ipv4Addr::from(*p.bytes(4)?.first_chunk::<4>()?).into()
        } else {
            Ipv6Addr::from(*p.bytes(16)?.first_chunk::<16>()?).into()
        };
    }
    for way in [0, 1] {
        for t in &mut talks {
            t.bytes[way] = restore(p.get()?);
        }
    }
    let mut talks = talks.into_iter();
    Some(lengths.into_iter().map(|(ts, n)| (ts, talks.by_ref().take(n).collect())).collect())
}

/// Reads every intact frame.
pub fn read(data: &[u8]) -> Decoded<Hour> {
    read_frames(MAGIC, data, decode)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn talk(app: &str, addr: &str, port: u16, bytes: u64) -> Talk {
        let peer = Peer { addr: addr.parse().unwrap(), port, udp: port == 443, incoming: port == 22 };
        Talk { app: app.into(), peer, bytes: [bytes, bytes / 3] }
    }

    fn sample() -> Vec<Hour> {
        vec![
            (3600, vec![talk("a", "1.2.3.4", 443, 5000), talk("b", "2001:db8::1", 80, 1 << 40)]),
            (7200, vec![]),
            (10800, vec![talk("b", "10.0.0.7", 22, 0), talk("b", "::", 0, 9)]),
        ]
    }

    #[test]
    fn reads_what_it_writes() {
        let once = read(&encode(&sample(), 3).unwrap()).rows;
        for (a, b) in sample().iter().zip(&once) {
            assert_eq!((a.0, a.1.len()), (b.0, b.1.len()));
            for (a, b) in a.1.iter().zip(&b.1) {
                assert_eq!((&a.app, a.peer), (&b.app, b.peer));
                assert!(a.bytes[0].abs_diff(b.bytes[0]) as f64 <= a.bytes[0] as f64 / 63.0);
            }
        }
        assert_eq!(read(&encode(&once, 19).unwrap()).rows, once);
    }

    #[test]
    fn garbage_never_panics() {
        let sealed = encode(&sample(), 3).unwrap();
        let good = zstd::bulk::decompress(&sealed[8..], 1 << 20).unwrap();
        assert!(decode(&good).is_some());
        for i in 0..good.len() {
            for bad in [0, 0x7f, 0xff] {
                let mut p = good.clone();
                p[i] = bad;
                decode(&p);
                decode(&p[..i]);
            }
        }
    }

    #[test]
    fn keeps_quiet_incoming_connections() {
        let mut talks: Vec<Talk> = (0..50).map(|i| talk("web", &format!("9.9.9.{i}"), 443, 900 + i)).collect();
        talks.push(talk("sshd", "6.6.6.6", 22, 1));
        let total: u64 = talks.iter().map(|t| t.bytes[0]).sum();
        for _ in 0..2 {
            talks = keep_top(talks, 8);
            assert_eq!(talks.len(), 9);
            assert!(talks.iter().any(|t| &*t.app == "sshd"));
            assert_eq!(talks.iter().map(|t| t.bytes[0]).sum::<u64>(), total);
        }
    }
}
