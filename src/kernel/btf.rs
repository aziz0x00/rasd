//! Looks up functions and structure layouts in the kernel's own type information, so that one
//! build of Rasd fits every kernel.

use std::collections::HashMap;

const PTR: u32 = 2;
const ARRAY: u32 = 3;
const STRUCT: u32 = 4;
const UNION: u32 = 5;
const FUNC: u32 = 12;
const FUNC_PROTO: u32 = 13;

#[derive(Clone, Copy)]
struct Type {
    name: u32,
    info: u32,
    /// Its size, or the type it refers to.
    size: u32,
    /// Where its members or parameters start.
    more: usize,
}

impl Type {
    fn len(&self) -> usize {
        (self.info & 0xff_ffff) as usize
    }
    fn kind(&self) -> u32 {
        (self.info >> 24) & 0x7f
    }
}

pub struct Btf {
    data: Vec<u8>,
    strings: usize,
    types: Vec<Type>,
}

/// A kernel function that can be hooked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Func {
    pub id: u32,
    pub args: usize,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..)?.first_chunk().map(|b| u32::from_ne_bytes(*b))
}

impl Btf {
    pub fn parse(data: Vec<u8>) -> Option<Self> {
        if data.get(..2)? != 0xeb9f_u16.to_ne_bytes() {
            return None;
        }
        let word = |at| u32_at(&data, at).map(|v| v as usize);
        let header = word(4)?;
        let (from, len, strings) = (header + word(8)?, word(12)?, header + word(16)?);
        // Type 0 stands for void.
        let mut types = vec![Type { name: 0, info: 0, size: 0, more: 0 }];
        let mut at = from;
        while at < from + len {
            let t = Type {
                name: u32_at(&data, at)?,
                info: u32_at(&data, at + 4)?,
                size: u32_at(&data, at + 8)?,
                more: at + 12,
            };
            at += 12 + match t.kind() {
                1 | 14 | 17 => 4,
                ARRAY => 12,
                STRUCT | UNION | 15 | 19 => 12 * t.len(),
                6 | FUNC_PROTO => 8 * t.len(),
                PTR | 7..=FUNC | 16 | 18 => 0,
                // The size of an unknown kind is unknown too, so nothing after it can be read.
                _ => return None,
            };
            types.push(t);
        }
        Some(Btf { data, strings, types })
    }

    fn name(&self, at: u32) -> &[u8] {
        let text = self.data.get(self.strings + at as usize..).unwrap_or_default();
        text.split(|b| *b == 0).next().unwrap_or_default()
    }

    /// Finds functions by name.
    pub fn funcs(&self, names: &[&'static str]) -> HashMap<&'static str, Func> {
        let mut found = HashMap::new();
        for (id, t) in self.types.iter().enumerate().filter(|(_, t)| t.kind() == FUNC) {
            let name = self.name(t.name);
            if let Some(n) = names.iter().find(|n| n.as_bytes() == name)
                && let Some(proto) = self.types.get(t.size as usize)
            {
                found.insert(*n, Func { id: id as u32, args: proto.len() });
            }
        }
        found
    }

    /// Finds the type that describes a tracepoint's arguments.
    pub fn tracepoint(&self, name: &str) -> Option<u32> {
        let name = format!("btf_trace_{name}");
        self.types.iter().position(|t| t.kind() == 8 && self.name(t.name) == name.as_bytes()).map(|i| i as u32)
    }

    /// The offset in bytes of a member, such as `sock` and `__sk_common.skc_daddr`. Members of
    /// unnamed structures inside it are found too.
    pub fn offset(&self, structure: &str, path: &str) -> Option<i16> {
        let named = |t: &&Type| t.kind() == STRUCT && t.len() > 0 && self.name(t.name) == structure.as_bytes();
        let mut within = *self.types.iter().find(named)?;
        let mut bits = 0;
        for part in path.split('.') {
            let (at, id) = self.member(&within, part.as_bytes(), 0)?;
            bits += at;
            within = self.plain(id)?;
        }
        (bits % 8 == 0).then_some(())?;
        (bits / 8).try_into().ok()
    }

    fn member(&self, t: &Type, name: &[u8], depth: u32) -> Option<(u32, u32)> {
        if !matches!(t.kind(), STRUCT | UNION) || depth > 8 {
            return None;
        }
        (0..t.len()).find_map(|i| {
            let at = t.more + 12 * i;
            let own = u32_at(&self.data, at)?;
            let (id, mut bits) = (u32_at(&self.data, at + 4)?, u32_at(&self.data, at + 8)?);
            if t.info >> 31 != 0 {
                // The upper bits hold the width of a bit field.
                bits &= 0xff_ffff;
            }
            if own != 0 {
                return (self.name(own) == name).then_some((bits, id));
            }
            let (inner, id) = self.member(&self.plain(id)?, name, depth + 1)?;
            Some((bits + inner, id))
        })
    }

    /// Follows a type through its aliases and qualifiers.
    fn plain(&self, mut id: u32) -> Option<Type> {
        for _ in 0..32 {
            let t = *self.types.get(id as usize)?;
            match t.kind() {
                8..=11 | 18 => id = t.size,
                _ => return Some(t),
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `struct outer { int a; union { int b; struct { int c; int d; }; }; } ` and a function.
    fn sample() -> Vec<u8> {
        let strings = b"\0a\0b\0c\0d\0outer\0call\0btf_trace_start\0";
        let kind = |k: u32, n: u32| k << 24 | n;
        let types: Vec<u32> = [
            vec![0, kind(1, 0), 4, 32],
            vec![0, kind(STRUCT, 2), 8, 5, 1, 0, 7, 1, 32],
            vec![0, kind(UNION, 2), 8, 3, 1, 0, 0, 2, 0],
            vec![9, kind(STRUCT, 2), 12, 1, 1, 0, 0, 3, 32],
            vec![0, kind(FUNC_PROTO, 2), 0, 0, 1, 0, 1],
            vec![15, kind(FUNC, 1), 5],
            vec![20, kind(8, 0), 1],
        ]
        .concat();
        let size = types.len() as u32 * 4;
        let mut out = 0xeb9f_u16.to_ne_bytes().to_vec();
        out.extend([1, 0]);
        for v in [24, 0, size, size, strings.len() as u32].into_iter().chain(types) {
            out.extend(v.to_ne_bytes());
        }
        out.extend(strings);
        out
    }

    #[test]
    fn finds_functions_and_nested_members() {
        let btf = Btf::parse(sample()).unwrap();
        assert_eq!(btf.funcs(&["call", "missing"]).into_iter().collect::<Vec<_>>(), [("call", Func { id: 6, args: 2 })]);
        assert_eq!((btf.tracepoint("start"), btf.tracepoint("end")), (Some(7), None));
        assert_eq!(btf.offset("outer", "a"), Some(0));
        assert_eq!(btf.offset("outer", "b"), Some(4));
        assert_eq!(btf.offset("outer", "d"), Some(8));
        assert_eq!(btf.offset("outer", "e"), None);
        assert_eq!(btf.offset("other", "a"), None);
    }

    #[test]
    fn damage_never_panics() {
        let good = sample();
        for i in 0..good.len() {
            for bad in [0, 0x7f, 0xff] {
                let mut d = good.clone();
                d[i] = bad;
                for d in [d, good[..i].to_vec()] {
                    if let Some(btf) = Btf::parse(d) {
                        btf.funcs(&["call"]);
                        btf.offset("outer", "d");
                    }
                }
            }
        }
    }
}
