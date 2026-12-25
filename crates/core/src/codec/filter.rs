//! Branch and delta filters undone after LZMA, for xz and 7z.

use super::{Loader, Saver, bad};
use std::io;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Holds the distance less one, as archives store it.
    Delta(u8),
    X86,
    Ppc,
    Arm,
    ArmThumb,
    Sparc,
    Arm64,
}

struct Stage {
    kind: Kind,
    /// `buf[start..ready]` is filtered; `buf[ready..]` waits for more bytes.
    buf: Vec<u8>,
    start: usize,
    ready: usize,
    ended: bool,
    ip: u32,
    x86_mask: u32,
    x86_pos: u32,
    history: [u8; 256],
    hist_pos: u8,
}

const CHUNK: usize = 1 << 16;

impl Stage {
    fn new(kind: Kind, start_offset: u32) -> Self {
        Self {
            kind,
            buf: Vec::with_capacity(CHUNK + 16),
            start: 0,
            ready: 0,
            ended: false,
            ip: start_offset,
            x86_mask: 0,
            x86_pos: 5u32.wrapping_neg(),
            history: [0; 256],
            hist_pos: 0,
        }
    }

    /// Filters what it can of `buf[ready..]` and moves `ready` past it.
    fn apply(&mut self) {
        let ip = self.ip;
        let b = &mut self.buf[self.ready..];
        let done = match self.kind {
            Kind::Delta(dist) => {
                for x in b.iter_mut() {
                    let prev = self.history[self.hist_pos.wrapping_add(dist).wrapping_add(1) as usize];
                    *x = x.wrapping_add(prev);
                    self.history[self.hist_pos as usize] = *x;
                    self.hist_pos = self.hist_pos.wrapping_sub(1);
                }
                b.len()
            }
            Kind::X86 => x86(b, ip, &mut self.x86_mask, &mut self.x86_pos),
            Kind::Ppc => each4(b, ip, |w, pc| {
                let v = u32::from_be_bytes(w);
                (v & 0xFC00_0003 == 0x4800_0001)
                    .then(|| (0x4800_0001 | ((v & 0x03FF_FFFC).wrapping_sub(pc) & 0x03FF_FFFC)).to_be_bytes())
            }),
            Kind::Sparc => each4(b, ip, |w, pc| {
                let v = u32::from_be_bytes(w);
                (v >> 22 == 0x100 || v >> 22 == 0x1FF).then(|| {
                    let d = (v << 2).wrapping_sub(pc) >> 2;
                    ((0u32.wrapping_sub((d >> 22) & 1) << 22) & 0x3FFF_FFFF | (d & 0x3F_FFFF) | 0x4000_0000).to_be_bytes()
                })
            }),
            Kind::Arm => each4(b, ip, |w, pc| {
                (w[3] == 0xEB).then(|| {
                    let v = u32::from_le_bytes([w[0], w[1], w[2], 0]);
                    let d = (v << 2).wrapping_sub(pc.wrapping_add(8)) >> 2;
                    let d = d.to_le_bytes();
                    [d[0], d[1], d[2], 0xEB]
                })
            }),
            Kind::ArmThumb => thumb(b, ip),
            Kind::Arm64 => each4(b, ip, |w, pc| {
                let v = u32::from_le_bytes(w);
                if v >> 26 == 0x25 {
                    let d = v.wrapping_sub(pc >> 2);
                    return Some((0x9400_0000 | (d & 0x03FF_FFFF)).to_le_bytes());
                }
                if v & 0x9F00_0000 == 0x9000_0000 {
                    let src = ((v >> 29) & 3) | ((v >> 3) & 0x1F_FFFC);
                    if src.wrapping_add(0x2_0000) & 0x1C_0000 != 0 {
                        return None;
                    }
                    let d = src.wrapping_sub(pc >> 12);
                    return Some(
                        (v & 0x9000_001F
                            | ((d & 3) << 29)
                            | ((d & 0x3_FFFC) << 3)
                            | (0u32.wrapping_sub(d & 0x2_0000) & 0xE0_0000))
                            .to_le_bytes(),
                    );
                }
                None
            }),
        };
        self.ready += done;
        self.ip = self.ip.wrapping_add(done as u32);
    }

    fn save(&self, s: &mut Saver) {
        let (k, d) = match self.kind {
            Kind::Delta(d) => (0, d),
            Kind::X86 => (1, 0),
            Kind::Ppc => (2, 0),
            Kind::Arm => (3, 0),
            Kind::ArmThumb => (4, 0),
            Kind::Sparc => (5, 0),
            Kind::Arm64 => (6, 0),
        };
        s.u8(k);
        s.u8(d);
        s.bytes(&self.buf[self.start..]);
        s.u64((self.ready - self.start) as u64);
        s.u8(self.ended as u8);
        s.u32(self.ip);
        s.u32(self.x86_mask);
        s.u32(self.x86_pos);
        s.bytes(&self.history);
        s.u8(self.hist_pos);
    }

    fn load(l: &mut Loader) -> io::Result<Self> {
        let (k, d) = (l.u8()?, l.u8()?);
        let kind = match k {
            0 => Kind::Delta(d),
            1 => Kind::X86,
            2 => Kind::Ppc,
            3 => Kind::Arm,
            4 => Kind::ArmThumb,
            5 => Kind::Sparc,
            6 => Kind::Arm64,
            _ => return Err(bad("the saved decoder state is damaged")),
        };
        let mut st = Self::new(kind, 0);
        st.buf.extend_from_slice(l.bytes()?);
        st.ready = l.u64()? as usize;
        st.ended = l.u8()? != 0;
        st.ip = l.u32()?;
        st.x86_mask = l.u32()?;
        st.x86_pos = l.u32()?;
        st.history = l.bytes()?.try_into().map_err(|_| bad("the saved decoder state is damaged"))?;
        st.hist_pos = l.u8()?;
        if st.ready > st.buf.len() {
            return Err(bad("the saved decoder state is damaged"));
        }
        Ok(st)
    }
}

fn each4(b: &mut [u8], ip: u32, f: impl Fn([u8; 4], u32) -> Option<[u8; 4]>) -> usize {
    let n = b.len() / 4 * 4;
    for (i, w) in b[..n].chunks_exact_mut(4).enumerate() {
        if let Some(new) = f([w[0], w[1], w[2], w[3]], ip.wrapping_add(i as u32 * 4)) {
            w.copy_from_slice(&new);
        }
    }
    n
}

fn thumb(b: &mut [u8], ip: u32) -> usize {
    let mut i = 0;
    while i + 4 <= b.len() {
        if b[i + 1] & 0xF8 == 0xF0 && b[i + 3] & 0xF8 == 0xF8 {
            let v = ((b[i + 1] as u32 & 7) << 19) | ((b[i] as u32) << 11) | ((b[i + 3] as u32 & 7) << 8) | b[i + 2] as u32;
            let d = (v << 1).wrapping_sub(ip.wrapping_add(i as u32 + 4)) >> 1;
            b[i + 1] = 0xF0 | ((d >> 19) & 7) as u8;
            b[i] = (d >> 11) as u8;
            b[i + 3] = 0xF8 | ((d >> 8) & 7) as u8;
            b[i + 2] = d as u8;
            i += 2;
        }
        i += 2;
    }
    i
}

/// x86 CALL and JMP targets, back from absolute to relative.
fn x86(b: &mut [u8], ip: u32, mask: &mut u32, last: &mut u32) -> usize {
    if b.len() < 5 {
        return 0;
    }
    let msb = |x: u8| x == 0 || x == 0xFF;
    let mut prev_mask = *mask;
    let mut prev_pos = *last;
    if ip.wrapping_sub(prev_pos) > 5 {
        prev_pos = ip.wrapping_sub(5);
    }
    let limit = b.len() - 5;
    let mut p = 0usize;
    while p <= limit {
        if b[p] & 0xFE != 0xE8 {
            p += 1;
            continue;
        }
        let here = ip.wrapping_add(p as u32);
        let offset = here.wrapping_sub(prev_pos);
        prev_pos = here;
        if offset > 5 {
            prev_mask = 0;
        } else {
            for _ in 0..offset {
                prev_mask = (prev_mask & 0x77) << 1;
            }
        }
        let top = b[p + 4];
        if msb(top) && (prev_mask >> 1) <= 4 && (prev_mask >> 1) != 3 {
            let mut src = u32::from_le_bytes([b[p + 1], b[p + 2], b[p + 3], b[p + 4]]);
            let mut dest;
            loop {
                dest = src.wrapping_sub(here.wrapping_add(5));
                if prev_mask == 0 {
                    break;
                }
                let i = [0u32, 1, 2, 2, 3][(prev_mask >> 1) as usize];
                if !msb((dest >> (24 - i * 8)) as u8) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - i * 8)).wrapping_sub(1));
            }
            let d = dest.to_le_bytes();
            b[p + 1..p + 4].copy_from_slice(&d[..3]);
            b[p + 4] = if (dest >> 24) & 1 != 0 { 0xFF } else { 0 };
            p += 5;
            prev_mask = 0;
        } else {
            p += 1;
            prev_mask |= 1;
            if msb(top) {
                prev_mask |= 0x10;
            }
        }
    }
    *mask = prev_mask;
    *last = prev_pos;
    p
}

/// Filters in the order they are undone.
#[derive(Default)]
pub struct Chain(Vec<Stage>);

type Pull<'a> = &'a mut dyn FnMut(&mut [u8]) -> io::Result<usize>;

impl Chain {
    pub fn new(kinds: &[(Kind, u32)]) -> Self {
        Self(kinds.iter().map(|&(k, ip)| Stage::new(k, ip)).collect())
    }

    pub fn read(&mut self, out: &mut [u8], base: Pull) -> io::Result<usize> {
        pull(&mut self.0, out, base)
    }

    /// Nothing decoded is waiting inside a filter.
    pub fn empty(&self) -> bool {
        self.0.iter().all(|s| s.start == s.buf.len())
    }

    pub fn save(&self, s: &mut Saver) {
        s.u8(self.0.len() as u8);
        for st in &self.0 {
            st.save(s);
        }
    }

    pub fn load(l: &mut Loader) -> io::Result<Self> {
        let n = l.u8()?;
        Ok(Self((0..n).map(|_| Stage::load(l)).collect::<io::Result<_>>()?))
    }
}

fn pull(stages: &mut [Stage], out: &mut [u8], base: Pull) -> io::Result<usize> {
    let Some((last, rest)) = stages.split_last_mut() else { return base(out) };
    if out.is_empty() {
        return Ok(0);
    }
    loop {
        if last.start < last.ready {
            let n = out.len().min(last.ready - last.start);
            out[..n].copy_from_slice(&last.buf[last.start..last.start + n]);
            last.start += n;
            return Ok(n);
        }
        if last.ended {
            return Ok(0);
        }
        last.buf.drain(..last.start);
        last.ready -= last.start;
        last.start = 0;
        let had = last.buf.len();
        last.buf.resize(had + CHUNK, 0);
        let n = pull(rest, &mut last.buf[had..], base)?;
        last.buf.truncate(had + n);
        if n == 0 {
            // The last few bytes are too short to hold a branch.
            last.ended = true;
            last.ready = last.buf.len();
        } else {
            last.apply();
        }
    }
}
