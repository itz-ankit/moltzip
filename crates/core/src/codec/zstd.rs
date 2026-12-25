//! Zstandard (RFC 8878). Between two blocks of a frame, the state is the
//! window, three repeat offsets and the entropy tables, so a frame can be
//! left and picked up again at any block, unlike with the reference library.

use super::{Decoder, Loader, Saver, Src, bad, cut_short, unsupported};
use std::io;

const BLOCK_MAX: usize = 128 << 10;
const MAX_WINDOW: u64 = 1 << 30;

pub struct Zstd {
    src: Src,
    frame: Option<Frame>,
    frames: u64,
    done: bool,
    packed: Vec<u8>,
    lits: Vec<u8>,
}

struct Frame {
    /// A sliding buffer: the window, then what the last block made.
    buf: Vec<u8>,
    end: usize,
    sent: usize,
    window: usize,
    made: u64,
    size: Option<u64>,
    checksum: bool,
    last: bool,
    hash: Xxh64,
    reps: [u32; 3],
    huf: Option<Huffman>,
    ll: Option<Fse>,
    of: Option<Fse>,
    ml: Option<Fse>,
}

fn damaged() -> io::Error {
    bad("the zstd data is damaged")
}

impl Zstd {
    pub fn new(src: Src) -> Self {
        Self { src, frame: None, frames: 0, done: false, packed: Vec::new(), lits: Vec::new() }
    }

    pub fn load(src: Src, l: &mut Loader) -> io::Result<Self> {
        let mut z = Self::new(src);
        z.frames = l.u64()?;
        z.done = l.u8()? != 0;
        if l.u8()? != 0 {
            let window = l.u64()? as usize;
            let made = l.u64()?;
            let size = l.u64()?;
            let mut f = Frame::new(window, (size != u64::MAX).then_some(size))?;
            f.made = made;
            f.checksum = l.u8()? != 0;
            f.last = l.u8()? != 0;
            for v in &mut f.hash.v {
                *v = l.u64()?;
            }
            f.hash.buf = l.bytes()?.try_into().map_err(|_| damaged())?;
            f.hash.len = l.u64()?;
            for r in &mut f.reps {
                *r = l.u32()?;
            }
            if l.u8()? != 0 {
                let bits = l.u8()? as u32;
                let t = l.bytes()?;
                if bits > 11 || t.len() != 2 << bits {
                    return Err(damaged());
                }
                f.huf = Some(Huffman { bits, table: t.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect() });
            }
            for t in [&mut f.ll, &mut f.of, &mut f.ml] {
                if l.u8()? != 0 {
                    let log = l.u8()? as u32;
                    let b = l.bytes()?;
                    if log > 9 || b.len() != 4 << log {
                        return Err(damaged());
                    }
                    let table = b
                        .chunks_exact(4)
                        .map(|c| Cell { base: u16::from_le_bytes([c[0], c[1]]), sym: c[2], bits: c[3] })
                        .collect();
                    *t = Some(Fse { log, table });
                }
            }
            let w = l.bytes()?;
            if w.len() > f.buf.len() {
                return Err(damaged());
            }
            f.buf[..w.len()].copy_from_slice(w);
            (f.end, f.sent) = (w.len(), w.len());
            z.frame = Some(f);
        }
        Ok(z)
    }

    /// Reads a frame header, past skippable frames. False at the end.
    fn header(&mut self) -> io::Result<bool> {
        loop {
            if self.frames > 0 {
                // Some tools pad the file with zeros.
                self.src.fill(1)?;
                while self.src.available().first() == Some(&0) {
                    self.src.consume(1);
                    self.src.fill(1)?;
                }
            }
            if self.src.at_end()? {
                return if self.frames > 0 { Ok(false) } else { Err(cut_short()) };
            }
            let magic = u32::from_le_bytes(self.src.array()?);
            if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
                let mut left = u32::from_le_bytes(self.src.array()?) as usize;
                while left > 0 {
                    if self.src.at_end()? {
                        return Err(cut_short());
                    }
                    let n = left.min(self.src.available().len());
                    self.src.consume(n);
                    left -= n;
                }
                continue;
            }
            if magic != 0xFD2F_B528 {
                return Err(bad("unexpected data where a zstd frame should start"));
            }
            let d = self.src.byte()?;
            let single = d & 0x20 != 0;
            if d & 8 != 0 {
                return Err(damaged());
            }
            let mut window = 0u64;
            if !single {
                let w = self.src.byte()? as u64;
                let base = 1u64 << (10 + (w >> 3));
                window = base + base / 8 * (w & 7);
            }
            let mut id = [0u8; 4];
            self.src.exact(&mut id[..[0, 1, 2, 4][d as usize & 3]])?;
            if id != [0; 4] {
                return Err(unsupported("this zstd file needs a dictionary"));
            }
            let mut fcs = [0u8; 8];
            let n = match d >> 6 {
                0 => single as usize,
                k => 1 << k,
            };
            self.src.exact(&mut fcs[..n])?;
            let mut size = u64::from_le_bytes(fcs);
            if n == 2 {
                size += 256;
            }
            let size = (n > 0).then_some(size);
            if single {
                window = size.unwrap();
            }
            if window > MAX_WINDOW {
                // A small file may declare a big window it can never fill.
                match size {
                    Some(s) if s <= MAX_WINDOW => window = s,
                    _ => return Err(unsupported("this zstd file needs a window over 1 GB")),
                }
            }
            let mut f = Frame::new(size.map_or(window, |s| window.min(s)) as usize, size)?;
            f.checksum = d & 4 != 0;
            self.frame = Some(f);
            self.frames += 1;
            return Ok(true);
        }
    }

    fn block(&mut self) -> io::Result<()> {
        let f = self.frame.as_mut().unwrap();
        let h: [u8; 3] = self.src.array()?;
        let h = u32::from_le_bytes([h[0], h[1], h[2], 0]);
        f.last = h & 1 != 0;
        let size = (h >> 3) as usize;
        if size > BLOCK_MAX {
            return Err(damaged());
        }
        f.make_room();
        let start = f.end;
        match (h >> 1) & 3 {
            0 => {
                self.src.exact(&mut f.buf[start..start + size])?;
                f.end += size;
            }
            1 => {
                let b = self.src.byte()?;
                f.buf[start..start + size].fill(b);
                f.end += size;
            }
            2 => {
                self.packed.resize(size, 0);
                self.src.exact(&mut self.packed)?;
                f.compressed(&self.packed, &mut self.lits)?;
            }
            _ => return Err(damaged()),
        }
        f.made += (f.end - start) as u64;
        if f.checksum {
            f.hash.update(&f.buf[start..f.end]);
        }
        if f.last {
            if f.size.is_some_and(|s| s != f.made) {
                return Err(damaged());
            }
            if f.checksum && u32::from_le_bytes(self.src.array()?) != f.hash.finish() as u32 {
                return Err(bad("a zstd checksum does not match; the archive is damaged"));
            }
        }
        Ok(())
    }
}

impl Decoder for Zstd {
    fn read(&mut self, out: &mut [u8], stop: bool) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut fresh = false;
        loop {
            if self.done {
                return Ok(0);
            }
            let Some(f) = &mut self.frame else {
                self.done = !self.header()?;
                continue;
            };
            if f.sent < f.end {
                let n = out.len().min(f.end - f.sent);
                out[..n].copy_from_slice(&f.buf[f.sent..f.sent + n]);
                f.sent += n;
                return Ok(n);
            }
            if f.last {
                self.frame = None;
                continue;
            }
            if stop && !fresh && f.made > 0 {
                return Ok(0);
            }
            fresh = true;
            self.block()?;
        }
    }
    fn finished(&self) -> bool {
        self.done
    }
    fn at_point(&self) -> bool {
        self.frame.as_ref().is_none_or(|f| f.sent == f.end)
    }
    fn consumed(&self) -> u64 {
        self.src.pos()
    }
    fn save(&self, s: &mut Saver) {
        s.u64(self.frames);
        s.u8(self.done as u8);
        let Some(f) = &self.frame else {
            s.u8(0);
            return;
        };
        s.u8(1);
        s.u64(f.window as u64);
        s.u64(f.made);
        s.u64(f.size.unwrap_or(u64::MAX));
        s.u8(f.checksum as u8);
        s.u8(f.last as u8);
        for v in f.hash.v {
            s.u64(v);
        }
        s.bytes(&f.hash.buf);
        s.u64(f.hash.len);
        for r in f.reps {
            s.u32(r);
        }
        s.u8(f.huf.is_some() as u8);
        if let Some(h) = &f.huf {
            s.u8(h.bits as u8);
            s.bytes(&h.table.iter().flat_map(|e| e.to_le_bytes()).collect::<Vec<_>>());
        }
        for t in [&f.ll, &f.of, &f.ml] {
            s.u8(t.is_some() as u8);
            if let Some(t) = t {
                s.u8(t.log as u8);
                let b: Vec<u8> = t.table.iter().flat_map(|c| [c.base as u8, (c.base >> 8) as u8, c.sym, c.bits]).collect();
                s.bytes(&b);
            }
        }
        s.bytes(&f.buf[f.end - f.window.min(f.end)..f.end]);
    }
}

impl Frame {
    fn new(window: usize, size: Option<u64>) -> io::Result<Self> {
        if window as u64 > MAX_WINDOW {
            return Err(damaged());
        }
        // Room to run a while before the window has to be moved down.
        let slide = window.clamp(1 << 20, 32 << 20);
        let slide = size.map_or(slide, |s| slide.min(s.max(1024) as usize));
        Ok(Self {
            buf: vec![0; window + slide + BLOCK_MAX],
            end: 0,
            sent: 0,
            window,
            made: 0,
            size,
            checksum: false,
            last: false,
            hash: Xxh64::default(),
            reps: [1, 4, 8],
            huf: None,
            ll: None,
            of: None,
            ml: None,
        })
    }

    fn make_room(&mut self) {
        if self.end + BLOCK_MAX > self.buf.len() {
            let keep = self.window.min(self.end);
            self.buf.copy_within(self.end - keep..self.end, 0);
            self.end = keep;
            self.sent = keep;
        }
    }

    fn compressed(&mut self, b: &[u8], lits: &mut Vec<u8>) -> io::Result<()> {
        let used = self.literals(b, lits)?;
        let mut b = &b[used..];
        let mut next = || -> io::Result<u8> {
            let (&x, r) = b.split_first().ok_or_else(damaged)?;
            b = r;
            Ok(x)
        };
        let n0 = next()? as usize;
        let count = match n0 {
            0..128 => n0,
            128..255 => ((n0 - 128) << 8) + next()? as usize,
            _ => next()? as usize + ((next()? as usize) << 8) + 0x7F00,
        };
        let block_start = self.end;
        let mut lit = 0;
        if count > 0 {
            let modes = next()?;
            if modes & 3 != 0 {
                return Err(damaged());
            }
            sequence_table(&mut self.ll, modes >> 6, &mut b, 9, 35, &LL_DEFAULT, 6)?;
            sequence_table(&mut self.of, modes >> 4 & 3, &mut b, 8, 31, &OF_DEFAULT, 5)?;
            sequence_table(&mut self.ml, modes >> 2 & 3, &mut b, 9, 52, &ML_DEFAULT, 6)?;
            let (ll, of, ml) = (self.ll.as_ref().unwrap(), self.of.as_ref().unwrap(), self.ml.as_ref().unwrap());
            let mut r = Back::new(b)?;
            let mut ls = r.bits(ll.log) as usize;
            let mut os = r.bits(of.log) as usize;
            let mut ms = r.bits(ml.log) as usize;
            let limit = block_start + BLOCK_MAX;
            for i in 0..count {
                let (lc, oc, mc) = (ll.table[ls], of.table[os], ml.table[ms]);
                let ov = (1u64 << oc.sym) + r.bits(oc.sym as u32);
                let (mbase, mbits) = ML[mc.sym as usize];
                let mlen = mbase as usize + r.bits(mbits as u32) as usize;
                let (lbase, lbits) = LL[lc.sym as usize];
                let llen = lbase as usize + r.bits(lbits as u32) as usize;
                if i + 1 < count {
                    ls = lc.base as usize + r.bits(lc.bits as u32) as usize;
                    ms = mc.base as usize + r.bits(mc.bits as u32) as usize;
                    os = oc.base as usize + r.bits(oc.bits as u32) as usize;
                }
                if r.over() {
                    return Err(damaged());
                }
                let reps = &mut self.reps;
                let offset = if ov > 3 {
                    *reps = [(ov - 3) as u32, reps[0], reps[1]];
                    reps[0]
                } else {
                    let k = ov as usize - 1 + (llen == 0) as usize;
                    let v = if k == 3 { reps[0].wrapping_sub(1) } else { reps[k] };
                    match k {
                        0 => {}
                        1 => *reps = [v, reps[0], reps[2]],
                        _ => *reps = [v, reps[0], reps[1]],
                    }
                    v
                } as usize;
                let end = self.end;
                if lit + llen > lits.len() || end + llen + mlen > limit {
                    return Err(damaged());
                }
                if llen <= 16 && lit + 16 <= lits.len() && end + 16 <= self.buf.len() {
                    self.buf[end..end + 16].copy_from_slice(&lits[lit..lit + 16]);
                } else {
                    self.buf[end..end + llen].copy_from_slice(&lits[lit..lit + llen]);
                }
                lit += llen;
                let to = end + llen;
                if offset == 0 || offset > to || offset > self.window.max(1) {
                    return Err(damaged());
                }
                let from = to - offset;
                if offset >= 16 && mlen <= 16 && to + 16 <= self.buf.len() {
                    let t: [u8; 16] = self.buf[from..from + 16].try_into().unwrap();
                    self.buf[to..to + 16].copy_from_slice(&t);
                } else if offset >= mlen {
                    self.buf.copy_within(from..from + mlen, to);
                } else {
                    for i in 0..mlen {
                        self.buf[to + i] = self.buf[from + i];
                    }
                }
                self.end = to + mlen;
            }
            if !r.empty() {
                return Err(damaged());
            }
        } else if !b.is_empty() {
            return Err(damaged());
        }
        let rest = &lits[lit..];
        if self.end + rest.len() > block_start + BLOCK_MAX {
            return Err(damaged());
        }
        self.buf[self.end..self.end + rest.len()].copy_from_slice(rest);
        self.end += rest.len();
        Ok(())
    }

    /// Decodes the literals section; returns its length.
    fn literals(&mut self, b: &[u8], out: &mut Vec<u8>) -> io::Result<usize> {
        out.clear();
        let at = |i: usize| b.get(i).map(|&x| x as u64).ok_or_else(damaged);
        let kind = at(0)? & 3;
        let sf = at(0)? >> 2 & 3;
        if kind < 2 {
            let (size, head) = match sf {
                0 | 2 => (at(0)? >> 3, 1),
                1 => (at(0)? >> 4 | at(1)? << 4, 2),
                _ => (at(0)? >> 4 | at(1)? << 4 | at(2)? << 12, 3),
            };
            let size = size as usize;
            if size > BLOCK_MAX {
                return Err(damaged());
            }
            if kind == 1 {
                out.resize(size, at(head)? as u8);
                return Ok(head + 1);
            }
            out.extend_from_slice(b.get(head..head + size).ok_or_else(damaged)?);
            return Ok(head + size);
        }
        let (head, width) = [(3, 10), (3, 10), (4, 14), (5, 18)][sf as usize];
        let mut v = 0u64;
        for i in 0..head {
            v |= at(i)? << (8 * i);
        }
        let mask = (1u64 << width) - 1;
        let size = (v >> 4 & mask) as usize;
        let packed = (v >> (4 + width) & mask) as usize;
        if size > BLOCK_MAX {
            return Err(damaged());
        }
        let mut s = b.get(head..head + packed).ok_or_else(damaged)?;
        if kind == 2 {
            let (h, used) = Huffman::parse(s)?;
            self.huf = Some(h);
            s = &s[used..];
        }
        let huf = self.huf.as_ref().ok_or_else(damaged)?;
        out.resize(size, 0);
        if sf == 0 {
            huf.stream(s, out)?;
        } else {
            if s.len() < 6 {
                return Err(damaged());
            }
            let (jump, mut data) = s.split_at(6);
            let each = size.div_ceil(4);
            let mut parts = out.chunks_mut(each.max(1));
            for i in 0..4 {
                let part = parts.next().unwrap_or_default();
                let len = if i < 3 { u16::from_le_bytes([jump[2 * i], jump[2 * i + 1]]) as usize } else { data.len() };
                if len > data.len() {
                    return Err(damaged());
                }
                let (a, rest) = data.split_at(len);
                huf.stream(a, part)?;
                data = rest;
            }
        }
        Ok(head + packed)
    }
}

/// Reads bits from the end of a slice towards its start.
struct Back<'a> {
    b: &'a [u8],
    /// Bits left; negative once more were taken than there were.
    left: isize,
}

impl<'a> Back<'a> {
    fn new(b: &'a [u8]) -> io::Result<Self> {
        let last = *b.last().ok_or_else(damaged)?;
        if last == 0 {
            return Err(damaged());
        }
        Ok(Self { b, left: b.len() as isize * 8 - last.leading_zeros() as isize - 1 })
    }

    /// The next `n` (up to 56) bits without taking them; zeros past the end.
    #[inline(always)]
    fn peek(&self, n: u32) -> u64 {
        let from = self.left - n as isize;
        if from >= 0 {
            let byte = from as usize / 8;
            let w = if let Some(c) = self.b.get(byte..byte + 8) {
                u64::from_le_bytes(c.try_into().unwrap())
            } else {
                let mut t = [0u8; 8];
                let r = &self.b[byte..];
                t[..r.len()].copy_from_slice(r);
                u64::from_le_bytes(t)
            };
            w >> (from % 8) & ((1u64 << n) - 1)
        } else {
            self.peek_past(n)
        }
    }

    #[cold]
    fn peek_past(&self, n: u32) -> u64 {
        let have = self.left.max(0) as u32;
        if have == 0 || n - have >= 64 { 0 } else { self.peek(have) << (n - have) }
    }

    #[inline(always)]
    fn bits(&mut self, n: u32) -> u64 {
        let v = self.peek(n);
        self.left -= n as isize;
        v
    }

    fn over(&self) -> bool {
        self.left < 0
    }
    fn empty(&self) -> bool {
        self.left == 0
    }
}

struct Huffman {
    bits: u32,
    /// symbol << 8 | length
    table: Vec<u16>,
}

impl Huffman {
    fn parse(b: &[u8]) -> io::Result<(Self, usize)> {
        let head = *b.first().ok_or_else(damaged)? as usize;
        let mut w: Vec<u8> = Vec::with_capacity(256);
        let used;
        if head >= 128 {
            let n = head - 127;
            used = 1 + n.div_ceil(2);
            for &x in b.get(1..used).ok_or_else(damaged)? {
                w.extend([x >> 4, x & 15]);
            }
            w.truncate(n);
        } else {
            used = 1 + head;
            let mut d = b.get(1..used).ok_or_else(damaged)?;
            let t = Fse::parse(&mut d, 6, 255)?;
            let mut r = Back::new(d)?;
            let mut s = [r.bits(t.log) as usize, r.bits(t.log) as usize];
            if r.over() {
                return Err(damaged());
            }
            let mut i = 0;
            loop {
                let c = t.table[s[i]];
                w.push(c.sym);
                s[i] = c.base as usize + r.bits(c.bits as u32) as usize;
                i ^= 1;
                if r.over() {
                    w.push(t.table[s[i]].sym);
                    break;
                }
                if w.len() > 254 {
                    return Err(damaged());
                }
            }
        }
        // The last weight is whatever completes the tree.
        if w.iter().any(|&x| x > 12) || w.len() > 255 {
            return Err(damaged());
        }
        let sum: u32 = w.iter().filter(|x| **x > 0).map(|&x| 1u32 << (x - 1)).sum();
        if sum == 0 {
            return Err(damaged());
        }
        let bits = 32 - sum.leading_zeros();
        let left = (1u32 << bits) - sum;
        if bits > 11 || !left.is_power_of_two() {
            return Err(damaged());
        }
        w.push(left.trailing_zeros() as u8 + 1);
        let mut table = Vec::with_capacity(1 << bits);
        for weight in 1..=bits as u8 {
            for (s, _) in w.iter().enumerate().filter(|(_, x)| **x == weight) {
                let e = (s as u16) << 8 | (bits as u16 + 1 - weight as u16);
                table.resize(table.len() + (1 << (weight - 1)), e);
            }
        }
        if table.len() != 1 << bits {
            return Err(damaged());
        }
        Ok((Self { bits, table }, used))
    }

    fn stream(&self, b: &[u8], out: &mut [u8]) -> io::Result<()> {
        let mut r = Back::new(b)?;
        let mask = self.table.len() - 1;
        let mut chunks = out.chunks_exact_mut(4);
        for c in &mut chunks {
            // Four symbols are at most 44 bits.
            let v = r.peek(44);
            let mut used = 0;
            for o in c {
                let e = self.table[(v >> (44 - used - self.bits)) as usize & mask];
                *o = (e >> 8) as u8;
                used += e as u32 & 0xFF;
            }
            r.left -= used as isize;
        }
        for o in chunks.into_remainder() {
            let e = self.table[r.peek(self.bits) as usize & mask];
            *o = (e >> 8) as u8;
            r.left -= e as isize & 0xFF;
        }
        if r.empty() { Ok(()) } else { Err(damaged()) }
    }
}

#[derive(Clone, Copy)]
struct Cell {
    base: u16,
    sym: u8,
    bits: u8,
}

struct Fse {
    log: u32,
    table: Vec<Cell>,
}

impl Fse {
    fn build(probs: &[i16], log: u32) -> Self {
        let size = 1usize << log;
        let mut syms = vec![0u8; size];
        let mut high = size;
        for (s, _) in probs.iter().enumerate().filter(|(_, p)| **p < 0) {
            high -= 1;
            syms[high] = s as u8;
        }
        let step = (size >> 1) + (size >> 3) + 3;
        let mut p = 0;
        for (s, &n) in probs.iter().enumerate() {
            for _ in 0..n.max(0) {
                syms[p] = s as u8;
                loop {
                    p = (p + step) & (size - 1);
                    if p < high {
                        break;
                    }
                }
            }
        }
        let mut next: Vec<u32> = probs.iter().map(|p| p.unsigned_abs() as u32).collect();
        let table = syms
            .iter()
            .map(|&s| {
                let n = next[s as usize];
                next[s as usize] += 1;
                let bits = log - (31 - n.leading_zeros());
                Cell { base: ((n << bits) - size as u32) as u16, sym: s, bits: bits as u8 }
            })
            .collect();
        Self { log, table }
    }

    /// Reads a table description and moves `b` past it.
    fn parse(b: &mut &[u8], max_log: u32, max_sym: usize) -> io::Result<Self> {
        let mut at = 0usize;
        let data = *b;
        let peek = |at: usize, n: u32| -> u32 {
            let mut t = [0u8; 4];
            let from = (at / 8).min(data.len());
            let r = &data[from..data.len().min(from + 4)];
            t[..r.len()].copy_from_slice(r);
            u32::from_le_bytes(t) >> (at % 8) & ((1 << n) - 1)
        };
        let log = peek(at, 4) + 5;
        at += 4;
        if log > max_log {
            return Err(damaged());
        }
        let mut left = 1i32 << log;
        let mut probs: Vec<i16> = Vec::new();
        while left > 0 {
            let n = 32 - (left as u32 + 1).leading_zeros();
            let mut v = peek(at, n);
            let low = (1u32 << (n - 1)) - 1;
            let small = (1u32 << n) - 1 - (left as u32 + 1);
            if v & low < small {
                v &= low;
                at += n as usize - 1;
            } else {
                if v > low {
                    v -= small;
                }
                at += n as usize;
            }
            let p = v as i32 - 1;
            left -= p.abs();
            probs.push(p as i16);
            if p == 0 {
                loop {
                    let r = peek(at, 2);
                    at += 2;
                    probs.resize(probs.len() + r as usize, 0);
                    if r != 3 {
                        break;
                    }
                    if probs.len() > max_sym + 1 {
                        return Err(damaged());
                    }
                }
            }
            if probs.len() > max_sym + 1 {
                return Err(damaged());
            }
        }
        if left != 0 || at.div_ceil(8) > data.len() {
            return Err(damaged());
        }
        *b = &data[at.div_ceil(8)..];
        Ok(Self::build(&probs, log))
    }
}

fn sequence_table(
    t: &mut Option<Fse>,
    mode: u8,
    b: &mut &[u8],
    max_log: u32,
    max_sym: usize,
    default: &[i16],
    default_log: u32,
) -> io::Result<()> {
    match mode {
        0 => *t = Some(Fse::build(default, default_log)),
        1 => {
            let (&s, rest) = b.split_first().ok_or_else(damaged)?;
            *b = rest;
            if s as usize > max_sym {
                return Err(damaged());
            }
            *t = Some(Fse { log: 0, table: vec![Cell { base: 0, sym: s, bits: 0 }] });
        }
        2 => *t = Some(Fse::parse(b, max_log, max_sym)?),
        _ if t.is_none() => return Err(damaged()),
        _ => {}
    }
    Ok(())
}

const LL_DEFAULT: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
];
const OF_DEFAULT: [i16; 29] =
    [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];
const ML_DEFAULT: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

/// (base, extra bits) of literal length codes, then match length codes.
static LL: [(u32, u8); 36] = {
    let mut t = [(0u32, 0u8); 36];
    let bits = [1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let mut i = 0;
    while i < 16 {
        t[i] = (i as u32, 0);
        i += 1;
    }
    let mut base = 16;
    while i < 36 {
        t[i] = (base, bits[i - 16]);
        base += 1 << bits[i - 16];
        i += 1;
    }
    t
};
static ML: [(u32, u8); 53] = {
    let mut t = [(0u32, 0u8); 53];
    let bits = [1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let mut i = 0;
    while i < 32 {
        t[i] = (i as u32 + 3, 0);
        i += 1;
    }
    let mut base = 35;
    while i < 53 {
        t[i] = (base, bits[i - 32]);
        base += 1 << bits[i - 32];
        i += 1;
    }
    t
};

struct Xxh64 {
    v: [u64; 4],
    buf: [u8; 32],
    len: u64,
}

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

impl Default for Xxh64 {
    fn default() -> Self {
        Self { v: [P1.wrapping_add(P2), P2, 0, 0u64.wrapping_sub(P1)], buf: [0; 32], len: 0 }
    }
}

fn round(a: u64, w: u64) -> u64 {
    a.wrapping_add(w.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
}

impl Xxh64 {
    fn stripe(v: &mut [u64; 4], b: &[u8]) {
        for (v, w) in v.iter_mut().zip(b.chunks_exact(8)) {
            *v = round(*v, u64::from_le_bytes(w.try_into().unwrap()));
        }
    }

    fn update(&mut self, mut b: &[u8]) {
        let at = (self.len % 32) as usize;
        self.len += b.len() as u64;
        if at > 0 {
            let n = b.len().min(32 - at);
            self.buf[at..at + n].copy_from_slice(&b[..n]);
            b = &b[n..];
            if at + n < 32 {
                return;
            }
            Self::stripe(&mut self.v, &self.buf);
        }
        let mut c = b.chunks_exact(32);
        for s in &mut c {
            Self::stripe(&mut self.v, s);
        }
        self.buf[..c.remainder().len()].copy_from_slice(c.remainder());
    }

    fn finish(&self) -> u64 {
        let v = self.v;
        let mut h = if self.len >= 32 {
            let mut h = v[0]
                .rotate_left(1)
                .wrapping_add(v[1].rotate_left(7))
                .wrapping_add(v[2].rotate_left(12))
                .wrapping_add(v[3].rotate_left(18));
            for x in v {
                h = (h ^ round(0, x)).wrapping_mul(P1).wrapping_add(P4);
            }
            h
        } else {
            P5
        };
        h = h.wrapping_add(self.len);
        let tail = &self.buf[..(self.len % 32) as usize];
        let mut c = tail.chunks_exact(8);
        for w in &mut c {
            h = (h ^ round(0, u64::from_le_bytes(w.try_into().unwrap()))).rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        }
        let mut r = c.remainder();
        if r.len() >= 4 {
            let w = u32::from_le_bytes(r[..4].try_into().unwrap()) as u64;
            h = (h ^ w.wrapping_mul(P1)).rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
            r = &r[4..];
        }
        for &x in r {
            h = (h ^ (x as u64).wrapping_mul(P5)).rotate_left(11).wrapping_mul(P1);
        }
        h = (h ^ h >> 33).wrapping_mul(P2);
        h = (h ^ h >> 29).wrapping_mul(P3);
        h ^ h >> 32
    }
}
