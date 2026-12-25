//! The xz container: streams of independent blocks, each LZMA2 with
//! optional filters and a check value, then an index that must agree.

use super::filter::{Chain, Kind};
use super::lzma::{Lzma2, lzma2_dict};
use super::{Crc32, Decoder, Loader, Saver, Src, bad, unsupported};
use std::io;

pub struct Xz {
    src: Src,
    phase: Phase,
    check: u8,
    /// (unpadded size, uncompressed size) of each block, checked against the index.
    blocks: Vec<(u64, u64)>,
    streams: u64,
}

enum Phase {
    StreamStart,
    BlockStart,
    Block(Box<Block>),
    Done,
}

struct Block {
    lzma: Lzma2,
    chain: Chain,
    check: Check,
    start: u64,
    made: u64,
    packed: Option<u64>,
    unpacked: Option<u64>,
}

enum Check {
    None,
    Crc32(Crc32),
    Crc64(u64),
    Sha256(Box<Sha256>),
    /// A check type this version doesn't know: skipped, as xz does.
    Unknown,
}

const CHECK_SIZES: [usize; 16] = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64];

impl Xz {
    pub fn new(src: Src) -> Self {
        Self { src, phase: Phase::StreamStart, check: 0, blocks: Vec::new(), streams: 0 }
    }

    pub fn load(src: Src, l: &mut Loader) -> io::Result<Self> {
        let mut x = Self::new(src);
        x.check = l.u8()? & 15;
        x.streams = l.u64()?;
        let n = l.u64()?;
        for _ in 0..n {
            x.blocks.push((l.u64()?, l.u64()?));
        }
        x.phase = match l.u8()? {
            0 => Phase::StreamStart,
            1 => Phase::BlockStart,
            2 => {
                let (start, made, packed, unpacked) = (l.u64()?, l.u64()?, l.u64()?, l.u64()?);
                let check = match l.u8()? {
                    0 => Check::None,
                    1 => Check::Crc32(Crc32::resume(l.u32()?, l.u64()?)),
                    2 => Check::Crc64(l.u64()?),
                    3 => Check::Sha256(Box::new(Sha256::load(l)?)),
                    _ => Check::Unknown,
                };
                let known = |v: u64| (v != u64::MAX).then_some(v);
                Phase::Block(Box::new(Block {
                    chain: Chain::load(l)?,
                    lzma: Lzma2::load(l)?,
                    check,
                    start,
                    made,
                    packed: known(packed),
                    unpacked: known(unpacked),
                }))
            }
            _ => Phase::Done,
        };
        Ok(x)
    }

    fn stream_start(&mut self) -> io::Result<Phase> {
        if self.streams > 0 {
            // Streams may be separated by zeros, in fours.
            loop {
                self.src.fill(1)?;
                let zeros = self.src.available().iter().take_while(|&&b| b == 0).count();
                if zeros == 0 {
                    break;
                }
                self.src.consume(zeros);
            }
            if self.src.at_end()? {
                return Ok(Phase::Done);
            }
        }
        let h: [u8; 12] = self.src.array()?;
        if h[..6] != [0xFD, b'7', b'z', b'X', b'Z', 0] || h[6] != 0 || h[7] > 15 {
            return Err(bad("unexpected data where an xz stream should start"));
        }
        if crc32fast::hash(&h[6..8]) != u32::from_le_bytes(h[8..].try_into().unwrap()) {
            return Err(bad("the xz header is damaged"));
        }
        self.check = h[7];
        self.blocks.clear();
        self.streams += 1;
        Ok(Phase::BlockStart)
    }

    fn block_start(&mut self) -> io::Result<Phase> {
        let start = self.src.pos();
        let size = self.src.byte()?;
        if size == 0 {
            self.index(start)?;
            return Ok(Phase::StreamStart);
        }
        let mut h = vec![0u8; (size as usize + 1) * 4];
        h[0] = size;
        self.src.exact(&mut h[1..])?;
        let (body, crc) = h.split_at(h.len() - 4);
        if crc32fast::hash(body) != u32::from_le_bytes(crc.try_into().unwrap()) {
            return Err(bad("an xz block header is damaged"));
        }
        let flags = body[1];
        if flags & 0x3C != 0 {
            return Err(unsupported("this xz file uses options this version does not know"));
        }
        let mut b = &body[2..];
        let packed = if flags & 0x40 != 0 { Some(vli(&mut b)?) } else { None };
        let unpacked = if flags & 0x80 != 0 { Some(vli(&mut b)?) } else { None };
        let mut kinds = Vec::new();
        let mut dict = None;
        for i in 0..=flags & 3 {
            let id = vli(&mut b)?;
            let n = vli(&mut b)? as usize;
            if n > b.len() {
                return Err(bad("an xz block header is damaged"));
            }
            let (props, rest) = b.split_at(n);
            b = rest;
            let last = i == flags & 3;
            if last != (id == 0x21) {
                return Err(unsupported("this xz file uses a filter this version does not know"));
            }
            if id == 0x21 {
                dict = Some(lzma2_dict(*props.first().ok_or_else(|| bad("an xz block header is damaged"))?)?);
                continue;
            }
            let ip = if props.len() == 4 { u32::from_le_bytes(props.try_into().unwrap()) } else { 0 };
            kinds.push(match id {
                3 if props.len() == 1 => (Kind::Delta(props[0]), 0),
                4 => (Kind::X86, ip),
                5 => (Kind::Ppc, ip),
                7 => (Kind::Arm, ip),
                8 => (Kind::ArmThumb, ip),
                9 => (Kind::Sparc, ip),
                10 => (Kind::Arm64, ip),
                _ => return Err(unsupported("this xz file uses a filter this version does not know")),
            });
        }
        kinds.reverse();
        Ok(Phase::Block(Box::new(Block {
            lzma: Lzma2::new(dict.unwrap(), unpacked)?,
            chain: Chain::new(&kinds),
            check: match self.check {
                0 => Check::None,
                1 => Check::Crc32(Crc32::default()),
                4 => Check::Crc64(!0),
                10 => Check::Sha256(Box::default()),
                _ => Check::Unknown,
            },
            start,
            made: 0,
            packed: packed.map(|p| p + h.len() as u64),
            unpacked,
        })))
    }

    fn block_end(&mut self) -> io::Result<()> {
        let Phase::Block(b) = &mut self.phase else { unreachable!() };
        let len = self.src.pos() - b.start;
        if b.packed.is_some_and(|p| p != len) || b.unpacked.is_some_and(|u| u != b.made) {
            return Err(bad("an xz block has the wrong size"));
        }
        for _ in 0..len.wrapping_neg() & 3 {
            if self.src.byte()? != 0 {
                return Err(bad("the xz data is damaged"));
            }
        }
        let mut stored = [0u8; 64];
        let n = CHECK_SIZES[self.check as usize];
        self.src.exact(&mut stored[..n])?;
        let ok = match &b.check {
            Check::None | Check::Unknown => true,
            Check::Crc32(c) => stored[..4] == c.value().to_le_bytes(),
            Check::Crc64(c) => stored[..8] == (!c).to_le_bytes(),
            Check::Sha256(h) => stored[..32] == h.finish(),
        };
        if !ok {
            return Err(bad("an xz checksum does not match; the archive is damaged"));
        }
        self.blocks.push((len + n as u64, b.made));
        self.phase = Phase::BlockStart;
        Ok(())
    }

    /// Reads the index and footer. Its indicator byte is already taken.
    fn index(&mut self, start: u64) -> io::Result<()> {
        let mut raw = vec![0u8];
        let count = self.index_vli(&mut raw)?;
        let mut same = count == self.blocks.len() as u64;
        for i in 0..if same { count } else { 0 } {
            let r = (self.index_vli(&mut raw)?, self.index_vli(&mut raw)?);
            same &= r == self.blocks[i as usize];
        }
        if !same {
            return Err(bad("the xz index does not match the data"));
        }
        while raw.len() % 4 != 0 {
            raw.push(self.src.byte()?);
        }
        let crc = u32::from_le_bytes(self.src.array()?);
        let size = self.src.pos() - start;
        let f: [u8; 12] = self.src.array()?;
        if crc != crc32fast::hash(&raw)
            || f[10..] != *b"YZ"
            || crc32fast::hash(&f[4..10]) != u32::from_le_bytes(f[..4].try_into().unwrap())
            || (u32::from_le_bytes(f[4..8].try_into().unwrap()) as u64 + 1) * 4 != size
            || f[8..10] != [0, self.check]
        {
            return Err(bad("the xz index is damaged"));
        }
        Ok(())
    }

    fn index_vli(&mut self, raw: &mut Vec<u8>) -> io::Result<u64> {
        let at = raw.len();
        loop {
            let b = self.src.byte()?;
            raw.push(b);
            if b & 0x80 == 0 || raw.len() - at >= 9 {
                return vli(&mut &raw[at..]);
            }
        }
    }
}

fn vli(b: &mut &[u8]) -> io::Result<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let (&x, rest) = b.split_first().ok_or_else(|| bad("an xz header is damaged"))?;
        *b = rest;
        v |= (x as u64 & 0x7F) << (7 * i);
        if x & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(bad("an xz header is damaged"))
}

impl Decoder for Xz {
    fn read(&mut self, out: &mut [u8], _stop: bool) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.phase {
                Phase::Done => return Ok(0),
                Phase::StreamStart => self.phase = self.stream_start()?,
                Phase::BlockStart => self.phase = self.block_start()?,
                Phase::Block(b) => {
                    let (src, lzma) = (&mut self.src, &mut b.lzma);
                    let n = b.chain.read(out, &mut |o| lzma.read(src, o))?;
                    if n == 0 {
                        self.block_end()?;
                        continue;
                    }
                    b.made += n as u64;
                    match &mut b.check {
                        Check::Crc32(c) => c.update(&out[..n]),
                        Check::Crc64(c) => *c = crc64(*c, &out[..n]),
                        Check::Sha256(h) => h.update(&out[..n]),
                        Check::None | Check::Unknown => {}
                    }
                    return Ok(n);
                }
            }
        }
    }
    fn finished(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }
    fn at_point(&self) -> bool {
        true
    }
    fn consumed(&self) -> u64 {
        self.src.pos()
    }
    fn save(&self, s: &mut Saver) {
        s.u8(self.check);
        s.u64(self.streams);
        s.u64(self.blocks.len() as u64);
        for b in &self.blocks {
            s.u64(b.0);
            s.u64(b.1);
        }
        match &self.phase {
            Phase::StreamStart => s.u8(0),
            Phase::BlockStart => s.u8(1),
            Phase::Block(b) => {
                s.u8(2);
                s.u64(b.start);
                s.u64(b.made);
                s.u64(b.packed.unwrap_or(u64::MAX));
                s.u64(b.unpacked.unwrap_or(u64::MAX));
                match &b.check {
                    Check::None => s.u8(0),
                    Check::Crc32(c) => {
                        s.u8(1);
                        s.u32(c.value());
                        s.u64(c.len);
                    }
                    Check::Crc64(c) => {
                        s.u8(2);
                        s.u64(*c);
                    }
                    Check::Sha256(h) => {
                        s.u8(3);
                        h.save(s);
                    }
                    Check::Unknown => s.u8(4),
                }
                b.chain.save(s);
                b.lzma.save(s);
            }
            Phase::Done => s.u8(3),
        }
    }
}

const fn crc64_tables() -> [[u64; 256]; 8] {
    let mut t = [[0u64; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xC96C_5795_D787_0F42 } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut j = 1;
    while j < 8 {
        let mut i = 0;
        while i < 256 {
            t[j][i] = (t[j - 1][i] >> 8) ^ t[0][(t[j - 1][i] & 0xFF) as usize];
            i += 1;
        }
        j += 1;
    }
    t
}
static CRC64: [[u64; 256]; 8] = crc64_tables();

fn crc64(mut c: u64, b: &[u8]) -> u64 {
    let mut chunks = b.chunks_exact(8);
    for w in &mut chunks {
        c ^= u64::from_le_bytes(w.try_into().unwrap());
        c = (0..8).fold(0, |a, i| a ^ CRC64[7 - i][(c >> (8 * i)) as usize & 0xFF]);
    }
    for &x in chunks.remainder() {
        c = (c >> 8) ^ CRC64[0][(c as u8 ^ x) as usize];
    }
    c
}

/// SHA-256 whose state can be saved (FIPS 180-4).
#[derive(Clone)]
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            len: 0,
        }
    }
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

impl Sha256 {
    fn block(h: &mut [u32; 8], b: &[u8]) {
        let mut w = [0u32; 64];
        for (x, c) in w.iter_mut().zip(b.chunks_exact(4)) {
            *x = u32::from_be_bytes(c.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = *h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let t2 = s0.wrapping_add((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for (a, b) in h.iter_mut().zip(v) {
            *a = a.wrapping_add(b);
        }
    }

    pub fn update(&mut self, mut b: &[u8]) {
        let at = (self.len % 64) as usize;
        self.len += b.len() as u64;
        if at > 0 {
            let n = b.len().min(64 - at);
            self.buf[at..at + n].copy_from_slice(&b[..n]);
            b = &b[n..];
            if at + n < 64 {
                return;
            }
            Self::block(&mut self.h, &self.buf);
        }
        let mut c = b.chunks_exact(64);
        for x in &mut c {
            Self::block(&mut self.h, x);
        }
        self.buf[..c.remainder().len()].copy_from_slice(c.remainder());
    }

    pub fn finish(&self) -> [u8; 32] {
        let mut h = self.h;
        let at = (self.len % 64) as usize;
        let mut tail = [0u8; 128];
        tail[..at].copy_from_slice(&self.buf[..at]);
        tail[at] = 0x80;
        let n = if at < 56 { 64 } else { 128 };
        tail[n - 8..n].copy_from_slice(&(self.len * 8).to_be_bytes());
        for x in tail[..n].chunks_exact(64) {
            Self::block(&mut h, x);
        }
        let mut out = [0; 32];
        for (o, x) in out.chunks_exact_mut(4).zip(h) {
            o.copy_from_slice(&x.to_be_bytes());
        }
        out
    }

    fn save(&self, s: &mut Saver) {
        for x in self.h {
            s.u32(x);
        }
        s.bytes(&self.buf);
        s.u64(self.len);
    }

    fn load(l: &mut Loader) -> io::Result<Self> {
        let mut x = Self::default();
        for h in &mut x.h {
            *h = l.u32()?;
        }
        x.buf = l.bytes()?.try_into().map_err(|_| bad("the saved decoder state is damaged"))?;
        x.len = l.u64()?;
        Ok(x)
    }
}
