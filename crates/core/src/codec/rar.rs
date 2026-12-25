//! RAR decompression, formats 5 (and its large-dictionary version 7) and 4,
//! written for MoltZip from the published format descriptions. It contains no
//! UnRAR code.
//!
//! A `Rar` decodes one file, or a run of solid files that share a window, as
//! one stream. RAR's bit streams can be left between any two symbols: the
//! state is the window, the Huffman code lengths and the bytes read ahead.
//! The one exception is RAR 4's PPMd text compression, whose model is not
//! saved; such a file has points only outside PPMd blocks.

use super::rarcrypt::{Aes, Blake2sp, hmac, rar4_key, rar5_keys};
use super::{Crc32, Decoder, Input, Loader, Saver, bad, cut_short, unsupported};
use ppmd_rust::Ppmd7aDecoder;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, SeekFrom};
use std::sync::Arc;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// RAR 2.9 to 4.
    V4,
    V5,
    /// RAR 7: more distance codes.
    V7,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Crypt {
    V4 { salt: Option<[u8; 8]> },
    /// `tweaked`: the checksums are keyed, so they don't leak the contents.
    V5 { log_count: u8, salt: [u8; 16], iv: [u8; 16], check: Option<[u8; 8]>, tweaked: bool },
}

/// One file's packed data.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Packed {
    /// Where the data lies: one range per volume it spans.
    pub ranges: Vec<(u64, u64)>,
    pub size: u64,
    pub stored: bool,
    pub version: Version,
    pub dict: u64,
    /// Continues with the window the file before left.
    pub solid: bool,
    pub crypt: Option<Crypt>,
    pub crc: Option<u32>,
    pub blake: Option<[u8; 32]>,
}

const LOOK: usize = 64;
const BUF: usize = 256 << 10;
/// Bytes decoded ahead of what was handed out, beyond the longest filter.
const AHEAD: u64 = 256 << 10;
const FILTER_MAX: u64 = 4 << 20;
const MAX_DICT: u64 = 4 << 30;

fn damaged() -> io::Error {
    bad("the RAR data is damaged")
}

/// The packed bytes of one file, decrypted, as bits from the top down.
struct Bits {
    r: Box<dyn Input>,
    ranges: Vec<(u64, u64)>,
    range: usize,
    pos: u64,
    aes: Option<Aes>,
    buf: Vec<u8>,
    at: usize,
    end: usize,
    bit: u32,
    /// Bytes consumed before `buf[0]`.
    base: u64,
}

impl Bits {
    fn new(r: Box<dyn Input>) -> Self {
        Self {
            r,
            ranges: Vec::new(),
            range: 0,
            pos: 0,
            aes: None,
            buf: vec![0; BUF + LOOK],
            at: 0,
            end: 0,
            bit: 0,
            base: 0,
        }
    }

    fn start(&mut self, ranges: &[(u64, u64)], aes: Option<Aes>) -> io::Result<()> {
        self.ranges = ranges.to_vec();
        self.aes = aes;
        (self.range, self.at, self.end, self.bit, self.base) = (0, 0, 0, 0, 0);
        self.buf[..LOOK].fill(0);
        self.pos = ranges.first().map_or(0, |r| r.0);
        self.r.seek(SeekFrom::Start(self.pos)).map(|_| ())
    }

    /// The first archive byte not read yet.
    fn consumed(&self) -> u64 {
        self.pos
    }

    fn raw(&mut self, mut to: usize, end: usize) -> io::Result<usize> {
        while to < end && self.range < self.ranges.len() {
            let left = self.ranges[self.range].1 - self.pos;
            if left == 0 {
                self.range += 1;
                if let Some(r) = self.ranges.get(self.range) {
                    self.pos = r.0;
                    self.r.seek(SeekFrom::Start(self.pos))?;
                }
                continue;
            }
            let want = (end - to).min(usize::try_from(left).unwrap_or(usize::MAX));
            match self.r.read(&mut self.buf[to..to + want]) {
                Ok(0) => return Err(cut_short()),
                Ok(n) => {
                    to += n;
                    self.pos += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(to)
    }

    /// Keeps `LOOK` bytes readable, zeros past the end of the data.
    #[inline(always)]
    fn fill(&mut self) -> io::Result<()> {
        if self.end - self.at.min(self.end) >= LOOK { Ok(()) } else { self.refill() }
    }

    #[cold]
    fn refill(&mut self) -> io::Result<()> {
        if self.at > self.end {
            return Err(cut_short());
        }
        if self.range == self.ranges.len() {
            return Ok(());
        }
        self.buf.copy_within(self.at..self.end, 0);
        self.base += self.at as u64;
        self.end -= self.at;
        self.at = 0;
        let from = self.end;
        let to = from + (BUF - from) / 16 * 16;
        let end = self.raw(from, to)?;
        self.end = end;
        if let Some(aes) = &mut self.aes {
            // Encrypted data is padded to whole blocks.
            let whole = (end - from) / 16 * 16;
            aes.decrypt(&mut self.buf[from..from + whole]);
            self.end = from + whole;
        }
        self.buf[self.end..self.end + LOOK].fill(0);
        Ok(())
    }

    /// The next bits at the top of a word; at least 56 are valid.
    #[inline(always)]
    fn peek(&self) -> u64 {
        u64::from_be_bytes(self.buf[self.at..self.at + 8].try_into().unwrap()) << self.bit
    }
    #[inline(always)]
    fn skip(&mut self, n: u32) {
        let b = self.bit + n;
        self.at += (b >> 3) as usize;
        self.bit = b & 7;
    }
    #[inline(always)]
    fn take(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let v = self.peek() >> (64 - n);
        self.skip(n);
        v as u32
    }
    /// RAR 7 distances have up to 34 low bits.
    fn take_long(&mut self, n: u32) -> u64 {
        if n <= 32 { self.take(n) as u64 } else { (self.take(n - 32) as u64) << 32 | self.take(32) as u64 }
    }
    fn align(&mut self) {
        if self.bit > 0 {
            self.at += 1;
            self.bit = 0;
        }
    }
    fn byte(&mut self) -> io::Result<u8> {
        self.fill()?;
        Ok(self.take(8) as u8)
    }
    /// Position in bits since the start of the file's data.
    #[inline(always)]
    fn place(&self) -> u64 {
        (self.base + self.at as u64) * 8 + self.bit as u64
    }

    fn save(&self, s: &mut Saver) {
        s.u64(self.range as u64);
        s.u64(self.pos);
        s.bytes(self.aes.as_ref().map_or(&[], |a| &a.iv));
        s.bytes(&self.buf[self.at.min(self.end)..self.end]);
        s.u64(self.at.saturating_sub(self.end) as u64);
        s.u8(self.bit as u8);
        s.u64(self.base + self.at.min(self.end) as u64);
    }

    fn load(&mut self, ranges: &[(u64, u64)], mut aes: Option<Aes>, l: &mut Loader) -> io::Result<()> {
        self.ranges = ranges.to_vec();
        self.range = l.u64()? as usize;
        self.pos = l.u64()?;
        let iv = l.bytes()?;
        if let Some(a) = &mut aes {
            a.iv = iv.try_into().map_err(|_| damaged())?;
        }
        self.aes = aes;
        let b = l.bytes()?;
        let past = l.u64()? as usize;
        if b.len() > BUF || past > LOOK {
            return Err(damaged());
        }
        self.buf[..b.len()].copy_from_slice(b);
        self.buf[b.len()..b.len() + LOOK].fill(0);
        self.end = b.len();
        self.at = past;
        self.bit = l.u8()? as u32 & 7;
        self.base = l.u64()?;
        self.r.seek(SeekFrom::Start(self.pos)).map(|_| ())
    }
}

/// So the PPMd decoder can pull its bytes from the middle of the data.
struct ByBytes(Bits);

impl Read for ByBytes {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        for o in out.iter_mut() {
            *o = self.0.byte()?;
        }
        Ok(out.len())
    }
}

/// Canonical Huffman codes of up to 15 bits, first bit on top.
#[derive(Default)]
struct Huff {
    /// By the next `QUICK` bits: symbol << 4 | length, or 0 for longer codes.
    quick: Vec<u16>,
    /// By length: the first 16-bit value past the codes of that length.
    limit: [u32; 17],
    /// By length: index of its first symbol in `syms`, and its first code.
    first: [(u32, u32); 17],
    syms: Vec<u16>,
}

const QUICK: u32 = 10;

impl Huff {
    fn new(lens: &[u8]) -> Self {
        let mut h = Huff { quick: vec![0; 1 << QUICK], ..Default::default() };
        let mut count = [0u32; 17];
        lens.iter().filter(|l| **l > 0).for_each(|&l| count[l as usize] += 1);
        let mut code = 0u32;
        let mut index = 0;
        for len in 1..=15usize {
            h.first[len] = (index, code);
            for (s, _) in lens.iter().enumerate().filter(|(_, l)| **l as usize == len) {
                h.syms.push(s as u16);
                if len as u32 <= QUICK {
                    let shift = QUICK - len as u32;
                    let from = (code << shift) as usize;
                    let to = (from + (1 << shift)).min(1 << QUICK);
                    if from < to {
                        h.quick[from..to].fill((s as u16) << 4 | len as u16);
                    }
                }
                code += 1;
            }
            index += count[len];
            h.limit[len] = code << (16 - len);
            code <<= 1;
        }
        h
    }

    #[inline(always)]
    fn decode(&self, b: &mut Bits) -> io::Result<usize> {
        let v = b.peek();
        let q = self.quick.get((v >> (64 - QUICK)) as usize).copied().unwrap_or(0);
        if q != 0 {
            b.skip(q as u32 & 15);
            return Ok(q as usize >> 4);
        }
        self.slow(b, (v >> 48) as u32)
    }

    #[cold]
    fn slow(&self, b: &mut Bits, v: u32) -> io::Result<usize> {
        for len in 1..=15usize {
            if v < self.limit[len] {
                let (index, code) = self.first[len];
                b.skip(len as u32);
                let at = index + (v >> (16 - len)).wrapping_sub(code);
                return self.syms.get(at as usize).map(|&s| s as usize).ok_or_else(damaged);
            }
        }
        Err(damaged())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterKind {
    Delta,
    X86 { jumps: bool },
    Arm,
    Itanium,
    Rgb,
    Audio,
}

impl FilterKind {
    const ALL: [Self; 7] = [
        Self::Delta,
        Self::X86 { jumps: false },
        Self::X86 { jumps: true },
        Self::Arm,
        Self::Itanium,
        Self::Rgb,
        Self::Audio,
    ];
}

#[derive(Clone, Debug)]
struct Filter {
    kind: FilterKind,
    /// Position in the decoded stream, and length.
    start: u64,
    len: u32,
    /// Delta and audio: channels. RGB: row width and position of red. x86:
    /// `b` is 1 where positions wrap at 16 MB, as in RAR 5.
    a: u32,
    b: u32,
}

/// What RAR 4 remembers of the filter programs a file has declared.
#[derive(Clone, Debug)]
struct Program {
    kind: FilterKind,
    last_len: u32,
}

#[derive(Default)]
struct V4State {
    programs: Vec<Program>,
    last: usize,
    prev_low: usize,
    low_repeats: u32,
    ppm: Option<Box<Ppmd7aDecoder<ByBytes>>>,
    in_ppm: bool,
    escape: u8,
}

impl V4State {
    fn new() -> Self {
        // The escape symbol until a PPMd block names another.
        Self { escape: 2, ..Default::default() }
    }
}

const V5_CODES: [usize; 4] = [306, 64, 16, 44];
const V7_CODES: [usize; 4] = [306, 80, 16, 44];
const V4_CODES: [usize; 4] = [299, 60, 17, 28];

pub struct Rar {
    files: Arc<Vec<Packed>>,
    password: Option<String>,
    cur: usize,
    open: bool,
    /// Moves into the PPMd decoder while that is active.
    bits: Option<Bits>,
    hash_key: Option<[u8; 32]>,
    crc: Crc32,
    blake: Blake2sp,

    // The window, a ring; positions count bytes since its last reset.
    ring: Vec<u8>,
    /// `made` modulo the ring's length.
    head: usize,
    made: u64,
    sent: u64,
    /// Where the current file began.
    begin: u64,
    old: [u64; 4],
    last_len: u32,
    lens: Vec<u8>,
    codes: [Huff; 4],
    have_tables: bool,
    /// RAR 5: the bit the current block ends at, and whether it is the last.
    block_end: u64,
    last_block: bool,
    file_done: bool,
    filters: Vec<Filter>,
    v4: V4State,
    staged: Vec<u8>,
    staged_at: usize,
}

impl Rar {
    pub fn new(r: Box<dyn Input>, files: Arc<Vec<Packed>>, password: Option<String>) -> io::Result<Self> {
        for f in files.iter() {
            if f.dict > MAX_DICT && !f.stored {
                return Err(unsupported("this RAR file needs a dictionary over 4 GB"));
            }
        }
        Ok(Self {
            files,
            password,
            cur: 0,
            open: false,
            bits: Some(Bits::new(r)),
            hash_key: None,
            crc: Crc32::default(),
            blake: Blake2sp::default(),
            ring: Vec::new(),
            head: 0,
            made: 0,
            sent: 0,
            begin: 0,
            old: [0; 4],
            last_len: 0,
            lens: Vec::new(),
            codes: Default::default(),
            have_tables: false,
            block_end: 0,
            last_block: false,
            file_done: false,
            filters: Vec::new(),
            v4: V4State::new(),
            staged: Vec::new(),
            staged_at: 0,
        })
    }

    fn bits(&mut self) -> &mut Bits {
        match &mut self.v4.ppm {
            Some(p) => &mut p.get_mut().0,
            None => self.bits.as_mut().expect("one of the two holds it"),
        }
    }

    fn bits_ref(&self) -> &Bits {
        match &self.v4.ppm {
            Some(p) => &p.get_ref().0,
            None => self.bits.as_ref().expect("one of the two holds it"),
        }
    }

    fn end_ppm(&mut self) {
        if let Some(p) = self.v4.ppm.take() {
            self.bits = Some(p.into_inner().0);
        }
    }

    /// The window the files from `cur` on, up to the next reset, need.
    fn ring_size(&self) -> usize {
        let run = self.files[self.cur..].iter().enumerate().take_while(|(i, f)| *i == 0 || f.solid).map(|(_, f)| f);
        let (mut dict, mut total) = (0, 0u64);
        for f in run.filter(|f| !f.stored) {
            dict = dict.max(f.dict);
            total = total.saturating_add(f.size);
        }
        // Matches may overshoot by one length; copies may write 16 bytes on.
        (total.min(dict + FILTER_MAX + 2 * AHEAD) + (8 << 10)) as usize
    }

    fn keys(&mut self, f: &Packed) -> io::Result<Option<Aes>> {
        self.hash_key = None;
        let Some(c) = &f.crypt else { return Ok(None) };
        let pw = self.password.as_deref().ok_or_else(|| bad("this RAR archive is encrypted and needs its password"))?;
        Ok(Some(match c {
            Crypt::V4 { salt } => {
                let (key, iv) = rar4_key(pw, *salt);
                Aes::new(&key, iv)
            }
            Crypt::V5 { log_count, salt, iv, check, tweaked } => {
                let k = rar5_keys(pw, salt, *log_count);
                if check.is_some_and(|c| c != k.check) {
                    return Err(bad("wrong password"));
                }
                self.hash_key = tweaked.then_some(k.hash);
                Aes::new(&k.key, *iv)
            }
        }))
    }

    fn start_file(&mut self) -> io::Result<()> {
        let f = self.files[self.cur].clone();
        let aes = self.keys(&f)?;
        if !f.solid || f.version != Version::V4 {
            self.end_ppm();
        }
        self.bits().start(&f.ranges, aes)?;
        self.crc = Crc32::default();
        self.blake = Blake2sp::default();
        self.file_done = false;
        self.last_block = false;
        self.block_end = 0;
        self.filters.clear();
        if !f.stored {
            if !f.solid || self.ring.is_empty() {
                let size = self.ring_size();
                if self.ring.len() != size {
                    self.ring = vec![0; size];
                }
                (self.made, self.sent, self.head) = (0, 0, 0);
                (self.old, self.last_len) = ([0; 4], 0);
                self.have_tables = false;
                self.lens.clear();
                self.v4 = V4State::new();
            }
            self.begin = self.made;
            if f.version == Version::V4 {
                if !self.have_tables {
                    self.v4_tables()?;
                }
            }
        }
        self.open = true;
        Ok(())
    }

    fn end_file(&mut self) -> io::Result<()> {
        let f = &self.files[self.cur];
        if let Some(want) = f.crc {
            let mut crc = self.crc.value();
            if let Some(k) = &self.hash_key {
                crc = hmac(k, &crc.to_le_bytes())
                    .chunks(4)
                    .fold(0, |x, c| x ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            }
            if crc != want {
                return Err(self.mismatch());
            }
        }
        if let Some(want) = f.blake {
            let mut h = std::mem::take(&mut self.blake).finish();
            if let Some(k) = &self.hash_key {
                h = hmac(k, &h);
            }
            if h != want {
                return Err(self.mismatch());
            }
        }
        self.cur += 1;
        self.open = false;
        Ok(())
    }

    fn mismatch(&self) -> io::Error {
        match &self.files[self.cur].crypt {
            Some(Crypt::V4 { .. } | Crypt::V5 { check: None, .. }) => {
                bad("a RAR checksum does not match; the password is wrong or the archive is damaged")
            }
            _ => bad("a RAR checksum does not match; the archive is damaged"),
        }
    }

    fn hashed(&mut self, n: usize, out: &[u8]) {
        self.crc.update(&out[..n]);
        if self.files[self.cur].blake.is_some() {
            self.blake.update(&out[..n]);
        }
    }

    fn read_stored(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let left = self.files[self.cur].size - self.crc.len;
        let b = self.bits();
        b.fill()?;
        let n = out.len().min(b.end - b.at).min(usize::try_from(left).unwrap_or(usize::MAX));
        if n == 0 {
            return Err(cut_short());
        }
        out[..n].copy_from_slice(&b.buf[b.at..b.at + n]);
        b.at += n;
        Ok(n)
    }

    /// Hands out decoded bytes that no filter is waiting for.
    fn read_ring(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let end = self.begin + self.files[self.cur].size;
        loop {
            if self.staged_at < self.staged.len() {
                let n = out.len().min(self.staged.len() - self.staged_at);
                out[..n].copy_from_slice(&self.staged[self.staged_at..self.staged_at + n]);
                self.staged_at += n;
                return Ok(n);
            }
            let next = self.filters.first().map_or(self.made, |f| f.start.min(self.made));
            let to = next.min(end);
            if self.sent < to {
                let at = (self.sent % self.ring.len() as u64) as usize;
                let n = out.len().min((to - self.sent) as usize).min(self.ring.len() - at);
                out[..n].copy_from_slice(&self.ring[at..at + n]);
                self.sent += n as u64;
                return Ok(n);
            }
            let Some(f) = self.filters.first().filter(|f| f.start + f.len as u64 <= self.made).cloned() else {
                return Ok(0);
            };
            if f.start < self.sent {
                return Err(damaged());
            }
            let mut data = std::mem::take(&mut self.staged);
            data.clear();
            let at = (f.start % self.ring.len() as u64) as usize;
            let first = (f.len as usize).min(self.ring.len() - at);
            data.extend_from_slice(&self.ring[at..at + first]);
            data.extend_from_slice(&self.ring[..f.len as usize - first]);
            // RAR 4 may stack filters on one range.
            while let Some(g) = self.filters.first().filter(|g| (g.start, g.len) == (f.start, f.len)).cloned() {
                self.filters.remove(0);
                data = apply(&g, data, (f.start - self.begin) as u32);
            }
            data.truncate((end - self.sent).min(data.len() as u64) as usize);
            self.sent = f.start + data.len() as u64;
            (self.staged, self.staged_at) = (data, 0);
        }
    }

    #[inline(always)]
    fn put(&mut self, b: u8) {
        self.ring[self.head] = b;
        self.made += 1;
        self.head += 1;
        if self.head == self.ring.len() {
            self.head = 0;
        }
    }

    /// Repeats `len` bytes from `dist` back.
    #[inline(always)]
    fn copy(&mut self, len: u32, dist: u64) -> io::Result<()> {
        let size = self.ring.len();
        if dist == 0 || dist > self.made || dist as usize > size {
            return Err(damaged());
        }
        let len = len as usize;
        let to = self.head;
        self.made += len as u64;
        self.head = if to + len >= size { to + len - size } else { to + len };
        let from = if to >= dist as usize { to - dist as usize } else { to + size - dist as usize };
        if from + len + 16 <= size && to + len + 16 <= size {
            if dist >= 16 {
                let mut i = 0;
                while i < len {
                    let c: [u8; 16] = self.ring[from + i..from + i + 16].try_into().unwrap();
                    self.ring[to + i..to + i + 16].copy_from_slice(&c);
                    i += 16;
                }
            } else {
                for i in 0..len {
                    self.ring[to + i] = self.ring[from + i];
                }
            }
        } else {
            for i in 0..len {
                self.ring[(to + i) % size] = self.ring[(from + i) % size];
            }
        }
        Ok(())
    }

    fn remember(&mut self, dist: u64) {
        self.old = [dist, self.old[0], self.old[1], self.old[2]];
    }

    fn set_tables(&mut self, sizes: &[usize; 4]) {
        let mut at = 0;
        for (h, n) in self.codes.iter_mut().zip(sizes) {
            *h = Huff::new(&self.lens[at..at + n]);
            at += n;
        }
        self.have_tables = true;
    }

    /// Code lengths, themselves Huffman coded. RAR 4 stores them relative to
    /// the last table's.
    fn read_lens(&mut self, total: usize, relative: bool) -> io::Result<()> {
        let mut short = [0u8; 20];
        let mut i = 0;
        while i < 20 {
            let b = self.bits();
            b.fill()?;
            let n = b.take(4) as u8;
            if n == 15 {
                let zeros = b.take(4) as usize;
                if zeros > 0 {
                    i += zeros + 2;
                    continue;
                }
            }
            short[i] = n;
            i += 1;
        }
        let h = Huff::new(&short);
        let mut lens = std::mem::take(&mut self.lens);
        lens.resize(total, 0);
        let mut i = 0;
        while i < total {
            let b = self.bits();
            b.fill()?;
            let s = h.decode(b)?;
            if s < 16 {
                lens[i] = if relative { (lens[i] + s as u8) & 15 } else { s as u8 };
                i += 1;
                continue;
            }
            let n = if s & 1 == 0 { b.take(3) as usize + 3 } else { b.take(7) as usize + 11 };
            let v = if s < 18 {
                if i == 0 {
                    return Err(damaged());
                }
                lens[i - 1]
            } else {
                0
            };
            let end = (i + n).min(total);
            lens[i..end].fill(v);
            i = end;
        }
        self.lens = lens;
        Ok(())
    }

    // ---- RAR 5 and 7 ----

    fn v5_block(&mut self) -> io::Result<()> {
        let b = self.bits();
        b.align();
        b.fill()?;
        let flags = b.take(8);
        let check = b.take(8);
        let mut size = 0;
        let mut sum = 0x5A ^ flags;
        let bytes = (flags >> 3 & 3) + 1;
        if bytes == 4 {
            return Err(damaged());
        }
        for i in 0..bytes {
            let x = b.take(8);
            sum ^= x;
            size |= x << (8 * i);
        }
        if sum & 0xFF != check || size == 0 {
            return Err(damaged());
        }
        let end = b.place() + (size as u64 - 1) * 8 + (flags as u64 & 7) + 1;
        self.block_end = end;
        self.last_block = flags & 0x40 != 0;
        if flags & 0x80 != 0 {
            let sizes = if self.files[self.cur].version == Version::V7 { &V7_CODES } else { &V5_CODES };
            self.lens.clear();
            self.read_lens(sizes.iter().sum(), false)?;
            self.set_tables(sizes);
        }
        if !self.have_tables {
            return Err(damaged());
        }
        Ok(())
    }

    fn v5_number(b: &mut Bits) -> u32 {
        let bytes = b.take(2) + 1;
        (0..bytes).fold(0, |v, i| v | b.take(8) << (8 * i))
    }

    fn v5_filter(&mut self) -> io::Result<()> {
        let b = self.bits();
        b.fill()?;
        let from = Self::v5_number(b) as u64;
        let len = Self::v5_number(b);
        let kind = b.take(3);
        let mut f = Filter { kind: FilterKind::Delta, start: self.made + from, len, a: 0, b: 0 };
        match kind {
            0 => f.a = self.bits().take(5) + 1,
            1 | 2 => (f.kind, f.b) = (FilterKind::X86 { jumps: kind == 2 }, 1),
            3 => f.kind = FilterKind::Arm,
            _ => return Err(damaged()),
        }
        self.add_filter(f)
    }

    fn add_filter(&mut self, f: Filter) -> io::Result<()> {
        let after = self.filters.last().map_or(self.sent, |l| l.start);
        if f.len as u64 > FILTER_MAX || f.start < after || f.start > self.made + self.ring.len() as u64 || self.filters.len() >= 8192 {
            return Err(damaged());
        }
        if f.len > 0 {
            self.filters.push(f);
        }
        Ok(())
    }

    /// Whether enough is decoded for now.
    #[inline(always)]
    fn full(&self) -> bool {
        self.made - self.sent >= AHEAD
            && self.filters.first().is_none_or(|f| f.start > self.sent || f.start + f.len as u64 <= self.made)
    }

    fn v5_run(&mut self) -> io::Result<()> {
        let end = self.begin + self.files[self.cur].size;
        while !self.full() {
            if self.made > end {
                return Err(damaged());
            }
            let b = self.bits.as_mut().expect("no PPMd in RAR 5");
            b.fill()?;
            if b.place() >= self.block_end {
                if b.place() > self.block_end {
                    return Err(damaged());
                }
                let solid_next = self.files.get(self.cur + 1).is_some_and(|f| f.solid);
                if self.last_block || self.made == end && !solid_next {
                    self.file_done = true;
                    return Ok(());
                }
                self.v5_block()?;
                continue;
            }
            let s = self.codes[0].decode(b)?;
            if s < 256 {
                self.put(s as u8);
                continue;
            }
            if s >= 262 {
                let mut len = slot_len(b, s - 262);
                let slot = self.codes[1].decode(b)?;
                let mut dist = 1 + slot as u64;
                if slot >= 4 {
                    let bits = (slot / 2 - 1) as u32;
                    dist = 1 + ((2 | (slot as u64 & 1)) << bits);
                    if bits >= 4 {
                        b.fill()?;
                        if bits > 4 {
                            dist += b.take_long(bits - 4) << 4;
                        }
                        dist += self.codes[2].decode(b)? as u64;
                    } else {
                        dist += b.take(bits) as u64;
                    }
                }
                len += (dist > 0x100) as u32 + (dist > 0x2000) as u32 + (dist > 0x4_0000) as u32;
                self.remember(dist);
                self.last_len = len;
                self.copy(len, dist)?;
            } else if s == 256 {
                self.v5_filter()?;
            } else if s == 257 {
                if self.last_len != 0 {
                    self.copy(self.last_len, self.old[0])?;
                }
            } else {
                let i = s - 258;
                let dist = self.old[i];
                self.old.copy_within(0..i, 1);
                self.old[0] = dist;
                let slot = self.codes[3].decode(b)?;
                let len = slot_len(b, slot);
                self.last_len = len;
                self.copy(len, dist)?;
            }
        }
        Ok(())
    }

    // ---- RAR 4 ----

    /// Reads a block's head. A PPMd model outlives LZ blocks, whose bits are
    /// then read through its decoder.
    fn v4_tables(&mut self) -> io::Result<()> {
        let b = self.bits();
        b.align();
        b.fill()?;
        if b.peek() >> 63 != 0 {
            self.v4.in_ppm = true;
            return self.v4_ppm();
        }
        self.v4.in_ppm = false;
        let b = self.bits();
        let keep = b.take(2) & 1 != 0;
        if !keep {
            self.lens.clear();
        }
        self.v4.prev_low = 0;
        self.v4.low_repeats = 0;
        self.read_lens(V4_CODES.iter().sum(), true)?;
        self.set_tables(&V4_CODES);
        Ok(())
    }

    fn v4_ppm(&mut self) -> io::Result<()> {
        let b = self.bits();
        let flags = b.byte()?;
        let reset = flags & 0x20 != 0;
        let mb = if reset { b.byte()? as u32 + 1 } else { 0 };
        if flags & 0x40 != 0 {
            let e = b.byte()?;
            self.v4.escape = e;
        }
        if reset {
            let mut order = (flags & 0x1F) as u32 + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            self.end_ppm();
            if order < 2 {
                return Err(damaged());
            }
            let bits = self.bits.take().expect("just put back");
            let p = Ppmd7aDecoder::new(ByBytes(bits), order, mb << 20).map_err(|_| damaged())?;
            self.v4.ppm = Some(Box::new(p));
        } else {
            self.v4.ppm.as_mut().ok_or_else(damaged)?.restart().map_err(|_| damaged())?;
        }
        Ok(())
    }

    fn ppm_char(&mut self) -> io::Result<u8> {
        let mut c = [0u8; 1];
        match self.v4.ppm.as_mut().ok_or_else(damaged)?.read(&mut c)? {
            1 => Ok(c[0]),
            _ => Err(damaged()),
        }
    }

    /// One PPMd symbol, or an escape and what it asks for.
    fn v4_ppm_step(&mut self) -> io::Result<()> {
        let c = self.ppm_char()?;
        if c != self.v4.escape {
            self.put(c);
            return Ok(());
        }
        match self.ppm_char()? {
            0 => {
                self.v4_tables()?;
            }
            2 => self.file_done = true,
            3 => {
                let first = self.ppm_char()?;
                let mut n = (first & 7) as usize + 1;
                if n == 7 {
                    n = self.ppm_char()? as usize + 7;
                } else if n == 8 {
                    n = (self.ppm_char()? as usize) << 8;
                    n += self.ppm_char()? as usize;
                }
                let code = (0..n).map(|_| self.ppm_char()).collect::<io::Result<Vec<_>>>()?;
                self.v4_filter(first, code)?;
            }
            4 => {
                let mut dist = 0u64;
                for _ in 0..3 {
                    dist = dist << 8 | self.ppm_char()? as u64;
                }
                let len = self.ppm_char()? as u32 + 32;
                self.copy(len, dist + 2)?;
            }
            5 => {
                let len = self.ppm_char()? as u32 + 4;
                self.copy(len, 1)?;
            }
            // Any other code: the escape character itself.
            _ => self.put(c),
        }
        Ok(())
    }

    fn v4_run(&mut self) -> io::Result<()> {
        let end = self.begin + self.files[self.cur].size;
        while !self.full() {
            if self.made >= end {
                // The end mark may say new tables follow for the next file.
                if self.made > end {
                    return Err(damaged());
                }
                self.v4_finish()?;
                return Ok(());
            }
            if self.v4.in_ppm {
                self.v4_ppm_step()?;
                if self.file_done {
                    return Ok(());
                }
                continue;
            }
            // Not `self.bits()`: the borrow must leave the tables free.
            let b = match &mut self.v4.ppm {
                Some(p) => &mut p.get_mut().0,
                None => self.bits.as_mut().expect("one of the two holds it"),
            };
            b.fill()?;
            let s = self.codes[0].decode(b)?;
            if s < 256 {
                self.put(s as u8);
            } else if s >= 271 {
                let i = s - 271;
                let mut len = LEN_BASE[i] as u32 + 3 + b.take(LEN_BITS[i] as u32);
                let slot = self.codes[1].decode(b)?;
                let (base, bits) = v4_dist(slot);
                let mut dist = base + 1;
                b.fill()?;
                if slot > 9 {
                    if bits > 4 {
                        dist += (b.take(bits - 4) as u64) << 4;
                    }
                    if self.v4.low_repeats > 0 {
                        self.v4.low_repeats -= 1;
                        dist += self.v4.prev_low as u64;
                    } else {
                        let low = self.codes[2].decode(b)?;
                        if low == 16 {
                            self.v4.low_repeats = 15;
                        } else {
                            self.v4.prev_low = low;
                        }
                        dist += self.v4.prev_low as u64;
                    }
                } else {
                    dist += b.take(bits) as u64;
                }
                len += (dist >= 0x2000) as u32 + (dist >= 0x4_0000) as u32;
                self.remember(dist);
                self.last_len = len;
                self.copy(len, dist)?;
            } else if s >= 263 {
                let i = s - 263;
                let dist = SHORT_BASE[i] as u64 + 1 + b.take(SHORT_BITS[i] as u32) as u64;
                self.remember(dist);
                self.last_len = 2;
                self.copy(2, dist)?;
            } else if s >= 259 {
                let i = s - 259;
                let dist = self.old[i];
                self.old.copy_within(0..i, 1);
                self.old[0] = dist;
                let l = self.codes[3].decode(b)?;
                let len = LEN_BASE[l] as u32 + 2 + b.take(LEN_BITS[l] as u32);
                self.last_len = len;
                self.copy(len, dist)?;
            } else if s == 258 {
                if self.last_len != 0 {
                    self.copy(self.last_len, self.old[0])?;
                }
            } else if s == 257 {
                self.v4_lz_filter()?;
            } else {
                self.v4_block_end()?;
                if self.file_done {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn v4_lz_filter(&mut self) -> io::Result<()> {
        let b = self.bits();
        let first = b.byte()?;
        let mut n = (first & 7) as usize + 1;
        if n == 7 {
            n = b.byte()? as usize + 7;
        } else if n == 8 {
            n = (b.byte()? as usize) << 8;
            n += b.byte()? as usize;
        }
        let code = (0..n).map(|_| b.byte()).collect::<io::Result<Vec<_>>>()?;
        self.v4_filter(first, code)
    }

    /// Symbol 256: a new block, or the end of the file.
    fn v4_block_end(&mut self) -> io::Result<()> {
        let b = self.bits();
        b.fill()?;
        if b.take(1) == 1 {
            self.v4_tables()?;
            return Ok(());
        }
        // Whether the next solid file starts with tables of its own.
        self.have_tables = b.take(1) == 0;
        self.file_done = true;
        Ok(())
    }

    /// All bytes are out. A solid successor needs to know whether tables
    /// follow, which the end mark, if there is one, says.
    fn v4_finish(&mut self) -> io::Result<()> {
        self.file_done = true;
        let solid_next = self.files.get(self.cur + 1).is_some_and(|f| f.solid);
        if !solid_next {
            return Ok(());
        }
        // Filters declared at the very end and the end mark itself.
        while self.made == self.begin + self.files[self.cur].size {
            if self.v4.in_ppm {
                if self.ppm_char()? != self.v4.escape {
                    return Ok(());
                }
                match self.ppm_char()? {
                    0 => {
                        self.v4_tables()?;
                    }
                    _ => return Ok(()),
                }
                continue;
            }
            let b = match &mut self.v4.ppm {
                Some(p) => &mut p.get_mut().0,
                None => self.bits.as_mut().expect("one of the two holds it"),
            };
            b.fill()?;
            match self.codes[0].decode(b)? {
                256 => {
                    self.file_done = false;
                    self.v4_block_end()?;
                    if self.file_done {
                        return Ok(());
                    }
                    self.file_done = true;
                }
                257 => self.v4_lz_filter()?,
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    /// A filter declaration: which program, where, and its registers. The
    /// programs are byte code, but only a handful were ever produced, so they
    /// are recognised rather than run.
    fn v4_filter(&mut self, first: u8, mut code: Vec<u8>) -> io::Result<()> {
        let len = code.len();
        code.resize(len + 8, 0);
        let c = &mut Program4 { b: &code, bit: 0, end: len * 8 };
        let which = if first & 0x80 != 0 {
            match c.number()? as usize {
                0 => {
                    self.v4.programs.clear();
                    self.filters.clear();
                    0
                }
                n => n - 1,
            }
        } else {
            self.v4.last
        };
        if which > self.v4.programs.len() || which > 1024 {
            return Err(damaged());
        }
        self.v4.last = which;
        let fresh = which == self.v4.programs.len();
        let mut from = c.number()? as u64;
        if first & 0x40 != 0 {
            from += 258;
        }
        let known = self.v4.programs.get(which).map_or(0, |p| p.last_len);
        let size = if first & 0x20 != 0 { c.number()? } else { known };
        let mut regs = [0u32; 7];
        regs[4] = size;
        if first & 0x10 != 0 {
            let mask = c.bits(7)?;
            for (i, r) in regs.iter_mut().enumerate() {
                if mask >> i & 1 != 0 {
                    *r = c.number()?;
                }
            }
        }
        if fresh {
            let n = c.number()? as usize;
            if n == 0 || n >= 0x1_0000 {
                return Err(damaged());
            }
            let program = (0..n).map(|_| c.bits(8).map(|b| b as u8)).collect::<io::Result<Vec<_>>>()?;
            let kind = match (n, crc32fast::hash(&program)) {
                (53, 0xAD57_6887) => FilterKind::X86 { jumps: false },
                (57, 0x3CD7_E57E) => FilterKind::X86 { jumps: true },
                (120, 0x3769_893F) => FilterKind::Itanium,
                (29, 0x0E06_077D) => FilterKind::Delta,
                (149, 0x1C2C_5DC8) => FilterKind::Rgb,
                (216, 0xBC85_E701) => FilterKind::Audio,
                _ => return Err(unsupported("this RAR file uses a filter program MoltZip does not know")),
            };
            self.v4.programs.push(Program { kind, last_len: size });
        }
        let p = &mut self.v4.programs[which];
        p.last_len = size;
        let b = if matches!(p.kind, FilterKind::X86 { .. }) { 0 } else { regs[1] };
        let f = Filter { kind: p.kind, start: self.made + from, len: size, a: regs[0], b };
        self.add_filter(f)
    }
}

/// RAR 5 length slots.
#[inline(always)]
fn slot_len(b: &mut Bits, slot: usize) -> u32 {
    if slot < 8 {
        return 2 + slot as u32;
    }
    let bits = (slot / 4 - 1) as u32;
    2 + ((4 | (slot as u32 & 3)) << bits) + b.take(bits)
}

const LEN_BASE: [u8; 28] =
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224];
const LEN_BITS: [u8; 28] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5];
const SHORT_BASE: [u8; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SHORT_BITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// RAR 4 distance slots: base and extra bits. Two slots per bit count up to
/// 15, then fourteen of 16 bits and twelve of 18.
fn v4_dist(slot: usize) -> (u64, u32) {
    match slot {
        0..4 => (slot as u64, 0),
        4..34 => {
            let bits = (slot / 2 - 1) as u32;
            ((2 | (slot as u64 & 1)) << bits, bits)
        }
        34..48 => ((slot as u64 - 34 + 2) << 16, 16),
        _ => ((slot as u64 - 48 + 4) << 18, 18),
    }
}

/// Bits of a RAR 4 filter declaration.
struct Program4<'a> {
    b: &'a [u8],
    bit: usize,
    end: usize,
}

impl Program4<'_> {
    fn bits(&mut self, n: u32) -> io::Result<u32> {
        let mut v = 0u64;
        for i in 0..8 {
            v = v << 8 | self.b.get(self.bit / 8 + i).copied().unwrap_or(0) as u64;
        }
        let v = v << (self.bit % 8) >> (64 - n);
        self.bit += n as usize;
        if self.bit > self.end { Err(damaged()) } else { Ok(v as u32) }
    }
    fn number(&mut self) -> io::Result<u32> {
        match self.bits(2)? {
            0 => self.bits(4),
            1 => {
                let v = self.bits(8)?;
                if v >= 16 { Ok(v) } else { Ok(0xFFFF_FF00 | v << 4 | self.bits(4)?) }
            }
            2 => self.bits(16),
            _ => self.bits(32),
        }
    }
}

/// Undoes one filter. `at` is where the data begins in the file.
fn apply(f: &Filter, mut d: Vec<u8>, at: u32) -> Vec<u8> {
    match f.kind {
        FilterKind::X86 { jumps } => {
            const SIZE: u32 = 1 << 24;
            let mut i = 0;
            while i + 4 < d.len() {
                let op = d[i];
                i += 1;
                if op == 0xE8 || jumps && op == 0xE9 {
                    let here = at.wrapping_add(i as u32);
                    let here = if f.b == 1 { here % SIZE } else { here };
                    let v = u32::from_le_bytes(d[i..i + 4].try_into().unwrap());
                    if v >> 31 != 0 {
                        if v.wrapping_add(here) >> 31 == 0 {
                            d[i..i + 4].copy_from_slice(&v.wrapping_add(SIZE).to_le_bytes());
                        }
                    } else if v < SIZE {
                        d[i..i + 4].copy_from_slice(&v.wrapping_sub(here).to_le_bytes());
                    }
                    i += 4;
                }
            }
            d
        }
        FilterKind::Arm => {
            for (i, w) in d.chunks_exact_mut(4).enumerate() {
                if w[3] == 0xEB {
                    let v = u32::from_le_bytes([w[0], w[1], w[2], 0]);
                    let v = v.wrapping_sub(at.wrapping_add(i as u32 * 4) / 4).to_le_bytes();
                    w[..3].copy_from_slice(&v[..3]);
                }
            }
            d
        }
        FilterKind::Delta => {
            let mut out = vec![0; d.len()];
            let mut src = d.iter();
            for ch in 0..f.a.max(1) as usize {
                let mut prev = 0u8;
                for i in (ch..out.len()).step_by(f.a.max(1) as usize) {
                    prev = prev.wrapping_sub(*src.next().expect("as many as there are places"));
                    out[i] = prev;
                }
            }
            out
        }
        FilterKind::Itanium => {
            // Three 41-bit instructions per 16 bytes; branches hold a 20-bit
            // target at bit 13 of theirs.
            const MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
            let mut bundle = at >> 4;
            for c in d.chunks_exact_mut(16) {
                let kind = c[0] & 0x1F;
                if kind >= 0x10 {
                    let mask = MASKS[kind as usize - 0x10];
                    for slot in (0..3).filter(|s| mask >> s & 1 != 0) {
                        let v = u128::from_le_bytes((&*c).try_into().unwrap());
                        let from = 5 + slot * 41;
                        if v >> (from + 37) & 15 == 5 {
                            let target = (v >> (from + 13)) as u32 & 0xF_FFFF;
                            let new = target.wrapping_sub(bundle) & 0xF_FFFF;
                            let v = v & !(0xF_FFFFu128 << (from + 13)) | (new as u128) << (from + 13);
                            c.copy_from_slice(&v.to_le_bytes());
                        }
                    }
                }
                bundle = bundle.wrapping_add(1);
            }
            d
        }
        FilterKind::Rgb => {
            let width = f.a.wrapping_sub(3) as usize;
            let mut out = vec![0u8; d.len()];
            let mut src = d.iter();
            for ch in 0..3 {
                let mut prev = 0u8;
                for i in (ch..out.len()).step_by(3) {
                    let mut guess = prev;
                    if i >= width.saturating_add(3) {
                        let up = out[i - width] as i32;
                        let corner = out[i - width - 3] as i32;
                        let p = prev as i32 + up - corner;
                        let (a, b, c) = ((p - prev as i32).abs(), (p - up).abs(), (p - corner).abs());
                        guess = if a <= b && a <= c {
                            prev
                        } else if b <= c {
                            up as u8
                        } else {
                            corner as u8
                        };
                    }
                    prev = guess.wrapping_sub(*src.next().expect("as many as there are places"));
                    out[i] = prev;
                }
            }
            for i in (f.b as usize..out.len().saturating_sub(2)).step_by(3) {
                let g = out[i + 1];
                out[i] = out[i].wrapping_add(g);
                out[i + 2] = out[i + 2].wrapping_add(g);
            }
            out
        }
        FilterKind::Audio => {
            let channels = f.a.max(1) as usize;
            let mut out = vec![0u8; d.len()];
            let mut src = d.iter();
            for ch in 0..channels {
                let (mut prev, mut prev_delta) = (0u32, 0i32);
                let mut dif = [0u32; 7];
                let (mut d1, mut d2) = (0i32, 0i32);
                let (mut k1, mut k2, mut k3) = (0i32, 0i32, 0i32);
                for (n, i) in (ch..out.len()).step_by(channels).enumerate() {
                    let d3 = d2;
                    d2 = prev_delta - d1;
                    d1 = prev_delta;
                    let guess = (8 * prev as i32 + k1 * d1 + k2 * d2 + k3 * d3) >> 3 & 0xFF;
                    let cur = *src.next().expect("as many as there are places");
                    let new = (guess as u32).wrapping_sub(cur as u32) & 0xFF;
                    out[i] = new as u8;
                    prev_delta = new.wrapping_sub(prev) as i8 as i32;
                    prev = new;
                    let e = (cur as i8 as i32) << 3;
                    for (s, v) in dif.iter_mut().zip([e, e - d1, e + d1, e - d2, e + d2, e - d3, e + d3]) {
                        *s = s.wrapping_add(v.unsigned_abs());
                    }
                    if n & 0x1F == 0 {
                        let mut best = 0;
                        for j in 1..7 {
                            if dif[j] < dif[best] {
                                best = j;
                            }
                        }
                        dif = [0; 7];
                        match best {
                            1 if k1 >= -16 => k1 -= 1,
                            2 if k1 < 16 => k1 += 1,
                            3 if k2 >= -16 => k2 -= 1,
                            4 if k2 < 16 => k2 += 1,
                            5 if k3 >= -16 => k3 -= 1,
                            6 if k3 < 16 => k3 += 1,
                            _ => {}
                        }
                    }
                }
            }
            out
        }
    }
}

impl Decoder for Rar {
    fn read(&mut self, out: &mut [u8], stop: bool) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.cur == self.files.len() {
                return Ok(0);
            }
            if !self.open {
                if stop {
                    return Ok(0);
                }
                self.start_file()?;
            }
            let f = &self.files[self.cur];
            let (stored, size) = (f.stored, f.size);
            if self.crc.len == size {
                // An empty file, which may still carry code tables.
                self.finish_solid()?;
                self.end_file()?;
                continue;
            }
            let n = if stored { self.read_stored(out)? } else { self.read_ring(out)? };
            if n > 0 {
                self.hashed(n, out);
                if self.crc.len == size {
                    self.finish_solid()?;
                    self.end_file()?;
                }
                return Ok(n);
            }
            if self.file_done {
                return Err(cut_short());
            }
            if stop && self.at_point() {
                return Ok(0);
            }
            match self.files[self.cur].version {
                Version::V4 => self.v4_run()?,
                _ => self.v5_run()?,
            }
        }
    }
    fn finished(&self) -> bool {
        self.cur == self.files.len()
    }
    fn at_point(&self) -> bool {
        self.staged_at == self.staged.len() && self.v4.ppm.is_none()
    }
    fn consumed(&self) -> u64 {
        if self.open {
            return self.bits_ref().consumed();
        }
        match self.files.get(self.cur) {
            Some(f) => f.ranges.first().map_or(0, |r| r.0),
            None => self.files.last().and_then(|f| f.ranges.last()).map_or(0, |r| r.1),
        }
    }

    fn save(&self, s: &mut Saver) {
        s.u64(self.cur as u64);
        s.u8(self.open as u8);
        if self.open {
            self.bits_ref().save(s);
            s.u32(self.crc.value());
            s.u64(self.crc.len);
            self.blake.save(s);
        }
        s.u64(self.ring.len() as u64);
        for v in [self.made, self.sent, self.begin, self.block_end, self.last_len as u64].iter().chain(&self.old) {
            s.u64(*v);
        }
        for v in [self.last_block, self.file_done, self.have_tables] {
            s.u8(v as u8);
        }
        s.bytes(&self.lens);
        s.u64(self.filters.len() as u64);
        for f in &self.filters {
            s.u8(FilterKind::ALL.iter().position(|k| *k == f.kind).unwrap_or(0) as u8);
            s.u64(f.start);
            [f.len, f.a, f.b].iter().for_each(|v| s.u32(*v));
        }
        s.u64(self.v4.programs.len() as u64);
        for p in &self.v4.programs {
            s.u8(FilterKind::ALL.iter().position(|k| *k == p.kind).unwrap_or(0) as u8);
            s.u32(p.last_len);
        }
        for v in [self.v4.last as u64, self.v4.prev_low as u64, self.v4.low_repeats as u64, self.v4.escape as u64] {
            s.u64(v);
        }
        // The window: a dictionary's worth, and what isn't handed out yet.
        let dict = self.files.iter().filter(|f| !f.stored).map(|f| f.dict).max().unwrap_or(0);
        let need = if self.cur == self.files.len() || !self.open && !self.files[self.cur].solid {
            0 // nothing looks back any more
        } else {
            (dict + (self.made - self.sent)).min(self.made).min(self.ring.len() as u64)
        };
        s.u64(need);
        if need > 0 {
            let size = self.ring.len() as u64;
            let from = ((self.made - need) % size) as usize;
            let first = need.min(size - from as u64) as usize;
            s.0.extend_from_slice(&self.ring[from..from + first]);
            s.0.extend_from_slice(&self.ring[..need as usize - first]);
        }
    }
}

impl Rar {
    /// Reads what follows the last byte of a file: code tables or an end
    /// mark its solid successor depends on.
    fn finish_solid(&mut self) -> io::Result<()> {
        let f = &self.files[self.cur];
        let empty = f.size == 0 && f.ranges.iter().all(|r| r.0 == r.1);
        if f.stored || empty || self.file_done || !self.files.get(self.cur + 1).is_some_and(|f| f.solid) {
            return Ok(());
        }
        match f.version {
            Version::V4 => self.v4_finish(),
            _ => self.v5_run(),
        }
    }

    pub fn load(
        r: Box<dyn Input>,
        files: Arc<Vec<Packed>>,
        password: Option<String>,
        l: &mut Loader,
    ) -> io::Result<Self> {
        let mut d = Self::new(r, files, password)?;
        d.cur = l.u64()? as usize;
        d.open = l.u8()? != 0;
        if d.cur > d.files.len() || d.open && d.cur == d.files.len() {
            return Err(damaged());
        }
        if d.open {
            let f = d.files[d.cur].clone();
            let aes = d.keys(&f)?;
            d.bits().load(&f.ranges, aes, l)?;
            d.crc = Crc32::resume(l.u32()?, l.u64()?);
            d.blake = Blake2sp::load(l)?;
        }
        let ring = l.u64()?;
        if ring > MAX_DICT + FILTER_MAX + 2 * AHEAD + (8 << 10) {
            return Err(damaged());
        }
        d.ring = vec![0; ring as usize];
        (d.made, d.sent, d.begin, d.block_end) = (l.u64()?, l.u64()?, l.u64()?, l.u64()?);
        d.last_len = l.u64()? as u32;
        for v in &mut d.old {
            *v = l.u64()?;
        }
        d.last_block = l.u8()? != 0;
        d.file_done = l.u8()? != 0;
        d.have_tables = l.u8()? != 0;
        d.lens = l.bytes()?.to_vec();
        for sizes in [&V4_CODES, &V5_CODES, &V7_CODES] {
            if d.lens.len() == sizes.iter().sum::<usize>() {
                let have = d.have_tables;
                d.set_tables(sizes);
                d.have_tables = have;
            }
        }
        let kind = |l: &mut Loader| -> io::Result<FilterKind> {
            FilterKind::ALL.get(l.u8()? as usize).copied().ok_or_else(damaged)
        };
        for _ in 0..l.u64()? {
            let kind = kind(l)?;
            d.filters.push(Filter { kind, start: l.u64()?, len: l.u32()?, a: l.u32()?, b: l.u32()? });
        }
        for _ in 0..l.u64()? {
            d.v4.programs.push(Program { kind: kind(l)?, last_len: l.u32()? });
        }
        d.v4.last = l.u64()? as usize;
        d.v4.prev_low = l.u64()? as usize;
        d.v4.low_repeats = l.u64()? as u32;
        d.v4.escape = l.u64()? as u8;
        let need = l.u64()?;
        if need > ring || need > d.made || need as usize > l.0.len() || d.sent > d.made {
            return Err(damaged());
        }
        if need > 0 {
            let (w, rest) = l.0.split_at(need as usize);
            l.0 = rest;
            let from = ((d.made - need) % ring) as usize;
            let first = need.min(ring - from as u64) as usize;
            d.ring[from..from + first].copy_from_slice(&w[..first]);
            d.ring[..need as usize - first].copy_from_slice(&w[first..]);
        } else if !d.open {
            d.ring = Vec::new();
        }
        d.head = (d.made % d.ring.len().max(1) as u64) as usize;
        Ok(d)
    }
}

