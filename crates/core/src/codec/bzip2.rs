//! bzip2. Blocks of up to 900 kB decode on their own, so the only state
//! between them is a bit position and the running checksum.

use super::{Decoder, Loader, Saver, Src, bad, cut_short, unsupported};
use std::io;

pub struct Bzip2 {
    src: Src,
    /// The next `nbits` bits of input, in the low bits.
    acc: u64,
    nbits: u32,
    level: u32,
    in_stream: bool,
    streams: u64,
    combined: u32,
    block: Vec<u8>,
    sent: usize,
    tt: Vec<u32>,
    done: bool,
}

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04C1_1DB7 } else { c << 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC: [u32; 256] = crc_table();

const FAST: u32 = 10;

struct Table {
    /// (symbol << 5 | length) for codes of up to FAST bits; 0 when longer.
    fast: Vec<u16>,
    limit: [u32; 22],
    base: [u32; 22],
    perm: Vec<u16>,
}

impl Table {
    fn new(lens: &[u8]) -> Self {
        let mut count = [0u32; 22];
        for &l in lens {
            count[l as usize] += 1;
        }
        let mut perm = Vec::with_capacity(lens.len());
        for l in 1..=20u8 {
            perm.extend(lens.iter().enumerate().filter(|(_, x)| **x == l).map(|(i, _)| i as u16));
        }
        let (mut limit, mut base) = ([0u32; 22], [0u32; 22]);
        let mut fast = vec![0u16; 1 << FAST];
        let (mut code, mut index) = (0u32, 0u32);
        for l in 1..=20usize {
            base[l] = index.wrapping_sub(code);
            for i in 0..count[l] {
                if l as u32 <= FAST {
                    let from = (code + i) << (FAST - l as u32);
                    let to = from + (1 << (FAST - l as u32));
                    for e in from..to.min(1 << FAST) {
                        fast[e as usize] = perm[(index + i) as usize] << 5 | l as u16;
                    }
                }
            }
            code += count[l];
            index += count[l];
            limit[l] = code; // first code past this length
            code <<= 1;
        }
        Self { fast, limit, base, perm }
    }
}

impl Bzip2 {
    pub fn new(src: Src) -> Self {
        Self {
            src,
            acc: 0,
            nbits: 0,
            level: 0,
            in_stream: false,
            streams: 0,
            combined: 0,
            block: Vec::new(),
            sent: 0,
            tt: Vec::new(),
            done: false,
        }
    }

    pub fn load(src: Src, l: &mut Loader) -> io::Result<Self> {
        let mut b = Self::new(src);
        b.nbits = l.u8()? as u32;
        b.acc = l.u8()? as u64;
        b.level = l.u8()? as u32;
        b.in_stream = l.u8()? != 0;
        b.streams = l.u64()?;
        b.combined = l.u32()?;
        b.done = l.u8()? != 0;
        if b.nbits > 7 || b.level > 9 {
            return Err(bad("the saved decoder state is damaged"));
        }
        Ok(b)
    }

    #[inline(always)]
    fn need(&mut self, n: u32) -> io::Result<()> {
        if self.nbits < n {
            self.src.fill(8)?;
            let a = self.src.available();
            let take = (((64 - self.nbits) / 8) as usize).min(a.len());
            for &b in &a[..take] {
                self.acc = self.acc << 8 | b as u64;
            }
            self.nbits += take as u32 * 8;
            self.src.consume(take);
            if self.nbits < n {
                return Err(cut_short());
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn bits(&mut self, n: u32) -> io::Result<u32> {
        self.need(n)?;
        self.nbits -= n;
        Ok((self.acc >> self.nbits) as u32 & ((1u64 << n) - 1) as u32)
    }

    #[inline(always)]
    fn symbol(&mut self, t: &Table) -> io::Result<u16> {
        if self.nbits < 20 && self.need(20).is_err() {
            return self.symbol_slow(t); // near the end of the input
        }
        let e = t.fast[(self.acc >> (self.nbits - FAST)) as usize & ((1 << FAST) - 1)];
        if e != 0 {
            self.nbits -= e as u32 & 31;
            return Ok(e >> 5);
        }
        self.symbol_slow(t)
    }

    fn symbol_slow(&mut self, t: &Table) -> io::Result<u16> {
        let mut code = 0;
        for l in 1..=20 {
            code = code << 1 | self.bits(1)?;
            if code < t.limit[l] {
                return t.perm.get(t.base[l].wrapping_add(code) as usize).copied().ok_or_else(damaged);
            }
        }
        Err(damaged())
    }

    /// Decodes the next block into `self.block`. False at the end.
    fn next_block(&mut self) -> io::Result<bool> {
        self.block.clear();
        self.sent = 0;
        if !self.in_stream {
            // Between streams everything is byte aligned.
            if self.streams > 0 {
                while self.nbits > 0 || !self.src.at_end()? {
                    self.need(8)?;
                    if (self.acc >> (self.nbits - 8)) as u8 != 0 {
                        break;
                    }
                    self.nbits -= 8;
                }
                if self.nbits == 0 && self.src.at_end()? {
                    return Ok(false);
                }
            }
            if self.bits(24)? != 0x42_5A68 {
                return Err(bad("unexpected data where a bzip2 stream should start"));
            }
            let level = self.bits(8)?;
            if !(0x31..=0x39).contains(&level) {
                return Err(damaged());
            }
            self.level = level - 0x30;
            self.in_stream = true;
            self.streams += 1;
            self.combined = 0;
        }
        let magic = (self.bits(24)?, self.bits(24)?);
        let crc = self.bits(32)?;
        if magic == (0x17_7245, 0x38_5090) {
            if crc != self.combined {
                return Err(bad("a bzip2 checksum does not match; the archive is damaged"));
            }
            self.nbits -= self.nbits % 8;
            self.in_stream = false;
            return self.next_block();
        }
        if magic != (0x31_4159, 0x26_5359) {
            return Err(damaged());
        }
        if self.bits(1)? != 0 {
            return Err(unsupported("this bzip2 file uses randomized blocks, dropped from bzip2 in 1999"));
        }
        let orig = self.bits(24)? as usize;
        self.symbols()?;
        self.undo_bwt(orig)?;
        let got = !self.block.iter().fold(!0u32, |c, &b| c << 8 ^ CRC[(c >> 24) as usize ^ b as usize]);
        if got != crc {
            return Err(bad("a bzip2 checksum does not match; the archive is damaged"));
        }
        self.combined = self.combined.rotate_left(1) ^ crc;
        Ok(true)
    }

    /// Huffman, move-to-front and zero runs: fills `tt` with the BWT bytes.
    fn symbols(&mut self) -> io::Result<()> {
        let groups = self.bits(16)?;
        let mut mtf = Vec::with_capacity(256);
        for g in 0..16 {
            if groups & (0x8000 >> g) != 0 {
                let used = self.bits(16)?;
                mtf.extend((0..16).filter(|b| used & (0x8000 >> b) != 0).map(|b| (g * 16 + b) as u8));
            }
        }
        let ntables = self.bits(3)? as usize;
        let nsel = self.bits(15)? as usize;
        if mtf.is_empty() || !(2..=6).contains(&ntables) || nsel == 0 {
            return Err(damaged());
        }
        let alpha = mtf.len() + 2;
        let mut order: Vec<u8> = (0..ntables as u8).collect();
        let mut selectors = Vec::with_capacity(nsel);
        for _ in 0..nsel {
            let mut j = 0;
            while self.bits(1)? != 0 {
                j += 1;
                if j >= ntables {
                    return Err(damaged());
                }
            }
            order[..=j].rotate_right(1);
            selectors.push(order[0]);
        }
        let mut tables = Vec::with_capacity(ntables);
        for _ in 0..ntables {
            let mut len = self.bits(5)?;
            let mut lens = Vec::with_capacity(alpha);
            for _ in 0..alpha {
                loop {
                    if !(1..=20).contains(&len) {
                        return Err(damaged());
                    }
                    if self.bits(1)? == 0 {
                        break;
                    }
                    len = if self.bits(1)? == 0 { len + 1 } else { len - 1 };
                }
                lens.push(len as u8);
            }
            tables.push(Table::new(&lens));
        }

        let max = self.level as usize * 100_000;
        let mut tt = std::mem::take(&mut self.tt);
        tt.clear();
        tt.reserve(max);
        let end = alpha as u16 - 1;
        let (mut run, mut weight) = (0usize, 1usize);
        'all: for &sel in &selectors {
            let t = &tables[sel as usize];
            for _ in 0..50 {
                let s = self.symbol(t)?;
                if s <= 1 {
                    run += weight << s;
                    weight <<= 1;
                    if run > max {
                        return Err(damaged());
                    }
                    continue;
                }
                if run > 0 {
                    if tt.len() + run > max {
                        return Err(damaged());
                    }
                    tt.resize(tt.len() + run, mtf[0] as u32);
                    (run, weight) = (0, 1);
                }
                if s == end {
                    self.tt = tt;
                    break 'all;
                }
                let i = s as usize - 1;
                if i >= mtf.len() || tt.len() >= max {
                    return Err(damaged());
                }
                let b = mtf[i];
                mtf.copy_within(..i, 1);
                mtf[0] = b;
                tt.push(b as u32);
            }
        }
        if self.tt.is_empty() { Err(damaged()) } else { Ok(()) }
    }

    fn undo_bwt(&mut self, orig: usize) -> io::Result<()> {
        let tt = &mut self.tt;
        if orig >= tt.len() {
            return Err(damaged());
        }
        let mut at = [0u32; 256];
        for &b in tt.iter() {
            at[b as usize & 0xFF] += 1;
        }
        let mut sum = 0;
        for a in &mut at {
            sum += std::mem::replace(a, sum);
        }
        for i in 0..tt.len() {
            let b = tt[i] as usize & 0xFF;
            tt[at[b] as usize] |= (i as u32) << 8;
            at[b] += 1;
        }
        // Then runs: four equal bytes are followed by a repeat count.
        self.block.reserve(tt.len() + tt.len() / 8);
        let mut p = tt[orig] >> 8;
        let (mut last, mut same) = (256u32, 0);
        for _ in 0..tt.len() {
            let e = tt[p as usize];
            p = e >> 8;
            let b = e & 0xFF;
            if same == 4 {
                self.block.resize(self.block.len() + b as usize, last as u8);
                (last, same) = (256, 0);
                continue;
            }
            same = if b == last { same + 1 } else { 1 };
            last = b;
            self.block.push(b as u8);
        }
        tt.clear();
        Ok(())
    }
}

fn damaged() -> io::Error {
    bad("the bzip2 data is damaged")
}

impl Decoder for Bzip2 {
    fn read(&mut self, out: &mut [u8], stop: bool) -> io::Result<usize> {
        if out.is_empty() || self.done {
            return Ok(0);
        }
        while self.sent == self.block.len() {
            if stop && self.streams > 0 && !self.block.is_empty() {
                self.block.clear();
                self.sent = 0;
                return Ok(0);
            }
            if !self.next_block()? {
                self.done = true;
                return Ok(0);
            }
        }
        let n = out.len().min(self.block.len() - self.sent);
        out[..n].copy_from_slice(&self.block[self.sent..self.sent + n]);
        self.sent += n;
        Ok(n)
    }
    fn finished(&self) -> bool {
        self.done
    }
    fn at_point(&self) -> bool {
        self.sent == self.block.len()
    }
    fn consumed(&self) -> u64 {
        self.src.pos() - (self.nbits / 8) as u64
    }
    fn save(&self, s: &mut Saver) {
        let spare = self.nbits % 8;
        s.u8(spare as u8);
        s.u8((self.acc >> (self.nbits - spare)) as u8 & ((1u32 << spare) - 1) as u8);
        s.u8(self.level as u8);
        s.u8(self.in_stream as u8);
        s.u64(self.streams);
        s.u32(self.combined);
        s.u8(self.done as u8);
    }
}
