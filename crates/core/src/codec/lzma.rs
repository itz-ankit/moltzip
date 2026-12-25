//! LZMA and LZMA2. The whole decoder is a window, a table of
//! probabilities and a few numbers, so it can be saved between any two
//! symbols, even inside a match.

use super::{Decoder, Loader, Saver, Src, bad, cut_short, unsupported};
use std::io;

const TOP: u32 = 1 << 24;
const PROB_INIT: u16 = 1024;
/// More input than one symbol can ever use.
const LOOKAHEAD: usize = 32;
const MAX_DICT: u32 = 1536 << 20;

// Offsets into the flat probability table.
const IS_MATCH: usize = 0;
const IS_REP: usize = IS_MATCH + (12 << 4);
const IS_REP0: usize = IS_REP + 12;
const IS_REP1: usize = IS_REP0 + 12;
const IS_REP2: usize = IS_REP1 + 12;
const IS_REP0_LONG: usize = IS_REP2 + 12;
const POS_SLOT: usize = IS_REP0_LONG + (12 << 4);
const POS_SPECIAL: usize = POS_SLOT + 4 * 64;
const ALIGN: usize = POS_SPECIAL + 128;
const LEN: usize = ALIGN + 16;
const LEN_SIZE: usize = 2 + 2 * (16 << 3) + 256;
const REP_LEN: usize = LEN + LEN_SIZE;
const LIT: usize = REP_LEN + LEN_SIZE;

struct Rc<'a> {
    buf: &'a [u8],
    p: usize,
    range: u32,
    code: u32,
}

impl Rc<'_> {
    #[inline(always)]
    fn normalize(&mut self) {
        if self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | self.buf[self.p] as u32;
            self.p += 1;
        }
    }

    #[inline(always)]
    fn bit(&mut self, prob: &mut u16) -> usize {
        self.normalize();
        let p = *prob as u32;
        let bound = (self.range >> 11) * p;
        if self.code < bound {
            self.range = bound;
            *prob = (p + ((2048 - p) >> 5)) as u16;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob = (p - (p >> 5)) as u16;
            1
        }
    }

    #[inline(always)]
    fn tree(&mut self, probs: &mut [u16], bits: u32) -> usize {
        let mut m = 1;
        for _ in 0..bits {
            m = (m << 1) | self.bit(&mut probs[m]);
        }
        m - (1 << bits)
    }

    #[inline(always)]
    fn reverse_tree(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1;
        let mut sym = 0;
        for i in 0..bits {
            let b = self.bit(&mut probs[m]);
            m = (m << 1) | b;
            sym |= (b as u32) << i;
        }
        sym
    }

    #[inline(always)]
    fn direct(&mut self, bits: u32) -> u32 {
        let mut r = 0u32;
        for _ in 0..bits {
            self.normalize();
            self.range >>= 1;
            let t = self.code.wrapping_sub(self.range) >> 31; // 1 when code < range
            self.code -= self.range & t.wrapping_sub(1);
            r = (r << 1) | (1 - t);
        }
        r
    }

    #[inline(always)]
    fn len(&mut self, probs: &mut [u16], pos_state: usize) -> usize {
        if self.bit(&mut probs[0]) == 0 {
            2 + self.tree(&mut probs[2 + (pos_state << 3)..][..8], 3)
        } else if self.bit(&mut probs[1]) == 0 {
            10 + self.tree(&mut probs[2 + 128 + (pos_state << 3)..][..8], 3)
        } else {
            18 + self.tree(&mut probs[2 + 256..][..256], 8)
        }
    }
}

/// The symbol decoder shared by LZMA and LZMA2.
struct Core {
    ring: Vec<u8>,
    pos: usize,
    /// Bytes in the window since the last dictionary reset.
    have: u64,
    dict: u32,
    probs: Vec<u16>,
    lc: u32,
    lp: u32,
    pb: u32,
    range: u32,
    code: u32,
    state: usize,
    reps: [u32; 4],
    /// What is left of a match cut off by the end of the output buffer.
    pending: usize,
    /// LZMA's position counter, which literal and match contexts use.
    count: u64,
    end_marker: bool,
}

impl Core {
    /// `max_out`: the most this stream can produce, when known, so a small
    /// stream with a huge declared dictionary does not reserve memory for it.
    fn new(dict: u32, max_out: Option<u64>) -> io::Result<Self> {
        if dict > MAX_DICT {
            return Err(unsupported("the dictionary is larger than 1.5 GB"));
        }
        // The slack keeps the wide copies in `copy_match` off the oldest
        // bytes a match may still refer to.
        let size = (dict as u64 + 64).max(1 << 20).min(max_out.unwrap_or(u64::MAX).max(4096));
        Ok(Self {
            ring: vec![0; size as usize],
            pos: 0,
            have: 0,
            dict: dict.max(4096),
            probs: Vec::new(),
            lc: 0,
            lp: 0,
            pb: 0,
            range: 0,
            code: 0,
            state: 0,
            reps: [0; 4],
            pending: 0,
            count: 0,
            end_marker: false,
        })
    }

    fn set_props(&mut self, byte: u8, lzma2: bool) -> io::Result<()> {
        if byte >= 9 * 5 * 5 {
            return Err(bad("damaged LZMA properties"));
        }
        let b = byte as u32;
        (self.lc, self.lp, self.pb) = (b % 9, b / 9 % 5, b / 45);
        if lzma2 && self.lc + self.lp > 4 {
            return Err(bad("damaged LZMA2 properties"));
        }
        Ok(())
    }

    fn reset_state(&mut self) {
        self.probs.clear();
        self.probs.resize(LIT + (0x300 << (self.lc + self.lp)), PROB_INIT);
        self.state = 0;
        self.reps = [0; 4];
        self.pending = 0;
    }

    fn start_range(&mut self, src: &mut Src) -> io::Result<()> {
        let b: [u8; 5] = src.array()?;
        if b[0] != 0 {
            return Err(bad("damaged LZMA data"));
        }
        self.range = u32::MAX;
        self.code = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        Ok(())
    }

    /// Stores bytes that came uncompressed.
    fn put_raw(&mut self, src: &mut Src, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.ring.len() {
            self.pos = 0;
        }
        src.fill(1)?;
        let n = out.len().min(self.ring.len() - self.pos).min(src.available().len());
        if n == 0 {
            return Err(cut_short());
        }
        out[..n].copy_from_slice(&src.available()[..n]);
        self.ring[self.pos..self.pos + n].copy_from_slice(&out[..n]);
        src.consume(n);
        self.pos += n;
        self.have += n as u64;
        self.count += n as u64;
        Ok(n)
    }

    /// Decodes up to `out.len()` bytes; fewer only at the end of the window
    /// buffer or at an end marker.
    fn decode(&mut self, src: &mut Src, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.ring.len() {
            self.pos = 0;
        }
        let start = self.pos;
        let limit = start + out.len().min(self.ring.len() - start);
        let base = self.have.wrapping_sub(start as u64);
        let count_base = self.count.wrapping_sub(start as u64);
        let mut pos = start;
        if self.pending > 0 {
            let n = self.pending.min(limit - pos);
            copy_match(&mut self.ring, pos, self.reps[0] as usize + 1, n);
            pos += n;
            self.pending -= n;
        }
        let pb_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        let lc = self.lc;
        let mut state = self.state;
        let [mut rep0, mut rep1, mut rep2, mut rep3] = self.reps;
        let ring_len = self.ring.len();
        'refill: while pos < limit && !self.end_marker {
            src.fill(LOOKAHEAD)?;
            let real = src.available().len();
            let probs = &mut self.probs[..];
            let ring = &mut self.ring[..];
            let mut rc = Rc { buf: src.padded(), p: 0, range: self.range, code: self.code };
            // With enough input, run until it runs low; at the very end of
            // the input, one symbol at a time over the zero padding.
            let safe = real.saturating_sub(LOOKAHEAD);
            loop {
                let now = count_base.wrapping_add(pos as u64) as usize;
                let pos_state = now & pb_mask;
                if rc.bit(&mut probs[IS_MATCH + (state << 4) + pos_state]) == 0 {
                    // Right after a dictionary reset there is no last byte,
                    // though the ring still holds one.
                    let prev = if base.wrapping_add(pos as u64) == 0 {
                        0
                    } else if pos > 0 {
                        ring[pos - 1]
                    } else {
                        ring[ring_len - 1]
                    };
                    let ctx = ((now & lp_mask) << lc) + (prev as usize >> (8 - lc));
                    let lit = &mut probs[LIT + 0x300 * ctx..][..0x300];
                    let mut sym = 1usize;
                    if state >= 7 {
                        let d = rep0 as usize + 1;
                        let mut m = ring[if pos >= d { pos - d } else { pos + ring_len - d }] as usize;
                        let mut offs = 0x100;
                        while sym < 0x100 {
                            m <<= 1;
                            let mb = m & offs;
                            let b = rc.bit(&mut lit[offs + mb + sym]);
                            sym = (sym << 1) | b;
                            offs &= if b != 0 { mb } else { !mb };
                        }
                    } else {
                        while sym < 0x100 {
                            sym = (sym << 1) | rc.bit(&mut lit[sym]);
                        }
                    }
                    ring[pos] = sym as u8;
                    pos += 1;
                    state = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5][state];
                } else {
                    let len;
                    if rc.bit(&mut probs[IS_REP + state]) == 0 {
                        (rep3, rep2, rep1) = (rep2, rep1, rep0);
                        len = rc.len(&mut probs[LEN..][..LEN_SIZE], pos_state);
                        state = if state < 7 { 7 } else { 10 };
                        let ls = (len - 2).min(3);
                        let slot = rc.tree(&mut probs[POS_SLOT + (ls << 6)..][..64], 6) as u32;
                        rep0 = if slot < 4 {
                            slot
                        } else {
                            let bits = (slot >> 1) - 1;
                            let high = (2 | (slot & 1)) << bits;
                            if slot < 14 {
                                let at = POS_SPECIAL + (high - slot) as usize;
                                high + rc.reverse_tree(&mut probs[at..][..(1 << bits)], bits)
                            } else {
                                high.wrapping_add(rc.direct(bits - 4) << 4)
                                    .wrapping_add(rc.reverse_tree(&mut probs[ALIGN..][..16], 4))
                            }
                        };
                        if rep0 == u32::MAX {
                            rc.normalize();
                            self.end_marker = true;
                        }
                    } else {
                        let mut short = false;
                        if rc.bit(&mut probs[IS_REP0 + state]) == 0 {
                            short = rc.bit(&mut probs[IS_REP0_LONG + (state << 4) + pos_state]) == 0;
                        } else if rc.bit(&mut probs[IS_REP1 + state]) == 0 {
                            (rep0, rep1) = (rep1, rep0);
                        } else if rc.bit(&mut probs[IS_REP2 + state]) == 0 {
                            (rep0, rep1, rep2) = (rep2, rep0, rep1);
                        } else {
                            (rep0, rep1, rep2, rep3) = (rep3, rep0, rep1, rep2);
                        }
                        if short {
                            len = 1;
                            state = if state < 7 { 9 } else { 11 };
                        } else {
                            len = rc.len(&mut probs[REP_LEN..][..LEN_SIZE], pos_state);
                            state = if state < 7 { 8 } else { 11 };
                        }
                    }
                    if !self.end_marker {
                        let have = base.wrapping_add(pos as u64);
                        if rep0 as u64 >= have || rep0 >= self.dict || rep0 as usize >= ring_len {
                            return Err(bad("the LZMA data is damaged"));
                        }
                        let n = len.min(limit - pos);
                        copy_match(ring, pos, rep0 as usize + 1, n);
                        pos += n;
                        self.pending = len - n;
                    }
                }
                if rc.p > real {
                    return Err(cut_short());
                }
                if rc.p >= safe || pos >= limit || self.end_marker {
                    (self.range, self.code) = (rc.range, rc.code);
                    let used = rc.p;
                    src.consume(used);
                    continue 'refill;
                }
            }
        }
        self.state = state;
        self.reps = [rep0, rep1, rep2, rep3];
        let n = pos - start;
        out[..n].copy_from_slice(&self.ring[start..pos]);
        self.pos = pos;
        self.have += n as u64;
        self.count += n as u64;
        Ok(n)
    }

    /// Takes the last input byte a finished stream may still owe.
    fn finish_range(&mut self, src: &mut Src) -> io::Result<()> {
        if self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | src.byte()? as u32;
        }
        Ok(())
    }

    fn save(&self, s: &mut Saver) {
        s.u32(self.dict);
        s.u64(self.ring.len() as u64);
        s.u64(self.have);
        s.u64(self.count);
        s.u8((self.pb * 45 + self.lp * 9 + self.lc) as u8);
        s.u32(self.range);
        s.u32(self.code);
        s.u8(self.state as u8);
        for r in self.reps {
            s.u32(r);
        }
        s.u64(self.pending as u64);
        s.u8(self.end_marker as u8);
        s.u64(self.probs.len() as u64);
        for p in &self.probs {
            s.0.extend_from_slice(&p.to_le_bytes());
        }
        let keep = self.have.min(self.dict as u64).min(self.ring.len() as u64) as usize;
        s.u64(keep as u64);
        if keep > self.pos {
            s.0.extend_from_slice(&self.ring[self.ring.len() - (keep - self.pos)..]);
        }
        s.0.extend_from_slice(&self.ring[self.pos - keep.min(self.pos)..self.pos]);
    }

    fn load(l: &mut Loader) -> io::Result<Self> {
        let dict = l.u32()?;
        let ring = l.u64()?;
        let mut c = Self::new(dict, Some(ring))?;
        c.have = l.u64()?;
        c.count = l.u64()?;
        c.set_props(l.u8()?, false)?;
        c.range = l.u32()?;
        c.code = l.u32()?;
        c.state = l.u8()? as usize;
        for r in &mut c.reps {
            *r = l.u32()?;
        }
        c.pending = l.u64()? as usize;
        c.end_marker = l.u8()? != 0;
        let n = l.u64()? as usize;
        if c.state > 11 || (n != 0 && n != LIT + (0x300 << (c.lc + c.lp))) {
            return Err(bad("the saved decoder state is damaged"));
        }
        c.probs = (0..n)
            .map(|_| Ok(u16::from_le_bytes([l.u8()?, l.u8()?])))
            .collect::<io::Result<_>>()?;
        let w = l.bytes()?;
        if w.len() > c.ring.len() {
            return Err(bad("the saved decoder state is damaged"));
        }
        c.ring[..w.len()].copy_from_slice(w);
        c.pos = w.len();
        Ok(c)
    }

    fn window(&self) -> u64 {
        (self.dict as u64).min(self.ring.len() as u64)
    }
}

/// Copies `n` bytes from `dist` back, in a ring that `pos + n` stays inside.
#[inline(always)]
fn copy_match(ring: &mut [u8], pos: usize, dist: usize, n: usize) {
    if pos >= dist {
        let from = pos - dist;
        if dist >= n {
            if n <= 16 && pos + 16 <= ring.len() && dist >= 16 {
                // Short matches are the common case; a fixed size is one move.
                let t: [u8; 16] = ring[from..from + 16].try_into().unwrap();
                ring[pos..pos + 16].copy_from_slice(&t);
            } else {
                ring.copy_within(from..from + n, pos);
            }
        } else {
            for i in 0..n {
                ring[pos + i] = ring[from + i];
            }
        }
    } else {
        let mut from = pos + ring.len() - dist;
        for i in 0..n {
            ring[pos + i] = ring[from];
            from += 1;
            if from == ring.len() {
                from = 0;
            }
        }
    }
}

/// A bare LZMA stream, as in 7z and ZIP method 14.
pub struct Lzma {
    core: Core,
    left: Option<u64>,
    done: bool,
}

impl Lzma {
    /// `props`: the 5 bytes of lc/lp/pb and dictionary size.
    pub fn new(src: &mut Src, props: &[u8], size: Option<u64>) -> io::Result<Self> {
        let props: [u8; 5] = props.try_into().map_err(|_| bad("damaged LZMA properties"))?;
        let mut core = Core::new(u32::from_le_bytes(props[1..].try_into().unwrap()), size)?;
        core.set_props(props[0], false)?;
        core.reset_state();
        core.start_range(src)?;
        Ok(Self { core, left: size, done: false })
    }

    pub fn load(l: &mut Loader) -> io::Result<Self> {
        let left = l.u64()?;
        Ok(Self { left: (left != u64::MAX).then_some(left), done: false, core: Core::load(l)? })
    }

    pub fn save(&self, s: &mut Saver) {
        s.u64(self.left.unwrap_or(u64::MAX));
        self.core.save(s);
    }

    pub fn window(&self) -> u64 {
        self.core.window()
    }

    pub fn read(&mut self, src: &mut Src, out: &mut [u8]) -> io::Result<usize> {
        if self.done || out.is_empty() {
            return Ok(0);
        }
        let want = self.left.map_or(out.len(), |l| l.min(out.len() as u64) as usize);
        if want == 0 {
            self.done = true;
            return Ok(0);
        }
        let n = self.core.decode(src, &mut out[..want])?;
        if let Some(l) = &mut self.left {
            *l -= n as u64;
            if n == 0 && *l > 0 {
                return Err(bad("the LZMA data ends early"));
            }
        }
        self.done = n == 0;
        Ok(n)
    }
}

/// LZMA2: chunks of LZMA or stored data.
pub struct Lzma2 {
    core: Core,
    chunk: Chunk,
    need_dict_reset: bool,
    need_props: bool,
    done: bool,
}

enum Chunk {
    None,
    Raw { left: u32 },
    Lzma { left: u32, end: u64 },
}

/// The dictionary size an LZMA2 property byte stands for.
pub fn lzma2_dict(prop: u8) -> io::Result<u32> {
    match prop {
        0..40 => Ok((2 | (prop as u32 & 1)) << (prop / 2 + 11)),
        40 => Ok(u32::MAX),
        _ => Err(bad("damaged LZMA2 properties")),
    }
}

impl Lzma2 {
    pub fn new(dict: u32, max_out: Option<u64>) -> io::Result<Self> {
        Ok(Self {
            core: Core::new(dict, max_out)?,
            chunk: Chunk::None,
            need_dict_reset: true,
            need_props: true,
            done: false,
        })
    }

    pub fn window(&self) -> u64 {
        self.core.window()
    }

    pub fn finished(&self) -> bool {
        self.done
    }

    pub fn load(l: &mut Loader) -> io::Result<Self> {
        let need_dict_reset = l.u8()? != 0;
        let need_props = l.u8()? != 0;
        let chunk = match l.u8()? {
            0 => Chunk::None,
            1 => Chunk::Raw { left: l.u32()? },
            _ => Chunk::Lzma { left: l.u32()?, end: l.u64()? },
        };
        Ok(Self { core: Core::load(l)?, chunk, need_dict_reset, need_props, done: false })
    }

    pub fn save(&self, s: &mut Saver) {
        s.u8(self.need_dict_reset as u8);
        s.u8(self.need_props as u8);
        match self.chunk {
            Chunk::None => s.u8(0),
            Chunk::Raw { left } => {
                s.u8(1);
                s.u32(left);
            }
            Chunk::Lzma { left, end } => {
                s.u8(2);
                s.u32(left);
                s.u64(end);
            }
        }
        self.core.save(s);
    }

    fn next_chunk(&mut self, src: &mut Src) -> io::Result<()> {
        let c = src.byte()?;
        if c == 0 {
            self.done = true;
            return Ok(());
        }
        if c >= 0xE0 || c == 1 {
            self.core.have = 0;
            self.core.count = 0;
            self.need_dict_reset = false;
        } else if self.need_dict_reset {
            return Err(bad("the LZMA2 data is damaged"));
        }
        if c >= 0x80 {
            let left = ((c as u32 & 0x1F) << 16) + u16::from_be_bytes(src.array()?) as u32 + 1;
            let packed = u16::from_be_bytes(src.array()?) as u64 + 1;
            if c >= 0xC0 {
                self.core.set_props(src.byte()?, true)?;
                self.need_props = false;
            } else if self.need_props {
                return Err(bad("the LZMA2 data is damaged"));
            }
            if c >= 0xA0 {
                self.core.reset_state();
            } else if self.core.probs.is_empty() {
                return Err(bad("the LZMA2 data is damaged"));
            }
            let end = src.pos() + packed;
            self.core.start_range(src)?;
            self.chunk = Chunk::Lzma { left, end };
        } else if c <= 2 {
            self.chunk = Chunk::Raw { left: u16::from_be_bytes(src.array()?) as u32 + 1 };
        } else {
            return Err(bad("the LZMA2 data is damaged"));
        }
        Ok(())
    }

    pub fn read(&mut self, src: &mut Src, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.chunk {
                Chunk::None => {
                    if self.done {
                        return Ok(0);
                    }
                    self.next_chunk(src)?;
                }
                Chunk::Raw { left } => {
                    let want = out.len().min(*left as usize);
                    let n = self.core.put_raw(src, &mut out[..want])?;
                    *left -= n as u32;
                    if *left == 0 {
                        self.chunk = Chunk::None;
                    }
                    return Ok(n);
                }
                Chunk::Lzma { left, end } => {
                    let want = out.len().min(*left as usize);
                    let n = self.core.decode(src, &mut out[..want])?;
                    *left -= n as u32;
                    if *left == 0 {
                        let end = *end;
                        self.core.finish_range(src)?;
                        if src.pos() != end || self.core.code != 0 || self.core.pending != 0 {
                            return Err(bad("the LZMA2 data is damaged"));
                        }
                        self.chunk = Chunk::None;
                    }
                    if n == 0 {
                        return Err(bad("the LZMA2 data is damaged"));
                    }
                    return Ok(n);
                }
            }
        }
    }
}

/// LZMA or LZMA2 through optional filters: a 7z block, or ZIP method 14.
pub struct Filtered {
    src: Src,
    base: Base,
    chain: super::filter::Chain,
    left: u64,
}

pub enum Base {
    Copy,
    Lzma(Lzma),
    Lzma2(Lzma2),
}

impl Filtered {
    pub fn new(src: Src, base: Base, chain: super::filter::Chain, size: u64) -> Self {
        Self { src, base, chain, left: size }
    }

    pub fn load(src: Src, l: &mut Loader) -> io::Result<Self> {
        let left = l.u64()?;
        let chain = super::filter::Chain::load(l)?;
        let base = match l.u8()? {
            0 => Base::Copy,
            1 => Base::Lzma(Lzma::load(l)?),
            _ => Base::Lzma2(Lzma2::load(l)?),
        };
        Ok(Self { src, base, chain, left })
    }
}

impl Decoder for Filtered {
    fn read(&mut self, out: &mut [u8], _stop: bool) -> io::Result<usize> {
        let want = out.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        if want == 0 {
            return Ok(0);
        }
        let (src, base) = (&mut self.src, &mut self.base);
        let n = self.chain.read(&mut out[..want], &mut |b| match base {
            Base::Copy => {
                src.fill(1)?;
                let n = b.len().min(src.available().len());
                b[..n].copy_from_slice(&src.available()[..n]);
                src.consume(n);
                Ok(n)
            }
            Base::Lzma(d) => d.read(src, b),
            Base::Lzma2(d) => d.read(src, b),
        })?;
        if n == 0 {
            return Err(cut_short());
        }
        self.left -= n as u64;
        Ok(n)
    }
    fn finished(&self) -> bool {
        self.left == 0
    }
    fn at_point(&self) -> bool {
        true
    }
    fn consumed(&self) -> u64 {
        self.src.pos()
    }
    fn save(&self, s: &mut Saver) {
        s.u64(self.left);
        self.chain.save(s);
        match &self.base {
            Base::Copy => s.u8(0),
            Base::Lzma(d) => {
                s.u8(1);
                d.save(s);
            }
            Base::Lzma2(d) => {
                s.u8(2);
                d.save(s);
            }
        }
    }
}
