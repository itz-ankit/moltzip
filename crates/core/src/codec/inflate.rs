//! Deflate (ZIP method 8) and gzip, on miniz_oxide's decoder. Its whole state
//! can be stored, so with the last 32 KiB of output a stream can be left
//! anywhere. Block boundaries alone would not do: fast compressors put
//! hundreds of megabytes into a single block.

use super::{Crc32, Decoder, Loader, Saver, Src, bad, cut_short};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags as f};
use std::io;

const RING: usize = 1 << 16;
const WINDOW: usize = 1 << 15;

struct Inflate {
    st: Box<DecompressorOxide>,
    ring: Vec<u8>,
    /// Decoded bytes not handed out yet: `ring[rpos..wpos]`.
    rpos: usize,
    wpos: usize,
    total: u64,
    done: bool,
}

impl Inflate {
    fn new() -> Self {
        Self {
            st: Box::default(),
            ring: vec![0; RING],
            rpos: 0,
            wpos: 0,
            total: 0,
            done: false,
        }
    }

    fn read(&mut self, src: &mut Src, out: &mut [u8], stop: bool) -> io::Result<usize> {
        loop {
            if self.rpos < self.wpos {
                let n = out.len().min(self.wpos - self.rpos);
                out[..n].copy_from_slice(&self.ring[self.rpos..self.rpos + n]);
                self.rpos += n;
                return Ok(n);
            }
            if self.done || stop {
                return Ok(0);
            }
            if self.wpos == RING {
                (self.rpos, self.wpos) = (0, 0);
            }
            src.fill(1)?;
            let input = src.available();
            let ended = input.is_empty();
            let flags = if ended { 0 } else { f::TINFL_FLAG_HAS_MORE_INPUT };
            let (status, used, made) = decompress(&mut self.st, input, &mut self.ring, self.wpos, flags);
            src.consume(used);
            self.wpos += made;
            self.total += made as u64;
            match status {
                TINFLStatus::Done => self.done = true,
                TINFLStatus::HasMoreOutput => {}
                TINFLStatus::NeedsMoreInput if !ended => {}
                TINFLStatus::NeedsMoreInput | TINFLStatus::FailedCannotMakeProgress => return Err(cut_short()),
                _ => return Err(bad("the deflate data is damaged")),
            }
        }
    }

    fn at_point(&self) -> bool {
        self.rpos == self.wpos
    }

    fn save(&self, s: &mut Saver) {
        s.u8(self.done as u8);
        s.bytes(&serde_json::to_vec(&self.st).expect("a plain struct"));
        s.u64(self.total);
        let keep = (self.total.min(WINDOW as u64)) as usize;
        let mut w = Vec::with_capacity(keep);
        if keep > self.wpos {
            w.extend_from_slice(&self.ring[RING - (keep - self.wpos)..]);
        }
        w.extend_from_slice(&self.ring[self.wpos - keep.min(self.wpos)..self.wpos]);
        s.bytes(&w);
    }

    fn load(l: &mut Loader) -> io::Result<Self> {
        let mut i = Self::new();
        i.done = l.u8()? != 0;
        i.st = serde_json::from_slice(l.bytes()?).map_err(|_| bad("the saved decoder state is damaged"))?;
        i.total = l.u64()?;
        let w = l.bytes()?;
        if w.len() > WINDOW {
            return Err(bad("the saved decoder state is damaged"));
        }
        i.ring[..w.len()].copy_from_slice(w);
        (i.rpos, i.wpos) = (w.len(), w.len());
        Ok(i)
    }
}

/// Raw deflate, as in ZIP entries.
pub struct Deflate {
    src: Src,
    core: Inflate,
}

impl Deflate {
    pub fn new(src: Src) -> Self {
        Self { src, core: Inflate::new() }
    }
    pub fn load(src: Src, l: &mut Loader) -> io::Result<Self> {
        Ok(Self { src, core: Inflate::load(l)? })
    }
}

impl Decoder for Deflate {
    fn read(&mut self, out: &mut [u8], stop: bool) -> io::Result<usize> {
        self.core.read(&mut self.src, out, stop)
    }
    fn finished(&self) -> bool {
        self.core.done && self.core.rpos == self.core.wpos
    }
    fn at_point(&self) -> bool {
        self.core.at_point()
    }
    fn consumed(&self) -> u64 {
        self.src.pos()
    }
    fn save(&self, s: &mut Saver) {
        self.core.save(s);
    }
}

/// gzip, with any number of members, each with its CRC-32 checked.
pub struct Gzip {
    src: Src,
    core: Inflate,
    crc: Crc32,
    in_member: bool,
    members: u64,
    done: bool,
}

impl Gzip {
    pub fn new(src: Src) -> Self {
        Self { src, core: Inflate::new(), crc: Crc32::default(), in_member: false, members: 0, done: false }
    }

    pub fn load(src: Src, l: &mut Loader) -> io::Result<Self> {
        let in_member = l.u8()? != 0;
        let members = l.u64()?;
        let crc = Crc32::resume(l.u32()?, l.u64()?);
        Ok(Self { src, core: Inflate::load(l)?, crc, in_member, members, done: false })
    }

    /// Reads a member header. False at the end of the archive.
    fn header(&mut self) -> io::Result<bool> {
        // gzip allows zero padding after the last member.
        if self.members > 0 {
            loop {
                self.src.fill(1)?;
                let zeros = self.src.available().iter().take_while(|&&b| b == 0).count();
                if zeros == 0 {
                    break;
                }
                self.src.consume(zeros);
            }
        }
        if self.src.at_end()? {
            return if self.members > 0 { Ok(false) } else { Err(cut_short()) };
        }
        let h: [u8; 10] = self.src.array()?;
        if h[..3] != [0x1F, 0x8B, 8] || h[3] & 0xE0 != 0 {
            return Err(bad("unexpected data where a gzip member should start"));
        }
        if h[3] & 4 != 0 {
            let n = u16::from_le_bytes(self.src.array()?);
            for _ in 0..n {
                self.src.byte()?;
            }
        }
        for flag in [8, 16] {
            if h[3] & flag != 0 {
                while self.src.byte()? != 0 {}
            }
        }
        if h[3] & 2 != 0 {
            self.src.array::<2>()?;
        }
        Ok(true)
    }
}

impl Decoder for Gzip {
    fn read(&mut self, out: &mut [u8], stop: bool) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.done {
                return Ok(0);
            }
            if !self.in_member {
                if !self.header()? {
                    self.done = true;
                    return Ok(0);
                }
                self.in_member = true;
                self.members += 1;
                self.core = Inflate::new();
                self.crc = Crc32::default();
            }
            let n = self.core.read(&mut self.src, out, stop)?;
            if n > 0 {
                self.crc.update(&out[..n]);
                return Ok(n);
            }
            if !self.core.done {
                return Ok(0); // at a point
            }
            let crc = u32::from_le_bytes(self.src.array()?);
            let len = u32::from_le_bytes(self.src.array()?);
            if crc != self.crc.value() || len != self.crc.len as u32 {
                return Err(bad("a gzip checksum does not match; the archive is damaged"));
            }
            self.in_member = false;
        }
    }
    fn finished(&self) -> bool {
        self.done
    }
    fn at_point(&self) -> bool {
        self.done || !self.in_member || self.core.at_point()
    }
    fn consumed(&self) -> u64 {
        self.src.pos()
    }
    fn save(&self, s: &mut Saver) {
        s.u8(self.in_member as u8);
        s.u64(self.members);
        s.u32(self.crc.value());
        s.u64(self.crc.len);
        self.core.save(s);
    }
}
