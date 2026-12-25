//! Decoders that can stop, write down where they are, and carry on from
//! there in another process. That is what lets the archive be freed while a
//! single large file is still coming out of it.
//!
//! The contract: once `at_point()` is true, everything decoded so far has
//! been handed out, `save()` holds all the decoder still needs from the past
//! (its window included), and no archive byte before `consumed()` is ever
//! read again.

pub mod bzip2;
pub mod filter;
pub mod inflate;
pub mod lzma;
pub mod rar;
pub(crate) mod rarcrypt;
pub mod xz;
pub mod zstd;

use std::io::{self, ErrorKind, Read, Seek, SeekFrom};

pub trait Input: Read + Seek + Send {}
impl<T: Read + Seek + Send> Input for T {}

pub trait Decoder: Send {
    /// Decodes into `out`. Returns 0 only when `finished()`, or when `stop`
    /// is set and the decoder stands at a point. With `stop`, output ends at
    /// the next possible point.
    fn read(&mut self, out: &mut [u8], stop: bool) -> io::Result<usize>;
    fn finished(&self) -> bool;
    fn at_point(&self) -> bool;
    /// The first archive byte still needed when resuming from this point.
    fn consumed(&self) -> u64;
    fn save(&self, s: &mut Saver);
}

pub fn bad(msg: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg.to_string())
}

pub fn unsupported(msg: &str) -> io::Error {
    io::Error::new(ErrorKind::Unsupported, msg.to_string())
}

pub fn cut_short() -> io::Error {
    io::Error::new(ErrorKind::UnexpectedEof, "the compressed data is cut short")
}

const SRC_BUF: usize = 1 << 20;
/// Zero bytes kept past the end of the buffer, so that decoders may look a
/// few bytes ahead without checking each one.
pub const PAD: usize = 64;

/// Buffered archive input that knows its absolute position.
pub struct Src {
    r: Box<dyn Input>,
    buf: Vec<u8>,
    at: usize,
    end: usize,
    /// Archive offset of `buf[end]`.
    next: u64,
    limit: u64,
}

impl Src {
    /// Reads `[start, limit)` of `r`.
    pub fn new(mut r: Box<dyn Input>, start: u64, limit: u64) -> io::Result<Self> {
        r.seek(SeekFrom::Start(start))?;
        Ok(Self { r, buf: vec![0; SRC_BUF + PAD], at: 0, end: 0, next: start, limit })
    }

    pub fn pos(&self) -> u64 {
        self.next - (self.end - self.at) as u64
    }

    /// Makes at least `min` bytes available unless the input ends first.
    #[inline]
    pub fn fill(&mut self, min: usize) -> io::Result<()> {
        if self.end - self.at >= min {
            return Ok(());
        }
        self.refill(min)
    }

    #[cold]
    fn refill(&mut self, min: usize) -> io::Result<()> {
        debug_assert!(min <= SRC_BUF);
        self.buf.copy_within(self.at..self.end, 0);
        self.end -= self.at;
        self.at = 0;
        while self.end < min && self.next < self.limit {
            let room = (SRC_BUF - self.end).min((self.limit - self.next).min(SRC_BUF as u64) as usize);
            match self.r.read(&mut self.buf[self.end..self.end + room]) {
                Ok(0) => self.limit = self.next,
                Ok(n) => {
                    self.end += n;
                    self.next += n as u64;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.buf[self.end..self.end + PAD].fill(0);
        Ok(())
    }

    pub fn available(&self) -> &[u8] {
        &self.buf[self.at..self.end]
    }

    /// The available bytes followed by `PAD` zeros.
    pub fn padded(&self) -> &[u8] {
        &self.buf[self.at..self.end + PAD]
    }

    pub fn consume(&mut self, n: usize) {
        debug_assert!(n <= self.end - self.at);
        self.at += n;
    }

    pub fn at_end(&mut self) -> io::Result<bool> {
        self.fill(1)?;
        Ok(self.at == self.end)
    }

    pub fn byte(&mut self) -> io::Result<u8> {
        self.fill(1)?;
        let b = *self.available().first().ok_or_else(cut_short)?;
        self.at += 1;
        Ok(b)
    }

    pub fn exact(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < out.len() {
            self.fill(1)?;
            let n = self.available().len().min(out.len() - done);
            if n == 0 {
                return Err(cut_short());
            }
            out[done..done + n].copy_from_slice(&self.available()[..n]);
            self.at += n;
            done += n;
        }
        Ok(())
    }

    pub fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut a = [0; N];
        self.exact(&mut a)?;
        Ok(a)
    }
}

/// Little-endian state writer; `Loader` reads it back.
#[derive(Default)]
pub struct Saver(pub Vec<u8>);

impl Saver {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.u64(v.len() as u64);
        self.0.extend_from_slice(v);
    }
}

pub struct Loader<'a>(pub &'a [u8]);

impl<'a> Loader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(bad("the saved decoder state is cut short"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn bytes(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u64()?;
        self.take(usize::try_from(n).map_err(|_| bad("the saved decoder state is damaged"))?)
    }
}

/// CRC-32 whose state can be saved.
#[derive(Clone)]
pub struct Crc32 {
    h: crc32fast::Hasher,
    pub len: u64,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self { h: crc32fast::Hasher::new(), len: 0 }
    }
}

impl Crc32 {
    pub fn update(&mut self, b: &[u8]) {
        self.h.update(b);
        self.len += b.len() as u64;
    }
    pub fn value(&self) -> u32 {
        self.h.clone().finalize()
    }
    pub fn resume(crc: u32, len: u64) -> Self {
        Self { h: crc32fast::Hasher::new_with_initial_len(crc, len), len }
    }
}

/// Data stored without compression.
pub struct Stored {
    src: Src,
    done: bool,
}

impl Stored {
    pub fn new(src: Src) -> Self {
        Self { src, done: false }
    }
}

impl Decoder for Stored {
    fn read(&mut self, out: &mut [u8], _stop: bool) -> io::Result<usize> {
        self.src.fill(1)?;
        let n = self.src.available().len().min(out.len());
        out[..n].copy_from_slice(&self.src.available()[..n]);
        self.src.consume(n);
        self.done = n == 0 && !out.is_empty();
        Ok(n)
    }
    fn finished(&self) -> bool {
        self.done
    }
    fn at_point(&self) -> bool {
        true
    }
    fn consumed(&self) -> u64 {
        self.src.pos()
    }
    fn save(&self, _: &mut Saver) {}
}

/// A decoder as a plain `Read`.
pub struct AsRead<'a>(pub &'a mut dyn Decoder);

impl Read for AsRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf, false)
    }
}
