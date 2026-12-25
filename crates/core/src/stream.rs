//! Streams that are freed from the front while they decode: a compressed tar
//! as a whole, or one large ZIP entry, 7z block or tar member that would not
//! fit on the disk next to its own compressed bytes.

use crate::codec::{
    Crc32, Decoder, Loader, Saver, Src, Stored, bzip2::Bzip2, filter, inflate, lzma, unsupported, xz::Xz, zstd::Zstd,
};
use crate::codec::rar::{Packed, Rar};
use crate::format::{self, Item, Unit};
use crate::storage::Reader;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::io::{self, Read};
use std::rc::Rc;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Gz,
    Bz2,
    Xz,
    Zst,
}

impl Codec {
    pub fn name(self) -> &'static str {
        match self {
            Codec::Gz => "tar.gz",
            Codec::Bz2 => "tar.bz2",
            Codec::Xz => "tar.xz",
            Codec::Zst => "tar.zst",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Codec::Gz, Codec::Bz2, Codec::Xz, Codec::Zst].into_iter().find(|c| c.name() == name)
    }

    pub fn sniff(head: &[u8]) -> Option<Self> {
        if head.starts_with(&[0x1F, 0x8B]) {
            Some(Codec::Gz)
        } else if head.len() >= 4 && head.starts_with(b"BZh") && (b'1'..=b'9').contains(&head[3]) {
            Some(Codec::Bz2)
        } else if head.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0]) {
            Some(Codec::Xz)
        } else if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
            // A skippable frame, which pzstd puts first.
            || head.len() >= 4 && head[0] & 0xF0 == 0x50 && head[1..4] == [0x2A, 0x4D, 0x18]
        {
            Some(Codec::Zst)
        } else {
            None
        }
    }
}

/// How a stream is packed.
#[derive(Clone, Debug)]
pub enum Method {
    Stored,
    Deflate,
    Codec(Codec),
    /// ZIP method 14: LZMA with a small header of its own.
    ZipLzma { size: u64 },
    /// A 7z coder chain with one input.
    Chain { base: ChainBase, filters: Vec<filter::Kind>, size: u64 },
    /// A RAR file, or a run of solid ones.
    Rar { files: Arc<Vec<Packed>>, password: Option<String> },
}

#[derive(Clone, Debug)]
pub enum ChainBase {
    Copy,
    Lzma(Vec<u8>),
    Lzma2(u8),
}

/// A packed stream inside the archive.
#[derive(Clone, Debug)]
pub struct Source {
    pub start: u64,
    pub end: u64,
    pub method: Method,
}

impl Source {
    pub fn open(&self, reader: Reader) -> io::Result<Box<dyn Decoder>> {
        if let Method::Rar { files, password } = &self.method {
            return Ok(Box::new(Rar::new(Box::new(reader), files.clone(), password.clone())?));
        }
        let mut src = Src::new(Box::new(reader), self.start, self.end)?;
        Ok(match &self.method {
            Method::Rar { .. } => unreachable!("handled above"),
            Method::Stored => Box::new(Stored::new(src)),
            Method::Deflate => Box::new(inflate::Deflate::new(src)),
            Method::Codec(Codec::Gz) => Box::new(inflate::Gzip::new(src)),
            Method::Codec(Codec::Bz2) => Box::new(Bzip2::new(src)),
            Method::Codec(Codec::Xz) => Box::new(Xz::new(src)),
            Method::Codec(Codec::Zst) => Box::new(Zstd::new(src)),
            Method::ZipLzma { size } => {
                let h: [u8; 4] = src.array()?;
                if h[2..] != [5, 0] {
                    return Err(unsupported("this ZIP entry has unusual LZMA properties"));
                }
                let props: [u8; 5] = src.array()?;
                let base = lzma::Base::Lzma(lzma::Lzma::new(&mut src, &props, Some(*size))?);
                Box::new(lzma::Filtered::new(src, base, Default::default(), *size))
            }
            Method::Chain { base, filters, size } => {
                let base = match base {
                    ChainBase::Copy => lzma::Base::Copy,
                    ChainBase::Lzma(p) => lzma::Base::Lzma(lzma::Lzma::new(&mut src, p, Some(*size))?),
                    ChainBase::Lzma2(d) => lzma::Base::Lzma2(lzma::Lzma2::new(lzma::lzma2_dict(*d)?, Some(*size))?),
                };
                let kinds: Vec<_> = filters.iter().map(|&k| (k, 0)).collect();
                Box::new(lzma::Filtered::new(src, base, filter::Chain::new(&kinds), *size))
            }
        })
    }

    /// Carries on from a saved state, reading nothing before `at`.
    pub fn resume(&self, reader: Reader, at: u64, state: &[u8]) -> io::Result<Box<dyn Decoder>> {
        let l = &mut Loader(state);
        if let Method::Rar { files, password } = &self.method {
            return Ok(Box::new(Rar::load(Box::new(reader), files.clone(), password.clone(), l)?));
        }
        let src = Src::new(Box::new(reader), at, self.end)?;
        Ok(match &self.method {
            Method::Rar { .. } => unreachable!("handled above"),
            Method::Stored => Box::new(Stored::new(src)),
            Method::Deflate => Box::new(inflate::Deflate::load(src, l)?),
            Method::Codec(Codec::Gz) => Box::new(inflate::Gzip::load(src, l)?),
            Method::Codec(Codec::Bz2) => Box::new(Bzip2::load(src, l)?),
            Method::Codec(Codec::Xz) => Box::new(Xz::load(src, l)?),
            Method::Codec(Codec::Zst) => Box::new(Zstd::load(src, l)?),
            Method::ZipLzma { .. } | Method::Chain { .. } => Box::new(lzma::Filtered::load(src, l)?),
        })
    }
}

/// Where a stream can be left: having handed out `out` bytes, nothing before
/// archive offset `packed` is needed any more.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub out: u64,
    pub packed: u64,
}

/// What a full decode of a stream learnt: enough to say exactly how much
/// space extracting it takes. Making one also proves the data is undamaged,
/// which must be known before any of it is freed.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Profile {
    pub points: Vec<Point>,
    /// The points are at least this far apart in the output.
    pub spacing: u64,
    /// The largest saved decoder state.
    pub state: u64,
    pub total: u64,
}

const FIRST_SPACING: u64 = 64 << 10;
const MAX_POINTS: usize = 1024;

struct Profiler {
    dec: Box<dyn Decoder>,
    p: Rc<RefCell<Profile>>,
    measure_at: u64,
}

impl Profiler {
    fn new(dec: Box<dyn Decoder>) -> Self {
        let p = Profile { spacing: FIRST_SPACING, ..Default::default() };
        Self { dec, p: Rc::new(RefCell::new(p)), measure_at: FIRST_SPACING }
    }
}

impl Read for Profiler {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut p = self.p.borrow_mut();
        loop {
            let due = p.total - p.points.last().map_or(0, |q| q.out) >= p.spacing;
            if due && self.dec.at_point() {
                let point = Point { out: p.total, packed: self.dec.consumed() };
                p.points.push(point);
                if p.points.len() >= MAX_POINTS {
                    p.spacing *= 2;
                    let mut last = 0;
                    let gap = p.spacing;
                    p.points.retain(|q| {
                        let keep = q.out - last >= gap;
                        if keep {
                            last = q.out;
                        }
                        keep
                    });
                }
                // The state grows with the window until that is full.
                if p.total >= self.measure_at {
                    let mut s = Saver::default();
                    self.dec.save(&mut s);
                    p.state = p.state.max(s.0.len() as u64);
                    self.measure_at = p.total * 2;
                }
                continue;
            }
            let n = self.dec.read(buf, due)?;
            p.total += n as u64;
            if n > 0 || self.dec.finished() {
                return Ok(n);
            }
            if !self.dec.at_point() {
                return Err(io::Error::other("internal error: a decoder stopped without a point"));
            }
        }
    }
}

/// A file in a stream, and where its data begins in the decoded output.
#[derive(Clone, Debug)]
pub struct Piece {
    pub data: u64,
    pub item: Item,
}

/// Something decoded from the front.
#[derive(Clone, Debug)]
pub struct Job {
    /// The unit it belongs to, by start offset; 0 for a compressed tar.
    pub unit: u64,
    pub source: Source,
    pub pieces: Vec<Piece>,
}

impl Job {
    /// Decodes everything once, checking every checksum.
    pub fn profile(&self, reader: Reader) -> Result<Profile> {
        let mut r = Profiler::new(self.source.open(reader)?);
        let mut buf = vec![0u8; 1 << 20];
        let mut at = 0u64;
        for p in &self.pieces {
            if p.item.size == 0 {
                continue;
            }
            io::copy(&mut (&mut r).take(p.data - at), &mut io::sink())?;
            let mut left = p.item.size;
            let mut crc = Crc32::default();
            while left > 0 {
                let want = buf.len().min(left as usize);
                let n = r.read(&mut buf[..want])?;
                if n == 0 {
                    bail!("{}: the archive data ends early", p.item.path.display());
                }
                crc.update(&buf[..n]);
                left -= n as u64;
            }
            if p.item.crc.is_some_and(|c| c != crc.value()) {
                bail!("{}: the checksum does not match; the archive is damaged", p.item.path.display());
            }
            at = p.data + p.item.size;
        }
        // A trailer with a checksum of its own may still be unread.
        if r.read(&mut buf)? != 0 {
            bail!("the archive holds more data than it lists");
        }
        let p = r.p.borrow().clone();
        Ok(p)
    }

    /// Disk space the output takes once `out` bytes are decoded.
    fn disk_at(&self, next: &mut usize, full: &mut u64, out: u64, round: &dyn Fn(u64) -> u64) -> u64 {
        while let Some(p) = self.pieces.get(*next) {
            if p.data + p.item.size > out {
                return *full + round(out.saturating_sub(p.data));
            }
            *full += round(p.item.size);
            *next += 1;
        }
        *full
    }

    /// The most free space needed at once to extract from `from` on, freeing
    /// the archive behind it.
    pub fn space(&self, p: &Profile, from: Point, round: &dyn Fn(u64) -> u64) -> u64 {
        let (mut next, mut full) = (0, 0);
        let have = self.disk_at(&mut next, &mut full, from.out, round);
        let mut need = 0u64;
        let mut freed = 0u64;
        let last = Point { out: p.total, packed: self.source.end };
        for q in p.points.iter().chain([&last]).filter(|q| q.out > from.out) {
            let used = self.disk_at(&mut next, &mut full, q.out, round) - have;
            need = need.max(used.saturating_sub(freed));
            freed = q.packed.saturating_sub(from.packed);
        }
        // Commits come up to one spacing late, two states exist for a
        // moment, and disks free whole clusters only.
        need + 2 * p.spacing + 2 * p.state + (256 << 10)
    }
}

pub struct Listed {
    pub units: Vec<Unit>,
    pub links: Vec<format::Link>,
    pub profile: Profile,
}

/// Decodes the whole archive once: lists the files and checks every
/// checksum, so damage is found before anything is freed.
pub fn list(reader: Reader, codec: Codec) -> Result<Listed> {
    let source = Source { start: 0, end: reader.end(), method: Method::Codec(codec) };
    let r = Profiler::new(source.open(reader)?);
    let profile = r.p.clone();
    let mut ar = tar::Archive::new(r);
    let (units, links, _) =
        format::tar_units(&mut ar).context("the compressed data does not hold a readable tar archive")?;
    // The rest: the tar end blocks and every remaining checksum.
    io::copy(&mut ar.into_inner(), &mut io::sink()).context("the compressed data is damaged")?;
    let profile = profile.borrow().clone();
    if profile.total == 0 {
        bail!("the archive is empty");
    }
    Ok(Listed { units, links, profile })
}
