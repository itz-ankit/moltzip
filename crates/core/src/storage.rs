//! The archive on disk. This is the only code that shrinks archive bytes.

use crate::platform;
use anyhow::{Context, Result, bail};
use std::time::{Duration, SystemTime};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Bytes from the end of the archive saved to a side file, served back at
/// their original offsets once the real ones are truncated away.
pub struct Tail {
    pub start: u64,
    pub bytes: Vec<u8>,
}

/// One file of the archive. A normal archive has one; a split archive
/// (`x.zip.001`, `x.zip.002`, ...) has one per piece, at its offset in the
/// joined archive.
struct Volume {
    path: PathBuf,
    file: File,
    start: u64,
}

/// The volumes, shared with readers. Truncation deletes whole volumes from
/// the end, so the offsets of the remaining ones never change.
struct Volumes(RwLock<Vec<Volume>>);

impl Volumes {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let vols = self.0.read().unwrap();
        let i = vols.partition_point(|v| v.start <= offset).saturating_sub(1);
        let v = &vols[i];
        // Never read across into the next volume in one call.
        let limit = vols.get(i + 1).map_or(u64::MAX, |n| n.start) - offset;
        let want = buf.len().min(usize::try_from(limit).unwrap_or(usize::MAX));
        platform::read_at(&v.file, &mut buf[..want], offset - v.start)
    }
}

/// The file to open for a split archive when `path` is any other piece of it:
/// `x.part1.rar` for `x.part2.rar`, `x.rar` for `x.r00`, `x.zip` for `x.z01`
/// and `x.001` for `x.002`. None if `path` is not such a piece, or if the file
/// to open is not there.
pub fn first_piece(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let (stem, ext) = name.rsplit_once('.')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let there = |n: String| Some(path.with_file_name(n)).filter(|p| p.is_file());
    if ext.eq_ignore_ascii_case("rar") {
        let (base, part) = stem.rsplit_once('.')?;
        let (word, num) = part.split_at_checked(4)?;
        if !word.eq_ignore_ascii_case("part") || !digits(num) || num.parse() == Ok(1u32) {
            return None;
        }
        return there(format!("{base}.{word}{:0w$}.{ext}", 1, w = num.len()));
    }
    if ext.len() >= 3 && digits(ext) {
        return if ext.parse() == Ok(1u32) { None } else { there(format!("{stem}.{:0w$}", 1, w = ext.len())) };
    }
    let (letter, num) = ext.split_at_checked(1)?;
    if num.len() != 2 || !digits(num) {
        return None;
    }
    match letter.as_bytes()[0].to_ascii_lowercase() {
        b'z' => there(format!("{stem}.zip")),
        b'r'..=b'y' => there(format!("{stem}.rar")),
        _ => None,
    }
}

/// Finds the pieces of a split archive from its first one, `name.001`.
pub fn volume_paths(path: &Path) -> Result<Vec<PathBuf>> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some((stem, num)) = name.rsplit_once('.') else { return Ok(vec![path.to_path_buf()]) };
    if num.eq_ignore_ascii_case("rar") {
        return rar_volumes(path, stem, num);
    }
    if num.eq_ignore_ascii_case("zip") {
        return zip_volumes(path, stem);
    }
    if num.len() == 3 && num[..1].eq_ignore_ascii_case("z") && num[1..].bytes().all(|b| b.is_ascii_digit()) {
        bail!("{} is one piece of a split ZIP; open {stem}.zip", path.display());
    }
    if num.len() < 3 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(vec![path.to_path_buf()]);
    }
    let first: u32 = num.parse()?;
    if first != 1 {
        bail!("{} is not the first piece of a split archive; open the one ending in .{:0w$}", path.display(), 1, w = num.len());
    }
    let piece = |n: u32| path.with_file_name(format!("{stem}.{n:0w$}", w = num.len()));
    let mut paths = vec![path.to_path_buf()];
    while piece(paths.len() as u32 + 1).exists() {
        paths.push(piece(paths.len() as u32 + 1));
    }
    for skip in 2..=4 {
        if piece(paths.len() as u32 + skip).exists() {
            bail!("{} is missing; every piece of the split archive is needed", piece(paths.len() as u32 + 1).display());
        }
    }
    Ok(paths)
}

/// `x.z01`, `x.z02`, ..., and `x.zip` last. A ZIP without them is one file.
fn zip_volumes(path: &Path, stem: &str) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    loop {
        let n = paths.len() + 1;
        let piece = |z: char| path.with_file_name(format!("{stem}.{z}{n:02}"));
        let Some(found) = ['z', 'Z'].map(piece).into_iter().find(|p| p.exists()) else { break };
        paths.push(found);
    }
    paths.push(path.to_path_buf());
    Ok(paths)
}

/// RAR sets: `x.part1.rar`, `x.part2.rar`, ... or, from older versions,
/// `x.rar`, `x.r00`, ..., `x.r99`, `x.s00`, ...
fn rar_volumes(path: &Path, stem: &str, ext: &str) -> Result<Vec<PathBuf>> {
    let mut paths = vec![path.to_path_buf()];
    let part = stem.rfind('.').map(|i| stem.split_at(i + 1)).filter(|(_, p)| {
        p.len() > 4 && p[..4].eq_ignore_ascii_case("part") && p[4..].bytes().all(|b| b.is_ascii_digit())
    });
    if let Some((base, p)) = part {
        let (word, num) = p.split_at(4);
        let w = num.len();
        if num.parse::<u32>()? != 1 {
            bail!("{} is not the first piece of a split archive; open {base}{word}{:0w$}.{ext}", path.display(), 1);
        }
        loop {
            let next = path.with_file_name(format!("{base}{word}{:0w$}.{ext}", paths.len() + 1));
            if !next.exists() {
                return Ok(paths);
            }
            paths.push(next);
        }
    }
    let upper = ext.starts_with('R');
    for n in 0..800usize {
        let letter = (b'r' + (n / 100) as u8) as char;
        let letter = if upper { letter.to_ascii_uppercase() } else { letter };
        let next = path.with_file_name(format!("{stem}.{letter}{:02}", n % 100));
        if !next.exists() {
            break;
        }
        paths.push(next);
    }
    Ok(paths)
}

pub struct Storage {
    /// The archive, or the first piece of a split archive.
    pub path: PathBuf,
    vols: Arc<Volumes>,
    /// Set when the archive is kept: every method that changes it refuses.
    protected: bool,
}

impl Storage {
    pub fn open(path: &Path, writable: bool) -> Result<Self> {
        let mut vols = Vec::new();
        let mut start = 0;
        for p in volume_paths(path)? {
            let file = platform::open_exclusive(&p, writable).with_context(|| {
                format!(
                    "cannot open {}; if another program or MoltZip run is using it, wait for it to finish",
                    p.display()
                )
            })?;
            let len = file.metadata()?.len();
            vols.push(Volume { path: p, file, start });
            start += len;
        }
        Ok(Self {
            path: path.to_path_buf(),
            vols: Arc::new(Volumes(RwLock::new(vols))),
            protected: !writable,
        })
    }

    pub fn protect(&mut self) {
        self.protected = true;
    }

    /// A ZIP split into `.z01`, `.z02`, ... and `.zip`.
    pub fn is_spanned_zip(&self) -> bool {
        self.path.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip")) && {
            let vols = self.vols.0.read().unwrap();
            vols.first().is_some_and(|v| v.path != self.path)
        }
    }

    pub fn volume_starts(&self) -> Vec<u64> {
        self.vols.0.read().unwrap().iter().map(|v| v.start).collect()
    }

    pub fn volume_count(&self) -> usize {
        self.vols.0.read().unwrap().len()
    }

    pub fn byte_len(&self) -> Result<u64> {
        let vols = self.vols.0.read().unwrap();
        let last = vols.last().context("the archive has no pieces")?;
        Ok(last.start + last.file.metadata()?.len())
    }

    /// Length and time of every piece, to tell whether the archive is still
    /// the one read before. None if that can't be told: some disks keep times
    /// to two seconds, so a change right after another could go unseen.
    pub fn stamp(&self) -> Option<Vec<(u64, SystemTime)>> {
        let vols = self.vols.0.read().unwrap();
        vols.iter()
            .map(|v| {
                let m = v.file.metadata().ok()?;
                let time = m.modified().ok()?;
                (time.elapsed().ok()? > Duration::from_secs(3)).then_some((m.len(), time))
            })
            .collect()
    }

    fn check_writable(&self) -> Result<()> {
        if self.protected {
            bail!("internal error: the archive is kept and must not be changed");
        }
        Ok(())
    }

    /// Shortens the archive to `len`, deleting pieces wholly past it. Not
    /// flushed on purpose: the journal already records the cut, and a resume
    /// repeats one that was lost. A flush here would also write out every
    /// dirty page of a large archive.
    pub fn truncate(&self, len: u64) -> Result<()> {
        self.check_writable()?;
        let mut vols = self.vols.0.write().unwrap();
        while vols.len() > 1 && vols.last().unwrap().start >= len {
            let v = vols.pop().unwrap();
            if v.path == self.path {
                // A split ZIP is named by its last piece. That stays, empty,
                // so the extraction can still be found and continued.
                platform::shorten(&v.file, 0).with_context(|| format!("cannot shorten {}", v.path.display()))?;
                continue;
            }
            drop(v.file);
            std::fs::remove_file(&v.path).with_context(|| format!("cannot remove {}", v.path.display()))?;
        }
        let v = vols.last().unwrap();
        platform::shorten(&v.file, len.saturating_sub(v.start))
            .with_context(|| format!("cannot shorten {}", v.path.display()))?;
        Ok(())
    }

    /// Frees `[start, end)` while keeping the length, for formats read from
    /// the front. Not flushed, like `truncate`. False if the disk can't.
    pub fn punch(&self, start: u64, end: u64) -> Result<bool> {
        self.check_writable()?;
        let vols = self.vols.0.read().unwrap();
        for (i, v) in vols.iter().enumerate() {
            let v_end = vols.get(i + 1).map_or(u64::MAX, |n| n.start);
            let (s, e) = (start.max(v.start), end.min(v_end));
            if s < e && !platform::punch_hole(&v.file, s - v.start, e - v.start)
                .with_context(|| format!("cannot free space in {}", v.path.display()))?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Writes at `offset` and flushes. Only `restore` writes into an archive;
    /// past the end, the last piece grows.
    pub fn write_all_at(&self, bytes: &[u8], mut offset: u64) -> Result<()> {
        self.check_writable()?;
        let vols = self.vols.0.read().unwrap();
        let mut done = 0;
        while done < bytes.len() {
            let i = vols.partition_point(|v| v.start <= offset).saturating_sub(1);
            let v = &vols[i];
            let limit = vols.get(i + 1).map_or(u64::MAX, |n| n.start) - offset;
            let chunk = &bytes[done..done + (bytes.len() - done).min(usize::try_from(limit).unwrap_or(usize::MAX))];
            let n = platform::write_at(&v.file, chunk, offset - v.start)?;
            if n == 0 {
                bail!("cannot write to {}", v.path.display());
            }
            done += n;
            offset += n as u64;
        }
        for v in vols.iter() {
            v.file.sync_all()?;
        }
        Ok(())
    }

    pub fn read_exact_at(&self, buf: &mut [u8], mut offset: u64) -> Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let n = self.vols.read_at(&mut buf[done..], offset)?;
            if n == 0 {
                bail!("unexpected end of {}", self.path.display());
            }
            done += n;
            offset += n as u64;
        }
        Ok(())
    }

    /// A reader over the archive as it was before anything was removed:
    /// live bytes below `live`, zeros where bytes were already truncated,
    /// and the saved tail at its original offset.
    pub fn reader(&self, live: u64, tail: Arc<Tail>) -> Reader {
        let end = tail.start + tail.bytes.len() as u64;
        Reader {
            vols: self.vols.clone(),
            live,
            tail,
            end,
            pos: 0,
        }
    }

    /// Closes the archive and deletes every piece.
    pub fn remove(self) -> Result<()> {
        self.check_writable()?;
        let vols = std::mem::take(&mut *self.vols.0.write().unwrap());
        let gone = |p: &Path| match std::fs::remove_file(p) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("cannot remove {}", p.display()))
            }
            _ => Ok(()),
        };
        // The one the archive is named by goes last: until then a run that
        // is cut off here can be repeated.
        let paths: Vec<PathBuf> = vols.into_iter().rev().map(|v| v.path).collect();
        for p in paths.iter().filter(|p| **p != self.path) {
            gone(p)?;
        }
        gone(&self.path)
    }
}

#[derive(Clone)]
pub struct Reader {
    vols: Arc<Volumes>,
    live: u64,
    tail: Arc<Tail>,
    end: u64,
    pos: u64,
}

impl Reader {
    /// The archive's original length.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Where each piece of a split archive starts.
    pub fn volume_starts(&self) -> Vec<u64> {
        self.vols.0.read().unwrap().iter().map(|v| v.start).collect()
    }
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end || buf.is_empty() {
            return Ok(0);
        }
        let n = if self.pos >= self.tail.start {
            let at = (self.pos - self.tail.start) as usize;
            let n = buf.len().min(self.tail.bytes.len() - at);
            buf[..n].copy_from_slice(&self.tail.bytes[at..at + n]);
            n
        } else if self.pos < self.live {
            // Zeros, not errors, past the cut: the zip reader scans backwards
            // over this region for its end record, and tar stops at zeros.
            let limit = self.live.min(self.tail.start) - self.pos;
            let want = buf.len().min(limit as usize);
            self.vols.read_at(&mut buf[..want], self.pos)?
        } else {
            let n = buf.len().min((self.tail.start - self.pos) as usize);
            buf[..n].fill(0);
            n
        };
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Reader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let new = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.end.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = new.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad seek"))?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_piece_leads_to_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n);
        for n in ["a.part1.rar", "b.b.part01.rar", "c.rar", "d.zip", "e.7z.001"] {
            std::fs::write(at(n), "").unwrap();
        }
        for (piece, first) in [
            ("a.part2.rar", "a.part1.rar"),
            ("b.b.part12.rar", "b.b.part01.rar"),
            ("c.r00", "c.rar"),
            ("c.s15", "c.rar"),
            ("d.z01", "d.zip"),
            ("e.7z.002", "e.7z.001"),
        ] {
            assert_eq!(first_piece(&at(piece)), Some(at(first)), "{piece}");
        }
        // First pieces, whole archives, and pieces whose first one is missing.
        for n in ["a.part1.rar", "b.b.part01.rar", "c.rar", "d.zip", "e.7z.001", "gone.part2.rar", "gone.002", "a.gz", "\u{e9}", "x.\u{e9}1"] {
            assert_eq!(first_piece(&at(n)), None, "{n}");
        }
    }
}
