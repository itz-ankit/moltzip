//! RAR 4 and 5 archives, single or in volumes. Headers are read once, when an
//! extraction starts; where each file's data lies is then kept in the units
//! file, so nothing in front of the data is needed again.

use crate::codec::rar::{Crypt, Packed, Rar, Version};
use crate::codec::rarcrypt::{Aes, rar4_key, rar5_keys};
use crate::format::{Item, Kind, Link, Listed, PasswordNeeded, Unit, civil_time, safe_path};
use crate::storage::Reader;
use crate::stream::{Job, Method, Piece, Source};
use anyhow::{Context, Result, bail};
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SIGN4: &[u8] = b"Rar!\x1a\x07\x00";
const SIGN5: &[u8] = b"Rar!\x1a\x07\x01\x00";
/// The largest header either format writes.
const HEADER_MAX: usize = 2 << 20;
const LINK_MAX: u64 = 64 << 10;

pub fn sniff(head: &[u8]) -> bool {
    head.starts_with(SIGN4) || head.starts_with(SIGN5)
}

enum What {
    File,
    Dir,
    /// The target is the data.
    SymlinkInData,
    Link { target: String, hard: bool, copy: bool },
}

struct Entry {
    name: String,
    what: What,
    start: u64,
    mode: Option<u32>,
    mtime: Option<SystemTime>,
    packed: Packed,
}

/// One file header, before the parts of a split file are joined.
struct Head {
    entry: Entry,
    before: bool,
    after: bool,
}

/// Bytes of one header.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            bail!("a RAR header is damaged");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn vint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = self.u8()?;
            v |= ((b & 0x7F) as u64).checked_shl(7 * i).unwrap_or(0);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        bail!("a RAR header is damaged")
    }
}

/// Reads headers in turn, decrypting them where the archive asks for it.
struct Headers<'a> {
    r: &'a mut Reader,
    pos: u64,
    end: u64,
    pw: Option<&'a str>,
    /// RAR 5: the key all headers of the volume share.
    key5: Option<[u8; 32]>,
    crypt4: bool,
    /// A header of this volume has decrypted, so the password is right.
    opened: bool,
}

impl Headers<'_> {
    fn exact(&mut self, n: usize) -> Result<Vec<u8>> {
        if n as u64 > self.end - self.pos {
            bail!("the RAR archive is cut short");
        }
        let mut b = vec![0; n];
        self.r.seek(SeekFrom::Start(self.pos))?;
        self.r.read_exact(&mut b)?;
        self.pos += n as u64;
        Ok(b)
    }

    /// `first` bytes to learn the header's size from, then the rest.
    fn read(&mut self, first: usize, size: impl Fn(&[u8]) -> Result<usize>) -> Result<Vec<u8>> {
        let aes = if let Some(k) = self.key5 {
            let iv = self.exact(16)?;
            Some(Aes::new(&k, iv.try_into().unwrap()))
        } else if self.crypt4 {
            let salt: [u8; 8] = self.exact(8)?.try_into().unwrap();
            let (key, iv) = rar4_key(self.pw.ok_or(PasswordNeeded)?, Some(salt));
            Some(Aes::new(&key, iv))
        } else {
            None
        };
        let Some(mut aes) = aes else {
            let first = first.min((self.end - self.pos) as usize);
            let mut b = self.exact(first)?;
            let all = size(&b)?;
            if all < first {
                self.pos -= (first - all) as u64;
                b.truncate(all);
            } else {
                b.extend(self.exact(all - first)?);
            }
            return Ok(b);
        };
        let mut b = self.exact(16)?;
        aes.decrypt(&mut b);
        let all = size(&b)?;
        let mut rest = self.exact(all.next_multiple_of(16).max(16) - 16)?;
        aes.decrypt(&mut rest);
        b.extend(rest);
        b.truncate(all);
        Ok(b)
    }
}

pub fn list(mut reader: Reader, pw: Option<&str>) -> Result<Listed> {
    let mut starts = reader.volume_starts();
    starts.push(reader.end());
    let mut entries: Vec<Entry> = Vec::new();
    // Whether the last entry goes on in the next volume.
    let mut open = false;
    let mut more = false;
    for (i, w) in starts.windows(2).enumerate() {
        let mut sign = [0u8; 8];
        reader.seek(SeekFrom::Start(w[0]))?;
        reader.read_exact(&mut sign).context("a piece of the RAR archive is empty")?;
        let five = sign == SIGN5;
        if !five && !sign.starts_with(SIGN4) {
            bail!("piece {} of the archive is not a RAR file", i + 1);
        }
        let pos = w[0] + if five { 8 } else { 7 };
        let mut h = Headers { r: &mut reader, pos, end: w[1], pw, key5: None, crypt4: false, opened: false };
        let mut add = |head: Head| -> Result<()> {
            if head.before {
                let Some(e) = entries.last_mut().filter(|e| open && e.name == head.entry.name) else {
                    bail!("this is not the first piece of a RAR archive; open the first one");
                };
                e.packed.ranges.extend(head.entry.packed.ranges);
                // Only the last part's checksums, which may be keyed, cover the
                // whole file. Its salt and key are the same.
                (e.packed.crc, e.packed.blake) = (head.entry.packed.crc, head.entry.packed.blake);
                e.packed.crypt = head.entry.packed.crypt;
            } else if open {
                bail!("{}: a piece of this file is missing from the RAR archive", entries.last().unwrap().name);
            } else {
                entries.push(head.entry);
            }
            open = head.after;
            Ok(())
        };
        let read = if five { volume5(&mut h, &mut add) } else { volume4(&mut h, &mut add) };
        more = match read {
            // RAR 4 has no password check: a wrong one gives headers of noise,
            // which can fail in any way.
            Err(e) if h.crypt4 && !h.opened && !e.is::<PasswordNeeded>() => {
                bail!("a RAR header does not decrypt; the password is wrong or the archive is damaged")
            }
            r => r?,
        };
    }
    if open || more {
        bail!("the next piece of this RAR archive is missing; every piece is needed in the same folder");
    }
    build(reader, entries, pw)
}

fn build(reader: Reader, entries: Vec<Entry>, pw: Option<&str>) -> Result<Listed> {
    let mut units: Vec<Unit> = Vec::new();
    let mut links = Vec::new();
    // The unit a solid file would continue: the last one with a window.
    let mut window: Option<usize> = None;
    let mut keys_checked = std::collections::HashSet::new();
    for e in entries {
        if let Some(c) = &e.packed.crypt {
            let pw = pw.ok_or(PasswordNeeded)?;
            if let Crypt::V5 { log_count, salt, check: Some(check), .. } = c
                && keys_checked.insert((*salt, *check))
                && rar5_keys(pw, salt, *log_count).check != *check
            {
                bail!("wrong password");
            }
        }
        let path = safe_path(&e.name, false)?;
        match e.what {
            What::Link { target, hard, copy } => {
                let target = if hard { safe_path(&target, false)?.to_string_lossy().replace('\\', "/") } else { target };
                links.push(Link { path, target, hard, copy });
                continue;
            }
            What::SymlinkInData => {
                if e.packed.size > LINK_MAX {
                    bail!("{}: symlink target is too long", path.display());
                }
                let alone = Packed { solid: false, ..e.packed };
                let mut dec = Rar::new(Box::new(reader.clone()), Arc::new(vec![alone]), pw.map(str::to_string))?;
                let mut target = String::new();
                crate::codec::AsRead(&mut dec)
                    .read_to_string(&mut target)
                    .with_context(|| format!("{}: cannot read where the symlink points", path.display()))?;
                links.push(Link { path, target, hard: false, copy: false });
                continue;
            }
            What::File | What::Dir => {}
        }
        let kind = if matches!(e.what, What::Dir) { Kind::Dir } else { Kind::File };
        let size = if kind == Kind::Dir { 0 } else { e.packed.size };
        // Even an empty file may carry code tables for the next solid one.
        let has_data = kind == Kind::File && e.packed.ranges.iter().any(|r| r.0 < r.1);
        let item = Item { path, size, kind, mode: e.mode, mtime: e.mtime, crc: None };
        let has_window = has_data && !e.packed.stored;
        if has_window && e.packed.solid && let Some(w) = window {
            // Everything since then becomes one unit, decoded in order.
            let after: Vec<Unit> = units.drain(w + 1..).collect();
            let unit = &mut units[w];
            for u in after {
                unit.items.extend(u.items);
                unit.packed.extend(u.packed);
            }
            unit.items.push(item);
            unit.packed.push(e.packed);
            continue;
        }
        if has_window {
            window = Some(units.len());
        }
        if size > 0 && !has_data {
            bail!("{}: this file has no data in the RAR archive", item.path.display());
        }
        let packed = if has_data { vec![e.packed] } else { Vec::new() };
        units.push(Unit { start: e.start, items: vec![item], packed, ..Default::default() });
    }
    let end = reader.end();
    Ok(Listed { text_links: Vec::new(), units, links, tail_start: end, profile: Default::default() })
}

/// The unit's files with data, as one stream.
pub fn job(unit: &Unit, pw: Option<&str>) -> Option<Job> {
    if unit.output_size() == 0 {
        return None;
    }
    let first = unit.packed.first()?.ranges.first()?.0;
    let end = unit.packed.last()?.ranges.last()?.1;
    let mut at = 0;
    let pieces = unit
        .items
        .iter()
        .map(|i| {
            let data = at;
            at += i.size;
            Piece { data, item: i.clone() }
        })
        .collect();
    let method = Method::Rar { files: Arc::new(unit.packed.clone()), password: pw.map(str::to_string) };
    Some(Job { unit: unit.start, source: Source { start: first, end, method }, pieces })
}

type Add<'a> = &'a mut dyn FnMut(Head) -> Result<()>;

/// Reads one RAR 5 volume. True if another volume must follow.
fn volume5(h: &mut Headers, add: Add) -> Result<bool> {
    let size5 = |b: &[u8]| -> Result<usize> {
        let mut f = Fields(b.get(4..).context("the RAR archive is cut short")?);
        let before = f.0.len();
        let size = usize::try_from(f.vint()?).unwrap_or(usize::MAX);
        if size == 0 || size > HEADER_MAX {
            bail!("a RAR header is damaged");
        }
        Ok(4 + before - f.0.len() + size)
    };
    while h.pos < h.end {
        let start = h.pos;
        let b = h.read(7, size5)?;
        let mut f = Fields(&b);
        if f.u32()? != crc32fast::hash(&b[4..]) {
            if h.key5.is_some() {
                bail!("a RAR header does not decrypt; the password is wrong or the archive is damaged");
            }
            bail!("a RAR header is damaged");
        }
        f.vint()?;
        let kind = f.vint()?;
        let flags = f.vint()?;
        let extra = if flags & 1 != 0 { f.vint()? } else { 0 };
        let data = if flags & 2 != 0 { f.vint()? } else { 0 };
        let split = f.0.len().checked_sub(usize::try_from(extra).unwrap_or(usize::MAX)).context("a RAR header is damaged")?;
        let (body, extra) = f.0.split_at(split);
        let from = h.pos;
        let to = from.checked_add(data).filter(|t| *t <= h.end).context("the RAR archive is cut short")?;
        h.pos = to;
        let mut f = Fields(body);
        match kind {
            2 => {
                let mut entry = file5(&mut f, extra)?;
                entry.start = start;
                entry.packed.ranges = vec![(from, to)];
                add(Head { entry, before: flags & 8 != 0, after: flags & 0x10 != 0 })?;
            }
            4 => {
                if f.vint()? != 0 {
                    bail!("this RAR archive uses an unknown kind of encryption");
                }
                let has_check = f.vint()? & 1 != 0;
                let log_count = f.u8()?;
                if log_count > 24 {
                    bail!("a RAR header is damaged");
                }
                let salt: [u8; 16] = f.array()?;
                let keys = rar5_keys(h.pw.ok_or(PasswordNeeded)?, &salt, log_count);
                if has_check && f.array::<8>()? != keys.check {
                    bail!("wrong password");
                }
                h.key5 = Some(keys.key);
            }
            5 => return Ok(f.vint()? & 1 != 0),
            // The main header, comments, recovery records and such.
            _ => {}
        }
    }
    Ok(false)
}

/// The permissions a RAR file records. Some files name Unix as their system
/// but hold DOS attributes: 0x20, "archive", would let only the group read.
/// A real Unix mode always has file type bits, which DOS attributes lack.
fn unix_mode(unix: bool, attributes: u32) -> Option<u32> {
    (unix && attributes & 0xF000 != 0).then_some(attributes & 0o7777)
}

fn file5(f: &mut Fields, extra: &[u8]) -> Result<Entry> {
    let flags = f.vint()?;
    let size = f.vint()?;
    let attributes = f.vint()?;
    let mut mtime = if flags & 2 != 0 { Some(UNIX_EPOCH + Duration::from_secs(f.u32()? as u64)) } else { None };
    let crc = if flags & 4 != 0 { Some(f.u32()?) } else { None };
    let info = f.vint()?;
    let unix = f.vint()? == 1;
    let n = usize::try_from(f.vint()?).unwrap_or(usize::MAX);
    let mut name = String::from_utf8(f.take(n)?.to_vec()).context("a name in the RAR archive is not valid UTF-8")?;
    let dir = flags & 1 != 0;
    if flags & 8 != 0 {
        bail!("{name}: this RAR file does not record its size, which is not supported");
    }
    let stored = info >> 7 & 7 == 0;
    let (version, dict) = match info & 0x3F {
        0 => (Version::V5, (128 << 10) << (info >> 10 & 15)),
        1 => {
            let base = (128u64 << 10) << (info >> 10 & 31);
            let version = if info >> 20 & 1 != 0 { Version::V5 } else { Version::V7 };
            (version, base + base / 32 * (info >> 15 & 31))
        }
        _ if stored || dir => (Version::V5, 0),
        _ => bail!("{name}: this RAR file needs a newer version of MoltZip"),
    };
    let (mut crypt, mut blake, mut link) = (None, None, None);
    let mut extra = Fields(extra);
    while !extra.0.is_empty() {
        let n = usize::try_from(extra.vint()?).unwrap_or(usize::MAX);
        let mut r = Fields(extra.take(n)?);
        match r.vint()? {
            1 => {
                if r.vint()? != 0 {
                    bail!("{name}: this RAR file uses an unknown kind of encryption");
                }
                let flags = r.vint()?;
                let log_count = r.u8()?;
                if log_count > 24 {
                    bail!("a RAR header is damaged");
                }
                let (salt, iv) = (r.array()?, r.array()?);
                let check = if flags & 1 != 0 { Some(r.array()?) } else { None };
                crypt = Some(Crypt::V5 { log_count, salt, iv, check, tweaked: flags & 2 != 0 });
            }
            2 if r.vint()? == 0 => blake = Some(r.array()?),
            3 => {
                let flags = r.vint()?;
                if flags & 2 != 0 {
                    mtime = if flags & 1 != 0 {
                        Some(UNIX_EPOCH + Duration::from_secs(r.u32()? as u64))
                    } else {
                        // 100 ns steps since 1601.
                        let t = u64::from_le_bytes(r.array()?).saturating_sub(116_444_736_000_000_000);
                        Some(UNIX_EPOCH + Duration::new(t / 10_000_000, (t % 10_000_000) as u32 * 100))
                    };
                }
            }
            4 => {
                r.vint()?;
                // An older version of the same file, named as unrar does.
                name = format!("{name};{}", r.vint()?);
            }
            5 => {
                let kind = r.vint()?;
                r.vint()?;
                let n = usize::try_from(r.vint()?).unwrap_or(usize::MAX);
                let mut target = String::from_utf8(r.take(n)?.to_vec()).context("a RAR link target is not valid UTF-8")?;
                if kind == 2 || kind == 3 {
                    // Windows marks absolute targets with this prefix.
                    target = target.trim_start_matches("\\??\\").trim_start_matches("/??/").to_string();
                }
                link = match kind {
                    1..=3 => Some(What::Link { target, hard: false, copy: false }),
                    4 => Some(What::Link { target, hard: true, copy: false }),
                    5 => Some(What::Link { target, hard: true, copy: true }),
                    _ => bail!("{name}: unknown kind of link in the RAR archive"),
                };
            }
            _ => {}
        }
    }
    let what = match link {
        Some(l) => l,
        None if dir => What::Dir,
        None => What::File,
    };
    Ok(Entry {
        name,
        what,
        start: 0,
        mode: unix_mode(unix, attributes as u32),
        mtime,
        packed: Packed { ranges: Vec::new(), size, stored, version, dict, solid: info & 0x40 != 0, crypt, crc, blake },
    })
}

/// Reads one RAR 4 volume. True if another volume must follow.
fn volume4(h: &mut Headers, add: Add) -> Result<bool> {
    while h.pos < h.end {
        let start = h.pos;
        // Older writers leave no end mark, and padding may follow the data.
        if h.end - h.pos < 7 {
            break;
        }
        let b = h.read(7, |b| {
            let n = u16::from_le_bytes([b[5], b[6]]) as usize;
            if n < 7 { bail!("a RAR header is damaged") } else { Ok(n) }
        })?;
        let mut f = Fields(&b);
        let crc = f.u16()?;
        let kind = f.u8()?;
        let flags = f.u16()?;
        f.u16()?;
        // Old comment and signature blocks count their own way; they are skipped.
        if matches!(kind, 0x73 | 0x74 | 0x7A | 0x7B) && crc32fast::hash(&b[2..]) as u16 != crc {
            bail!("a RAR header is damaged");
        }
        h.opened = h.crypt4;
        match kind {
            0x73 => h.crypt4 = flags & 0x80 != 0,
            0x74 | 0x7A => {
                let (mut entry, packed) = file4(&mut f, flags)?;
                let from = h.pos;
                let to = from.checked_add(packed).filter(|t| *t <= h.end).context("the RAR archive is cut short")?;
                h.pos = to;
                if kind == 0x74 {
                    entry.start = start;
                    entry.packed.ranges = vec![(from, to)];
                    add(Head { entry, before: flags & 1 != 0, after: flags & 2 != 0 })?;
                }
            }
            0x7B => return Ok(flags & 1 != 0),
            0x75..=0x79 => {
                let data = if flags & 0x8000 != 0 { f.u32()? as u64 } else { 0 };
                h.pos = h.pos.checked_add(data).filter(|t| *t <= h.end).context("the RAR archive is cut short")?;
            }
            _ => bail!("a RAR header is damaged"),
        }
    }
    Ok(false)
}

fn file4(f: &mut Fields, flags: u16) -> Result<(Entry, u64)> {
    let mut packed = f.u32()? as u64;
    let mut size = f.u32()? as u64;
    let host = f.u8()?;
    let crc = f.u32()?;
    let time = f.u32()?;
    let version = f.u8()?;
    let method = f.u8()?;
    let n = f.u16()? as usize;
    let attributes = f.u32()?;
    if flags & 0x100 != 0 {
        packed |= (f.u32()? as u64) << 32;
        size |= (f.u32()? as u64) << 32;
    }
    let name = name4(f.take(n)?, flags & 0x200 != 0);
    let salt = if flags & 0x400 != 0 { Some(f.array()?) } else { None };
    let unix = host == 3;
    let dir = flags & 0xE0 == 0xE0;
    let stored = method == 0x30;
    let encrypted = flags & 4 != 0;
    if !dir && (!stored && !(29..=40).contains(&version) || encrypted && version < 29) {
        bail!("{name}: made by RAR 2 or older, which is not supported");
    }
    let what = if dir {
        What::Dir
    } else if unix && attributes & 0xF000 == 0xA000 {
        What::SymlinkInData
    } else {
        What::File
    };
    let bits = |from: u32, n: u32| (time >> from & ((1 << n) - 1)) as i64;
    let mtime =
        civil_time(1980 + bits(25, 7), bits(21, 4), bits(16, 5), bits(11, 5) * 3600 + bits(5, 6) * 60 + bits(0, 5) * 2);
    let entry = Entry {
        name,
        what,
        start: 0,
        mode: unix_mode(unix, attributes),
        mtime,
        packed: Packed {
            ranges: Vec::new(),
            size,
            stored,
            version: Version::V4,
            // Encoders before 3.0 wrote smaller sizes than their matches
            // could reach; the largest costs little.
            dict: 4 << 20,
            solid: flags & 0x10 != 0,
            crypt: encrypted.then_some(Crypt::V4 { salt }),
            crc: Some(crc),
            blake: None,
        },
    };
    Ok((entry, packed))
}

/// RAR 4 names: plain bytes, then a packed UTF-16 form that borrows from them.
fn name4(b: &[u8], unicode: bool) -> String {
    let split = b.iter().position(|c| *c == 0).filter(|_| unicode);
    let Some(split) = split else { return String::from_utf8_lossy(b).into_owned() };
    let (plain, enc) = (&b[..split], &b[split + 1..]);
    let mut enc = enc.iter().copied();
    let mut out: Vec<u16> = Vec::new();
    let high = (enc.next().unwrap_or(0) as u16) << 8;
    'all: loop {
        let Some(flags) = enc.next() else { break };
        for shift in [6, 4, 2, 0] {
            let Some(x) = enc.next() else { break 'all };
            match flags >> shift & 3 {
                0 => out.push(x as u16),
                1 => out.push(x as u16 | high),
                2 => out.push(x as u16 | (enc.next().unwrap_or(0) as u16) << 8),
                _ => {
                    let add = if x & 0x80 != 0 { enc.next().unwrap_or(0) } else { 0 };
                    let top = if x & 0x80 != 0 { high } else { 0 };
                    for _ in 0..(x & 0x7F) as usize + 2 {
                        let c = plain.get(out.len()).copied().unwrap_or(b'_');
                        out.push(c.wrapping_add(add) as u16 | top);
                    }
                }
            }
        }
    }
    String::from_utf16_lossy(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_attributes_are_not_taken_for_permissions() {
        assert_eq!(unix_mode(true, 0x81a4), Some(0o644));
        assert_eq!(unix_mode(true, 0x20), None);
        assert_eq!(unix_mode(true, 0), None);
        assert_eq!(unix_mode(false, 0x81a4), None);
    }
}
