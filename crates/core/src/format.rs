//! Archive formats as lists of units: byte ranges that decode on their own
//! and can be truncated away once every file in them is durable.

use crate::platform;
use crate::storage::{Reader, Storage};
use crate::codec::AsRead;
use crate::stream::{self, Codec, Job, Method, Piece, Profile, Source};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use ppmd_rust::{Ppmd8Decoder, RestoreMethod};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zip::ZipArchive;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Item {
    pub path: PathBuf,
    pub size: u64,
    pub kind: Kind,
    pub mode: Option<u32>,
    pub mtime: Option<SystemTime>,
    /// CRC-32 of the contents, where the archive records one.
    #[serde(default)]
    pub crc: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Unit {
    /// Where the unit's bytes begin. Once committed, the archive is cut here.
    pub start: u64,
    /// The format's own handle: a ZIP entry index. Unused for tar.
    pub key: usize,
    /// Tar: where the file's contents begin, past its headers.
    #[serde(default)]
    pub data: u64,
    pub items: Vec<Item>,
    /// RAR: how each item that has data is packed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packed: Vec<crate::codec::rar::Packed>,
}

impl Unit {
    pub fn output_size(&self) -> u64 {
        self.items.iter().map(|i| i.size).sum()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Zip,
    Tar,
    SevenZ,
    Rar,
    /// A tar inside one compressed stream, read from the front.
    Compressed(Codec),
}

/// The archive is encrypted and no password was given. Front ends may ask
/// for one and open it again.
#[derive(Debug)]
pub struct PasswordNeeded;

impl std::fmt::Display for PasswordNeeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this archive is encrypted; give its password with --password")
    }
}
impl std::error::Error for PasswordNeeded {}

/// What a format keeps open to decode units: the parsed index.
pub enum Ctx {
    None,
    Zip(ZipArchive<Reader>),
    SevenZ(Box<sevenz_rust2::Archive>),
    /// The password; the units say everything else.
    Rar(Option<String>),
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Zip => "zip",
            Format::Tar => "tar",
            Format::SevenZ => "7z",
            Format::Rar => "rar",
            Format::Compressed(c) => c.name(),
        }
    }

    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "zip" => Ok(Format::Zip),
            "tar" => Ok(Format::Tar),
            "7z" => Ok(Format::SevenZ),
            "rar" => Ok(Format::Rar),
            other if Codec::from_name(other).is_some() => Ok(Format::Compressed(Codec::from_name(other).unwrap())),
            other => bail!("unknown format {other} in the progress file"),
        }
    }

    /// Opens the index for decoding. `reader` must serve the saved tail.
    pub fn context(self, mut reader: Reader, pw: Option<&str>) -> Result<Ctx> {
        Ok(match self {
            Format::Zip => Ctx::Zip(ZipArchive::new(reader).context("cannot read the ZIP index")?),
            Format::Tar | Format::Compressed(_) => Ctx::None,
            Format::Rar => Ctx::Rar(pw.map(str::to_string)),
            Format::SevenZ => Ctx::SevenZ(Box::new(crate::sevenz::read(&mut reader, pw)?)),
        })
    }

    pub fn sniff(storage: &Storage) -> Result<Self> {
        let len = storage.byte_len()?;
        let mut head = [0u8; 512];
        let n = (len as usize).min(head.len());
        storage.read_exact_at(&mut head[..n], 0)?;
        if n >= 4 && &head[..2] == b"PK" && matches!(&head[2..4], [3, 4] | [5, 6] | [7, 8]) {
            return Ok(Format::Zip);
        }
        if n >= 262 && &head[257..262] == b"ustar" {
            return Ok(Format::Tar);
        }
        if n >= 6 && head[..6] == [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C] {
            return Ok(Format::SevenZ);
        }
        if n == 512 && tar_checksum_ok(&head) {
            return Ok(Format::Tar); // from before tar had a signature
        }
        if crate::rar::sniff(&head[..n]) {
            return Ok(Format::Rar);
        }
        if let Some(c) = Codec::sniff(&head[..n]) {
            return Ok(Format::Compressed(c));
        }
        bail!(
            "{} is not a ZIP, RAR, 7z, tar, .tar.gz, .tar.bz2, .tar.xz or .tar.zst archive",
            storage.path.display()
        )
    }
}

/// Whether a tar header's checksum, an octal number at 148, is right.
fn tar_checksum_ok(head: &[u8; 512]) -> bool {
    let field = head[148..156].split(|b| matches!(b, 0 | b' ')).find(|p| !p.is_empty());
    let stored = field.and_then(|p| std::str::from_utf8(p).ok()).and_then(|p| u32::from_str_radix(p, 8).ok());
    let sum: u32 = head.iter().map(|&b| u32::from(b)).sum();
    let own: u32 = head[148..156].iter().map(|&b| u32::from(b)).sum();
    head[0] != 0 && stored == Some(sum - own + 8 * 32)
}

/// Whether a folder's name means the output folder itself, as "./" does.
/// Archives of "the current folder" often start with such an entry.
pub fn is_root(name: &str) -> bool {
    name.split(['/', '\\']).all(|p| p.is_empty() || p == ".")
}

/// Turns an archive member name into a relative path inside the output
/// folder, or refuses it.
pub fn safe_path(name: &str, strip_root: bool) -> Result<PathBuf> {
    let mut name = name.replace('\\', "/");
    if strip_root {
        name = name.trim_start_matches('/').to_string();
    }
    let mut out = PathBuf::new();
    for comp in Path::new(&name).components() {
        match comp {
            Component::Normal(c) => {
                let c = c.to_str().context("entry name is not valid Unicode")?;
                if !platform::name_ok(c) {
                    bail!("entry {name:?} has a name this system cannot create");
                }
                out.push(c);
            }
            Component::CurDir => {}
            _ => bail!("entry {name:?} points outside the output folder"),
        }
    }
    if out.as_os_str().is_empty() {
        bail!("entry {name:?} has an empty name");
    }
    for c in out.components() {
        let lower = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        if [".moltzip", ".moltzip-tail", ".moltzip-units", ".moltzip-part", ".moltzip-state0", ".moltzip-state1"]
            .iter()
            .any(|s| lower.ends_with(s))
        {
            bail!("entry {name:?} is named like a MoltZip progress file");
        }
    }
    Ok(out)
}

/// A symbolic or hard link. Links hold no data and are made after every
/// file, so no file is ever written through a link.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub path: PathBuf,
    /// Symlink: the target as stored, with `/` separators. Hard link: the
    /// path of the file inside the output folder.
    pub target: String,
    pub hard: bool,
    /// Hard only: make a copy instead, a file of its own.
    #[serde(default)]
    pub copy: bool,
}

#[derive(Clone)]
pub struct Listed {
    pub links: Vec<Link>,
    /// Files that hold a symlink's target. They are extracted as files, then
    /// replaced by the link.
    pub text_links: Vec<PathBuf>,
    pub units: Vec<Unit>,
    /// Everything from here to the end is the index, saved before any cut.
    pub tail_start: u64,
    /// Compressed tar only: where it can be freed up to.
    pub profile: Profile,
}

pub fn list(format: Format, reader: Reader, pw: Option<&str>) -> Result<Listed> {
    let mut listed = match format {
        Format::Zip => list_zip(reader, pw)?,
        Format::Tar => list_tar(reader)?,
        Format::SevenZ => crate::sevenz::list(reader, pw)?,
        Format::Rar => crate::rar::list(reader, pw)?,
        Format::Compressed(codec) => {
            let end = reader.end();
            let l = stream::list(reader, codec)?;
            Listed { text_links: Vec::new(), units: l.units, links: l.links, tail_start: end, profile: l.profile }
        }
    };
    listed.units.sort_by_key(|u| u.start);
    check_duplicates(&listed.units, &listed.links)?;
    check_links(&listed.units, &listed.links)?;
    Ok(listed)
}

/// Where a symlink's target lands, relative to the output folder, or None
/// if it is absolute or climbs out of the output folder.
pub fn symlink_target(link: &Path, target: &str) -> Option<PathBuf> {
    let t = target.replace('\\', "/");
    if t.is_empty() || t.starts_with('/') || t.contains(':') {
        return None;
    }
    let mut out: Vec<String> = link.parent()?.iter().map(|c| c.to_string_lossy().into_owned()).collect();
    for part in t.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            p => out.push(p.to_string()),
        }
    }
    Some(out.iter().collect())
}

/// Whether following `target` from `link` meets another link. `link_paths`
/// is in lower case.
pub fn through_link(link: &Path, target: &str, link_paths: &std::collections::HashSet<String>) -> bool {
    let mut walk = link.parent().map(Path::to_path_buf).unwrap_or_default();
    for part in target.replace('\\', "/").split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                walk.pop();
            }
            p => walk.push(p),
        }
        if link_paths.contains(&walk.to_string_lossy().to_lowercase()) {
            return true;
        }
    }
    false
}

fn check_links(units: &[Unit], links: &[Link]) -> Result<()> {
    let files: std::collections::HashSet<&Path> =
        units.iter().flat_map(|u| &u.items).filter(|i| i.kind == Kind::File).map(|i| i.path.as_path()).collect();
    let link_paths: std::collections::HashSet<String> =
        links.iter().map(|l| l.path.to_string_lossy().to_lowercase()).collect();
    for l in links {
        // A target walking through another link could land anywhere, as the
        // check below only follows names. Such chains are refused.
        if !l.hard {
            if through_link(&l.path, &l.target, &link_paths) {
                bail!("{}: symbolic link through another link is not supported", l.path.display());
            }
        }
        if l.hard {
            if !files.contains(Path::new(&l.target)) {
                bail!("{}: hard link to {}, which is not a file in the archive", l.path.display(), l.target);
            }
        } else if symlink_target(&l.path, &l.target).is_none() {
            bail!("{}: symbolic link to {} points outside the output folder", l.path.display(), l.target);
        }
    }
    Ok(())
}

fn list_zip(reader: Reader, pw: Option<&str>) -> Result<Listed> {
    let mut zip = ZipArchive::new(reader).context("cannot read the ZIP index")?;
    let tail_start = zip.central_directory_start();
    let mut units = Vec::with_capacity(zip.len());
    let mut spans = Vec::with_capacity(zip.len());
    let mut symlinks = Vec::new();
    let mut encrypted = Vec::new();
    for i in 0..zip.len() {
        let f = zip.by_index_raw(i).context("cannot read a ZIP entry header")?;
        if f.is_dir() && is_root(f.name()) {
            continue;
        }
        let path = safe_path(f.name(), true)?;
        if f.encrypted() {
            if zip_own_method(f.compression()).is_some() {
                bail!("{}: encrypted entries with this compression method are not supported", f.name());
            }
            encrypted.push(i);
        }
        if !zip_method_ok(f.compression()) {
            bail!("{}: compression method {:?} is not supported", f.name(), f.compression());
        }
        spans.push((f.header_start(), f.data_start() + f.compressed_size()));
        if f.is_symlink() {
            symlinks.push((i, path));
            continue;
        }
        let kind = if f.is_dir() { Kind::Dir } else { Kind::File };
        let size = if kind == Kind::Dir { 0 } else { f.size() };
        units.push(Unit {
            start: f.header_start(),
            key: i,
            data: 0,
            packed: Vec::new(),
            items: vec![Item {
                crc: Some(f.crc32()).filter(|_| kind == Kind::File && !f.encrypted()),
                path,
                size,
                kind,
                mode: f.unix_mode(),
                mtime: f.last_modified().and_then(dos_time),
            }],
        });
    }
    // Truncating one entry must never destroy another's bytes: refuse
    // overlapping entries, a known zip bomb technique.
    spans.sort();
    for w in spans.windows(2) {
        if w[0].1 > w[1].0 {
            bail!("the ZIP has entries that overlap each other; refusing to extract it in place");
        }
    }
    if let Some(last) = spans.last()
        && last.1 > tail_start {
            bail!("a ZIP entry reaches into the index; the archive is damaged");
        }
    // Each entry's password check value is tested now, before anything is
    // touched. ZipCrypto's is one byte, so a wrong password can still pass
    // here; the entry's CRC then fails before its batch is committed.
    if !encrypted.is_empty() {
        let pw = pw.ok_or(PasswordNeeded)?;
        for &i in &encrypted {
            match zip.by_index_decrypt(i, pw.as_bytes()) {
                Ok(_) => {}
                Err(zip::result::ZipError::InvalidPassword) => bail!("wrong password"),
                Err(e) => return Err(e).context("cannot read an encrypted ZIP entry"),
            }
        }
    }
    // A ZIP symlink's data is its target.
    let mut links = Vec::with_capacity(symlinks.len());
    for (i, path) in symlinks {
        let mut target = String::new();
        let f = match pw {
            Some(pw) => zip.by_index_decrypt(i, pw.as_bytes())?,
            None => zip.by_index(i)?,
        };
        f.take(MAX_LINK as u64 + 1)
            .read_to_string(&mut target)
            .context("a ZIP symlink target is not readable text")?;
        if target.len() > MAX_LINK {
            bail!("{}: symlink target is too long", path.display());
        }
        links.push(Link { path, target, hard: false, copy: false });
    }
    Ok(Listed { text_links: Vec::new(), units, links, tail_start, profile: Profile::default() })
}

const MAX_LINK: usize = 64 * 1024;

fn list_tar(reader: Reader) -> Result<Listed> {
    let mut ar = tar::Archive::new(reader);
    let (units, links, end) = tar_units(&mut ar)?;
    Ok(Listed { text_links: Vec::new(), units, links, tail_start: end, profile: Profile::default() })
}

/// Lists a tar stream: one unit per entry, starting where the previous
/// entry's data ended, so extended headers stay with their entry. Returns
/// the units and where the last entry's data ends.
/// The "./" entry of `tar -cf x.tar .`: the output folder itself.
fn tar_root<R: Read>(entry: &tar::Entry<R>) -> bool {
    entry.header().entry_type().is_dir() && std::str::from_utf8(&entry.path_bytes()).is_ok_and(is_root)
}

pub fn tar_units<R: Read>(ar: &mut tar::Archive<R>) -> Result<(Vec<Unit>, Vec<Link>, u64)> {
    let mut units = Vec::new();
    let mut links = Vec::new();
    let mut unit_start = 0u64;
    let mut end = 0u64;
    for entry in ar.entries().context("cannot read the tar archive")? {
        let mut entry = entry.context("cannot read a tar header")?;
        let ty = entry.header().entry_type();
        let data_end = entry.raw_file_position() + entry.size().div_ceil(512) * 512;
        // The data of such a file starts with a map of its holes.
        let mut sparse = ty == tar::EntryType::GNUSparse;
        for x in entry.pax_extensions().context("cannot read a tar header")?.into_iter().flatten() {
            sparse |= x.context("cannot read a tar header")?.key_bytes().starts_with(b"GNU.sparse.");
        }
        if sparse {
            bail!("{}: sparse files in a tar are not supported yet", entry.path_bytes().escape_ascii());
        }
        if ty == tar::EntryType::XGlobalHeader || tar_root(&entry) {
            // Belongs to no file; it stays with the next unit.
            continue;
        }
        if matches!(ty, tar::EntryType::Symlink | tar::EntryType::Link) {
            // Like a global header, a link's header stays with the next unit.
            let name = String::from_utf8(entry.path_bytes().into_owned()).context("tar entry name is not valid UTF-8")?;
            let target = entry
                .link_name_bytes()
                .map(|b| String::from_utf8(b.into_owned()))
                .transpose()
                .context("tar link target is not valid UTF-8")?
                .context("tar link has no target")?;
            let hard = ty == tar::EntryType::Link;
            let target = if hard { safe_path(&target, true)?.to_string_lossy().replace('\\', "/") } else { target };
            links.push(Link { path: safe_path(&name, true)?, target, hard, copy: false });
            continue;
        }
        let kind = if ty.is_file() {
            Kind::File
        } else if ty.is_dir() {
            Kind::Dir
        } else {
            bail!(
                "{}: tar entry type {:?} is not supported yet",
                entry.path_bytes().escape_ascii(),
                ty
            );
        };
        let name = String::from_utf8(entry.path_bytes().into_owned())
            .context("tar entry name is not valid UTF-8")?;
        let path = safe_path(&name, true)?;
        let h = entry.header();
        units.push(Unit {
            start: unit_start,
            key: 0,
            data: entry.raw_file_position(),
            packed: Vec::new(),
            items: vec![Item {
                crc: None,
                path,
                size: if kind == Kind::File { entry.size() } else { 0 },
                kind,
                mode: h.mode().ok(),
                mtime: h.mtime().ok().map(|s| UNIX_EPOCH + Duration::from_secs(s)),
            }],
        });
        unit_start = data_end;
        end = data_end;
    }
    Ok((units, links, end))
}

/// Tar entries that are not extracted as units.
pub fn tar_skipped<R: Read>(entry: &tar::Entry<R>) -> bool {
    let ty = entry.header().entry_type();
    tar_root(entry) || matches!(ty, tar::EntryType::XGlobalHeader | tar::EntryType::Symlink | tar::EntryType::Link)
}

fn check_duplicates(units: &[Unit], links: &[Link]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    let paths = units.iter().flat_map(|u| &u.items).map(|i| &i.path).chain(links.iter().map(|l| &l.path));
    for path in paths {
        // Case-insensitive: Windows and macOS would make two such names one file.
        let key = path.to_string_lossy().to_lowercase();
        if !seen.insert(key) {
            bail!("the archive holds {} twice (or twice in different case)", path.display());
        }
    }
    Ok(())
}

/// The unit as a stream that can be freed while it decodes, or None where
/// its compression can't be left half way (or it is encrypted).
pub fn job(ctx: &Ctx, unit: &Unit) -> Option<Job> {
    if let Ctx::Rar(pw) = ctx {
        return crate::rar::job(unit, pw.as_deref());
    }
    let first = unit.items.first().filter(|i| i.size > 0)?;
    match ctx {
        Ctx::Zip(zip) => {
            let mut zip = zip.clone();
            let f = zip.by_index_raw(unit.key).ok()?;
            if f.encrypted() {
                return None;
            }
            use zip::CompressionMethod as M;
            let method = match (f.compression(), zip_own_method(f.compression())) {
                (M::Stored, _) => Method::Stored,
                (M::Deflated, _) => Method::Deflate,
                (M::Lzma, _) => Method::ZipLzma { size: f.size() },
                (_, Some(12)) => Method::Codec(Codec::Bz2),
                (_, Some(93)) => Method::Codec(Codec::Zst),
                (_, Some(95)) => Method::Codec(Codec::Xz),
                _ => return None,
            };
            let source = Source { start: f.data_start(), end: f.data_start() + f.compressed_size(), method };
            Some(Job { unit: unit.start, source, pieces: vec![Piece { data: 0, item: first.clone() }] })
        }
        Ctx::SevenZ(archive) => crate::sevenz::job(archive, unit),
        Ctx::None if unit.data > 0 => {
            let source = Source { start: unit.data, end: unit.data + first.size, method: Method::Stored };
            Some(Job { unit: unit.start, source, pieces: vec![Piece { data: 0, item: first.clone() }] })
        }
        Ctx::Rar(_) | Ctx::None => None,
    }
}

/// Decodes the unit, handing each file's data to `sink`.
pub fn extract_unit(
    ctx: &Ctx,
    mut reader: Reader,
    unit: &Unit,
    threads: u32,
    pw: Option<&str>,
    sink: &mut dyn FnMut(&Item, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let item = &unit.items[0];
    match ctx {
        Ctx::Rar(pw) => {
            let mut dec = match crate::rar::job(unit, pw.as_deref()) {
                Some(job) => Some(job.source.open(reader)?),
                None => None,
            };
            for item in &unit.items {
                match &mut dec {
                    Some(d) if item.size > 0 => sink(item, &mut AsRead(&mut **d).take(item.size))?,
                    _ => sink(item, &mut std::io::empty())?,
                }
            }
            Ok(())
        }
        Ctx::Zip(zip) => {
            let mut zip = zip.clone();
            let raw = zip.by_index_raw(unit.key)?;
            let own = zip_own_method(raw.compression());
            if own.is_some() || raw.compression() == zip::CompressionMethod::Lzma && !raw.encrypted() {
                // Methods the zip crate can't decode, or not reliably.
                let expected = raw.crc32();
                let (start, end) = (raw.data_start(), raw.data_start() + raw.compressed_size());
                let mut raw = raw;
                let mut dec;
                let inner: Box<dyn Read + '_> = match own {
                    Some(12) => Box::new(bzip2::read::MultiBzDecoder::new(raw)),
                    Some(98) => {
                        let mut h = [0u8; 2];
                        raw.read_exact(&mut h)?;
                        let h = u16::from_le_bytes(h) as u32;
                        let restore = if h >> 12 == 0 { RestoreMethod::Restart } else { RestoreMethod::CutOff };
                        let dec = Ppmd8Decoder::new(raw, (h & 15) + 1, ((h >> 4 & 0xFF) + 1) << 20, restore)
                            .map_err(|e| anyhow::anyhow!("{}: {e}", item.path.display()))?;
                        Box::new(dec.take(item.size))
                    }
                    _ => {
                        drop(raw);
                        let method = match own {
                            Some(93) => Method::Codec(Codec::Zst),
                            Some(_) => Method::Codec(Codec::Xz),
                            None => Method::ZipLzma { size: item.size },
                        };
                        dec = Source { start, end, method }.open(reader)?;
                        Box::new(AsRead(&mut *dec))
                    }
                };
                let mut checked = CrcCheck { inner, hasher: crc32fast::Hasher::new(), expected };
                return sink(item, &mut checked);
            }
            let encrypted = raw.encrypted();
            drop(raw);
            let mut f = match pw {
                Some(pw) if encrypted => zip.by_index_decrypt(unit.key, pw.as_bytes())?,
                _ => zip.by_index(unit.key)?,
            };
            sink(item, &mut f)
        }
        Ctx::SevenZ(archive) => crate::sevenz::extract(archive, reader, unit, threads, pw, sink),
        Ctx::None => {
            reader.seek(SeekFrom::Start(unit.start))?;
            let mut ar = tar::Archive::new(reader);
            let mut entries = ar.entries()?;
            loop {
                let mut e = entries.next().context("tar entry missing")??;
                if tar_skipped(&e) {
                    continue;
                }
                return sink(item, &mut e);
            }
        }
    }
}

/// ZIP methods the zip crate leaves to MoltZip: bzip2 (12), zstd (93),
/// xz (95), PPMd (98).
#[allow(deprecated)]
fn zip_own_method(m: zip::CompressionMethod) -> Option<u16> {
    match m {
        zip::CompressionMethod::Unsupported(n @ (12 | 93 | 95 | 98)) => Some(n),
        _ => None,
    }
}

fn zip_method_ok(m: zip::CompressionMethod) -> bool {
    use zip::CompressionMethod as M;
    matches!(m, M::Stored | M::Deflated | M::Deflate64 | M::Lzma) || zip_own_method(m).is_some()
}

/// Passes data through and fails at the end if its CRC-32 is wrong.
struct CrcCheck<R> {
    inner: R,
    hasher: crc32fast::Hasher,
    expected: u32,
}

impl<R: Read> Read for CrcCheck<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 && !buf.is_empty() {
            if self.hasher.clone().finalize() != self.expected {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the entry fails its CRC check"));
            }
        } else {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// MS-DOS time as stored in ZIP, read as UTC.
fn dos_time(t: zip::DateTime) -> Option<SystemTime> {
    let secs = t.hour() as i64 * 3600 + t.minute() as i64 * 60 + t.second() as i64;
    civil_time(t.year() as i64, t.month() as i64, t.day() as i64, secs)
}

/// A calendar date and seconds into the day, taken as UTC.
pub fn civil_time(y: i64, m: i64, d: i64, secs: i64) -> Option<SystemTime> {
    if !(1..=12).contains(&m) || d < 1 {
        return None;
    }
    // Days from civil, Howard Hinnant's algorithm.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    u64::try_from(days * 86400 + secs).ok().map(|s| UNIX_EPOCH + Duration::from_secs(s))
}
