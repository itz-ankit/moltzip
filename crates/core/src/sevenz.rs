//! 7z: one unit per block (a solid block, or one file in a non-solid
//! archive). A solid block decodes only from its start, so it is freed once
//! all of it is out. Files with no data (folders, empty files) form one more
//! unit starting where the header does, extracted first.

use crate::format::{Item, Kind, Listed, Unit, safe_path};
use crate::codec::filter;
use crate::storage::Reader;
use crate::stream::{ChainBase, Job, Method, Piece, Source};
use anyhow::{Context, Result, anyhow, bail};
use sevenz_rust2::{Archive, ArchiveEntry, BlockDecoder, Password, SIGNATURE_HEADER_SIZE};
use std::io::{self, Read, Seek, SeekFrom};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The key of the unit holding entries without data.
pub const NO_DATA: usize = usize::MAX;
const AES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];

fn password(pw: Option<&str>) -> Password {
    pw.map_or_else(Password::empty, Password::from)
}

pub fn read(reader: &mut Reader, pw: Option<&str>) -> Result<Archive> {
    Archive::read(reader, &password(pw)).map_err(|e| match e {
        sevenz_rust2::Error::PasswordRequired => crate::format::PasswordNeeded.into(),
        e if pw.is_some() => anyhow!("this 7z archive cannot be read; is the password right? ({e})"),
        e => anyhow!("this 7z archive cannot be read: {e}"),
    })
}

pub fn list(mut reader: Reader, pw: Option<&str>) -> Result<Listed> {
    let archive = read(&mut reader, pw)?;
    if archive.files.iter().any(ArchiveEntry::is_anti_item) {
        bail!("this 7z archive contains deletion records (anti-items); 7-Zip can extract it");
    }
    if pw.is_none() && archive.blocks.iter().flat_map(|b| &b.coders).any(|c| c.encoder_method_id() == AES) {
        return Err(crate::format::PasswordNeeded.into());
    }
    let (starts, data_end) = block_starts(&archive)?;

    // A resume reads the header again after blocks are cut, so it must lie
    // wholly in the tail saved before the first cut.
    reader.seek(SeekFrom::Start(12))?;
    let mut next = [0u8; 8];
    reader.read_exact(&mut next)?;
    let header_at = SIGNATURE_HEADER_SIZE
        .checked_add(u64::from_le_bytes(next))
        .context("damaged 7z start header")?;
    if header_at < data_end {
        bail!("this 7z archive has an unusual layout (header before data); refusing to extract it in place");
    }

    let password = password(pw);
    let mut covered = vec![false; archive.files.len()];
    let mut units = Vec::with_capacity(archive.blocks.len() + 1);
    for (block, &start) in starts.iter().enumerate() {
        let first = archive.stream_map.block_first_file_index[block];
        let count = BlockDecoder::new(1, block, &archive, &password, &mut reader).entry_count();
        let files = archive.files.get(first..first + count).context("damaged 7z header")?;
        let end = starts.get(block + 1).copied().unwrap_or(data_end);
        if start == end {
            if files.iter().any(|f| f.size() > 0) {
                bail!("damaged 7z header: a block with data has no packed bytes");
            }
            continue;
        }
        covered[first..first + count].fill(true);
        let items = files.iter().map(item).collect::<Result<_>>()?;
        units.push(Unit { start, key: block, data: 0, items, packed: Vec::new() });
    }
    let empty: Vec<Item> = archive
        .files
        .iter()
        .zip(&covered)
        .filter(|(f, c)| !**c && !(f.is_directory() && crate::format::is_root(f.name())))
        .map(|(f, _)| item(f))
        .collect::<Result<_>>()?;
    if empty.iter().any(|i| i.size > 0) {
        bail!("damaged 7z header: a file with data belongs to no block");
    }
    if !empty.is_empty() {
        units.push(Unit { start: data_end, key: NO_DATA, data: 0, items: empty, packed: Vec::new() });
    }
    let text_links = archive
        .files
        .iter()
        .filter(|f| !f.is_directory() && unix_mode(f).is_some_and(|m| m & 0o170000 == 0o120000))
        .map(|f| safe_path(f.name(), false))
        .collect::<Result<_>>()?;
    Ok(Listed { text_links, units, links: Vec::new(), tail_start: data_end, profile: Default::default() })
}

/// The block as a stream of its files, when it is one LZMA, LZMA2 or stored
/// stream behind filters MoltZip can undo itself.
pub fn job(archive: &Archive, unit: &Unit) -> Option<Job> {
    let block = archive.blocks.get(unit.key)?;
    let first = *archive.stream_map.block_first_pack_stream_index().get(unit.key)?;
    let next = archive.stream_map.block_first_pack_stream_index().get(unit.key + 1).copied();
    if next.unwrap_or(archive.pack_sizes().len()) != first + 1 {
        return None; // BCJ2 has four inputs
    }
    let mut base = None;
    let mut filters = Vec::new();
    for (_, c) in block.ordered_coder_iter() {
        let p = c.properties();
        let id = c.encoder_method_id();
        if base.is_none() {
            base = Some(match id {
                [0] => ChainBase::Copy,
                [3, 1, 1] => ChainBase::Lzma(p.to_vec()),
                [0x21] => ChainBase::Lzma2(*p.first()?),
                _ => return None,
            });
            continue;
        }
        filters.push(match id {
            [3] => filter::Kind::Delta(*p.first()?),
            [4] | [3, 3, 1, 3] => filter::Kind::X86,
            [5] | [3, 3, 2, 5] => filter::Kind::Ppc,
            [7] | [3, 3, 5, 1] => filter::Kind::Arm,
            [8] | [3, 3, 7, 1] => filter::Kind::ArmThumb,
            [9] | [3, 3, 8, 5] => filter::Kind::Sparc,
            [0xA] => filter::Kind::Arm64,
            _ => return None,
        });
    }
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
    let method = Method::Chain { base: base?, filters, size: block.get_unpack_size() };
    (at == block.get_unpack_size()).then_some(Job {
        unit: unit.start,
        source: Source { start: unit.start, end: unit.start + archive.pack_sizes()[first], method },
        pieces,
    })
}

/// Where each block's packed data begins, and where the last one ends.
fn block_starts(archive: &Archive) -> Result<(Vec<u64>, u64)> {
    let bad = || anyhow!("damaged 7z header: block offsets do not add up");
    let packed = SIGNATURE_HEADER_SIZE.checked_add(archive.pack_pos()).ok_or_else(bad)?;
    let data_end = archive
        .pack_sizes()
        .iter()
        .try_fold(packed, |end, &size| end.checked_add(size))
        .ok_or_else(bad)?;
    let offsets = archive.stream_map.pack_stream_offsets();
    let starts = archive
        .stream_map
        .block_first_pack_stream_index()
        .iter()
        .map(|&first| offsets.get(first).map(|o| packed + o))
        .collect::<Option<Vec<u64>>>()
        .filter(|s| s.len() == archive.blocks.len())
        .ok_or_else(bad)?;
    if starts.windows(2).any(|w| w[0] > w[1]) {
        return Err(bad());
    }
    Ok((starts, data_end))
}

/// 7-Zip keeps a Unix mode in the high half of the attributes when 0x8000 is set.
fn unix_mode(f: &ArchiveEntry) -> Option<u32> {
    let attrs = f.windows_attributes();
    (f.has_windows_attributes && attrs & 0x8000 != 0).then_some(attrs >> 16)
}

fn item(f: &ArchiveEntry) -> Result<Item> {
    let path = safe_path(f.name(), false)?;
    let mode = unix_mode(f);
    let kind = if f.is_directory() { Kind::Dir } else { Kind::File };
    let mtime = f
        .has_last_modified_date
        .then(|| u64::from(f.last_modified_date()))
        .and_then(from_filetime);
    Ok(Item {
        path,
        size: if kind == Kind::File { f.size() } else { 0 },
        kind,
        mode: mode.map(|m| m & 0o7777),
        mtime,
        crc: f.has_crc.then_some(f.crc as u32),
    })
}

/// A Windows FILETIME (100 ns since 1601) as a time this system can hold.
fn from_filetime(ft: u64) -> Option<SystemTime> {
    const EPOCH_DIFF: u64 = 11_644_473_600;
    let secs = (ft / 10_000_000).checked_sub(EPOCH_DIFF)?;
    UNIX_EPOCH.checked_add(Duration::new(secs, (ft % 10_000_000) as u32 * 100))
}

pub fn extract(
    archive: &Archive,
    mut reader: Reader,
    unit: &Unit,
    threads: u32,
    pw: Option<&str>,
    sink: &mut dyn FnMut(&Item, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    if unit.key == NO_DATA {
        for item in &unit.items {
            sink(item, &mut io::empty())?;
        }
        return Ok(());
    }
    let password = password(pw);
    let decoder = BlockDecoder::new(threads, unit.key, archive, &password, &mut reader);
    // The decoder's callback can only return its own error type, so the
    // sink's real error waits here.
    let mut failed = None;
    let mut items = unit.items.iter();
    decoder
        .for_each_entries(&mut |_entry, data: &mut dyn Read| {
            let Some(item) = items.next() else {
                return Ok(false);
            };
            match sink(item, data) {
                Ok(()) => Ok(true),
                Err(e) => {
                    failed = Some(e);
                    Ok(false)
                }
            }
        })
        .map_err(|e| anyhow!("decoding a 7z block failed: {e}"))?;
    match failed {
        Some(e) => Err(e),
        None if items.next().is_some() => bail!("the 7z block ended before all its files"),
        None => Ok(()),
    }
}
