//! New indexes for `restore`: what is left of a half-extracted archive is an
//! untouched prefix holding exactly the units not yet extracted, so only an
//! index is appended after it.

use anyhow::{Context, Result, bail};

const CDFH: u32 = 0x0201_4b50;

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(at..at + 2).context("ZIP index cut short")?.try_into()?))
}
fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(at..at + 4).context("ZIP index cut short")?.try_into()?))
}
fn u64_at(b: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(b.get(at..at + 8).context("ZIP index cut short")?.try_into()?))
}

/// A local header offset, from the ZIP64 extra field when the fixed one is
/// saturated.
fn local_offset(record: &[u8], name_len: usize, extra_len: usize) -> Result<u64> {
    let fixed = u32_at(record, 42)?;
    if fixed != u32::MAX {
        return Ok(fixed.into());
    }
    let extra = record.get(46 + name_len..46 + name_len + extra_len).context("ZIP index cut short")?;
    let mut at = 0;
    while at + 4 <= extra.len() {
        let id = u16_at(extra, at)?;
        let len = u16_at(extra, at + 2)? as usize;
        if id == 0x0001 {
            // Present in order, only for the fixed fields that are saturated.
            let mut field = at + 4;
            if u32_at(record, 24)? == u32::MAX {
                field += 8;
            }
            if u32_at(record, 20)? == u32::MAX {
                field += 8;
            }
            return u64_at(extra, field);
        }
        at += 4 + len;
    }
    bail!("a ZIP64 entry has no ZIP64 offset field")
}

/// The central directory records of the entries below `keep`, copied as
/// they are, then end records for an archive that ends at `keep`.
pub fn zip_index(tail: &[u8], keep: u64) -> Result<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut count = 0usize;
    let mut at = 0usize;
    while tail.len() >= at + 4 && u32_at(tail, at)? == CDFH {
        let n = u16_at(tail, at + 28)? as usize;
        let m = u16_at(tail, at + 30)? as usize;
        let k = u16_at(tail, at + 32)? as usize;
        let len = 46 + n + m + k;
        let record = tail.get(at..at + len).context("ZIP index cut short")?;
        if local_offset(record, n, m)? < keep {
            out.extend_from_slice(record);
            count += 1;
        }
        at += len;
    }
    let cd_size = out.len() as u64;
    let zip64 = count >= 0xFFFF || keep >= u32::MAX as u64 || cd_size >= u32::MAX as u64;
    if zip64 {
        let eocd64_at = keep + cd_size;
        out.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(count as u64).to_le_bytes());
        out.extend_from_slice(&(count as u64).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&keep.to_le_bytes());
        out.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&eocd64_at.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    let sat16 = |v: u64| if zip64 { 0xFFFF } else { v as u16 };
    let sat32 = |v: u64| if zip64 { u32::MAX } else { v as u32 };
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&sat16(count as u64).to_le_bytes());
    out.extend_from_slice(&sat16(count as u64).to_le_bytes());
    out.extend_from_slice(&sat32(cd_size).to_le_bytes());
    out.extend_from_slice(&sat32(keep).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok((out, count))
}

/// The two zero blocks that end a tar archive.
pub fn tar_index() -> Vec<u8> {
    vec![0u8; 1024]
}

/// A plain (uncompressed) 7z header for the first `blocks` blocks of
/// `archive` and the files in them. Coders are written as a simple chain,
/// the layout 7-Zip uses for every method but BCJ2; the caller reads the
/// result back and compares every block, so any other layout is caught.
pub fn sevenz_header(archive: &sevenz_rust2::Archive, blocks: usize) -> Result<Vec<u8>> {
    const BCJ2: &[u8] = &[0x03, 0x03, 0x01, 0x1B];
    let packs = *archive
        .stream_map
        .block_first_pack_stream_index()
        .get(blocks)
        .unwrap_or(&archive.pack_sizes().len());
    let files: Vec<&sevenz_rust2::ArchiveEntry> = archive
        .files
        .iter()
        .enumerate()
        .filter(|(i, _)| archive.stream_map.file_block_index[*i].is_some_and(|b| b < blocks))
        .map(|(_, f)| f)
        .collect();

    let mut h = Vec::new();
    h.push(0x01); // Header
    h.push(0x04); // MainStreamsInfo
    h.push(0x06); // PackInfo
    num(&mut h, archive.pack_pos());
    num(&mut h, packs as u64);
    h.push(0x09); // Size
    for &s in &archive.pack_sizes()[..packs] {
        num(&mut h, s);
    }
    h.push(0x00);

    h.push(0x07); // UnpackInfo
    h.push(0x0B); // Folder
    num(&mut h, blocks as u64);
    h.push(0); // not external
    for b in &archive.blocks[..blocks] {
        if b.coders.iter().any(|c| c.encoder_method_id() == BCJ2) {
            bail!("this 7z archive uses BCJ2, which restore does not support yet");
        }
        let n = b.coders.len();
        num(&mut h, n as u64);
        for c in &b.coders {
            let id = c.encoder_method_id();
            let props = c.properties();
            h.push(id.len() as u8 | if props.is_empty() { 0 } else { 0x20 });
            h.extend_from_slice(id);
            if !props.is_empty() {
                num(&mut h, props.len() as u64);
                h.extend_from_slice(props);
            }
        }
        // Coder i reads what coder i+1 writes; the last reads the packed stream.
        for i in 0..n - 1 {
            num(&mut h, i as u64);
            num(&mut h, i as u64 + 1);
        }
    }
    h.push(0x0C); // CodersUnpackSize
    for b in &archive.blocks[..blocks] {
        for i in 0..b.coders.len() {
            num(&mut h, b.get_unpack_size_at_index(i));
        }
    }
    let folder_crcs: Vec<Option<u32>> =
        archive.blocks[..blocks].iter().map(|b| b.has_crc.then_some(b.crc as u32)).collect();
    if folder_crcs.iter().any(Option::is_some) {
        h.push(0x0A);
        digests(&mut h, &folder_crcs);
    }
    h.push(0x00);

    h.push(0x08); // SubStreamsInfo
    h.push(0x0D); // NumUnpackStream
    let mut per_block: Vec<Vec<&sevenz_rust2::ArchiveEntry>> = vec![Vec::new(); blocks];
    for (i, f) in archive.files.iter().enumerate() {
        if let Some(b) = archive.stream_map.file_block_index[i]
            && b < blocks
        {
            per_block[b].push(f);
        }
    }
    for fs in &per_block {
        num(&mut h, fs.len() as u64);
    }
    h.push(0x09); // Size: every stream but each block's last
    for fs in &per_block {
        for f in fs.iter().take(fs.len().saturating_sub(1)) {
            num(&mut h, f.size);
        }
    }
    let mut crcs = Vec::new();
    for (fs, folder) in per_block.iter().zip(&folder_crcs) {
        if !(fs.len() == 1 && folder.is_some()) {
            crcs.extend(fs.iter().map(|f| f.has_crc.then_some(f.crc as u32)));
        }
    }
    if !crcs.is_empty() {
        h.push(0x0A);
        digests(&mut h, &crcs);
    }
    h.push(0x00);
    h.push(0x00); // end of MainStreamsInfo

    h.push(0x05); // FilesInfo
    num(&mut h, files.len() as u64);
    let mut names = vec![0u8]; // not external
    for f in &files {
        for u in f.name.encode_utf16().chain([0]) {
            names.extend_from_slice(&u.to_le_bytes());
        }
    }
    property(&mut h, 0x11, &names);
    let times: Vec<Option<u64>> =
        files.iter().map(|f| f.has_last_modified_date.then(|| u64::from(f.last_modified_date))).collect();
    if times.iter().any(Option::is_some) {
        let mut p = defined(&times);
        p.push(0);
        for t in times.iter().flatten() {
            p.extend_from_slice(&t.to_le_bytes());
        }
        property(&mut h, 0x14, &p);
    }
    let attrs: Vec<Option<u32>> =
        files.iter().map(|f| f.has_windows_attributes.then_some(f.windows_attributes)).collect();
    if attrs.iter().any(Option::is_some) {
        let mut p = defined(&attrs);
        p.push(0);
        for a in attrs.iter().flatten() {
            p.extend_from_slice(&a.to_le_bytes());
        }
        property(&mut h, 0x15, &p);
    }
    h.push(0x00);
    h.push(0x00); // end of Header
    Ok(h)
}

/// The 32-byte start header pointing at a header of `len` bytes, with CRC
/// `crc`, starting at `at`.
pub fn sevenz_start_header(original: &[u8], at: u64, len: u64, crc: u32) -> Vec<u8> {
    let mut s = original[..32].to_vec();
    s[12..20].copy_from_slice(&(at - 32).to_le_bytes());
    s[20..28].copy_from_slice(&len.to_le_bytes());
    s[28..32].copy_from_slice(&crc.to_le_bytes());
    let start_crc = crc32fast::hash(&s[12..32]);
    s[8..12].copy_from_slice(&start_crc.to_le_bytes());
    s
}

/// 7z's variable-length number.
fn num(out: &mut Vec<u8>, v: u64) {
    let mut first = 0u8;
    let mut mask = 0x80u8;
    let mut i = 0;
    while i < 8 {
        if v < 1u64 << (7 * (i + 1)) {
            first |= (v >> (8 * i)) as u8;
            break;
        }
        first |= mask;
        mask >>= 1;
        i += 1;
    }
    out.push(first);
    for j in 0..i {
        out.push((v >> (8 * j)) as u8);
    }
}

fn property(out: &mut Vec<u8>, id: u8, bytes: &[u8]) {
    out.push(id);
    num(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// "All defined" marker, or a bit vector of which values are.
fn defined<T>(v: &[Option<T>]) -> Vec<u8> {
    if v.iter().all(Option::is_some) {
        return vec![1];
    }
    let mut out = vec![0u8; 1 + v.len().div_ceil(8)];
    for (i, x) in v.iter().enumerate() {
        if x.is_some() {
            out[1 + i / 8] |= 0x80 >> (i % 8);
        }
    }
    out
}

fn digests(out: &mut Vec<u8>, crcs: &[Option<u32>]) {
    out.extend_from_slice(&defined(crcs));
    for c in crcs.iter().flatten() {
        out.extend_from_slice(&c.to_le_bytes());
    }
}
