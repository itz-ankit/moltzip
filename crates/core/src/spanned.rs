//! ZIPs split into `x.z01`, `x.z02`, ..., `x.zip`. Their index gives places
//! as a piece number and an offset into that piece. It is rewritten in memory
//! to plain offsets into the joined pieces; from there on, such an archive is
//! an ordinary ZIP. The pieces themselves are not changed.

use crate::storage::{Storage, Tail};
use anyhow::{Context, Result, bail};

const END: [u8; 4] = *b"PK\x05\x06";
const END64: [u8; 4] = *b"PK\x06\x06";
const LOCATOR: [u8; 4] = *b"PK\x06\x07";
const ENTRY: [u8; 4] = *b"PK\x01\x02";
const INDEX_MAX: u64 = 4 << 30;

fn u16_at(b: &[u8], i: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(i..i + 2).context("the ZIP index is damaged")?.try_into().unwrap()))
}
fn u32_at(b: &[u8], i: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(i..i + 4).context("the ZIP index is damaged")?.try_into().unwrap()))
}
fn u64_at(b: &[u8], i: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(b.get(i..i + 8).context("the ZIP index is damaged")?.try_into().unwrap()))
}

/// The index with joined offsets, and where the original one starts.
pub fn joined_index(storage: &Storage) -> Result<Tail> {
    let starts = storage.volume_starts();
    let len = storage.byte_len()?;
    let place = |disk: u32, offset: u64| -> Result<u64> {
        let start = starts.get(disk as usize).context("the ZIP index points to a piece that does not exist")?;
        start.checked_add(offset).filter(|p| *p <= len).context("the ZIP index points outside the archive")
    };

    let from = len.saturating_sub(66_000);
    let mut last = vec![0u8; (len - from) as usize];
    storage.read_exact_at(&mut last, from)?;
    let end = (0..last.len().saturating_sub(21))
        .rev()
        .find(|&i| last[i..i + 4] == END && i + 22 + u16_at(&last, i + 20).unwrap_or(0) as usize == last.len())
        .context("the ZIP index was not found; is a piece missing or damaged?")?;
    let e = &last[end..];
    let mut disk = u16_at(e, 4)? as u32;
    let mut index_disk = u16_at(e, 6)? as u32;
    let mut count = u16_at(e, 10)? as u64;
    let mut size = u32_at(e, 12)? as u64;
    let mut offset = u32_at(e, 16)? as u64;
    if end >= 20 && last[end - 20..end - 16] == LOCATOR {
        let at = place(u32_at(&last, end - 16)?, u64_at(&last, end - 12)?)?;
        let mut b = [0u8; 56];
        storage.read_exact_at(&mut b, at)?;
        if b[..4] != END64 {
            bail!("the ZIP index is damaged");
        }
        (disk, index_disk) = (u32_at(&b, 16)?, u32_at(&b, 20)?);
        (count, size, offset) = (u64_at(&b, 32)?, u64_at(&b, 40)?, u64_at(&b, 48)?);
    }
    if disk as usize + 1 != starts.len() {
        bail!("this ZIP has {} pieces, but {} were found next to each other", disk as u64 + 1, starts.len());
    }
    let start = place(index_disk, offset)?;
    if size > INDEX_MAX || size > len - start {
        bail!("the ZIP index is damaged");
    }
    let mut index = vec![0u8; size as usize];
    storage.read_exact_at(&mut index, start)?;

    let mut out = Vec::with_capacity(index.len() + index.len() / 4 + 128);
    let mut b = &index[..];
    for _ in 0..count {
        if b.get(..4) != Some(&ENTRY[..]) {
            bail!("the ZIP index is damaged");
        }
        let (name, extra, note) = (u16_at(b, 28)? as usize, u16_at(b, 30)? as usize, u16_at(b, 32)? as usize);
        let whole = 46 + name + extra + note;
        let entry = b.get(..whole).context("the ZIP index is damaged")?;
        b = &b[whole..];
        let mut head: [u8; 46] = entry[..46].try_into().unwrap();
        let (packed, plain) = (u32_at(entry, 20)?, u32_at(entry, 24)?);
        let (mut disk, mut at) = (u16_at(entry, 34)? as u32, u32_at(entry, 42)? as u64);

        // The ZIP64 field holds, in this order, only what did not fit above.
        let mut wide: Vec<u8> = Vec::new();
        let mut others: Vec<u8> = Vec::new();
        let mut fields = &entry[46 + name..46 + name + extra];
        while fields.len() >= 4 {
            let n = u16_at(fields, 2)? as usize;
            let Some(field) = fields.get(..4 + n) else { break };
            fields = &fields[4 + n..];
            if u16_at(field, 0)? != 1 {
                others.extend(field);
                continue;
            }
            let mut i = 4;
            for _ in 0..[plain, packed].iter().filter(|v| **v == u32::MAX).count() {
                wide.extend(u64_at(field, i)?.to_le_bytes());
                i += 8;
            }
            if at == u32::MAX as u64 {
                at = u64_at(field, i)?;
                i += 8;
            }
            if disk == u16::MAX as u32 {
                disk = u32_at(field, i)?;
            }
        }
        others.extend(fields);
        let at = place(disk, at)?;
        head[34..36].fill(0);
        if at >= u32::MAX as u64 {
            head[42..46].fill(0xFF);
            wide.extend(at.to_le_bytes());
        } else {
            head[42..46].copy_from_slice(&(at as u32).to_le_bytes());
        }
        let mut extra = Vec::new();
        if !wide.is_empty() {
            extra.extend(1u16.to_le_bytes());
            extra.extend((wide.len() as u16).to_le_bytes());
            extra.extend(wide);
        }
        extra.extend(others);
        head[30..32].copy_from_slice(&u16::try_from(extra.len()).context("a ZIP entry has too many fields")?.to_le_bytes());
        out.extend(head);
        out.extend(&entry[46..46 + name]);
        out.extend(extra);
        out.extend(&entry[whole - note..]);
    }

    let size = out.len() as u64;
    let narrow = count < u16::MAX as u64 && size < u32::MAX as u64 && start < u32::MAX as u64;
    if !narrow {
        out.extend(END64);
        out.extend(44u64.to_le_bytes());
        out.extend([45, 0, 45, 0]);
        out.extend([0; 8]);
        for v in [count, count, size, start] {
            out.extend(v.to_le_bytes());
        }
        out.extend(LOCATOR);
        out.extend([0; 4]);
        out.extend((start + size).to_le_bytes());
        out.extend(1u32.to_le_bytes());
    }
    let short = |v: u64| if narrow { v as u16 } else { u16::MAX };
    let long = |v: u64| if narrow { v as u32 } else { u32::MAX };
    out.extend(END);
    out.extend([0; 4]);
    out.extend(short(count).to_le_bytes());
    out.extend(short(count).to_le_bytes());
    out.extend(long(size).to_le_bytes());
    out.extend(long(start).to_le_bytes());
    out.extend([0; 2]);
    Ok(Tail { start, bytes: out })
}
