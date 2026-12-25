//! Crash-safety state, next to the archive. Always replaced atomically.

use crate::format::{Link, Unit};
use crate::platform;
use crate::stream::{Point, Profile};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const TOOL: &str = "moltzip";
const VERSION: u32 = 2;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Journal {
    pub tool: String,
    pub version: u32,
    pub format: String,
    /// The archive's length before anything was removed.
    pub archive_len: u64,
    pub tail_start: u64,
    pub tail_crc: u32,
    pub units_crc: u32,
    pub output: PathBuf,
    pub total_size: u64,
    /// The archive's length after the latest commit. Every unit starting at
    /// or past it is extracted and durable.
    pub committed_len: u64,
    pub keep: bool,
    /// Every unit is extracted; only removing the archive and side files is left.
    #[serde(default)]
    pub done: bool,
    /// How far a stream that is freed while it decodes has come.
    #[serde(default)]
    pub stream: Option<Progress>,
    /// Made after every file, just before the run is marked done.
    #[serde(default)]
    pub links: Vec<Link>,
    /// Extracted files to replace by the symlink whose target they hold.
    #[serde(default)]
    pub text_links: Vec<PathBuf>,
    /// 7z restore: the original start header, put back if a restore that
    /// rewrote it was interrupted.
    #[serde(default)]
    pub start_header: Option<Vec<u8>>,
}

/// A stream left half way: the archive before `point.packed` may be gone.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Progress {
    /// The start of the unit it belongs to; 0 for a compressed tar.
    pub unit: u64,
    pub point: Point,
    /// Which of the two state files holds the decoder, and its CRC-32.
    pub slot: usize,
    pub state_crc: u32,
    /// Files before this one are done.
    pub next: usize,
    /// What the unfinished file holds so far, in its part file.
    pub part_len: u64,
    pub part_crc: u32,
    pub profile: Profile,
}

pub struct Paths {
    pub journal: PathBuf,
    pub tail: PathBuf,
    pub units: PathBuf,
    /// Decoder states, written in turn so one is always whole.
    pub states: [PathBuf; 2],
}

impl Paths {
    pub fn for_archive(archive: &Path) -> Self {
        let with = |suffix: &str| {
            let mut s = archive.as_os_str().to_owned();
            s.push(suffix);
            PathBuf::from(s)
        };
        Self {
            journal: with(".moltzip"),
            tail: with(".moltzip-tail"),
            units: with(".moltzip-units"),
            states: [with(".moltzip-state0"), with(".moltzip-state1")],
        }
    }
}

impl Journal {
    pub fn new(format: &str, archive_len: u64, tail_start: u64, output: PathBuf, keep: bool) -> Self {
        Self {
            tool: TOOL.into(),
            version: VERSION,
            format: format.into(),
            archive_len,
            tail_start,
            tail_crc: 0,
            units_crc: 0,
            output,
            total_size: 0,
            // Nothing is committed yet: every unit, including one that starts
            // where the index does, is below the archive's full length.
            committed_len: archive_len,
            keep,
            done: false,
            stream: None,
            links: Vec::new(),
            text_links: Vec::new(),
            start_header: None,
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        let j: Journal = serde_json::from_slice(&bytes)
            .with_context(|| format!("{} is not a MoltZip progress file", path.display()))?;
        if j.tool != TOOL {
            bail!("{} was not written by MoltZip", path.display());
        }
        if j.version > VERSION {
            bail!("{} was written by a newer MoltZip; use that release to finish it", path.display());
        }
        if j.version < 2 && j.format.starts_with("tar.") {
            bail!("this extraction was started by MoltZip 0.1; use that release to finish it");
        }
        if j.committed_len > j.archive_len || j.tail_start > j.archive_len {
            bail!("{} is inconsistent; it may have been edited", path.display());
        }
        Ok(j)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_atomic(path, &serde_json::to_vec_pretty(self)?)
    }
}

pub fn save_units(path: &Path, units: &[Unit]) -> Result<u32> {
    let bytes = serde_json::to_vec(units)?;
    write_atomic(path, &bytes)?;
    Ok(crc32fast::hash(&bytes))
}

pub fn load_units(path: &Path, crc: u32) -> Result<Vec<Unit>> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    if crc32fast::hash(&bytes) != crc {
        bail!("{} is damaged; the extraction cannot be resumed safely", path.display());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// Writes to `<path>.tmp`, flushes, renames over `path`, flushes the folder.
/// A crash leaves either the old file or the new one, never a mix.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot remove {}", tmp.display())),
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("cannot create {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
    if let Some(dir) = path.parent() {
        platform::sync_dir(if dir.as_os_str().is_empty() { Path::new(".") } else { dir })?;
    }
    Ok(())
}
