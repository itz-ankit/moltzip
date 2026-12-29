//! Records of the extractions started by this user, kept outside the
//! archive's folder. A progress file next to an archive may have been put
//! there by whoever supplied the archive, and a resume deletes whatever it
//! finds at the paths of entries left to do. So a resume follows a progress
//! file only when a record here names the same archive and output folder.

use crate::journal::write_atomic;
use crate::platform;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Record {
    archive: PathBuf,
    output: PathBuf,
}

pub fn dir() -> Option<PathBuf> {
    std::env::var_os("MOLTZIP_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(portable_dir)
        .or_else(platform::default_state_dir)
}

/// Portable mode: a `moltzip-state` folder next to the program keeps the
/// records there, so nothing is written to the system drive.
fn portable_dir() -> Option<PathBuf> {
    let d = std::env::current_exe().ok()?.parent()?.join("moltzip-state");
    d.is_dir().then_some(d)
}

/// The archive's path with its folder resolved, so another spelling of the
/// folder finds the same record, while the file name stays as given.
fn key(archive: &Path) -> PathBuf {
    let parent = archive.parent().and_then(|p| fs::canonicalize(p).ok());
    match (parent, archive.file_name()) {
        (Some(p), Some(n)) => p.join(n),
        _ => archive.to_path_buf(),
    }
}

fn file(archive: &Path) -> Option<PathBuf> {
    // FNV-1a over the key, case-folded so Windows spellings agree.
    let text = key(archive).to_string_lossy().to_lowercase();
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x100000001b3);
    }
    Some(dir()?.join("extractions").join(format!("{h:016x}.json")))
}

/// Notes that this user started extracting `archive` into `output`. An
/// extraction that cannot be noted is not started.
pub fn remember(archive: &Path, output: &Path) -> Result<()> {
    let path = file(archive).context(
        "no folder to keep MoltZip's records in; set MOLTZIP_STATE_DIR to a folder",
    )?;
    let parent = path.parent().expect("record has a folder");
    fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    let record = Record { archive: key(archive), output: output.to_path_buf() };
    write_atomic(&path, &serde_json::to_vec_pretty(&record)?)
}

pub fn vouches(archive: &Path, output: &Path) -> bool {
    let Some(path) = file(archive) else { return false };
    let Ok(bytes) = fs::read(path) else { return false };
    let Ok(record) = serde_json::from_slice::<Record>(&bytes) else { return false };
    record == Record { archive: key(archive), output: output.to_path_buf() }
}

/// Whether this user started extracting `archive`, into any folder.
pub fn started(archive: &Path) -> bool {
    let Some(path) = file(archive) else { return false };
    let Ok(bytes) = fs::read(path) else { return false };
    serde_json::from_slice::<Record>(&bytes).is_ok_and(|r| r.archive == key(archive))
}

pub fn forget(archive: &Path) {
    if let Some(path) = file(archive) {
        let _ = fs::remove_file(path);
    }
}
