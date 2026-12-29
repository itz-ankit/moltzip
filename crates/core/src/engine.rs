//! Plans and runs an in-place extraction.
//!
//! The invariant: the journal never claims a file before it is durable, and
//! the archive is never truncated past a unit the journal does not claim.
//! Each batch goes: write part files, flush, rename, read back, commit the
//! journal, truncate the archive.

use crate::format::{self, Ctx, Format, Item, Kind, Link, Unit};
use crate::journal::{self, Journal, Paths, Progress};
use crate::storage::{Storage, Tail};
use crate::codec::Saver;
use crate::stream::{Job, Method, Piece, Point, Profile, Source};
use crate::{platform, restore, spanned, state};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const BATCH_MAX_UNITS: usize = 512;
const BATCH_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const BUF_SIZE: usize = 1024 * 1024;
const BLOCK: u64 = 4096;
/// Files up to this size are decoded in memory and written in one go, under
/// their final name. A stream holds many and writes several at once, because
/// creating a small file takes longer than decoding it.
const SMALL_FILE: u64 = BUF_SIZE as u64;
/// Write the held files when they reach this many bytes, or this many files.
const HOLD_BYTES: usize = 8 * 1024 * 1024;
const HOLD_FILES: usize = 128;
/// Zero runs of this size, aligned to it, are left as holes in the output.
const SPARSE_CHUNK: usize = 64 * 1024;
const PART_SUFFIX: &str = ".moltzip-part";
/// Units smaller than this are never worth freeing half way.
const STREAM_MIN: u64 = 4 * 1024 * 1024;
/// Streams commit at least this often, so space is freed steadily.
const STREAM_STEP: u64 = 256 * 1024 * 1024;

pub struct Options {
    pub output: Option<PathBuf>,
    /// Free space never used, so the disk never fills to zero.
    pub keep_free: u64,
    pub keep_archive: bool,
    /// Leave long zero runs unallocated. The files read back identical.
    pub sparse: bool,
    /// For encrypted ZIP and 7z. Never written to disk.
    pub password: Option<String>,
    /// Set from another thread to stop at the next safe point. Progress is
    /// kept; running again resumes.
    pub stop: Option<Arc<AtomicBool>>,
}

/// The run was stopped on request; progress is saved.
#[derive(Debug)]
pub struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stopped; progress is saved, and extracting again carries on")
    }
}
impl std::error::Error for Stopped {}

impl Default for Options {
    fn default() -> Self {
        Self { output: None, keep_free: 2_000_000_000, keep_archive: false, sparse: true, password: None, stop: None }
    }
}

/// Not enough free space. Front ends exit with status 3 on this.
#[derive(Debug)]
pub struct NoSpace(pub String);

impl std::fmt::Display for NoSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for NoSpace {}

pub struct Plan {
    pub format: &'static str,
    pub archive_len: u64,
    pub entries: usize,
    pub remaining: u64,
    pub needed: u64,
    pub kept_needs: u64,
    /// Set when the output is on another disk than an archive that is to be
    /// removed: the space needed if it were on the archive's own.
    pub own_disk_needs: Option<u64>,
    /// `needed` counts on freeing a large file's archive bytes while it is
    /// still coming out, by an amount only estimated so far.
    pub estimated: bool,
    pub available: u64,
    pub reserved: u64,
    pub resuming: bool,
    pub keep: bool,
}

impl Plan {
    pub fn fits(&self) -> bool {
        self.available >= self.needed.saturating_add(self.reserved)
    }
}

#[derive(Debug, Default)]
pub struct Summary {
    pub files: u64,
    pub bytes: u64,
    /// Bytes of zeros left as holes rather than written.
    pub sparse_saved: u64,
    pub links: u64,
    /// Symlinks the system refused, written as files holding the target.
    pub links_as_files: u64,
}

pub struct Extraction {
    archive: PathBuf,
    paths: Paths,
    /// None once a finished run already removed the archive.
    storage: Option<Storage>,
    format: Format,
    journal: Journal,
    /// Units still to extract, by ascending start.
    units: Vec<Unit>,
    tail: Arc<Tail>,
    ctx: Ctx,
    fresh: bool,
    reserved: u64,
    sparse: bool,
    sparse_saved: AtomicU64,
    password: Option<String>,
    stop: Option<Arc<AtomicBool>>,
    /// Compressed tar: saved in the tail file.
    profile: Profile,
}

fn on_disk(size: u64) -> u64 {
    size.div_ceil(BLOCK) * BLOCK
}

/// Profiles of large units, kept for the life of the program: a front end
/// opens an archive more than once, and each takes a full decode to make.
/// The key is the archive's path and stamp, and the unit.
type ProfileKey = (PathBuf, Stamp, u64);
/// See `Storage::stamp`.
type Stamp = Vec<(u64, std::time::SystemTime)>;
static PROFILES: Mutex<Option<HashMap<ProfileKey, Profile>>> = Mutex::new(None);

fn unit_on_disk(u: &Unit) -> u64 {
    // NTFS keeps a 1 KB record for every file besides its data.
    u.items.iter().map(|i| on_disk(i.size) + 1024).sum()
}

/// The folder an archive goes to unless another is chosen: "photos" for
/// "photos.tar.gz" or "photos.zip.001", next to it.
pub fn default_output(archive: &Path) -> PathBuf {
    let mut name = archive.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // A split archive's first piece: "x.zip.001" is named like "x.zip".
    if let Some((stem, num)) = name.rsplit_once('.')
        && num.len() >= 3
        && num.bytes().all(|b| b.is_ascii_digit())
    {
        name = stem.to_string();
    }
    let lower = name.to_ascii_lowercase();
    let stem = [
        ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tbz", ".tar.xz", ".txz", ".tar.zst", ".tzst", ".tar", ".zip", ".7z", ".rar",
    ]
        .iter()
        .find(|e| lower.ends_with(*e) && lower.len() > e.len())
        .map(|e| &name[..name.len() - e.len()])
        .unwrap_or(&name);
    // "x.part1.rar" is the first piece of "x.rar".
    let stem = match stem.rsplit_once('.') {
        Some((base, p))
            if lower.ends_with(".rar")
                && p.to_ascii_lowercase().strip_prefix("part").is_some_and(|n| n.parse::<u32>().is_ok()) =>
        {
            base
        }
        _ => stem,
    };
    archive.with_file_name(stem)
}

fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(PART_SUFFIX);
    PathBuf::from(s)
}

/// The nearest existing folder, whose disk the output will be on.
fn existing_ancestor(p: &Path) -> PathBuf {
    let mut p = p.to_path_buf();
    while !p.exists() {
        if !p.pop() {
            return PathBuf::from(".");
        }
    }
    p
}

fn remove_if_present(p: &Path) -> Result<()> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot remove {}", p.display())),
    }
}

impl Extraction {
    /// Opens an archive, fresh or half extracted. Changes nothing on disk,
    /// except finishing a truncation a crashed run already committed.
    pub fn open(archive: &Path, opts: &Options) -> Result<Self> {
        let archive = std::path::absolute(archive)?;
        let paths = Paths::for_archive(&archive);
        let given = opts.output.as_deref().map(std::path::absolute).transpose()?;
        if paths.journal.exists() {
            Self::open_resumed(archive, paths, given, opts)
        } else {
            Self::open_fresh(archive, paths, given, opts)
        }
    }

    fn open_resumed(archive: PathBuf, paths: Paths, given: Option<PathBuf>, opts: &Options) -> Result<Self> {
        let journal = Journal::load(&paths.journal)?;
        if let Some(g) = &given
            && *g != journal.output
        {
            bail!(
                "this extraction was started into {}; run it again with that folder",
                journal.output.display()
            );
        }
        // Checked before anything is touched: a progress file the archive's
        // supplier planted must not be able to delete this user's files.
        if !state::vouches(&archive, &journal.output) {
            bail!(
                "progress files next to {} were not made by an extraction started by you on this \
                 computer, so they are not followed. If you did not start one, delete {}, {} and {}",
                archive.display(),
                paths.journal.display(),
                paths.tail.display(),
                paths.units.display()
            );
        }
        let format = Format::from_name(&journal.format)?;
        let tail_bytes = fs::read(&paths.tail).with_context(|| format!("cannot read {}", paths.tail.display()))?;
        if crc32fast::hash(&tail_bytes) != journal.tail_crc {
            bail!("{} is damaged; the extraction cannot be resumed", paths.tail.display());
        }
        let front = matches!(format, Format::Compressed(_));
        let (tail, profile) = if front {
            let profile: Profile = serde_json::from_slice(&tail_bytes)
                .with_context(|| format!("{} is damaged", paths.tail.display()))?;
            (Arc::new(Tail { start: journal.archive_len, bytes: Vec::new() }), profile)
        } else {
            (Arc::new(Tail { start: journal.tail_start, bytes: tail_bytes }), Profile::default())
        };
        let units: Vec<Unit> = journal::load_units(&paths.units, journal.units_crc)?
            .into_iter()
            .filter(|u| front || u.start < journal.committed_len)
            .collect();
        for item in units.iter().flat_map(|u| &u.items) {
            format::safe_path(&item.path.to_string_lossy(), false)?;
        }

        let storage = if journal.done && !archive.exists() {
            None
        } else {
            let mut s = Storage::open(&archive, !journal.keep)?;
            let len = s.byte_len()?;
            if journal.keep {
                s.protect();
                if len != journal.archive_len {
                    bail!("the kept archive changed size since the extraction started");
                }
            } else if let Some(orig) = journal.start_header.as_deref().filter(|o| o.len() == 32) {
                // A 7z restore was interrupted after rewriting the start header.
                let mut now = [0u8; 32];
                s.read_exact_at(&mut now, 0)?;
                if now[..] != *orig {
                    s.write_all_at(&orig[8..], 8)?;
                }
                if len > journal.committed_len {
                    s.truncate(journal.committed_len)?;
                }
            } else if len < journal.committed_len {
                bail!(
                    "{} is shorter than the progress file says; it was changed outside MoltZip",
                    archive.display()
                );
            } else if len > journal.committed_len {
                // The last run committed a batch and stopped before the cut,
                // or a restore was interrupted after writing its index.
                s.truncate(journal.committed_len)?;
            }
            Some(s)
        };
        let ctx = match &storage {
            Some(s) if !units.is_empty() => format.context(s.reader(journal.committed_len, tail.clone()), opts.password.as_deref())?,
            _ => Ctx::None,
        };
        Ok(Self {
            archive,
            paths,
            storage,
            format,
            journal,
            units,
            tail,
            ctx,
            fresh: false,
            reserved: opts.keep_free,
            sparse: opts.sparse,
            sparse_saved: AtomicU64::new(0),
            password: opts.password.clone(),
            stop: opts.stop.clone(),
            profile,
        })
    }

    fn open_fresh(archive: PathBuf, paths: Paths, given: Option<PathBuf>, opts: &Options) -> Result<Self> {
        for p in [&paths.tail, &paths.units] {
            // The progress file is written last and removed first. Without it,
            // these are left from a run of ours that was stopped before it
            // touched the archive or after it was done, and are replaced.
            if p.exists() && !state::started(&archive) {
                bail!("{} is in the way; delete it if no extraction of this archive is running", p.display());
            }
        }
        let mut storage = Storage::open(&archive, !opts.keep_archive)?;
        if opts.keep_archive {
            storage.protect();
        }
        let format = Format::sniff(&storage)?;
        let len = storage.byte_len()?;
        let spanned = format == Format::Zip && storage.is_spanned_zip();
        let index = if spanned { spanned::joined_index(&storage)? } else { Tail { start: len, bytes: Vec::new() } };
        let index = Arc::new(index);
        let listed = match format {
            Format::Compressed(_) => list_once(&archive, &storage, format, storage.reader(len, index.clone()))?,
            _ => format::list(format, storage.reader(len, index.clone()), opts.password.as_deref())?,
        };
        let tail = if spanned {
            if listed.tail_start != index.start {
                bail!("the ZIP index is damaged");
            }
            index
        } else {
            let mut bytes = vec![0u8; (len - listed.tail_start) as usize];
            storage.read_exact_at(&mut bytes, listed.tail_start)?;
            Arc::new(Tail { start: listed.tail_start, bytes })
        };

        let output = given.unwrap_or_else(|| default_output(&archive));
        let mut journal = Journal::new(format.name(), len, listed.tail_start, output, opts.keep_archive);
        journal.total_size = listed.units.iter().map(Unit::output_size).sum();
        check_destinations(&journal.output, &listed.units, &listed.links)?;
        journal.links = listed.links;
        journal.text_links = listed.text_links;
        let ctx = format.context(storage.reader(len, tail.clone()), opts.password.as_deref())?;
        Ok(Self {
            archive,
            paths,
            storage: Some(storage),
            format,
            journal,
            units: listed.units,
            tail,
            ctx,
            fresh: true,
            reserved: opts.keep_free,
            sparse: opts.sparse,
            sparse_saved: AtomicU64::new(0),
            password: opts.password.clone(),
            stop: opts.stop.clone(),
            profile: listed.profile,
        })
    }

    pub fn output(&self) -> &Path {
        &self.journal.output
    }

    pub fn units(&self) -> &[Unit] {
        &self.units
    }

    pub fn is_resuming(&self) -> bool {
        !self.fresh
    }

    /// Replays the extraction unit by unit, from the end, to find the most
    /// free space it ever needs at once.
    ///
    /// Where a normal extraction fits as well, the figure for a large file is
    /// an estimate; see `plan_exact`.
    pub fn plan(&self) -> Result<Plan> {
        self.make_plan(false)
    }

    /// Like `plan`, but decodes large units to measure them.
    pub fn plan_exact(&self) -> Result<Plan> {
        self.make_plan(true)
    }

    fn make_plan(&self, exact: bool) -> Result<Plan> {
        let available = platform::available_space(&existing_ancestor(&self.journal.output))?;
        let usable = available.saturating_sub(self.reserved);
        let punch = self.punch_planned();
        let progress = self.journal.stream.as_ref();
        // Bytes of the first units already out, and on the disk.
        let (mut done, mut done_disk) = (0, 0);
        if let Some(p) = progress {
            for i in self.stream_items(p.unit).take(p.next) {
                done += i.size;
                done_disk += on_disk(i.size);
            }
            done += p.part_len;
            done_disk += on_disk(p.part_len);
        }
        let all_out = self.units.iter().map(unit_on_disk).sum::<u64>() - done_disk;
        let copies = self.copies_on_disk();
        let mut estimated = false;
        let (tail_cost, needed);
        if let Some(job) = self.tar_job() {
            tail_cost = if self.fresh { 64 << 10 } else { 0 };
            let from = progress.map_or(Point { out: 0, packed: 0 }, |p| p.point);
            let streamed = job.space(&self.profile, from, &on_disk);
            // A tar never holds file copies; `copies` is for RAR.
            needed = if punch { streamed.min(all_out) } else { all_out } + tail_cost + copies;
        } else {
            tail_cost = if self.fresh { self.tail.bytes.len() as u64 } else { 0 };
            let mut running = tail_cost as i128;
            let mut peak = running;
            let mut len = self.journal.committed_len;
            for u in self.units.iter().rev() {
                let mut disk = unit_on_disk(u);
                let mut packed = len - u.start;
                let mut from = None;
                if let Some(p) = progress.filter(|p| p.unit == u.start) {
                    disk -= done_disk;
                    from = Some(p);
                }
                let mut top = running + disk as i128;
                if punch
                    && top > peak
                    && disk >= STREAM_MIN
                    && let Some(job) = format::job(&self.ctx, u)
                {
                    let start = Point { out: 0, packed: job.source.start };
                    let step = if let Some(p) = from {
                        packed -= p.point.packed - job.source.start;
                        job.space(&p.profile, p.point, &on_disk)
                    } else if exact || top > usable as i128 {
                        match self.unit_profile(&job)? {
                            Some(p) => job.space(&p, start, &on_disk),
                            None => u64::MAX,
                        }
                    } else {
                        // It fits as it is. How little would do is only
                        // worth an estimate, not a full decode.
                        let packed = job.source.end - job.source.start;
                        (disk + (1 << 20)).saturating_sub(packed - packed / 32).max(disk / 16)
                    };
                    if (step as i128) < disk as i128 {
                        estimated |= !exact && from.is_none() && top <= usable as i128;
                        top = running + step as i128;
                    }
                }
                peak = peak.max(top);
                running += disk as i128 - packed as i128;
                len = u.start;
            }
            // Copies are made last, when the archive is gone.
            peak = peak.max(running + copies as i128);
            needed = if self.journal.keep { 0 } else { peak.max(0) as u64 };
        }
        let kept_needs = tail_cost + all_out + copies;
        // What the archive gives back only helps on its own disk.
        let same_disk = platform::same_disk(&self.archive, &existing_ancestor(&self.journal.output));
        let own_disk_needs = (!same_disk && !self.journal.keep).then_some(needed);
        let needed = if same_disk { needed } else { kept_needs };
        Ok(Plan {
            format: self.format.name(),
            archive_len: self.journal.archive_len,
            entries: self.units.iter().map(|u| u.items.len()).sum(),
            remaining: self.units.iter().map(Unit::output_size).sum::<u64>() - done,
            needed: if self.journal.keep { kept_needs } else { needed },
            kept_needs,
            own_disk_needs,
            estimated: estimated && same_disk && !self.journal.keep,
            available,
            reserved: self.reserved,
            resuming: !self.fresh,
            keep: self.journal.keep,
        })
    }

    /// The files of the stream starting at `unit`, in order.
    /// Disk space for the files the archive stores as copies of other files.
    fn copies_on_disk(&self) -> u64 {
        if !self.journal.links.iter().any(|l| l.copy) {
            return 0;
        }
        let mut sizes: HashMap<PathBuf, u64> =
            self.units.iter().flat_map(|u| &u.items).map(|i| (i.path.clone(), i.size)).collect();
        let mut sum = 0;
        for l in &self.journal.links {
            let target = PathBuf::from(&l.target);
            // Files of an earlier run are no longer listed, but on the disk.
            let size = sizes.get(&target).copied();
            let size = size.or_else(|| Some(fs::metadata(self.journal.output.join(&target)).ok()?.len())).unwrap_or(0);
            sizes.insert(l.path.clone(), size);
            if l.copy {
                sum += on_disk(size);
            }
        }
        sum
    }

    fn stream_items(&self, unit: u64) -> impl Iterator<Item = &Item> {
        let front = self.is_front();
        self.units.iter().filter(move |u| front || u.start == unit).flat_map(|u| &u.items)
    }

    /// The whole of a compressed tar as one stream.
    fn tar_job(&self) -> Option<Job> {
        let Format::Compressed(codec) = self.format else { return None };
        let source = Source { start: 0, end: self.journal.archive_len, method: Method::Codec(codec) };
        let pieces = self
            .units
            .iter()
            .flat_map(|u| u.items.iter().map(|i| Piece { data: u.data, item: i.clone() }))
            .collect();
        Some(Job { unit: 0, source, pieces })
    }

    /// Decodes a unit once without writing it, checking it and learning how
    /// its space can be freed. None where MoltZip's own decoder can't read
    /// it; the normal path, with other decoders, still may.
    fn unit_profile(&self, job: &Job) -> Result<Option<Profile>> {
        let storage = self.storage.as_ref().context("the archive is missing")?;
        let key = storage.stamp().map(|s| (self.archive.clone(), s, job.unit));
        if let Some(k) = &key
            && let Some(p) = PROFILES.lock().unwrap().get_or_insert_default().get(k)
        {
            return Ok(Some(p.clone()));
        }
        match job.profile(storage.reader(self.journal.committed_len, self.tail.clone())) {
            Ok(p) => {
                if let Some(k) = key {
                    PROFILES.lock().unwrap().get_or_insert_default().insert(k, p.clone());
                }
                Ok(Some(p))
            }
            Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == ErrorKind::Unsupported) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Runs the extraction to the end. `progress` gets (bytes done, total).
    pub fn run(mut self, progress: &(dyn Fn(u64, u64) + Sync)) -> Result<Summary> {
        let out = self.journal.output.clone();
        let mut timer = Timer::new();
        if self.fresh {
            let plan = self.plan()?;
            if !plan.fits() {
                return Err(NoSpace(format!(
                    "not enough free space: {} needed plus {} reserved, {} available",
                    human(plan.needed),
                    human(plan.reserved),
                    human(plan.available)
                ))
                .into());
            }
            // The record first: an extraction that can't be vouched for later
            // is not started.
            state::remember(&self.archive, &out)?;
            let seg_bytes;
            let tail_bytes = if self.is_front() {
                seg_bytes = serde_json::to_vec(&self.profile)?;
                &seg_bytes
            } else {
                &self.tail.bytes
            };
            self.journal.tail_crc = crc32fast::hash(tail_bytes);
            journal::write_atomic(&self.paths.tail, tail_bytes)?;
            crash_point("start", 1);
            self.journal.units_crc = journal::save_units(&self.paths.units, &self.units)?;
            crash_point("start", 2);
            self.journal.save(&self.paths.journal)?;
        } else {
            self.remove_uncommitted()?;
        }
        fs::create_dir_all(&out).with_context(|| format!("cannot create {}", out.display()))?;
        let ordered = platform::renames_ordered(&out);
        timer.mark("start");
        let total = self.journal.total_size;
        let mut summary = Summary::default();
        let mut batches = 0usize;
        if let Some(job) = self.tar_job() {
            self.run_stream(&job, None, progress, ordered, &mut batches, &mut summary)?;
            timer.mark("stream");
            self.units.clear();
        }
        let mut done = total - self.units.iter().map(Unit::output_size).sum::<u64>();
        progress(done, total);
        while !self.units.is_empty() {
            self.check_stop()?;
            let free = platform::available_space(&out)?.saturating_sub(self.reserved);
            if let Some((job, profile)) = self.must_stream(free)? {
                self.run_stream(&job, Some(profile), progress, ordered, &mut batches, &mut summary)?;
                timer.mark("stream");
                let unit = self.units.pop().unwrap();
                self.journal.stream = None;
                self.commit_cut(unit.start, batches)?;
                self.remove_states()?;
                done += unit.output_size();
                continue;
            }
            let cut = self.choose_batch(free)?;
            let batch = self.units.split_off(cut);
            let sofar = AtomicU64::new(0);
            let written = self.extract_batch(&batch, &|n| {
                progress(done + sofar.fetch_add(n, Ordering::Relaxed) + n, total);
            })?;
            timer.mark("extract");
            // Durable and read back before the cut: once the archive is
            // truncated, the file on disk is the only copy.
            self.settle(&out, &written, ordered)?;
            timer.mark("settle");
            batches += 1;
            crash_point("flush", batches);
            self.commit_cut(batch[0].start, batches)?;
            timer.mark("commit and cut");
            let bytes: u64 = batch.iter().map(Unit::output_size).sum();
            done += bytes;
            summary.bytes += bytes;
            summary.files += written.len() as u64;
            progress(done, total);
        }
        summary.sparse_saved = self.sparse_saved.load(Ordering::Relaxed);
        (summary.links, summary.links_as_files) = self.make_links()?;
        self.finish()?;
        timer.mark("finish");
        Ok(summary)
    }

    fn check_stop(&self) -> Result<()> {
        if self.stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(Stopped.into());
        }
        Ok(())
    }

    fn is_front(&self) -> bool {
        matches!(self.format, Format::Compressed(_))
    }

    fn punch_planned(&self) -> bool {
        !self.journal.keep && platform::can_punch(&self.archive)
    }

    /// Claims every unit from `start` on as done, then cuts the archive there.
    fn commit_cut(&mut self, start: u64, batches: usize) -> Result<()> {
        self.journal.committed_len = start;
        self.journal.save(&self.paths.journal)?;
        crash_point("commit", batches);
        if !self.journal.keep
            && let Some(s) = &self.storage
        {
            s.truncate(start)?;
        }
        Ok(())
    }

    /// The next unit as a stream, if it was left half way or is too large
    /// for the free space any other way.
    fn must_stream(&self, free: u64) -> Result<Option<(Job, Profile)>> {
        let Some(unit) = self.units.last() else { return Ok(None) };
        if let Some(p) = self.journal.stream.as_ref().filter(|p| p.unit == unit.start) {
            let job = format::job(&self.ctx, unit).context("the progress file does not match the archive")?;
            return Ok(Some((job, p.profile.clone())));
        }
        let forced = debug_env("MOLTZIP_STREAM").is_some();
        if !self.punch_planned() || (unit_on_disk(unit) <= free && !forced) {
            return Ok(None);
        }
        let Some(job) = format::job(&self.ctx, unit) else { return Ok(None) };
        let Some(profile) = self.unit_profile(&job)? else { return Ok(None) };
        Ok(Some((job, profile)))
    }

    /// Decodes a stream from the front, freeing the archive behind it. Every
    /// commit goes: flush what is written, save the decoder's state, commit
    /// the journal, free. `profile` is given for a single unit.
    fn run_stream(
        &mut self,
        job: &Job,
        profile: Option<Profile>,
        progress: &(dyn Fn(u64, u64) + Sync),
        ordered: bool,
        batches: &mut usize,
        summary: &mut Summary,
    ) -> Result<()> {
        let out = self.journal.output.clone();
        let total = self.journal.total_size;
        let whole = profile.is_none();
        let profile = profile.unwrap_or_else(|| self.profile.clone());
        let storage = self.storage.as_ref().context("the archive is missing")?;
        let reader = storage.reader(self.journal.committed_len, self.tail.clone());

        let resumed = self.journal.stream.clone().filter(|p| p.unit == job.unit);
        let mut punch = self.punch_planned();
        let mut freed = job.source.start;
        let mut slot = 0;
        let mut part = None;
        let (mut dec, mut at, mut next);
        if let Some(p) = &resumed {
            let path = &self.paths.states[p.slot & 1];
            let state = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
            if crc32fast::hash(&state) != p.state_crc {
                bail!("{} is damaged; the extraction cannot be resumed", path.display());
            }
            if punch {
                // Repeat a free the last run committed but may not have done.
                punch = storage.punch(freed, p.point.packed)?;
                freed = p.point.packed;
            }
            dec = job.source.resume(reader, p.point.packed, &state)?;
            (at, next, slot) = (p.point.out, p.next, 1 - (p.slot & 1));
            if p.part_len > 0 {
                let piece = job.pieces.get(next).context("the progress file does not match the archive")?;
                part = Some(self.reopen_part(&out.join(&piece.item.path), p)?);
            }
        } else {
            dec = job.source.open(reader)?;
            (at, next) = (0, 0);
        }

        // Output not yet covered by a commit.
        let mut batch: Vec<Written> = Vec::new();
        // Small files decoded but not written yet, and the one being decoded.
        let mut held: Vec<(&Item, Vec<u8>)> = Vec::new();
        let mut held_bytes = 0;
        let mut small: Option<Vec<u8>> = None;
        let mut since = 0u64;
        // The bytes of this stream's files that were out before the last commit.
        let base = total - self.units.iter().map(Unit::output_size).sum::<u64>();
        let mut made: u64 = job.pieces[..next].iter().map(|p| p.item.size).sum::<u64>()
            + part.as_ref().map_or(0, |w: &SparseWriter| w.pos);
        let max_files = debug_batch_units().unwrap_or(BATCH_MAX_UNITS);
        let min_step = profile.spacing.max(64 << 10);
        let max_step = debug_env("MOLTZIP_STREAM_STEP").unwrap_or(STREAM_STEP.max(4 * profile.state));
        let budget = |this: &Self| -> Result<u64> {
            let free = platform::available_space(&out)?.saturating_sub(this.reserved);
            // Room for the next state; the last one is on the disk already.
            Ok(free.saturating_sub(profile.state))
        };
        let mut room = budget(self)?;
        let mut step = (room / 4).clamp(min_step.min(max_step), max_step);
        let mut buf = vec![0u8; BUF_SIZE];
        progress(base + made, total);

        loop {
            // Files with nothing to decode, and folders, need no data.
            while let Some(p) = job.pieces.get(next).filter(|p| p.item.size == 0) {
                if let Some(w) = self.write_item(&out, &p.item, &mut std::io::empty(), &|_| {})? {
                    batch.push(w);
                }
                next += 1;
            }
            let Some(piece) = job.pieces.get(next) else { break };
            let stop = self.check_stop().is_err();
            let due = since >= step || batch.len() + held.len() >= max_files || stop;
            // Bytes before the file (tar headers) are decoded and dropped.
            let skip = piece.data.saturating_sub(at);
            if skip == 0 && part.is_none() && small.is_none() && piece.item.size <= SMALL_FILE {
                small = Some(Vec::with_capacity(piece.item.size as usize));
            } else if skip == 0 && part.is_none() && small.is_none() {
                part = Some(timed("create", || self.create_part(&out, &piece.item))?);
            }
            let left = if skip > 0 { skip } else { piece.data + piece.item.size - at };
            // Up to the next commit; when that is due, up to the next point.
            let until = if since < step { step - since } else { min_step };
            let want = buf.len().min(usize::try_from(left.min(until)).unwrap_or(usize::MAX));
            let n = timed("decode", || dec.read(&mut buf[..want], due)).context("the archive data does not decode")?;
            if n == 0 && !(due && dec.at_point()) {
                bail!("the archive ends early; it was changed since the extraction started");
            }
            at += n as u64;
            since += n as u64;
            if skip == 0 && n > 0 {
                if let Some(data) = &mut small {
                    data.extend_from_slice(&buf[..n]);
                } else {
                    let w = part.as_mut().unwrap();
                    timed("write", || w.write(&buf[..n]))
                        .with_context(|| format!("cannot write {}", piece.item.path.display()))?;
                }
                made += n as u64;
                progress(base + made, total);
                if at == piece.data + piece.item.size {
                    if let Some(data) = small.take() {
                        held_bytes += data.len();
                        held.push((&piece.item, data));
                        if held_bytes >= HOLD_BYTES || held.len() >= HOLD_FILES {
                            self.write_held(&out, &mut held, &mut batch)?;
                            held_bytes = 0;
                        }
                    } else {
                        let w = part.take().unwrap();
                        batch.push(timed("finish", || self.finish_part(&out, &piece.item, w))?);
                    }
                    next += 1;
                }
            }
            if since > room {
                // More than was free when this step began: look again, with
                // everything decoded so far on the disk.
                self.write_held(&out, &mut held, &mut batch)?;
                held_bytes = 0;
                room = since + budget(self)?;
                if room - since < (64 << 10) {
                    return Err(NoSpace(
                        "the disk filled up. Progress is saved; free some space and run the same command again".into(),
                    )
                    .into());
                }
            }
            if (due || since >= step) && dec.at_point() {
                self.write_held(&out, &mut held, &mut batch)?;
                held_bytes = 0;
                if let Some(data) = small.take_if(|d| !d.is_empty()) {
                    // The commit falls inside this file: its start has to be
                    // on the disk, as with a large one.
                    let item = &job.pieces[next].item;
                    let mut w = self.create_part(&out, item)?;
                    w.write(&data).with_context(|| format!("cannot write {}", item.path.display()))?;
                    part = Some(w);
                }
                let (part_len, part_crc) = match &mut part {
                    Some(w) => {
                        timed("checkpoint", || w.checkpoint()).context("cannot flush a file")?;
                        (w.pos, w.crc.clone().finalize())
                    }
                    None => (0, 0),
                };
                self.settle(&out, &batch, ordered)?;
                *batches += 1;
                crash_point("flush", *batches);
                let mut state = Saver::default();
                dec.save(&mut state);
                timed("state", || journal::write_atomic(&self.paths.states[slot], &state.0))?;
                let point = Point { out: at, packed: dec.consumed() };
                self.journal.stream = Some(Progress {
                    unit: job.unit,
                    point,
                    slot,
                    state_crc: crc32fast::hash(&state.0),
                    next,
                    part_len,
                    part_crc,
                    profile: if whole { Profile::default() } else { profile.clone() },
                });
                self.journal.save(&self.paths.journal)?;
                crash_point("commit", *batches);
                slot = 1 - slot;
                remove_if_present(&self.paths.states[slot])?;
                if punch && point.packed > freed {
                    // From a cluster early: a disk may leave an unaligned
                    // edge of the last hole allocated.
                    let from = freed.saturating_sub(64 << 10).max(job.source.start);
                    punch = timed("punch", || self.storage.as_ref().context("the archive is missing")?.punch(from, point.packed))?;
                    freed = point.packed;
                }
                summary.files += batch.len() as u64;
                batch.clear();
                since = 0;
                if stop {
                    return Err(Stopped.into());
                }
                room = budget(self)?;
                step = (room / 4).clamp(min_step.min(max_step), max_step);
            }
        }
        // The end of the stream: its own last checksum may still be unread.
        if !whole || !punch {
            while !dec.finished() {
                if dec.read(&mut buf, false).context("the archive data does not decode")? == 0 && !dec.finished() {
                    bail!("the archive data does not decode");
                }
            }
        }
        self.write_held(&out, &mut held, &mut batch)?;
        self.settle(&out, &batch, ordered)?;
        *batches += 1;
        crash_point("flush", *batches);
        summary.files += batch.len() as u64;
        summary.bytes += job.pieces.iter().map(|p| p.item.size).sum::<u64>();
        Ok(())
    }

    /// Writes small files held in memory, several at once.
    fn write_held(&self, out: &Path, held: &mut Vec<(&Item, Vec<u8>)>, batch: &mut Vec<Written>) -> Result<()> {
        let written = timed("small files", || {
            held.par_drain(..)
                .map(|(item, data)| write_small(out, item, &data, self.sparse, &self.sparse_saved))
                .collect::<Result<Vec<_>>>()
        })?;
        batch.extend(written);
        Ok(())
    }

    /// Makes finished files durable and checks they read back.
    fn settle(&self, out: &Path, batch: &[Written], ordered: bool) -> Result<()> {
        // Files were written one by one without waiting; flush them all at
        // once, which lets the disk work on them together.
        timed("flush", || batch.par_iter().try_for_each(|w| -> Result<()> {
            OpenOptions::new()
                .write(true)
                .open(&w.dest)
                .and_then(|f| f.sync_all())
                .with_context(|| format!("cannot flush {}", w.dest.display()))
        }))?;
        let dests: Vec<&Path> = batch.iter().map(|w| w.dest.as_path()).collect();
        platform::flush_renames(out, &dests, ordered).context("cannot flush the output folder")?;
        timed("read back", || batch.par_iter().try_for_each(read_back))?;
        for w in batch {
            if let Some(mode) = w.mode {
                platform::set_mode(&File::open(&w.dest)?, mode)?;
            }
        }
        Ok(())
    }

    /// Opens the part file of a file left half way, checked against what the
    /// journal says it holds.
    fn reopen_part(&self, dest: &Path, p: &Progress) -> Result<SparseWriter> {
        let path = part_path(dest);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("cannot open {}, which holds the start of a file", path.display()))?;
        let mut crc = crc32fast::Hasher::new();
        let mut buf = vec![0u8; BUF_SIZE];
        let mut left = p.part_len;
        while left > 0 {
            let want = buf.len().min(left as usize);
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            crc.update(&buf[..n]);
            left -= n as u64;
        }
        if left > 0 || crc.clone().finalize() != p.part_crc {
            bail!("{} was changed outside MoltZip; it holds the start of a file already freed from the archive", path.display());
        }
        f.set_len(p.part_len)?;
        f.seek(SeekFrom::Start(p.part_len))?;
        let mut w = SparseWriter::new(f, self.sparse);
        (w.pos, w.crc) = (p.part_len, crc);
        Ok(w)
    }

    fn choose_batch(&self, free: u64) -> Result<usize> {
        let max_units = debug_batch_units().unwrap_or(BATCH_MAX_UNITS);
        let mut used = 0u64;
        let mut cut = self.units.len();
        while cut > 0 {
            let need = unit_on_disk(&self.units[cut - 1]);
            let count = self.units.len() - cut;
            if count > 0 && (used + need > free || count >= max_units || used + need > BATCH_MAX_BYTES) {
                break;
            }
            if count == 0 && need > free {
                return Err(NoSpace(format!(
                    "the disk filled up: {} more is needed for the next unit. Progress is saved; \
                     free some space and run the same command again",
                    human(need - free)
                ))
                .into());
            }
            used += need;
            cut -= 1;
        }
        Ok(cut)
    }

    fn extract_batch(&self, batch: &[Unit], wrote: &(dyn Fn(u64) + Sync)) -> Result<Vec<Written>> {
        let storage = self.storage.as_ref().context("the archive is missing")?;
        let out = &self.journal.output;
        let live = self.journal.committed_len;
        // Codecs that can use several cores (LZMA2) get the ones the batch
        // leaves idle, so one large solid block still uses the machine.
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = (cpus / batch.len().max(1)).max(1) as u32;
        let per_unit: Vec<Vec<Written>> = batch
            .par_iter()
            .map(|unit| {
                let reader = storage.reader(live, self.tail.clone());
                let mut written = Vec::new();
                format::extract_unit(&self.ctx, reader, unit, threads, self.password.as_deref(), &mut |item, data| {
                    if let Some(w) = self.write_item(out, item, data, wrote)? {
                        written.push(w);
                    }
                    Ok(())
                })
                .with_context(|| format!("cannot extract {}", unit.items[0].path.display()))?;
                Ok(written)
            })
            .collect::<Result<_>>()?;
        Ok(per_unit.into_iter().flatten().collect())
    }

    /// Writes one file, a large one as a part file that is renamed into
    /// place. The caller must flush it before the journal claims it (a resume
    /// deletes unclaimed files).
    fn write_item(
        &self,
        out: &Path,
        item: &Item,
        data: &mut dyn Read,
        wrote: &dyn Fn(u64),
    ) -> Result<Option<Written>> {
        if item.kind == Kind::Dir {
            let dest = out.join(&item.path);
            fs::create_dir_all(&dest).with_context(|| format!("cannot create {}", dest.display()))?;
            return Ok(None);
        }
        if item.size <= SMALL_FILE {
            self.check_stop()?;
            let mut bytes = Vec::with_capacity(item.size as usize + 1);
            data.take(item.size + 1).read_to_end(&mut bytes).context("the archive data does not decode")?;
            if bytes.len() as u64 > item.size {
                bail!("the archive holds more data for this file than it records");
            }
            let written = write_small(out, item, &bytes, self.sparse, &self.sparse_saved)?;
            wrote(item.size);
            return Ok(Some(written));
        }
        let mut w = self.create_part(out, item)?;
        let mut buf = vec![0u8; BUF_SIZE];
        loop {
            // Stopping here loses only this batch, which a resume redoes.
            self.check_stop()?;
            let n = match data.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("the archive data does not decode"),
            };
            if w.len() + n as u64 > item.size {
                bail!("the archive holds more data for this file than it records");
            }
            w.write(&buf[..n]).with_context(|| format!("cannot write {}", item.path.display()))?;
            wrote(n as u64);
        }
        self.finish_part(out, item, w).map(Some)
    }

    fn create_part(&self, out: &Path, item: &Item) -> Result<SparseWriter> {
        let dest = out.join(&item.path);
        let f = create_file(&part_path(&dest))?;
        Ok(SparseWriter::new(f, self.sparse && item.size >= SPARSE_CHUNK as u64))
    }

    fn finish_part(&self, out: &Path, item: &Item, w: SparseWriter) -> Result<Written> {
        let dest = out.join(&item.path);
        let part = part_path(&dest);
        let (f, len, crc, skipped) = w.finish().with_context(|| format!("cannot write {}", part.display()))?;
        check_data(item, len, crc)?;
        self.sparse_saved.fetch_add(skipped, Ordering::Relaxed);
        if let Some(t) = item.mtime {
            f.set_modified(t).ok();
        }
        drop(f);
        if fs::symlink_metadata(&dest).is_ok() {
            bail!("{} appeared while extracting; nothing was overwritten", dest.display());
        }
        fs::rename(&part, &dest).with_context(|| format!("cannot rename to {}", dest.display()))?;
        Ok(Written { dest, len, crc, mode: item.mode })
    }

    /// Files a crashed batch wrote but never committed belong to units still
    /// in the archive. Nothing was at those paths when the run started, so
    /// they are ours to delete.
    fn remove_uncommitted(&self) -> Result<()> {
        // Except what a half-done stream does claim: its archive bytes are gone.
        let mut claimed: HashSet<PathBuf> = HashSet::new();
        if let Some(p) = &self.journal.stream {
            let mut items = self.stream_items(p.unit);
            claimed.extend(items.by_ref().take(p.next).map(|i| self.journal.output.join(&i.path)));
            if let Some(i) = items.next().filter(|_| p.part_len > 0) {
                let dest = self.journal.output.join(&i.path);
                let part = part_path(&dest);
                // A crash after the file was finished but before that was
                // committed leaves it under its final name.
                if !part.exists() && dest.is_file() {
                    platform::set_mode(&File::open(&dest)?, 0o600)?;
                    fs::rename(&dest, &part).with_context(|| format!("cannot rename {}", dest.display()))?;
                }
                claimed.insert(part);
            }
        }
        for item in self.units.iter().flat_map(|u| &u.items) {
            if item.kind != Kind::File {
                continue;
            }
            let dest = self.journal.output.join(&item.path);
            for p in [part_path(&dest), dest] {
                if claimed.contains(&p) {
                    continue;
                }
                match fs::symlink_metadata(&p) {
                    Ok(m) if m.is_file() => fs::remove_file(&p)?,
                    Ok(_) => bail!("{} is in the way and is not a file", p.display()),
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }

    fn remove_states(&self) -> Result<()> {
        self.paths.states.iter().try_for_each(|p| remove_if_present(p))
    }

    fn remove_side_files(&self) -> Result<()> {
        // The journal goes first: a tail left by a crash here is never read
        // again, but a journal without its tail could not be loaded.
        for p in [&self.paths.journal, &self.paths.tail, &self.paths.units] {
            remove_if_present(p)?;
        }
        self.remove_states()?;
        state::forget(&self.archive);
        Ok(())
    }

    /// Makes every link, after every file. Safe to repeat after a crash:
    /// nothing was at these paths when the run started, so whatever is
    /// there now was made by this extraction.
    fn make_links(&self) -> Result<(u64, u64)> {
        let out = &self.journal.output;
        let mut as_files = 0;
        for l in &self.journal.links {
            let dest = out.join(&l.path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
            }
            match fs::symlink_metadata(&dest) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
                    bail!("{} is in the way and is a folder", dest.display())
                }
                Ok(_) => fs::remove_file(&dest)
                    .or_else(|_| fs::remove_dir(&dest))
                    .with_context(|| format!("cannot replace {}", dest.display()))?,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            if l.hard {
                let src = out.join(&l.target);
                // Hard links can't cross into FAT/exFAT; a copy reads the same.
                if l.copy || fs::hard_link(&src, &dest).is_err() {
                    fs::copy(&src, &dest).with_context(|| format!("cannot create {}", dest.display()))?;
                }
            } else {
                let to_dir = format::symlink_target(&l.path, &l.target).is_some_and(|t| out.join(t).is_dir());
                if !platform::symlink(&l.target, &dest, to_dir).with_context(|| format!("cannot create {}", dest.display()))? {
                    as_files += 1;
                }
            }
        }
        let link_paths: HashSet<String> = (self.journal.links.iter().map(|l| &l.path))
            .chain(&self.journal.text_links)
            .map(|p| p.to_string_lossy().to_lowercase())
            .collect();
        for path in &self.journal.text_links {
            let dest = out.join(path);
            // Not a file: a run that was cut off here already replaced it.
            if !fs::symlink_metadata(&dest).with_context(|| format!("cannot open {}", dest.display()))?.is_file() {
                continue;
            }
            let safe = |t: &String| {
                format::symlink_target(path, t).is_some() && !format::through_link(path, t, &link_paths)
            };
            let Some(target) = fs::read_to_string(&dest).ok().filter(safe) else {
                as_files += 1;
                continue;
            };
            // Made under another name first, so the target is never lost.
            let temp = part_path(&dest);
            remove_if_present(&temp)?;
            let to_dir = format::symlink_target(path, &target).is_some_and(|t| out.join(t).is_dir());
            if platform::symlink(&target, &temp, to_dir).with_context(|| format!("cannot create {}", dest.display()))? {
                fs::remove_file(&dest)?;
                fs::rename(&temp, &dest).with_context(|| format!("cannot create {}", dest.display()))?;
            } else {
                remove_if_present(&temp)?;
                as_files += 1;
            }
        }
        Ok(((self.journal.links.len() + self.journal.text_links.len()) as u64, as_files))
    }

    fn finish(mut self) -> Result<()> {
        self.journal.done = true;
        self.journal.save(&self.paths.journal)?;
        self.ctx = Ctx::None;
        if let Some(s) = self.storage.take()
            && !self.journal.keep
        {
            s.remove()?;
        }
        self.remove_side_files()
    }

    /// Stops an extraction for good: what is left of the archive becomes a
    /// normal archive holding exactly the entries not yet extracted. Files
    /// already extracted stay.
    pub fn restore(mut self) -> Result<usize> {
        if self.fresh {
            bail!("{} is not being extracted; there is nothing to restore", self.archive.display());
        }
        if self.journal.done {
            bail!("every file is already extracted; run extract to finish");
        }
        if self.journal.keep {
            // The archive was never changed: only the progress goes.
            self.remove_uncommitted()?;
            self.remove_side_files()?;
            return Ok(self.units.iter().map(|u| u.items.len()).sum());
        }
        if self.journal.stream.is_some() && !self.is_front() {
            bail!(
                "a large file is half out and its start is already freed from the archive; run extract until that \
                 file is done, or to the end"
            );
        }
        if self.storage.as_ref().is_some_and(Storage::is_spanned_zip) {
            bail!("a ZIP split into .z01, .z02, ... pieces cannot be restored; run extract to complete it");
        }
        if !self.journal.links.is_empty() || !self.journal.text_links.is_empty() {
            bail!("an archive with links cannot be restored yet; run extract to complete it");
        }
        let keep = self.journal.committed_len;
        if keep == self.journal.archive_len {
            // Nothing was cut yet: the archive is still the original.
            self.remove_uncommitted()?;
            self.remove_side_files()?;
            return Ok(self.units.iter().map(|u| u.items.len()).sum());
        }
        let mut start_patch: Option<(Vec<u8>, Vec<u8>)> = None;
        let mut blocks_left = 0;
        let index = match self.format {
            Format::Zip => restore::zip_index(&self.tail.bytes, keep)?.0,
            Format::Tar => restore::tar_index(),
            Format::SevenZ => {
                if self.password.is_some() {
                    bail!("restoring an encrypted 7z is not supported; run extract to complete it");
                }
                let Ctx::SevenZ(archive) = &self.ctx else { bail!("internal error: the 7z index is not open") };
                let mut blocks: Vec<usize> = self.units.iter().map(|u| u.key).collect();
                blocks.sort_unstable();
                if blocks.iter().enumerate().any(|(i, &b)| i != b) {
                    bail!("this 7z archive's layout cannot be restored; run extract to complete it");
                }
                blocks_left = blocks.len();
                let header = restore::sevenz_header(archive, blocks_left)?;
                let storage = self.storage.as_ref().context("the archive is missing")?;
                let mut orig = vec![0u8; 32];
                storage.read_exact_at(&mut orig, 0)?;
                let new = restore::sevenz_start_header(&orig, keep, header.len() as u64, crc32fast::hash(&header));
                self.journal.start_header = Some(orig.clone());
                self.journal.save(&self.paths.journal)?;
                start_patch = Some((orig, new));
                header
            }
            Format::Rar => bail!("a RAR archive cannot be restored; run extract to complete it"),
            Format::Compressed(_) => {
                bail!("a compressed tar cannot be restored, as its start is already freed; run extract to complete it")
            }
        };
        self.remove_uncommitted()?;
        let old_ctx = std::mem::replace(&mut self.ctx, Ctx::None);
        let storage = self.storage.take().context("the archive is missing")?;
        storage.write_all_at(&index, keep)?;
        if let Some((_, new)) = &start_patch {
            storage.write_all_at(&new[8..], 8)?;
        }

        // Read the result as a fresh archive: it must list exactly what is left.
        let len = storage.byte_len()?;
        let fresh = format::list(
            self.format,
            storage.reader(len, Arc::new(Tail { start: len, bytes: Vec::new() })),
            self.password.as_deref(),
        );
        let expected: HashSet<&Path> = self.units.iter().flat_map(|u| &u.items).map(|i| i.path.as_path()).collect();
        let mut ok = match &fresh {
            Ok(l) => {
                let got: HashSet<&Path> = l.units.iter().flat_map(|u| &u.items).map(|i| i.path.as_path()).collect();
                got == expected
            }
            Err(_) => false,
        };
        if let (true, Ctx::SevenZ(old)) = (ok, &old_ctx) {
            // Every block must read back exactly as before, down to how its
            // coders are bound together, and every file the same.
            let mut r = storage.reader(len, Arc::new(Tail { start: len, bytes: Vec::new() }));
            ok = match crate::sevenz::read(&mut r, None) {
                Ok(new) => {
                    let same_blocks = (0..blocks_left)
                        .all(|i| format!("{:?}", old.blocks[i]) == format!("{:?}", new.blocks[i]))
                        && new.blocks.len() == blocks_left;
                    let old_files: Vec<_> = old
                        .files
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| old.stream_map.file_block_index[*i].is_some_and(|b| b < blocks_left))
                        .map(|(_, f)| (&f.name, f.size, f.crc, f.has_crc))
                        .collect();
                    let new_files: Vec<_> = new.files.iter().map(|f| (&f.name, f.size, f.crc, f.has_crc)).collect();
                    same_blocks && old_files == new_files
                }
                Err(_) => false,
            };
        }
        if !ok {
            if let Some((orig, _)) = &start_patch {
                storage.write_all_at(&orig[8..], 8)?;
            }
            storage.truncate(keep)?;
            bail!("the restored archive did not list the entries left; nothing was changed. Run extract to complete it");
        }
        drop(storage);
        self.remove_side_files()?;
        Ok(expected.len())
    }
}

/// Writes a file, leaving aligned all-zero chunks as holes, and computes the
/// CRC-32 of every byte, holes included.
struct SparseWriter {
    file: File,
    sparse: bool,
    marked: bool,
    chunk: Vec<u8>,
    pos: u64,
    seek_needed: bool,
    skipped: u64,
    crc: crc32fast::Hasher,
}

impl SparseWriter {
    fn new(file: File, sparse: bool) -> Self {
        Self {
            file,
            sparse,
            marked: false,
            chunk: Vec::with_capacity(if sparse { SPARSE_CHUNK } else { 0 }),
            pos: 0,
            seek_needed: false,
            skipped: 0,
            crc: crc32fast::Hasher::new(),
        }
    }

    fn write(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        self.crc.update(data);
        if !self.sparse {
            self.pos += data.len() as u64;
            return self.file.write_all(data);
        }
        while !data.is_empty() {
            // Up to the next aligned chunk: a checkpoint may have ended
            // the last one early.
            let whole = SPARSE_CHUNK - (self.pos % SPARSE_CHUNK as u64) as usize;
            let take = (whole - self.chunk.len()).min(data.len());
            self.chunk.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.chunk.len() == whole {
                self.flush_chunk(whole == SPARSE_CHUNK)?;
            }
        }
        Ok(())
    }

    /// Bytes taken so far, written or not.
    fn len(&self) -> u64 {
        self.pos + self.chunk.len() as u64
    }

    /// Makes everything taken so far durable, and carries on.
    fn checkpoint(&mut self) -> std::io::Result<()> {
        if !self.chunk.is_empty() {
            self.flush_chunk(false)?;
        }
        if self.seek_needed {
            self.file.set_len(self.pos)?;
        }
        self.file.sync_all()
    }

    fn flush_chunk(&mut self, may_skip: bool) -> std::io::Result<()> {
        let n = self.chunk.len() as u64;
        let zero = may_skip && self.chunk.iter().all(|&b| b == 0);
        if zero && !self.marked {
            // Only NTFS needs the flag; if it is refused, write the zeros.
            self.marked = true;
            if platform::set_sparse(&self.file).is_err() {
                self.sparse = false;
            }
        }
        if zero && self.sparse {
            self.skipped += n;
            self.seek_needed = true;
        } else {
            if self.seek_needed {
                self.file.seek(SeekFrom::Start(self.pos))?;
                self.seek_needed = false;
            }
            self.file.write_all(&self.chunk)?;
        }
        self.pos += n;
        self.chunk.clear();
        Ok(())
    }

    fn finish(mut self) -> std::io::Result<(File, u64, u32, u64)> {
        if !self.chunk.is_empty() {
            self.flush_chunk(false)?;
        }
        if self.seek_needed {
            // The file ends in a hole: give it its full length.
            self.file.set_len(self.pos)?;
        }
        Ok((self.file, self.pos, self.crc.finalize(), self.skipped))
    }
}

/// Refuses anything in the way before the archive is touched, so that a
/// resume may later delete whatever it finds at the paths of entries.
fn check_destinations(out: &Path, units: &[Unit], links: &[Link]) -> Result<()> {
    if out.exists() && !out.is_dir() {
        bail!("{} exists and is not a folder", out.display());
    }
    let files: HashSet<&Path> = units
        .iter()
        .flat_map(|u| &u.items)
        .filter(|i| i.kind == Kind::File)
        .map(|i| i.path.as_path())
        .chain(links.iter().map(|l| l.path.as_path()))
        .collect();
    for l in links {
        for anc in l.path.ancestors().skip(1) {
            if files.contains(anc) {
                bail!("{} needs {} to be a folder", l.path.display(), anc.display());
            }
        }
        if fs::symlink_metadata(out.join(&l.path)).is_ok() {
            bail!("{} already exists. Move it away or choose another output folder", out.join(&l.path).display());
        }
    }
    for item in units.iter().flat_map(|u| &u.items) {
        for anc in item.path.ancestors().skip(1) {
            if files.contains(anc) {
                bail!(
                    "{} needs {} to be a folder, but the archive has a file there",
                    item.path.display(),
                    anc.display()
                );
            }
        }
        let dest = out.join(&item.path);
        match (item.kind == Kind::File, fs::symlink_metadata(&dest)) {
            (_, Err(e)) if e.kind() == ErrorKind::NotFound => {}
            (true, Ok(_)) => bail!("{} already exists. Move it away or choose another output folder", dest.display()),
            (false, Ok(m)) if !m.is_dir() => bail!("{} exists and is not a folder", dest.display()),
            (false, Ok(_)) => {}
            (_, Err(e)) => return Err(e.into()),
        }
        if fs::symlink_metadata(part_path(&dest)).is_ok() {
            bail!("{} is in the way", part_path(&dest).display());
        }
    }
    Ok(())
}

/// Writes a whole file that is in memory under its final name. Nothing is
/// lost by skipping the part file: until the journal claims the file, a
/// resume deletes it under either name.
fn write_small(out: &Path, item: &Item, data: &[u8], sparse: bool, saved: &AtomicU64) -> Result<Written> {
    let (len, crc) = (data.len() as u64, crc32fast::hash(data));
    check_data(item, len, crc)?;
    let dest = out.join(&item.path);
    let mut w = SparseWriter::new(create_file(&dest)?, sparse && item.size >= SPARSE_CHUNK as u64);
    let (f, _, _, skipped) = match w.write(data).and_then(|()| w.finish()) {
        Ok(done) => done,
        Err(e) => {
            // Not a half-written file under the final name.
            fs::remove_file(&dest).ok();
            return Err(e).with_context(|| format!("cannot write {}", dest.display()));
        }
    };
    saved.fetch_add(skipped, Ordering::Relaxed);
    if let Some(t) = item.mtime {
        f.set_modified(t).ok();
    }
    Ok(Written { dest, len, crc, mode: item.mode })
}

fn check_data(item: &Item, len: u64, crc: u32) -> Result<()> {
    if len != item.size {
        bail!("decoded {len} bytes where the archive records {}", item.size);
    }
    if item.crc.is_some_and(|c| c != crc) {
        bail!("{}: the checksum does not match; the archive is damaged", item.path.display());
    }
    Ok(())
}

/// Creates a file that must not exist yet, and its folder if that is missing.
fn create_file(path: &Path) -> Result<File> {
    let open = || OpenOptions::new().write(true).create_new(true).open(path);
    let made = match (open(), path.parent()) {
        (Err(e), Some(parent)) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
            open()
        }
        (made, _) => made,
    };
    match made {
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            bail!("{} appeared while extracting; nothing was overwritten", path.display())
        }
        made => made.with_context(|| format!("cannot create {}", path.display())),
    }
}

struct Written {
    dest: PathBuf,
    len: u64,
    crc: u32,
    mode: Option<u32>,
}

/// The last compressed tar listed. Listing one decodes all of it, and the app
/// opens an archive for the plan, after each changed option, and to extract.
static LISTED: Mutex<Option<(PathBuf, Stamp, format::Listed)>> = Mutex::new(None);

fn list_once(archive: &Path, storage: &Storage, format: Format, reader: crate::storage::Reader) -> Result<format::Listed> {
    let stamp = storage.stamp();
    if let Some((path, s, l)) = &*LISTED.lock().unwrap()
        && path == archive
        && stamp.as_ref() == Some(s)
    {
        return Ok(l.clone());
    }
    let listed = format::list(format, reader, None)?;
    // Unchanged while it was read, too.
    if let Some(s) = stamp.filter(|s| storage.stamp().as_ref() == Some(s)) {
        *LISTED.lock().unwrap() = Some((archive.to_path_buf(), s, listed.clone()));
    }
    Ok(listed)
}

/// Opens the file again by its path and checks it holds what was written,
/// to catch antivirus quarantine or another program changing it.
fn read_back(w: &Written) -> Result<()> {
    let meta = fs::symlink_metadata(&w.dest).with_context(|| {
        format!(
            "{} disappeared after it was written (antivirus software can do this); \
             nothing more was removed from the archive",
            w.dest.display()
        )
    })?;
    if !meta.is_file() || meta.len() != w.len {
        bail!("{} changed after it was written; nothing more was removed from the archive", w.dest.display());
    }
    let mut f = File::open(&w.dest)?;
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if hasher.finalize() != w.crc {
        bail!(
            "{} does not read back as written; nothing more was removed from the archive",
            w.dest.display()
        );
    }
    Ok(())
}

pub fn human(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1000.0 && i < UNITS.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[i]) }
}

/// Test knobs, for debug builds only.
fn debug_env(name: &str) -> Option<u64> {
    if cfg!(debug_assertions) { std::env::var(name).ok()?.parse().ok() } else { None }
}

fn debug_batch_units() -> Option<usize> {
    debug_env("MOLTZIP_BATCH_UNITS").map(|n| n as usize)
}

/// Test knob (debug builds only): `MOLTZIP_CRASH_AT=commit:2` kills the
/// process right after the second batch's journal commit.
fn crash_point(step: &str, batch: usize) {
    if cfg!(debug_assertions)
        && let Ok(v) = std::env::var("MOLTZIP_CRASH_AT")
        && v == format!("{step}:{batch}")
    {
        std::process::exit(99);
    }
}

/// `MOLTZIP_TIMING=1` prints how long each phase took, to stderr.
struct Timer {
    on: bool,
    last: std::time::Instant,
}

/// Time per step of a stream, summed over the run, for `MOLTZIP_TIMING`.
static STEPS: Mutex<Vec<(&str, std::time::Duration)>> = Mutex::new(Vec::new());

fn timed<T>(step: &'static str, f: impl FnOnce() -> T) -> T {
    let start = std::time::Instant::now();
    let r = f();
    let took = start.elapsed();
    let mut steps = STEPS.lock().unwrap();
    match steps.iter_mut().find(|s| s.0 == step) {
        Some(s) => s.1 += took,
        None => steps.push((step, took)),
    }
    r
}

impl Timer {
    fn new() -> Self {
        Self { on: std::env::var_os("MOLTZIP_TIMING").is_some(), last: std::time::Instant::now() }
    }

    fn mark(&mut self, phase: &str) {
        if self.on {
            eprintln!("[timing] {phase}: {:.3}s", self.last.elapsed().as_secs_f64());
            for (step, took) in STEPS.lock().unwrap().drain(..) {
                eprintln!("[timing]     {step}: {:.3}s", took.as_secs_f64());
            }
        }
        self.last = std::time::Instant::now();
    }
}