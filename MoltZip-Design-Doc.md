# MoltZip: reverse-engineering HatchZip and the plan for a better in-place extractor

Status: the analysis and plan were written on 2026-12-07. [Part 3](#part-3-what-moltzip-02-does) says what MoltZip 0.2.1 (2026-12-25) actually does; where it differs from Part 2, Part 3 is right.
Source analysed: `https://github.com/xevrion/hatchzip` at commit `941b03a` (version 0.1.14, Rust 2024 edition, about 157,000 lines including tests and fixtures).

Part 1 explains exactly how HatchZip works, taken from its source code and its design documents (`docs/how-it-works.md`, `docs/formats.md`, `AGENTS.md`, `README.md`, `TODO.md`).
Part 2 is the design for MoltZip: what to keep, what to change, and what to add so the new tool is faster, stays lossless, and saves more storage.

The name "MoltZip" is a working name. An animal sheds its old skin when it molts; here the archive is shed as the files come out. Check the name for trademark and package-registry conflicts (crates.io, winget, Homebrew, PyPI, domain) before publishing.

---

## Table of contents

- [Part 1: How HatchZip works](#part-1-how-hatchzip-works)
  - [1. The problem it solves](#1-the-problem-it-solves)
  - [2. The core idea](#2-the-core-idea)
  - [3. Repository layout](#3-repository-layout)
  - [4. Dependencies](#4-dependencies)
  - [5. Core abstractions in code](#5-core-abstractions-in-code)
  - [6. Storage: the only code that shrinks the archive](#6-storage-the-only-code-that-shrinks-the-archive)
  - [7. The saved tail](#7-the-saved-tail)
  - [8. The journal](#8-the-journal)
  - [9. Who owns a journal (anti-tampering)](#9-who-owns-a-journal-anti-tampering)
  - [10. One batch, step by step](#10-one-batch-step-by-step)
  - [11. Crash safety table](#11-crash-safety-table)
  - [12. Freeing space inside one large file (hole punching)](#12-freeing-space-inside-one-large-file-hole-punching)
  - [13. Compressed tar (gz, bz2, xz, zst)](#13-compressed-tar-gz-bz2-xz-zst)
  - [14. Per-format details](#14-per-format-details)
  - [15. The space check](#15-the-space-check)
  - [16. Reading files back](#16-reading-files-back)
  - [17. Damaged entries](#17-damaged-entries)
  - [18. Keep archive, selected entries, replace](#18-keep-archive-selected-entries-replace)
  - [19. Restore](#19-restore)
  - [20. Refused before starting](#20-refused-before-starting)
  - [21. Pack (the reverse direction)](#21-pack-the-reverse-direction)
  - [22. Operating system layer](#22-operating-system-layer)
  - [23. Command line interface](#23-command-line-interface)
  - [24. Desktop app, shell menu, packaging](#24-desktop-app-shell-menu-packaging)
  - [25. Testing strategy](#25-testing-strategy)
  - [26. Known limits and open items](#26-known-limits-and-open-items)
- [Part 2: MoltZip design](#part-2-moltzip-design)
  - [27. Goals](#27-goals)
  - [28. What to keep unchanged](#28-what-to-keep-unchanged)
  - [29. Improvements: freeing more space during extraction](#29-improvements-freeing-more-space-during-extraction)
  - [30. Improvements: saving storage after extraction (lossless)](#30-improvements-saving-storage-after-extraction-lossless)
  - [31. Improvements: speed](#31-improvements-speed)
  - [32. A container format built for in-place extraction](#32-a-container-format-built-for-in-place-extraction)
  - [33. Proposed architecture](#33-proposed-architecture)
  - [34. Roadmap](#34-roadmap)
  - [35. Licensing and naming](#35-licensing-and-naming)
  - [36. Risks](#36-risks)
- [Part 3: What MoltZip 0.2 does](#part-3-what-moltzip-02-does)

---

# Part 1: How HatchZip works

## 1. The problem it solves

A normal extractor reads the archive, writes the output, and only then can the user delete the archive. Just before that deletion the disk holds both. A 180 GB archive that unpacks to 200 GB needs 380 GB free at that moment.

HatchZip deletes the archive gradually while it writes the output. The disk then needs room for the output plus roughly the largest piece it can free at once ("unit"), not output plus archive.

Measured example from the README (Fedora 43, 220 MiB tmpfs with about 50 MB free, 200 MB of data):

| Archive | unzip / 7-Zip | HatchZip |
|---|---|---|
| ZIP, 180 MB | Out of space at file 6 of 21 | Finished, byte-identical |
| 7z, `-ms=20m` (10 solid blocks) | Needs 380 MB | Finished in 0.64 s |
| 7z split into 5 x 40 MB volumes | Needs 380 MB | Finished, peak 210 MB used |
| tar, 200 MB | Needs 400 MB | Finished in 0.12 s |
| 7z, default settings (1 solid block) | Needs 380 MB | Refused before touching anything |

## 2. The core idea

1. Shortening a file from its end works on every OS and filesystem (`ftruncate`, `SetEndOfFile`), including FAT32 and exFAT.
2. Removing bytes from the start or middle needs hole punching (`fallocate(PUNCH_HOLE)` on Linux, `FSCTL_SET_ZERO_DATA` on Windows, `F_PUNCHHOLE` on macOS). FAT32 and exFAT do not support it.
3. So HatchZip models every archive as a list of **units**: byte ranges that decode on their own.
4. Units are extracted in **reverse order** of position (last unit first). After each batch the archive is truncated to the start of the batch's lowest unit.
5. Formats that can only be decoded front to back (`.tar.gz` and friends) are extracted from the front instead, and the consumed prefix is freed with hole punching at **resume points**.
6. Every step is ordered so that a crash at any moment leaves each file either safely on disk or still inside the archive, never neither.

The core invariant, stated in `AGENTS.md`:

> The journal never claims a file before it is durable, and the archive is never truncated past an entry the journal doesn't claim.

Unit per format:

| Format | Unit | Layout |
|---|---|---|
| ZIP | One entry (local header plus data) | Entries, then central directory (index) at the end. An SFX stub may precede |
| 7z | One solid block, or one file in non-solid | 32-byte signature header, packed blocks, header (index) at the end |
| tar | One entry incl. long-name/pax records before it | Records in order, then zero blocks; no index |
| `.tar.gz/.bz2/.xz/.zst` | Whole archive as one unit, extracted from the front | One compressed stream holding a tar |
| RAR | One file from its first header; solid RAR is one unit (keep-archive only) | Headers and data in order, possibly over volumes; no index |
| 7z directories and empty files | One extra unit starting where the header starts | Done first; truncating it frees only the header, already saved |

## 3. Repository layout

Cargo workspace, `resolver = "3"`, members `crates/core`, `crates/cli`, `crates/shell`, `crates/gui`. Excluded: `fuzz`, `android/probe/native`.

```
crates/
  core/            hatchzip-core: the engine (library, published on crates.io)
    src/
      lib.rs
      engine.rs            (6,373 lines) plans and runs extraction for every format
      journal.rs           (1,295) crash-safety state, versions 2..11, stub 1000
      session.rs           (1,600) what front ends call: locate, open, check_output, ...
      chosen.rs            (348)   per-user profile records ("whose journal is this")
      listing.rs           (601)   checks for callers that only have an index (no archive on disk)
      replace.rs           (541)   --replace / --skip-existing / keep both
      restore.rs           (444)   turn a half-extracted archive back into a normal one
      sfv.rs               (574)   .sfv volume verification
      folders.rs, fsutil.rs
      archive/
        mod.rs             Format, Worker, Sink, Unit, Item, open(), sniff(), safe_path()
        storage.rs         joins volumes, truncates, punches, protects kept archives
        zip.rs             (2,234) ZIP, ZIP64, SFX, native split ZIP (.z01..)
        sevenz.rs          (1,401) 7z via sevenz-rust2
        lzma2.rs           (820)   LZMA2 chunk walker (restart point finder, report only)
        tar.rs             plain tar
        targz.rs           tar parser TarStream + gzip walker
        resumable.rs       (976)   resumable deflate via zlib C API (inflatePrime etc.)
        tarbz2.rs          bzip2 block-boundary finder and walker
        xz.rs, tarxz.rs    xz container parsed from the end, per-block decoding
        tarzst.rs          zstd frame walker
        rar.rs, rar/crypt.rs   RAR 4/5 header parser, header decryption; UnRAR decodes
        fixtures/          small real archives for unit tests
      pack/
        mod.rs             pack planning
        writer.rs          own ZIP writer (offset control, ZIP64, patching headers)
        journal.rs         pack journal
        remove.rs          (2,519) --remove-sources
      platform/
        mod.rs, linux.rs, macos.rs, unix.rs, windows.rs (1,874)
  cli/             hatchzip binary (clap): main.rs (2,589), cli.rs, json.rs
    tests/         end-to-end tests: extract, formats, streaming, targz, tarxz,
                   tarbz2, tarzst, rar, restore, keep, only, replace, damaged,
                   pack, pack_remove, journal, layout, nested, ...
  gui/             Slint desktop app (not published)
  shell/           right-click menu registration for Windows/macOS/Linux
fuzz/              cargo-fuzz targets: zip, sevenz, tar, targz, rar, sniff
android/probe/     experiment: what Android storage allows (fd checks, dir checks)
packaging/         Inno Setup, MSI, dmg, deb/rpm, AppImage, flatpak, snap, scoop,
                   chocolatey, nix, pypi
scripts/pull-the-plug/   real-machine kill / power-cut test harness
site/              static website (hatchzip.dev) incl. a space calculator (space.js)
skills/hatchzip/SKILL.md agent skill for AI coding agents
docs/how-it-works.md, docs/formats.md
```

Coding rules (`AGENTS.md`): Rust toolchain pinned (1.95, MSRV for `File::try_lock`), `clippy -D warnings`, `anyhow` with context, no `cfg(target_os)` outside `platform/`, every number in docs must be measured, never run `extract` on an archive you cannot recreate.

## 4. Dependencies

Core (`crates/core/Cargo.toml`):

| Crate | Use |
|---|---|
| `zip` 9 | ZIP reading |
| `sevenz-rust2` 0.25 | 7z decoding (features: aes256, bzip2, brotli, deflate, lz4, ppmd, zstd) |
| `lzma-rust2` 0.25 | LZMA2, BCJ and delta filters for xz |
| `flate2` (zlib-rs backend), `libz-rs-sys` 0.6 | deflate; the raw C API for resumable inflate |
| `bzip2` 0.6 (pure-Rust `libbz2-rs-sys`) | bzip2 |
| `zstd` 0.14 | zstd frames |
| `tar` 0.4 | tar parsing for plain tar |
| `crc32fast` | CRC-32 (hardware accelerated) |
| `rayon` | parallel unit decoding |
| `fs4` | free space queries |
| `unicode-normalization` | case and normalization checks |
| `serde`, `serde_json` | journal and JSON output |
| `unrar-ng-sys` =0.7.7 (optional, `rar` feature) | UnRAR 7.21 C++ decoder |
| `aes`, `cbc`, `pbkdf2`, `sha2` (optional) | RAR header decryption |
| `libc` (unix), `windows-sys` (windows) | system calls |

CLI: `clap` 4 (derive, env), `clap_complete`, `clap_mangen`, `ctrlc`, `indicatif`, `rpassword`, `anstream`, `time`.
GUI: `slint` ~1.18 (winit backend, femtovg and software renderers), `rfd` (file dialogs), `open`, `sys-locale`, `png`, `objc2*` (macOS drag and drop), `windows` 0.62 (OLE drag and drop).
Shell: `winreg`.

Release profile: `lto = "thin"`, `codegen-units = 1`, `strip = true`. `deny.toml` fails CI if any HTTP, TLS or socket crate enters the tree (the tool has no network code by policy).

## 5. Core abstractions in code

From `crates/core/src/archive/mod.rs`:

```rust
pub enum Kind { File, Dir, Symlink, HardLink(PathBuf) }

pub struct Item {
    pub path: PathBuf,
    pub size: u64,
    pub kind: Kind,
    pub mode: Option<u32>,
    pub mtime: Option<SystemTime>,
}

pub struct Unit {
    pub start: u64,        // archive is truncated to this once the unit commits
    pub key: usize,        // format's own handle: ZIP entry index, 7z block...
    pub items: Vec<Item>,
    pub encrypted: bool,
}

pub trait Format: Send + Sync {
    fn worker(&self, threads: u32) -> Result<Box<dyn Worker + '_>>;
    fn stream(&self, unit: &Unit) -> Result<Option<Stream>>;     // large single file, resumable
    fn solid(&self) -> Option<&dyn SolidStream>;                 // compressed tar
    fn serial(&self) -> bool;                                    // RAR: one thread, walk forward
    fn refuses_in_place(&self) -> Option<String>;
    fn restarts(&self, unit: &Unit, budget: &mut lzma2::Budget) -> Option<BlockRestarts>;
    fn damage_proof(&self, unit: &Unit) -> Option<Proof>;
    fn password_check(&self) -> PasswordCheck;
    fn settle_password(&self, unit: &Unit, limit: u64);
    fn prove_password(&self) -> Result<()>;
}

pub trait Worker { fn extract(&mut self, unit: &Unit, sink: &mut dyn Sink) -> Result<()>; }
pub trait Sink   { fn item(&mut self, item: &Item, data: &mut dyn Read) -> Result<()>; }

pub struct Stream { data_start: u64, packed: u64, codec: Codec /* Stored | Deflate */, crc: Option<u32> }

pub trait SolidStream { fn walk(&self, from: Option<&Resume>) -> Result<Box<dyn SolidWalker>>; ... }
pub trait SolidWalker { fn next(&mut self, max: usize) -> Result<Event>; fn point(&self) -> Result<Resume>; fn point_byte(&self) -> Option<u64>; }

pub struct Opened { name: &'static str, format: Box<dyn Format>, units: Vec<Unit>, tail_start: u64 }
```

Format detection (`sniff`, `detect`) uses magic bytes plus the file name; a gzip/bzip2/xz/zstd file is only accepted if it actually holds a tar. `nested_kind` decides whether an extracted file is itself an archive (extension and signature must agree, so `.jar` and `.docx` are skipped).

`safe_path` normalises entry names and rejects traversal (`..`, absolute paths, drive letters).

Engine constants (`engine.rs`):

| Constant | Value | Meaning |
|---|---|---|
| `BATCH_MAX_UNITS` | 512 | Max units per batch |
| `BATCH_MAX_BYTES` | 2 GiB | Max output per batch |
| `BUF_SIZE` | 1 MiB | Read buffer |
| `STREAM_STEP` | 256 MiB | Output between resume points |
| Stream threshold | 512 MiB | A single file at least this big may be streamed |
| `MAX_SYMLINK` | 64 KiB | Max symlink target |
| `MAX_DAMAGED` | 100,000 | Max damaged entries recorded |
| `MAX_CASE_FOLDERS` | 1000 | Max folders with case-only name clashes |
| Damage read piece | 1 KiB | Read size while going past damage |

## 6. Storage: the only code that shrinks the archive

`archive/storage.rs`:

- `Storage` joins all volumes (`game.7z.001`, `.002`, ...; `.z01..zip`; RAR `.partN.rar` or `.rar/.r00`) into one logical byte range. Each `Part` stores `path`, `start` (offset in the joined range) and original `len`.
- The first part stays open and locked for the whole run, so two runs cannot eat the same archive. On Windows locking is done with the share mode, because byte-range locks are mandatory there and blocked HatchZip's own reader threads.
- `set_len` / `cut_to(len)`: deletes every volume wholly past `len` and shortens the one `len` falls in.
- `punch(from, to)`: hole-punch a range; returns whether it really freed space.
- `protect()`: used for `--keep-archive`. After it, truncating, punching, writing and deleting all refuse. A bug elsewhere cannot destroy a kept archive.
- `Reader`: serves live volumes below the tail offset and the saved tail above it. Regions already truncated away read as **zeros**, not errors. This matters: the zip crate scans backwards for its end record and would fail ("No CDFH found") on errors; tar stops at zeros like an end-of-archive marker.
- `Reads` counts bytes read (for progress) and `gaps`: reads answered with zeros because a volume vanished or the OS failed a read. A decoding failure after a gap is reported as a failed read, never as damage.
- Volume naming helpers: `first_volume`, `volume_path`, `is_split_zip`, `split_zip_segment`, RAR old/new naming (`.r00` style ends at `.z99`; a `.zNN` is a RAR volume only next to its `.rar` and `.y99`).

## 7. The saved tail

ZIP and 7z keep their index at the end, which is the first thing truncation removes. Before anything is truncated, everything after the last unit's data (the "tail") is copied to `<archive>.hatchzip-tail`, with its CRC-32 stored in the journal. For tar the tail is the closing zero blocks. RAR needs no tail (every volume carries its own headers).

From then on all parsing goes through `storage::Reader`, so the format library sees the archive exactly as it was.

## 8. The journal

`<archive>.hatchzip` is JSON, replaced atomically every time: write `<archive>.hatchzip.tmp`, flush, rename over the old one, flush the directory. Anything already at the temp name is removed first (removing a link, never its target), and the file is created only where nothing exists, never through a link. The tail uses the same pattern.

Fields:

| Field | Meaning |
|---|---|
| `format` | `zip`, `split-zip`, `7z`, `tar`, `tar.gz`, `tar.bz2`, `tar.xz`, `tar.zst`, `rar` |
| `parts` | Every volume with its original length (resume checks what is left is an untouched prefix) |
| `tail_start`, `tail_crc` | Where the saved tail belongs and its checksum |
| `output` | Output folder (a resume cannot be pointed elsewhere) |
| `total_size` | For progress |
| `committed_len` | Archive length after the last commit. Every unit starting at or past it is done |
| `links` | Symlinks and hard links to create at the very end |
| `resume` | While streaming a large file: unit, bytes flushed, bit offset to restart decoding, CRC so far. For compressed tar also `stream` (decoder and tar parser state, tagged gzip/bzip2/xz/zstd) |
| `done` | Every unit extracted; only removal of the archive and links remain |
| `keep` | Extraction keeps the archive |
| `case_folders`, `case_beyond_ascii` | Folders where names differ only in case; re-checked on resume |
| `replace` (+ `moved`, `keep`, `both`) | Replace-existing state |
| `folders` | Count and CRC of `<archive>.hatchzip-folders` (folder modes and times) |
| `folders_left` | Links made; only folders and cleanup remain |
| `only` | Selected paths (always with `keep`) |
| `skip_damaged`, `damaged` | Going past damage, and the list of damaged entries |
| `shared` | Extraction that puts a pack back into a folder the user owns |
| `restoring` | Bytes a restore will overwrite, for undo |

Versioning is used as a safety lock: each feature that an older build would mishandle bumps the version so older builds refuse the journal instead of doing damage. Version 3 is the base; 4 keep; 5 replace; 6 replace choices; 7 case folders; 8 folders; 9 only; 10 skip-damaged; 11 shared. Version 1000 is a stub left at `<stem>.zip.hatchzip` during a native split ZIP so old builds do not extract the last part alone.

There is no "done" counter: units start at distinct offsets, so `committed_len` alone says which are finished.

## 9. Who owns a journal (anti-tampering)

A journal and tail are plain files next to the archive, so whoever supplied the archive could supply a malicious journal that makes a "resume" delete the user's own files. Defence (`chosen.rs`): each extraction also records the archive and output folder in the user's profile (`%LOCALAPPDATA%\HatchZip`, `~/Library/Application Support/HatchZip`, `$XDG_STATE_HOME/hatchzip`). A resume or restore uses a journal only when that record matches. An extraction that cannot be recorded is not started. The record is removed when the extraction completes or is restored. A journal can only name the archive's own volumes (none a link) and links inside the output folder. An archive containing entries named like progress files (`.hatchzip`, `.hatchzip-tail`, `.hatchzip-folders`, `.hatchzip-part`, ...) is refused.

## 10. One batch, step by step

1. **Choose the batch.** From the next uncommitted unit, take units while their extracted size fits in free space right now minus `--keep-free` (default 2 GB). Max 512 units and 2 GB.
2. **Extract in parallel** (rayon). Each file is written to `<name>.hatchzip-part`, created only where nothing exists, never through a link. Decoders verify CRCs; the written size is checked against the declared size. Finished part files are renamed to their real names. Links are only recorded.
3. **Flush.** Linux: one `syncfs`. macOS: `F_FULLFSYNC` per file. Windows: `FlushFileBuffers` per file; folders cannot be flushed, so a rename flushes the entry itself unless the volume is NTFS/ReFS, where the journal save orders it.
4. **Read back.** Each file must be at its path, a regular file, right length, and its CRC-32 re-read from disk must equal the CRC-32 of the bytes written (see section 16).
5. **Commit.** Journal gets new `committed_len` and the batch's links.
6. **Truncate.** Archive shortened to `committed_len`.

At the end: create links, then set folder permissions and times (deepest first, without following links), then delete what is left of the archive (an SFX stub or the 7z signature header), then side files (journal first, then tail and folder list).

## 11. Crash safety table

| Interrupted during | State on disk | Resume does |
|---|---|---|
| Choosing / extracting / flushing / read back | Part files or finished files not in journal, archive intact | Deletes them (they are HatchZip's) and redoes the batch |
| Committing | Atomic rename happened or not | One of the rows above/below |
| Truncating | Journal lists batch, archive longer than `committed_len` | Finishes the truncation, continues |
| Creating links | All units committed | Recreates links left; stops with a list if something blocks one |
| Setting folders | Links made | Sets every saved folder again |
| Deleting archive and side files | Archive gone, journal present | Finishes links, folders, removes side files |

Tests kill the process after steps 3 and 5 at many positions for every format, resume, and compare output byte for byte.

## 12. Freeing space inside one large file (hole punching)

Without this, a single 30 GB file needs 30 GB free before any archive bytes can go. Where the filesystem can punch holes, a unit holding one file of at least 512 MiB (stored or deflated ZIP entry, any regular tar entry, stored RAR file in one volume) is **streamed** when it does not fit whole:

1. Write to `<name>.hatchzip-part`. Every 256 MiB of output, at the next point where decoding can restart:
2. Flush the part file and its folders, read back what was written since the last point.
3. Journal the resume point: output length, the **bit** offset in the archive where decoding restarts, and CRC-32 so far.
4. Punch the archive from the start of the file's data up to the byte holding that bit. The local header or tar header is never punched, so the archive still parses on resume.

Restart points: stored data restarts at any byte. Deflate restarts at any block boundary using the zlib `zran.c` technique: `inflatePrime` (sub-byte bits), `inflateSetDictionary` (32 KiB window), `Z_BLOCK`. The 32 KiB window is not stored in the journal: it is the last 32 KiB of the flushed part file.

Hole-punch support is detected by punching a 1 MiB scratch file next to the archive and measuring that its allocation dropped (a call can succeed without freeing anything).

Rule: **the archive is never punched past the last durable resume point**, and a point is only durable once the output it vouches for is flushed.

| Interrupted | State | Resume |
|---|---|---|
| Before first point journaled | Part file, nothing punched | Delete it, start the file over |
| After flush, before journal write | Part file past the previous point | Cut part file back to previous point, decode from there |
| After journal write, before or after punch | Point durable | Cut part file to the point, decode from it |
| After rename, before commit | File has real name | Rename back, continue from the point |

Limitation: zlib-ng and zlib-rs level 1 write one huge deflate block, so there is no restart point inside it.

## 13. Compressed tar (gz, bz2, xz, zst)

The whole archive is one unit, extracted front to back. Compressed bytes behind the decoder are punched at resume points. All four share one tar parser (`targz::TarStream`, driven through a `Feed` trait), with a different walker per codec.

Before anything is touched, HatchZip **decodes the whole stream once** to verify every checksum and to measure the space plan; then it decodes again to extract. Damage is refused with the archive untouched.

Resume points (every 256 MiB of output at the next possible point):

| Codec | Possible point | State stored |
|---|---|---|
| gzip | Any deflate block boundary, or a gzip member start | Bit offset, member CRC and length so far, last 32 KiB window (stored in the journal as 64 KiB hex, because it spans several files) |
| bzip2 | CRC-checked block boundary (any bit) or byte-aligned stream start | Stream level, combined CRC, whether at a stream header |
| xz | Start of an xz block | Which block |
| zstd | Start of a zstd frame | Frame count |

Plus, for every codec: offset in the tar and where in the tar the point falls (between entries, inside file data with `resume.written`, inside padding, past end marker).

Punch overlap: each punch starts one filesystem block (Linux) or 64 KiB (macOS, Windows/NTFS) before the previous end, to cover blocks a filesystem left when rounding inwards.

bzip2 trick: bzip2 has no index and block signatures can start at any bit. The decoder looks up each 2-byte pair at even offsets in a table of pairs either signature contains at any alignment; only candidates are tested bit by bit, and accepted only if a synthetic one-block stream decodes and the block CRC verifies.

xz: the container is parsed from its end (footer, index, block headers). Each block gets a fresh filter chain (LZMA2 plus optional BCJ/delta) over a source limited to that block. A single-block file (`xz -T1`) and `--check=none` are refused in place (extract with `--keep-archive`). SHA-256 checks, unknown filters, concatenated streams and dictionaries over 1 GiB are refused.

zstd: frame structure walked first, every frame's XXH64 verified. The plain `zstd` CLI writes one frame even with `-T0`, so most `.tar.zst` files are refused in place; `pzstd` writes many frames and works. Dictionaries and windows over 1 GiB are refused.

Measured cost: a 578.9 MB `.tar.bz2` on Windows: `bzip2 -dc` 29.0 s, Windows tar 31.8 s, `hatchzip check` 35.5 s, `hatchzip extract` 77.1 s (decoded twice), 7-Zip (multi-core bzip2) 18.4 s. This is a clear speed target for MoltZip (section 31).

## 14. Per-format details

**ZIP.** Read with the `zip` crate. Names are read from the central directory itself (the crate keeps only the last of duplicate names). Overlapping entries (zip-bomb technique) are refused, since truncating one would destroy another. More than eight end records, or more than one that forms a valid index, are refused for in-place extraction (a comment can hide a fake end record). Passwords: ZipCrypto and AES, proven on one entry before anything is deleted, never saved.

**Native split ZIP** (`.z01, .z02, ..., .zip`). Offsets are (disk, offset) pairs. The zip crate cannot read this, so HatchZip parses the end records itself, maps every offset into the joined parts, verifies every local header against the index (catches a part from another copy), and hands the crate a rewritten index for the joined parts. `restore` writes a new `.zip` holding only the index when the original `.zip` is gone.

**7z.** `sevenz-rust2` `BlockDecoder` decodes one folder from HatchZip's `Read + Seek`. Supported coders: LZMA, LZMA2, BCJ, BCJ2, ARM64, Delta, bzip2, Deflate, PPMd, Zstandard, LZ4, Brotli, AES. Any other coder is refused before extraction. A solid block is freed only when all of it is out. `lzma2.rs` walks LZMA2 chunk headers to find dictionary-reset chunks (control byte `0xE0..0xFF` or `0x01`), which are restart points; `check` reports them for blocks of 512 MiB or more, within a one-second time budget. Extraction does not use them yet.

**tar.** Per entry. Long names, pax headers, symlinks and hard links supported. pax global headers (from `git archive`) are skipped. Devices, FIFOs and sparse entries refused.

**RAR** (behind `rar` feature). Headers of RAR 4 and RAR 5 parsed in Rust, including header checksums and encrypted headers (`-hp`): RAR 5 uses AES-256-CBC with PBKDF2-HMAC-SHA256, RAR 4 AES-128-CBC with RAR 3's SHA-1 key derivation (2^18 rounds, including a RAR 2.9 quirk for passwords of 29+ characters). UnRAR (C++) only decodes, driven through its C interface on a helper thread with a bounded channel, one handle at a time (UnRAR uses globals). Every file is a unit starting at its first header; a split file belongs to the volume it starts in. Solid RAR only with `--keep-archive` (UnRAR cannot save its state). RAR 5 password proven via the 64-bit check value; RAR 4 by decoding the smallest encrypted file. Names are compared with UnRAR's own listing before the first run.

**Byte-split sets** (`.001`, `.002`). Handled entirely by `Storage`. A unit may span two volumes. An `.sfv` next to the archive is verified first.

## 15. The space check

Before anything is written, HatchZip replays the whole extraction one unit at a time: add each unit's files (each rounded up to 4 KiB), subtract the unit's archive span, plus the saved tail at the start. The peak of that running total is the free space needed; the run refuses to start unless free space is at least that plus `--keep-free`.

A streamable unit counts at most one step (256 MiB) plus a 1 MiB read buffer, plus what a filesystem may keep allocated at each end of a punched range (64 KiB; 1 MiB on NTFS; 16 MiB on ZFS; 128 MiB on btrfs), plus how far output outgrows compressed data.

If the output is on another disk, freeing the archive does not help, and the check says so. If something else fills the disk mid-run, HatchZip stops before the next unit, saves progress and says how much to free. Exit status 3.

`listing.rs` exposes the same checks and the same plan for callers that only have an index (for example a tool that read a ZIP central directory over HTTP: "HatchZip Link").

## 16. Reading files back

After the flush and before the commit, every file of the batch is reopened by path (not through the write handle, which would still reach a file that was removed or replaced) and read to the end; its CRC-32 must match the CRC-32 of the bytes handed to it during writing. This catches antivirus quarantine, sync tools moving files, and bad writes, before the only other copy (the archive bytes) is cut.

On Windows, sharing and lock violations (errors 32, 33) are retried after 100, 200, 400, 600, 700 ms. Errors 225/226 (`ERROR_VIRUS_INFECTED`/`DELETED`) get an antivirus-specific message. `HATCHZIP_NO_READ_BACK=1` disables it (troubleshooting only, warns on every run).

Measured cost on Apple M6, page cache: 8 x 512 MiB stored ZIP: 0.89 s without, 0.94 s with; 20,000 x 8 KiB files: about 80 s either way (dominated by per-file flushing, which is a speed target, see section 31).

## 17. Damaged entries

Default: an entry whose data does not decode stops the run. Everything below it stays in the archive; progress is saved.

`--skip-damaged` goes past damage: the bytes that decoded are saved as `<name>.damaged` (never under the real name), the unit commits, and the list is written to `hatchzip-damaged-entries.txt`. Exit status 6. Rules:

- Only formats and methods whose decoders reliably report damage count (`Format::damage_proof`): ZIP stored/deflate, 7z LZMA/LZMA2/bzip2/Deflate/PPMd/stored. Not zstd/brotli/lz4 (they can refuse valid data), not encrypted entries, not compressed tar (verified whole beforehand), not RAR.
- A failure counts only when a second decoding fails the same way at the same byte with the same CRC.
- A solid 7z block whose file only fails its CRC is decoded on; a decoder failure loses the rest of that block.
- While going past damage every unit decodes on one thread, 1 KiB at a time.

## 18. Keep archive, selected entries, replace

- `--keep-archive`: same engine, but `Storage::protect()` is called, step 6 is skipped, nothing is streamed or punched, read back checks length only, space check counts every file. Journal version 4.
- `--only <path>`: extract a subset; always implies keep. Units with nothing selected are dropped; mixed units (solid blocks) are decoded whole and unselected entries are read and discarded (checksums still verified).
- `--replace` / `--skip-existing`: existing files are renamed into `<output>/.hatchzip-replaced/` (same filesystem, no data copied), renames flushed, journal records `moved`, then extraction runs as if the folder were empty. At the end kept files go back, the folder is deleted. GUI offers Replace / Skip / Keep both (`name (2).ext`).

## 19. Restore

`hatchzip restore` turns a half-extracted archive back into a normal archive holding exactly the entries not yet extracted. What remains is the first `committed_len` bytes of the original, untouched, so only a new index is appended:

| Format | Restore writes |
|---|---|
| ZIP | Saved central directory records of the entries left, then end records (ZIP64 if needed) |
| 7z | New header for the remaining blocks (via sevenz-rust2's writer) plus a patched signature header |
| tar | Entries for hard links whose targets remain, then two zero blocks |
| RAR | End-of-archive header in the last remaining volume |
| Native split ZIP | Index appended to the `.zip`, or a new `.zip` holding only the index |

Steps: undo an interrupted restore; finish pending truncation; build the new index in memory (refuse here if needed); delete uncommitted output; save the journal with `restoring` (bytes to be overwritten); append the index and flush; overwrite the changed bytes (7z signature header) and flush; reopen and verify the listing; move replaced files back; delete journal then tail. Refused when a resume point is in force (a file with holes cannot be put back).

## 20. Refused before starting

Everything that can be refused is refused while the archive is untouched:

- Paths escaping the output folder, absolute ZIP paths, drive letters.
- Duplicate paths; names that differ only in case unless the destination filesystem is known to keep them apart (btrfs, ext4/f2fs/tmpfs without casefold, XFS without ASCII-CI, case-sensitive APFS/HFS+ with ASCII names only); Windows always refuses.
- A file or link where another entry needs a folder (link-traversal attacks).
- Overlapping ZIP entries; more than one valid ZIP index.
- tar device files, FIFOs, sparse files; 7z anti-items.
- Damage in compressed tar streams; trailing data; header records over 1 MiB.
- Windows reserved names (`CON`, `NUL`, ...), trailing dots and spaces, forbidden characters.
- Anything already at the path of an entry (unless `--replace`), and anything at `<name>.hatchzip-part`.
- An archive or volume with another hard link (truncating would empty the other name), unless kept.
- Entry names ending in HatchZip's own progress suffixes.
- Encrypted entries without the right password.

## 21. Pack (the reverse direction)

`hatchzip pack <folder> --keep-source | --remove-sources` writes a ZIP with HatchZip's own writer (`pack/writer.rs`), because removing sources needs control over offsets, cutting back to a committed length, and writing the central directory from a journal. Local headers are patched with CRC and sizes after the data, so no data descriptors are used. Deflate output larger than the input is rewritten stored. ZIP64 is used when needed. Times go in the extended timestamp (1970 to 2038) or the NTFS field.

`--remove-sources` mirrors extraction's invariant: a source file is removed only after its compressed bytes are in the archive, flushed, read back, decoded and compared **byte for byte** with the file re-read from disk, and the journal recording them is flushed. Requires typing the folder's name. Refuses: archive on another drive, network/FUSE/FAT/exFAT folders, non-NTFS/ReFS on Windows, iCloud/OneDrive folders, hard-linked files, files with metadata a ZIP cannot hold (xattrs, ACLs, flags, ADS) unless `--drop-metadata`, sparse/compressed files unless `--allow-sparse`. `pack --restore` and `pack --finish` stop a pack in two different ways.

## 22. Operating system layer

All OS differences live in `crates/core/src/platform/`:

| | Linux | macOS | Windows |
|---|---|---|---|
| Flush a batch | one `syncfs` | `F_FULLFSYNC` per file | `FlushFileBuffers` per file |
| Flush a directory | `fsync` on dir | `fsync` on dir | not possible; NTFS journals renames |
| Same-disk check | device ID | device ID | volume prefix of canonical path |
| Hole punch | `fallocate(PUNCH_HOLE)` | `F_PUNCHHOLE` | `FSCTL_SET_SPARSE` + `FSCTL_SET_ZERO_DATA` (64 KiB units) |
| No-replace rename | `renameat2(RENAME_NOREPLACE)` | `renamex_np(RENAME_EXCL)` | `MoveFileExW` without replace |
| Unix permissions | restored (no setuid/setgid/sticky) | same | ignored |
| Symlinks | created | created | written as a small text file with the target (as Git without developer mode) |
| Hard links | created, or copied on FAT/exFAT | same | same |
| Long paths | n/a | n/a | raw `\\?\` verbatim paths, over 260 characters tested |

## 23. Command line interface

Binary `hatchzip` (alias `hz` in packages). Commands:

| Command | Purpose |
|---|---|
| `extract` / `x <archive...>` | Extract in place, removing the archive progressively |
| `check <archive...> [--json] [--keep-archive]` | Space plan, changes nothing |
| `list <archive...> [--json]` | Entries with sizes |
| `test <archive...>` | Decode everything, verify checksums, write nothing |
| `restore <archive> [-o dir]` | Turn a half-extracted archive back into a normal one |
| `pack <folder> --keep-source / --remove-sources` | Make a ZIP; options `--level`, `--store`, `--check`, `--restore`, `--finish`, `--into`, `--keep-hard-links`, `--drop-metadata`, `--allow-sparse` |
| `completions <shell>`, `man` | Shell completion script, roff man page |

Extract options: `-o/--output`, `--keep-archive`, `--only`, `--replace`, `--skip-existing`, `--keep-free <size>` (default 2GB), `--verify-first`, `--skip-damaged`, `-y/--yes`, `--nested`, `-q/--quiet`, `--password` or `HATCHZIP_PASSWORD`.

Exit codes: 0 success; 1 failure (progress saved); 2 bad command line; 3 not enough space; 4 damaged archive; 5 password missing or wrong; 6 completed but went past damaged entries; 130 paused with Ctrl+C.

JSON envelope (`list --json`, `check --json`):

```json
{
  "version": 1,
  "archives": [
    {
      "archive_path": "game.zip",
      "state": "fresh",
      "format": "zip",
      "archive_size_bytes": 123456,
      "entry_count": 1,
      "remaining_uncompressed_size_bytes": 4096,
      "entries": [ { "path": "readme.txt", "kind": "file", "size_bytes": 4096,
                     "mode": null, "modified_at": null, "encrypted": false,
                     "hard_link_target": null } ],
      "error": null
    }
  ]
}
```

`check --json` replaces `entries` with `space_plan` (`needed_bytes`, `available_bytes`, `reserved_bytes`, `fits_in_place`, `fits_with_archive_kept`, `in_place_refusal_reason`) and adds `damaged_entries` and `solid_blocks` (restart point report).

Progress files next to the archive: `X.hatchzip` (journal), `X.hatchzip-tail`, `X.hatchzip-folders`; per output file `name.hatchzip-part`; pack uses `X.hatchzip-pack`, `X.hatchzip-packing`, `X.hatchzip-pack-part`.

Debug-only test knobs: `HATCHZIP_FREE`, `HATCHZIP_NO_PUNCH`, `HATCHZIP_EXPECT_PUNCH`, `HATCHZIP_CRASH_AT`, `HATCHZIP_PACK_CRASH_AFTER`, `HATCHZIP_PACK_ZIP64`, `HATCHZIP_PACK_TOUCH`, `HATCHZIP_APPEAR`, `HATCHZIP_PACK_FAIL_SAVE`.

## 24. Desktop app, shell menu, packaging

- **GUI** (`crates/gui`): Slint (native, no web view; software renderer fallback when OpenGL fails). Open an archive, browse a folder tree with sizes, see the space plan, extract, extract selected, drag rows out to Explorer/Finder (Windows extracts to a temp folder on drop, up to 1 GB; macOS uses file promises), task windows with progress/speed/ETA/pause/resume, password dialog, restore, settings (language, theme, after-extract action, remove-archive toggle, verify first, reserved space, default destination, existing-file policy, shell integration). Seven languages via `@tr()` catalogs. Settings in `%APPDATA%\HatchZip\settings.json` and equivalents.
- **Shell** (`crates/shell`): Windows registry submenu (per user, no admin), macOS Finder Quick Actions in `~/Library/Services`, Linux Dolphin service menus, GNOME Files scripts, Nemo actions, Thunar custom actions.
- **Packaging**: Inno Setup installer and MSI (Windows), signed and notarised DMG (macOS), deb, rpm, AppImage, Flatpak, Snap, Scoop, Chocolatey, Nix, Homebrew tap, PyPI wheel, crates.io, `install.sh` / `install.ps1` with SHA-256 checks, GitHub build attestations. Windows signing planned via SignPath.

## 25. Testing strategy

- More than 130 tests run on Linux, macOS and Windows CI.
- **Crash tests**: kill the process at every commit point, resume, compare output byte for byte (`extract.rs`, `formats.rs`, `streaming.rs`, `targz.rs`, `tarxz.rs`, `tarbz2.rs`, `tarzst.rs`, `rar.rs`, `restore.rs`, `pack_remove.rs`).
- **Space really freed**: CI fails if ext4, APFS or NTFS do not give the space back.
- **Hostile archives**: traversal, overlap, duplicates, bad CRCs, truncation, wrong passwords, planted journals.
- **Real tools' archives** as fixtures: 7-Zip 25.01/26.05, 7-Zip ZS, RAR 6.24, GNU tar, gzip, pigz, pzstd, xz, Info-ZIP.
- **Fuzzing**: cargo-fuzz targets for zip, sevenz, tar, targz, rar, sniff.
- **Pull-the-plug** scripts: kill at random moments or wait for a real power cut / pulled USB cable, resume, verify SHA-256 manifest.
- **No-network check** (`.github/scripts/no-network.py`, `deny.toml`).

## 26. Known limits and open items

From `TODO.md` and the docs:

- One huge 7z solid block (7-Zip defaults) cannot be freed until it is fully out. Restart points are reported but not used.
- Single-block `.tar.xz` and single-frame `.tar.zst` (the common case for the `zstd` CLI) are refused in place.
- Solid RAR only with `--keep-archive`; RAR links unsupported; no `restore` for encrypted-name RAR.
- Compressed tars are decoded twice (verify, then extract); bzip2 is single-threaded (77 s vs 7-Zip 18 s in the measured case).
- Per-file flushing makes many small files slow on macOS and Windows (20,000 x 8 KiB at about 2 MB/s).
- No FAT32/exFAT hole punching, so streaming does not free space there.
- Windows: symlinks become text files; no Windows 11 top-level context menu; unsigned binaries.
- Android app, extract-while-downloading, `.dmg` images: not done.
- The second decoding for damage detection still goes through the OS cache.

---

# Part 2: MoltZip design

## 27. Goals

1. **Need less free space during extraction** than HatchZip, especially for the cases it refuses or handles badly: one big 7z solid block, single-block xz, single-frame zstd, solid RAR, FAT32/exFAT.
2. **Use less storage after extraction**, losslessly: the extracted files are bit-for-bit identical to the archive's contents, but they occupy fewer disk blocks (sparse holes, deduplication, filesystem-level transparent compression).
3. **Be faster**: one decoding pass where possible, multi-core decoding of independent blocks, fewer and cheaper flushes, less read-back cost.
4. **Keep HatchZip's safety guarantees exactly**: no file is ever lost, every crash is resumable, everything refusable is refused before the first byte changes.

"Lossless" in this document means: every extracted file's bytes equal the original bytes (verified by CRC-32 or stronger), and metadata the archive stores (mode, mtime, links) is restored. Nothing is ever re-encoded lossily.

## 28. What to keep unchanged

These designs are correct and hard-won; copy them conceptually:

- Units extracted from the end with truncation; compressed streams from the front with punching.
- The batch order: part file, flush, read back, journal commit, truncate. The invariant in section 2.
- Atomic journal writes (tmp, flush, rename, flush dir) and version numbers as a safety lock.
- The saved tail and a reader that returns zeros for truncated regions.
- Profile records to prove a journal belongs to this user (anti-tampering).
- Refusing everything possible before touching the archive.
- `Storage::protect()` for kept archives.
- Read back before cut.
- Second decoding before declaring damage.
- Restore.
- Kill-at-every-step crash tests, real-filesystem space tests, fuzzing.
- All OS differences in one `platform/` module.

## 29. Improvements: freeing more space during extraction

### 29.1 Decoder checkpointing for LZMA/LZMA2 (fixes 7z default solid blocks and single-block xz)

This is the largest gain. HatchZip already uses the trick for deflate: the decoder's "dictionary" is just the last N bytes of output, which are already on disk, so a checkpoint needs only a small state plus the output file. The same holds for LZMA:

- LZMA decoder state = dictionary (the last `dict_size` bytes of output) + range coder (`range`, `code`, 8 bytes) + `state` and 4 repeat distances (about 20 bytes) + probability model (about 14,000 to 30,000 x u16 depending on `lc/lp`, i.e. typically 28 KB to 64 KB) + position in the compressed stream.
- The dictionary can be re-read from the output files already written and flushed (for a solid block spanning many files, the window can cross file boundaries; keep an ordered list of `(file, offset, length)` pieces that make up the last `dict_size` bytes). Alternatively, if `dict_size` is small enough (say up to 64 MiB) store a copy in a side file `X.moltzip-window`, flushed with the checkpoint.
- The probability model and coder state (under 100 KB) are serialized into the journal or a side file with a CRC.

Required work: own LZMA/LZMA2 decoder (or a fork of `lzma-rust2`) that exposes `snapshot()` and `restore()`. LZMA decoding is simple and well documented (`lzma-specification` from the LZMA SDK, public domain). Checkpoints are taken every N MiB of output (for example 256 MiB, as HatchZip's step), only at chunk boundaries for LZMA2 (simpler: the chunk header resets or continues known state).

With this, a 7z created with 7-Zip's defaults (one solid block) can be extracted from the front with the consumed prefix punched, exactly like `.tar.gz`. The 7z header (at the end) is saved first as the tail; the block is the stream; the file list comes from the header. Filters (BCJ x86, ARM64, delta) have tiny states (a few bytes to 256 bytes) and are snapshotted together.

Restriction: BCJ2 (four input streams) needs four stream positions plus its own coder states; supported later.

### 29.2 Decoder checkpointing for zstd (fixes single-frame .tar.zst)

A zstd frame is a sequence of blocks. Inside a frame, a block depends on: the window (last `window_size` bytes of output, again on disk), the three repeat offsets, and the entropy tables (Huffman literals table and FSE tables for literal lengths, match lengths, offsets) when the next block uses "repeat" table mode. Checkpointing at a block boundary therefore needs: compressed offset, repeat offsets (12 bytes), the current tables (a few KB), the XXH64 state (48 bytes), and the window (read back from output, or a side file).

This needs a pure-Rust zstd decoder with exposed state; `ruzstd` (MIT) is a good starting point to fork. Windows over 1 GiB stay refused.

### 29.3 Same for single-block xz

A single xz block is LZMA2 plus optional filters, so 29.1 solves it. The block's CRC-32/CRC-64/SHA-256 state is also snapshotted (CRC states are 4 or 8 bytes; SHA-256 is about 100 bytes, so SHA-256 checks no longer need refusing).

### 29.4 Solid RAR without UnRAR

UnRAR cannot save its state. A clean-room RAR 5 and RAR 4 (v2.9) decoder in Rust can: RAR 5 uses LZ77 with Huffman tables per block plus filters (delta, E8, E8E9, ARM); the state is window + tables + filter list. libarchive (BSD licence) contains readable RAR 5 and RAR 4 decoders that document the format. Writing an independent decoder also removes the UnRAR licence restriction and the C++ build dependency. This is large work; do it after 29.1.

### 29.5 Freeing space on FAT32 and exFAT (no hole punching)

FAT cannot punch holes, but it can **truncate** and it can **split**. For a stream read from the front, MoltZip can move the not-yet-read tail of the archive to the front in large chunks only if there is room, which defeats the purpose. A better option that keeps the guarantee:

- For multi-volume archives (`.7z.001`, `.partN.rar`), delete a whole volume as soon as the stream is past it. This already works for front-to-back streams without punching, and gives space back at volume granularity on FAT.
- For a single file on FAT, offer `--rechunk`: before extraction, when free space allows at least one chunk (say 1 GiB), split the archive file into volume files by copying its **last** chunk into a new file and truncating the original, repeating from the end. Each step needs only one chunk of free space and is crash-safe with a journal (copy, flush, journal, truncate). After this, the archive is a byte-split set and can be freed volume by volume during front-to-back extraction. Cost: one extra read and write of the archive.

### 29.6 Reorder units by size to lower the peak

HatchZip always goes strictly from the end. The peak need is "output so far plus the current unit". For ZIP, any entry whose range is at the current end can be truncated; there is no choice. But with hole punching available, MoltZip can extract a large unit in the middle first and punch it, which can lower the peak when the largest unit is near the end. The space planner can evaluate both strategies (strict truncation order vs punch-first for the largest units) and pick the lower peak. Only enabled where punching is verified.

### 29.7 Smaller resume steps where space is tight

HatchZip uses a fixed 256 MiB stream step. MoltZip should pick the step from the free space: a smaller step (for example 32 MiB) when the disk is nearly full, larger when there is room (fewer flushes). The space plan becomes "output + max(step, largest gap between restart points) + filesystem allocation slack".

## 30. Improvements: saving storage after extraction (lossless)

These change how bytes are laid out on disk, never the bytes themselves. Each is an option, verified by read back, and reported in `check` (projected savings) and at the end (actual savings).

### 30.1 Sparse output (holes for zero runs)

Many large files (VM disks, game data, databases, pre-allocated files) contain long zero runs. When a 64 KiB aligned block of output is all zeros, MoltZip seeks over it instead of writing it, and sets the final length with `set_len`. On NTFS mark the file sparse first (`FSCTL_SET_SPARSE`). Reads return zeros, so the content is identical. Supported on ext4, XFS, btrfs, APFS, NTFS, ReFS, ZFS; on FAT/exFAT it falls back to writing zeros. Also lowers the space the run needs, so the planner counts it when the archive records it (tar sparse entries, which HatchZip refuses today, can then be supported).

### 30.2 Deduplication of identical files

Archives often hold duplicate files (assets, DLLs, node_modules). Detection: same size and same CRC-32 recorded in the archive, then confirmed with a full content hash (BLAKE3) of the extracted file. Action, best first:

1. **Reflink / clone** (copy-on-write): `FICLONE` on btrfs/XFS, `clonefile` on APFS, `FSCTL_DUPLICATE_EXTENTS_TO_FILE` (block cloning) on ReFS and Windows Dev Drive. The files stay independent: editing one does not change the other. This is fully safe and lossless.
2. **Hard link**: only with `--dedupe=hardlink`, because editing one would change the other. Off by default.

Block-level dedup inside files (cloning identical extents across different files) is possible on btrfs/XFS/APFS/ReFS with the same calls on ranges; consider later.

### 30.3 Transparent filesystem compression (`--compact`)

The output stays plain files that every program reads normally, but the filesystem stores them compressed:

| OS / FS | Mechanism |
|---|---|
| Windows NTFS | WOF compression (`FSCTL_SET_EXTERNAL_BACKING` with `WOF_PROVIDER_FILE`, algorithms XPRESS4K/8K/16K or LZX, the same as `compact /c /exe:lzx`) for read-mostly files; or classic NTFS LZNT1 compression (`FSCTL_SET_COMPRESSION`) for files that will be written later |
| macOS APFS/HFS+ | decmpfs / AppleFSCompression (the format `ditto --hfsCompression` writes): LZFSE or zlib in the resource fork, `UF_COMPRESSED` flag |
| Linux btrfs | `chattr +c` or `btrfs property set compression zstd` on the output folder before writing |
| Linux ZFS, bcachefs | dataset or file attribute compression, if enabled |
| ext4, XFS, FAT, exFAT | Not available; skipped with a note |

Rules: compress only files that actually shrink (skip already-compressed media: test the archive's own ratio per entry, or a quick sample); measure on-disk size after writing; read back verifies content. Report projected and real savings. WOF on Windows has a caveat: files become read-only-backed and a write decompresses them; document it.

### 30.4 Lower metadata overhead

Small files waste the rest of their last block. Nothing lossless removes that except filesystem features (btrfs inline extents, NTFS resident files under about 700 bytes). MoltZip should round to the real cluster size (queried per filesystem) in the space plan instead of HatchZip's fixed 4 KiB, which makes the plan more accurate on 64 KiB-cluster exFAT drives.

### 30.5 Keep-archive mode that still saves space

When the user keeps the archive (`--keep-archive`) on a filesystem with cloning, entries stored without compression (ZIP stored, tar) can be **cloned** from the archive file into the output instead of copied, when the data is block-aligned (tar data is 512-byte aligned; clone needs filesystem-block alignment, so this works for tar entries whose data offset happens to be 4 KiB aligned, and for MoltZip's own container, section 32, which aligns data on purpose). Then the archive and the extracted files share blocks: almost zero extra space.

## 31. Improvements: speed

### 31.1 One pass for compressed tar

HatchZip decodes `.tar.gz/.bz2/.xz/.zst` twice: once to verify everything before touching anything, once to extract. MoltZip keeps "nothing is cut before damage would be detected", but does it differently:

- Single pass: extract and verify together, and **only punch behind a point once every checksum covering the data before it has verified**. For xz and zstd this is per block/frame, so the guarantee holds with one pass. For gzip, the CRC covers a whole member; punch only up to the start of a member whose trailer has verified, or (if one huge member) keep the old two-pass behaviour.
- Keep the full pre-pass as `--verify-first` for users who want a damaged download refused before anything is written at all (in the single-pass mode, damage found mid-way stops the run with the unverified part still in the archive, and `restore` can be offered as today).

Expected gain: up to about 2x on compressed tar (77 s vs about 35 s in the measured bzip2 case).

### 31.2 Parallel decoding of independent blocks

bzip2 blocks, xz blocks and zstd frames are independent. Decode several in parallel (rayon), write outputs in order. During the verification pre-pass, record the block boundaries (an index), so the extraction pass can be parallel even for bzip2, whose boundaries are otherwise only found by scanning. 7-Zip did the bzip2 case in 18.4 s vs HatchZip's 77.1 s; a parallel single pass should reach the same range.

For a single big gzip member, parallel decompression is possible with the rapidgzip / pugz technique (speculative decoding from guessed block starts, resolving back-references afterwards). This is an advanced, optional item.

### 31.3 Cheaper flushing for many small files

HatchZip measured 20,000 x 8 KiB files at about 2 MB/s on macOS, almost all of it per-file flushing.

- **macOS**: `F_FULLFSYNC` flushes the whole drive cache, so one call per batch is enough for durability of everything written before it. Do plain `fsync` (or `F_BARRIERFSYNC`) per file, then a single `F_FULLFSYNC` on one file of the batch at the end, before the journal write. This needs a test with real power-cut hardware to confirm, as HatchZip's rules require.
- **Windows**: `FlushFileBuffers` per file is expensive. Options: (a) `NtFlushBuffersFileEx` with `FLUSH_FLAGS_FILE_DATA_SYNC_ONLY` per file (skips metadata), then one flush of the volume handle when running elevated; (b) write small files with `FILE_FLAG_WRITE_THROUGH` and no flush; (c) batch small files and flush them from several threads in parallel (the flushes overlap in the drive queue). Measure each.
- **All OSes**: flush in parallel threads; the drive handles queued flushes much better than a serial loop.

### 31.4 Faster read back

- Compute CRC-32 while writing (already done) and read back with large reads in parallel threads (already partly done).
- Use `BLAKE3` or `xxh3` instead of CRC-32 for the read-back comparison: faster on modern CPUs and much stronger. (Keep CRC-32 for archive-recorded checksums.)
- Skip reading back pages that are provably the same handle and inode only when a filesystem change counter proves nothing touched the file (Windows USN journal, Linux `statx` change time and inode generation). Keep the full read as default; this is an option for trusted environments.

### 31.5 I/O engine

- Linux: `io_uring` for reads of the archive and writes of outputs (fewer syscalls, deep queues on NVMe).
- Windows: overlapped I/O with completion ports, unbuffered writes for very large files.
- Pre-allocate output files (`fallocate`, `SetFileValidData` is not safe; use `SetEndOfFile` + `FILE_ALLOCATION_INFO`) to reduce fragmentation, but only where sparse output (30.1) is not used for that file.
- Reuse buffers; avoid per-file thread spawning.

### 31.6 Faster decoders

- Use `zlib-rs` (already) or `libdeflate`-style whole-buffer inflate for small entries.
- `lzma-rust2` with its optimization feature is good; the own LZMA decoder (29.1) must be benchmarked against it and against 7-Zip.
- Multi-threaded LZMA2 decoding inside one solid block is possible only where chunks reset the dictionary (the restart points HatchZip already finds): decode the segments between restart points in parallel. This turns 29.1's analysis into a speed gain too.

## 32. A container format built for in-place extraction

MoltZip can also **create** archives (HatchZip only writes ZIP). A format designed for this tool makes every later extraction cheap in space and time, and remains lossless:

Proposed `.mzp` (working name) layout:

```
[header 64 B: magic "MOLTZIP\0", version, flags, index_offset]
[chunk 0][chunk 1]...[chunk N-1]        each chunk independently compressed
[index: entries, chunk table, checksums]
[footer 32 B: index_offset, index_len, index_hash, magic]
```

- **Independent chunks** of 1 to 64 MiB of output, each compressed with zstd (fast) or LZMA2/xz-class (small), chosen per chunk; incompressible chunks stored. Every chunk is a free restart point, so extraction can free space chunk by chunk, from the end (truncate) or the front (punch), with no decoder checkpoints needed.
- **Solid across small files, not across large ones**: small files are grouped into one chunk (good ratio); large files get their own chunks. This captures most of a solid archive's ratio while keeping units small.
- **Long-range matching across chunks without dependency**: use zstd with a shared trained dictionary stored once in the index (decoded first, kept in memory), which gives much of the solid gain while each chunk still decodes on its own.
- **Content-defined deduplication**: identical chunks (by BLAKE3) are stored once and referenced many times; on extraction, a reflink-capable filesystem clones instead of rewriting (section 30.2).
- **Strong checksums**: BLAKE3 per chunk and per file, plus a hash of the index.
- **4 KiB alignment** of stored (uncompressed) chunks, so `--keep-archive` extraction on btrfs/XFS/APFS/ReFS can clone them (section 30.5).
- **Index at both ends** (a small copy at the front, the full index at the end) so a streaming extractor (extract while downloading) can start without seeking.
- **Sparse map** in the index: zero runs are not stored at all and are extracted as holes.
- **Metadata**: Unix mode, uid/gid (optional), nanosecond times, symlinks, hard links, xattrs, Windows attributes and ACLs as opaque blobs, so `pack --remove-sources` can be lossless for metadata too (HatchZip must refuse or drop these because ZIP cannot hold them).
- **Optional recovery data**: Reed-Solomon parity per group of chunks (like RAR's recovery record / PAR2), so a damaged download can be repaired instead of skipped.

Interop: MoltZip keeps writing standard ZIP (and could write 7z and `.tar.zst` with many frames, i.e. `pzstd` style) for users who need other tools to open the result. The `.mzp` format is the "best for MoltZip" choice, documented openly so other tools can implement it.

## 33. Proposed architecture

Same shape as HatchZip, with the new parts marked:

```
moltzip/
  crates/
    core/                  engine library
      archive/             one module per format (zip, 7z, tar, rar, gz, bz2, xz, zst, mzp)
      codec/      NEW      own decoders with snapshot()/restore():
                           lzma.rs, lzma2.rs, bcj.rs, delta.rs, zstd.rs, rar5.rs, rar4.rs
      checkpoint/ NEW      window source (read back from output files or side file),
                           checkpoint serialization with CRC, step size policy
      storage.rs           join volumes, truncate, punch, protect, rechunk (FAT)
      engine.rs            batches, streaming, single-pass verify-and-punch
      planner.rs  NEW      space replay with strategy choice (truncate vs punch-first),
                           real cluster size, sparse/dedupe/compact projections
      journal.rs           versioned journal (start a fresh version scheme, v1)
      store/      NEW      output optimisers: sparse writer, dedupe (reflink/hardlink),
                           transparent compression (WOF, decmpfs, btrfs)
      readback.rs          parallel read back with BLAKE3/xxh3
      io/         NEW      io_uring (Linux), IOCP (Windows), fallback std
      platform/            all OS-specific code
      pack/                ZIP writer + MZP writer, remove-sources
    cli/                   moltzip / mz command
    gui/                   Slint or Tauri app (Slint keeps it native and small)
    shell/                 right-click menus
  fuzz/
  docs/
```

Journal changes:

- Start at version 1 with a field `"tool": "moltzip"`; refuse HatchZip journals (different suffix `.moltzip`, so they never collide).
- Add `checkpoint` (for LZMA/zstd/RAR decoder states): `{ codec, compressed_bit, output_pos, state_file, state_crc, window: [{file, offset, len}] }`.
- Add `store` (which optimisations were applied, so a resume applies the same).

## 34. Roadmap

Ordered so that each phase is shippable and safe.

| Phase | Content | Done when |
|---|---|---|
| 0 | Workspace, CI on Linux/macOS/Windows, platform layer, Storage, journal, profile records, crash-test harness | Kill-at-every-step tests pass for a stub format |
| 1 | ZIP, tar, byte-split sets, space check, read back, restore, keep, CLI with `check/list/test/extract/restore` and JSON | Same results as HatchZip on its own benchmark table |
| 2 | Streaming of large stored/deflate entries (zran technique), `.tar.gz` single-pass verify-and-punch, parallel flush | `.tar.gz` extraction in one pass, crash tests at every point |
| 3 | Sparse output, reflink dedupe, `--compact` (WOF, decmpfs, btrfs) with savings report | Output bytes identical (SHA-256), on-disk size measured lower |
| 4 | Own LZMA/LZMA2 decoder with checkpoints; 7z solid blocks freed while decoding; single-block xz | A 7z made with 7-Zip defaults extracts in place with peak about output + one step |
| 5 | xz/zstd multi-block parallel decoding; own zstd decoder with checkpoints for single-frame `.tar.zst`; bzip2 parallel | Benchmarks vs 7-Zip and HatchZip on the same hardware |
| 6 | 7z (non-solid), native split ZIP, passwords (ZipCrypto, AES, 7z AES) | Real-tool fixtures pass |
| 7 | `pack` to ZIP and `.mzp`, `--remove-sources` with byte-for-byte compare | Pack crash tests pass |
| 8 | RAR: clean-room RAR 5/4 decoder with checkpoints (solid RAR in place) | Real RAR fixtures pass |
| 9 | GUI, shell menus, installers, signing | Click-through on real Windows and macOS |
| 10 | FAT `--rechunk`, extract while downloading for `.mzp`/zip, recovery records | Measured on real USB drives |

## 35. Licensing and naming

- HatchZip is dual licensed MIT OR Apache-2.0. Its code may be reused or forked, as long as the copyright and licence notices are kept (Apache-2.0 also requires stating changes and keeping its NOTICE handling). A rewrite that only follows the ideas needs no notice, but crediting the project is good practice.
- Do not use the HatchZip name, logo or site text. Use MoltZip's own branding everywhere.
- UnRAR's licence allows using its code to extract RAR archives but forbids using it to create a RAR-compatible archiver. A clean-room Rust decoder (phase 8) removes this constraint; do not copy UnRAR code into it.
- Algorithms in this document (LZMA, zstd, deflate, hole punching, reflinks, WOF) are open or documented; zstd and LZMA reference code is BSD / public domain.

## 36. Risks

| Risk | Mitigation |
|---|---|
| A bug destroys a user's only copy | Keep HatchZip's invariant, crash tests at every step, read back before cut, fuzzing, `--keep-archive` as an easy safe mode |
| Own decoders are slower or wrong | Differential tests against `lzma-rust2`, `zstd`, 7-Zip and xz on large corpora; fuzz decoders; keep the old decoder as fallback for `--keep-archive` |
| Checkpoint window read from output files that another program changed | Store a CRC/BLAKE3 of the window range in the checkpoint and verify it before resuming (HatchZip does this for streamed ZIP entries) |
| Cheaper flushing loses data on power cut | Only ship each flush optimisation after real power-cut tests (pull-the-plug harness) |
| Transparent compression surprises users (WOF files become read-mostly; btrfs flags are inherited) | Off by default, clearly reported, documented caveats |
| Hard-link dedupe changes semantics | Off by default; reflink only by default |
| New container format nobody else reads | Publish the spec; always offer standard ZIP/7z/tar.zst output |
| Name conflicts | Check registries and trademarks before release |

---

# Part 3: What MoltZip 0.2 does

Measured on the author's Windows 11 machine, NTFS, on 2026-12-25. Not tested on Linux or macOS.

## 37. Status of the plan

| Plan | Status |
|---|---|
| Phases 0, 1: engine, ZIP, tar, split sets, space check, resume, restore, CLI | Done. No JSON output, no `test` command, no CI. |
| Phase 2: freeing space inside large files, `.tar.gz` | Done for every codec, with a full check decode first (so compressed data is decoded twice). |
| Phase 3: saving storage afterwards | Sparse output only. No deduplication, no `--compact`. |
| Phase 4: own LZMA/LZMA2 decoder with saved state | Done, with the BCJ, ARM, ARM64, PPC, SPARC and Delta filters. |
| Phase 5: own zstd, xz and bzip2 decoders | Done, one thread per stream. |
| Phase 6: 7z, `.z01` ZIPs, passwords | Done. |
| Phase 7: packing, own container format | Not started. |
| Phase 8: independent RAR 4 and 5 decoder | Done, solid and encrypted archives included. |
| Phase 9: desktop app, right-click menu | Done for Windows. No installer, not signed. |
| Phase 10: FAT32/exFAT, extraction while downloading | Not started. |

## 38. Two ways to free space

**From the end.** Units (files, or solid blocks) are extracted last to first in batches. A batch is written to part files, flushed, renamed, read back, and recorded in the journal; only then is the archive cut.

**From the front.** A unit that does not fit in the free space, and every compressed tar, is run as a stream:

1. Decode everything once and check it. Nothing is freed before this succeeds.
2. Decode again, writing files. At each step (its size depends on the free space): flush the part file, finish the files that are complete, save the decoder's state in one of two alternating state files, record the point in the journal, and free the archive before that point by punching a hole.
3. After a crash, load the state the journal names, cut the part file back to the recorded length, and go on.

The plan in section 29 was to stop decoders at block boundaries. That was not enough: fast compressors write blocks of any size. The decoders in `crates/core/src/codec` therefore save their complete state and can stop almost anywhere. The exception is RAR 4 text compression (PPMd), which can only be left between its blocks.

## 39. Source layout

| File in `crates/core/src` | Content |
|---|---|
| `engine.rs` | Plan, batches, streaming, links, resume, restore |
| `stream.rs` | Jobs: which bytes, which decoder, which files come out; space needed |
| `codec/` | Decoders with savable state, and RAR's encryption |
| `format.rs`, `sevenz.rs`, `rar.rs`, `spanned.rs` | Reading each format's index |
| `storage.rs` | One view over all pieces of an archive; the only code that shrinks it |
| `journal.rs`, `state.rs`, `restore.rs`, `platform.rs` | Progress record, ownership record, restore, Windows calls |

## 40. Checks

- Decoders: compared with `xz`, `bzip2`, `gzip` and `bsdtar` on many files, stopping and reloading the state on the way.
- RAR: about 100 archives from the test suites of libarchive and HatchZip, compared with 7-Zip in three modes (normal, streamed, crash at nearly every commit). A dozen are in the repository as regression tests.
- Crash tests stop the program at each flush and commit and then finish the job.
- About 10,300 randomly damaged archives of every format, in two one-minute runs: no crash, no hang.
- Archives made by GNU tar, bsdtar, PowerShell, Python, git and 7-Zip.
- Decoding speed (MB/s, MoltZip against the library it replaced): xz 157 / 147, zstd 480 / 366, gzip 555 / 878, bzip2 45 / 54.
- Free space: one 200 MB file needed 55 to 67 MB for ZIP, 7z and compressed tar, against 200 MB for a normal extraction.

## 41. Benchmark against HatchZip

MoltZip 0.2.1 and the official Windows build of HatchZip 0.2.0, on 2026-12-25: Ryzen 5 5600H, 8 GB RAM, NVMe SSD, NTFS, Windows 11. Data: 3,000 text files, 100 incompressible media files and one 734 MB disk image, 1.15 GB in all; `big.zip` holds only the disk image. Every output was compared with the source (size and CRC-32).

**Nearly full disk** (one run each; free space limited to what each tool's own `check` asked for, plus 32 MB). "Least possible" is the output minus the archive.

| Archive | Least possible | MoltZip asks / used | HatchZip asks / used | Time, MoltZip / HatchZip |
|---|---|---|---|---|
| `tree.zip` | 386 MB | 399 / 402 MB | 668 / 500 MB | 9.4 / 6.3 s |
| `tree.7z`, one solid block | 571 MB | 646 / 631 MB | 915 / 752 MB | 14.9 / 10.5 s |
| `tree.tar.gz` | 375 MB | 386 / 376 MB | 659 / 594 MB | 14.1 / 10.8 s |
| `tree.tar.zst`, one frame | 458 MB | 474 / 479 MB | refused | 15.0 s / - |
| `big.zip` | 337 MB | 341 / 351 MB | 610 / 446 MB | 4.4 / 2.1 s |

**Plenty of space** (mean of two runs, files cached):

| Archive | MoltZip | HatchZip | 7-Zip, or Windows tar for `.tar.*` (archive kept) |
|---|---|---|---|
| `tree.zip` | 7.6 s | 7.1 s | 6.3 s |
| `tree.7z` | 7.7 s | 6.6 s | 4.3 s |
| `tree.tar.gz` | 9.8 s | 7.4 s | 3.1 s |
| `tree.tar.zst` | 9.0 s | refused | 2.7 s |
| `big.zip` | 2.5 s | 1.6 s | 2.8 s |

MoltZip needs less space; HatchZip is faster. Times come from one or two runs and are rough. RAR, xz, bzip2 and split archives were not timed.

The benchmark also found two bugs in MoltZip 0.2.0, fixed in 0.2.1: on Windows the space of an archive cut from its end came back only when the run finished (also in 0.1.0), and 7z blocks made by several 7-Zip threads were reported as damaged when freed half way.

HatchZip has features MoltZip lacks: Linux, macOS and Android versions, packing, choosing single files, replacing or skipping existing files, salvaging cut-off ZIPs and nested archives.
