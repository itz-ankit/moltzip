<div align="center">

<img src="crates/gui/assets/icon.png" width="96" height="96" alt="">

# MoltZip

**Extract big archives on a nearly full disk.**

The archive shrinks as your files come out, so you need room for the files,<br>
not for the files plus the archive.

[![Mac build and tests](https://github.com/itz-ankit/moltzip/actions/workflows/mac.yml/badge.svg)](https://github.com/itz-ankit/moltzip/actions/workflows/mac.yml)
[![Written in Rust](https://img.shields.io/badge/written_in-Rust-1E5BCB?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Windows and macOS](https://img.shields.io/badge/platform-Windows_%7C_macOS-0B787C)](#install)
[![Licence: MIT or Apache-2.0](https://img.shields.io/badge/licence-MIT_or_Apache--2.0-4B5F75)](#licence)

[Install](#install) · [Usage](#usage) · [Formats](#formats) · [How it works](#how-it-works) · [Benchmark](#benchmark) · [**Try the simulation**](https://itz-ankit.github.io/project-repository/work/moltzip#demo)

<img src="docs/images/extract.gif" width="600" alt="MoltZip extracting a 980.8 MB zip. A zipper opens across the window as the files come out.">

<sub>A real run: 560 files, 1.1 GB, from a 980.8 MB zip. It asked for 140.1 MB of free space instead of 1.1 GB.</sub>

</div>

## Why

A normal extractor writes every file first and leaves deleting the archive to you. For a while you
need space for both. With a 60 GB archive and 20 GB free, you are stuck.

MoltZip frees the parts of the archive it no longer needs while it works.

- **Needs less space.** Close to the smallest amount possible: the size of the files minus the size of the archive.
- **Safe to interrupt.** After a crash, a power cut or Ctrl+C, run it again and it carries on.
- **Tells you first.** `check` shows the space needed and changes nothing.
- **Opens what you have.** ZIP, 7z, RAR, tar and split archives, with passwords.
- **App and command line.** Both use the same engine.

> [!WARNING]
> By default the archive is **deleted piece by piece** as the files come out. Use "Keep the archive" or
> `--keep-archive` to keep it. If it is your only copy of something important, make a backup first.

## Install

| System | Download |
|---|---|
| Windows 10 or 11, 64-bit | [MoltZip-0.2.3-windows.zip](https://github.com/itz-ankit/moltzip/releases/download/v0.2.3/MoltZip-0.2.3-windows.zip) |
| macOS 11 or newer, Intel or Apple Silicon (test version) | [MoltZip-0.2.3-mac.zip](https://github.com/itz-ankit/moltzip/releases/download/v0.2.3/MoltZip-0.2.3-mac.zip) |

Unzip it and open MoltZip. Each zip holds the app, the command-line tool and a short guide. The
[release page](https://github.com/itz-ankit/moltzip/releases/tag/v0.2.3) has the SHA-256 checksums.

Neither build is signed with a paid certificate, so the system warns you the first time:

- **Windows:** click "More info", then "Run anyway".
- **macOS:** open MoltZip once, close the warning, then click "Open Anyway" in System Settings, Privacy & Security.

## Build from source

You need [Rust](https://rustup.rs) 1.95 or newer.

### Windows

```powershell
git clone https://github.com/itz-ankit/moltzip.git
cd moltzip
cargo build --release
```

The programs are in `target\release`:

| Program | What it is |
|---|---|
| `MoltZipApp.exe` | The app |
| `moltzip.exe` | The command-line tool |

MoltZip is built with Rust's GNU toolchain, using the paths in `env.ps1` and `.cargo/config.toml`.
Those are the author's own: with the GNU toolchain, point `dlltool` in `.cargo/config.toml` at yours. Rust's
default MSVC toolchain ignores that setting but has not been tested.

### macOS

With Rust and Xcode's command-line tools installed:

```bash
packaging/mac/build.sh
```

This makes one build for Apple Silicon and Intel in `target/mac`, for macOS 11 or newer. The app is not
registered with Apple, so macOS asks before it opens the first time.

### Linux

Not tested.

## Usage

### The app

Drop an archive on the window, or click **Choose archive…**. MoltZip compares the space it needs with a
normal extraction. Then click **Extract and remove archive**.

<img src="docs/images/app.webp" alt="The app before an extraction, with the space comparison, and halfway through one">

- **Stop** pauses safely. Open the same archive again to carry on, or click **Turn the rest back into an archive** to stop for good.
- **Add to Explorer** puts MoltZip in the right-click menu for archives on Windows. On Windows 11 it is under "Show more options". **Remove** takes it out again.
- **Passwords** are asked for when an archive needs one.

### The command line

```console
$ moltzip check photos.zip
photos.zip  288.0 MB zip, 288.0 MB to extract in 24 entries
  available                    12.1 GB
  standard extraction needs    288.1 MB
  required                     1.5 MB (+2.0 GB reserved)
  disk used afterwards         288.1 MB (normal extraction: 576.1 MB, as the archive stays)
  free space saved during run  286.6 MB
```

| Command | What it does |
|---|---|
| `moltzip check big.zip` | Shows the space plan. Changes nothing |
| `moltzip list big.zip` | Lists the files |
| `moltzip x big.zip -o out` | Extracts in place. The archive is gone at the end |
| `moltzip x big.zip -o out --keep-archive` | Normal extraction. The archive stays |
| `moltzip restore big.zip` | Stops for good and turns the rest back into a normal archive |

| Option | Meaning |
|---|---|
| `-o`, `--output` | Output folder. Default: a folder next to the archive, named after it |
| `-p`, `--password` | Password. You can also set `MOLTZIP_PASSWORD`, or type it when asked |
| `--keep-free 5GB` | Free space MoltZip never uses. Default: 2 GB |
| `--keep-archive` | Removes nothing from the archive |
| `--no-sparse` | Writes long runs of zeros in full instead of leaving them unallocated |
| `-y`, `--yes` | Skips the confirmation |

Exit codes: `0` success, `3` not enough space (nothing lost: free some and run it again), `1` any other error.

## Formats

| Format | Supported |
|---|---|
| `.zip` | Stored, Deflate, Deflate64, LZMA, bzip2, zstd, xz, PPMd. ZipCrypto and AES passwords. Symlinks |
| `.7z` | LZMA/LZMA2, BCJ, BCJ2, Delta, bzip2, Deflate, PPMd, LZ4, Brotli. Solid blocks of any size. AES passwords, hidden file names. Symlinks |
| `.rar` | RAR 4 and RAR 5, solid archives, passwords, hidden file names, symlinks, hard links, file copies |
| `.tar` | Long names, pax headers, symlinks, hard links |
| `.tar.gz` `.tar.bz2` `.tar.xz` `.tar.zst` | Also `.tgz` and similar names, single-block files included |
| Split archives | `name.zip.001`, `name.7z.001`, `name.z01` … `name.zip`, `name.part1.rar`, `name.rar` + `name.r00`. In the app, open any part; on the command line, the `.001`, the `.zip` or the first `.rar` |

<details>
<summary><b>Limits</b></summary>

<br>

- **Not supported:** RAR 2 and older, and sparse files inside a tar (`tar -S`).
- **Need room for a whole block:** 7z blocks that use BCJ2, bzip2, Deflate, PPMd, LZ4, Brotli or a password, and ZIP entries that are encrypted or use PPMd or Deflate64. Their decoders can't be stopped halfway.
- **`restore` is not available** for RAR, compressed tar, `.z01` ZIPs, encrypted or BCJ2 7z, and archives with links. You can still stop and continue those.
- **Freeing space inside one big file** needs a disk that supports sparse files. NTFS does; FAT32 and exFAT don't.
- **Symlinks on Windows** need Developer Mode or admin rights. Without them, a symlink becomes a small file holding its target, as in Git.

MoltZip refuses an archive it can't handle before it changes anything.

</details>

## How it works

```mermaid
flowchart TB
    A[Open archive] --> B{Does the next part<br>fit in the free space?}
    B -- Yes --> C[Extract a batch<br>from the end]
    C --> D[Flush and<br>read back]
    D --> E[Cut the end<br>off the archive]
    E --> B
    B -- "No, or compressed tar" --> F[Decode it all<br>once to check it]
    F --> G[Decode again,<br>writing files]
    G --> H[Save progress and<br>free what was read]
    H --> G
```

**From the end.** An archive with many files is extracted last to first. Once a batch is safely on disk, the
archive is cut short.

**From the front.** One big file, a solid block or a compressed tar can't be cut that way. MoltZip decodes it
from the front, regularly saves the decoder's exact state, and frees what it has already read. Ordinary
decoders can't save their state, so MoltZip has its own for Deflate, LZMA, bzip2, zstd and RAR.

### Safety

- A file counts as done only after it is flushed to disk and read back. The archive is cut only behind finished files.
- Anything decoded from the front is checked in full before any of it is freed.
- Refused up front: paths that leave the output folder, symlinks that point outside it, links through other links, duplicate names, overlapping ZIP entries and unknown compression methods.
- Progress files (`<archive>.moltzip*`) are followed only if the same user started that extraction on the same computer.

<details>
<summary><b>Where MoltZip keeps its records</b></summary>

<br>

It uses the first of these that applies:

1. The folder in `MOLTZIP_STATE_DIR`, if it is set.
2. A `moltzip-state` folder next to the program, for portable use.
3. `%LOCALAPPDATA%\MoltZip` on Windows.

</details>

## Benchmark

MoltZip was inspired by [HatchZip](https://github.com/xevrion/hatchzip), which had the idea first. On a nearly
full disk, **MoltZip needs less space and HatchZip is faster**.

| Archive | Least possible | MoltZip used | HatchZip used | Time, MoltZip / HatchZip |
|---|--:|--:|--:|--:|
| `tree.zip` | 386 MB | **402 MB** | 500 MB | 9.4 / **6.3 s** |
| `tree.7z`, one solid block | 571 MB | **631 MB** | 752 MB | 14.9 / **10.5 s** |
| `tree.tar.gz` | 375 MB | **376 MB** | 594 MB | 14.1 / **10.8 s** |
| `tree.tar.zst`, one frame | 458 MB | **479 MB** | refused | 15.0 s / – |
| `big.zip`, one 734 MB file | 337 MB | **351 MB** | 446 MB | 4.4 / **2.1 s** |

<sub>MoltZip 0.2.1 and HatchZip 0.2.0 on 2026-12-25. Ryzen 5 5600H, 8 GB RAM, NVMe SSD, NTFS, Windows 11. The tree files hold 1.15 GB of text, media and one disk image. One run each, so treat the times as rough.</sub>

HatchZip also does things MoltZip doesn't: it has Linux and Android versions, packs archives, extracts single
files and salvages cut-off ZIPs. The full results are in the [design document](MoltZip-Design-Doc.md#41-benchmark-against-hatchzip).

## Development

```text
crates/core/     The engine: planning, decoders, journal, the code that shrinks archives
crates/cli/      The command-line tool and the end-to-end tests
crates/gui/      The desktop app, built with egui
packaging/mac/   Mac build, app bundle and self test
vendor/          ppmd-rust with one addition that RAR 4 needs
```

```bash
cargo test
```

The tests use `xz`, `bzip2`, `gzip`, `bsdtar` and `zstd` to make test files.

- Decoders are compared with the standard tools, stopping and reloading their state on the way.
- RAR files are checked against 7-Zip's output.
- Crash tests stop the program at each flush and commit, then finish the job.
- About 10,300 randomly damaged archives caused no crash and no hang.

Set `MOLTZIP_TIMING=1` to print the time spent in each phase. The [design document](MoltZip-Design-Doc.md) covers
the reasoning, the HatchZip analysis and what is still open.

Found an archive that fails? [Open an issue](https://github.com/itz-ankit/moltzip/issues) with the output of
`moltzip check`, the format and the tool that made it. Don't attach private files.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your choice.

The RAR decoder is an independent implementation and contains no UnRAR code. `vendor/ppmd-rust` and the RAR test
files keep their own licences, noted next to them.
