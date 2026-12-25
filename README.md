# MoltZip

Extracts an archive **in place**: the archive shrinks as your files come out,
so you need room for the files, not for the files plus the archive. Every step
is crash safe. If the power goes out or you press Ctrl+C, run the same command
again and it carries on where it stopped.

## The app

Double-click `dist\MoltZipApp.exe`. Then drop an archive on the window, or click
**Choose archive…**. MoltZip shows how much space it needs compared with a normal
extraction. Click **Extract and remove archive**, or choose "Keep the archive"
first for a normal extraction. The zipper opens as the files come out.

- **Right-click menu:** the **Add to Explorer** button on the first screen (and
  under "More options") adds an entry to Explorer's right-click menu for archives. On Windows 11 it is
  under "Show more options". It only touches your user's registry settings, and
  **Remove** takes it out again.
- **Opening archives directly:** you can drag an archive onto `MoltZipApp.exe`, or
  choose MoltZip in "Open with".
- **Stop** pauses safely. Open the same archive again to carry on, or click
  **Turn the rest back into an archive** to stop for good.
- **Passwords:** for an encrypted archive, MoltZip asks for the password.

The command-line tool `moltzip.exe` does the same things and is described below.

## Mac

`packaging/mac/build.sh` builds the app for Apple Silicon and Intel, on a Mac with
Rust and Xcode's command-line tools. On GitHub, the **Mac** workflow runs the tests,
builds the app, runs the self test, and keeps the result as the artifact `MoltZip-mac`.
The app is not registered with Apple, so macOS asks before it opens the first time.

## Formats

| Format | Notes |
|---|---|
| `.zip` | Stored, Deflate, Deflate64, LZMA, bzip2, zstd, xz, PPMd. ZipCrypto and AES passwords. Symlinks. |
| `.7z` | LZMA/LZMA2, BCJ, BCJ2, Delta, bzip2, Deflate, PPMd, LZ4, Brotli. Solid blocks of any size. AES passwords, hidden file names. Symlinks. |
| `.rar` | RAR 4 and RAR 5, solid archives, passwords, hidden file names, symlinks, hard links, file copies. |
| `.tar` | Long names, pax headers, symlinks, hard links. |
| `.tar.gz` `.tar.bz2` `.tar.xz` `.tar.zst` (and `.tgz` ...) | However they were compressed, single-block files included. |
| Split archives | `name.zip.001` / `name.7z.001`, `name.z01` ... `name.zip`, `name.part1.rar`, `name.rar` + `name.r00`. Open the `.001`, the `.zip`, or the first `.rar`; used-up pieces are emptied, then deleted. |

### How space is freed

- **Many files:** the archive is cut from its end after each batch of files is
  safely on disk.
- **One big file, a solid block, or a compressed tar:** the data is decoded from
  the front. Every so often MoltZip saves the files so far and the decoder's
  exact state, then frees the part of the archive already read. A run that is
  cut off continues from the last saved state. This needs a disk that supports
  sparse files (NTFS, not FAT32 or exFAT). MoltZip has its own Deflate, LZMA,
  bzip2, zstd and RAR decoders because ordinary ones cannot save their state.

In a test, one 200 MB file in archives of 141 to 148 MB needed 55 to 67 MB of
free space. The least possible is the difference in size, 52 to 59 MB; a normal
extraction needs 200 MB. `moltzip check` shows the figure for your archive in
advance.

A comparison with HatchZip is in [the design document](MoltZip-Design-Doc.md#41-benchmark-against-hatchzip).

Exceptions: these solid blocks need room for the whole block, because their
decoders cannot be stopped half way: 7z with BCJ2, bzip2, Deflate, PPMd, LZ4,
Brotli or a password, and ZIP entries that are encrypted or use PPMd or Deflate64.

### Not supported

- RAR 2 and older, and sparse files inside a tar (`tar -S`).
- `restore` for RAR, compressed tar, `.z01` ZIPs, encrypted or BCJ2 7z, and archives with
  links. They can still be stopped and continued.

MoltZip refuses an archive it can't handle before changing anything.

## Use

```powershell
. .\env.ps1                      # Windows build setup used for this project
$m = ".\target\release\moltzip.exe"

& $m check   big.zip             # space plan; changes nothing
& $m list    big.zip
& $m x       big.zip -o out      # in place: the archive is removed at the end
& $m x       big.zip -o out --keep-archive   # normal extraction, archive untouched
& $m x       secret.7z -p "pw"   # or set MOLTZIP_PASSWORD, or type it when asked
& $m restore big.zip             # stop for good: the rest becomes a normal archive again
```

Options: `--keep-free 5GB` (space never used, default 2 GB) and `--no-sparse`.
By default, long runs of zeros are left unallocated on disk; the files read back
identical either way.

Exit codes: 0 success, 3 not enough space (nothing lost; free space and run
again), 1 any other error.

## Safety

- A file is claimed only after it is flushed to disk and read back. The archive is cut only behind claimed files.
- Anything decoded from the front is first decoded and checked in full, before any of it is freed.
- Paths that leave the output folder, symlinks pointing outside it, links through other links, duplicate names, overlapping ZIP entries and unknown compression methods are refused up front.
- Progress files (`<archive>.moltzip*`) are only followed if this user started that extraction on this computer. Ownership records are kept in `MOLTZIP_STATE_DIR` if it is set. Otherwise they go in a `moltzip-state` folder next to the program if there is one (portable mode, used by `dist\`), and failing that in `%LOCALAPPDATA%\MoltZip`.
- On Windows, creating a symlink needs Developer Mode or admin rights. Without them, a symlink is written as a small file holding its target, as Git does, and MoltZip says so.

## Build and test

```powershell
. .\env.ps1
cargo build --release
cargo test
```

The tests compare MoltZip's decoders with `xz`, `bzip2`, `gzip` and `bsdtar`, extract
RAR files whose contents were checked with 7-Zip, and kill the program at every
step to see that the next run finishes the job.

`MOLTZIP_TIMING=1` prints the time per phase. The design and the HatchZip
analysis are in [MoltZip-Design-Doc.md](MoltZip-Design-Doc.md).

## Licence

MIT or Apache-2.0, at your choice: [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE).
The RAR decoder is an independent implementation and contains no UnRAR code.
`vendor/ppmd-rust` and the RAR test files keep their own licences, noted next to them.
