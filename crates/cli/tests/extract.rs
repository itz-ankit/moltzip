use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type Tree = BTreeMap<String, Vec<u8>>;

fn data(seed: u64, len: usize) -> Vec<u8> {
    // Half pseudo-random, half text, so deflate has something to do.
    let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    (0..len)
        .map(|i| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            if i % 2 == 0 { (x >> 33) as u8 } else { b"moltzip "[i % 8] }
        })
        .collect()
}

fn sample() -> Tree {
    let mut t = Tree::new();
    t.insert("readme.txt".into(), b"hello\n".to_vec());
    t.insert("empty.bin".into(), Vec::new());
    for i in 0..12u64 {
        t.insert(format!("data/part{i:02}.bin"), data(i, 20_000 + i as usize * 7_919));
    }
    t.insert("data/deep/nested/big.bin".into(), data(99, 300_000));
    t
}

fn make_zip(path: &Path, tree: &Tree) {
    let mut w = zip::ZipWriter::new(fs::File::create(path).unwrap());
    w.add_directory("empty-dir/", zip::write::SimpleFileOptions::default()).unwrap();
    for (i, (name, bytes)) in tree.iter().enumerate() {
        let method = if i % 2 == 0 { zip::CompressionMethod::Deflated } else { zip::CompressionMethod::Stored };
        w.start_file(name, zip::write::SimpleFileOptions::default().compression_method(method)).unwrap();
        w.write_all(bytes).unwrap();
    }
    w.finish().unwrap();
}

fn make_tar(path: &Path, tree: &Tree) {
    let mut b = tar::Builder::new(fs::File::create(path).unwrap());
    for (name, bytes) in tree {
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, bytes.as_slice()).unwrap();
    }
    b.into_inner().unwrap().sync_all().unwrap();
}

fn read_tree(dir: &Path) -> Tree {
    fn walk(base: &Path, dir: &Path, t: &mut Tree) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(base, &p, t);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                t.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut t = Tree::new();
    walk(dir, dir, &mut t);
    t
}

fn moltzip(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_moltzip"));
    // Ownership records go under target/, never the user's profile.
    let state = Path::new(env!("CARGO_TARGET_TMPDIR")).join("state");
    c.args(args)
        .env_remove("MOLTZIP_CRASH_AT")
        .env_remove("MOLTZIP_BATCH_UNITS")
        .env("MOLTZIP_STATE_DIR", &state);
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn extract(archive: &Path, out: &Path, extra: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut args = vec!["extract", archive.to_str().unwrap(), "-o", out.to_str().unwrap(), "--keep-free", "0", "--yes"];
    args.extend_from_slice(extra);
    moltzip(&args, envs)
}

fn side_files(archive: &Path) -> Vec<PathBuf> {
    [".moltzip", ".moltzip-tail", ".moltzip-units", ".moltzip-state0", ".moltzip-state1"]
        .iter()
        .map(|s| PathBuf::from(format!("{}{s}", archive.display())))
        .filter(|p| p.exists())
        .collect()
}

fn assert_ok(o: &Output) {
    assert!(o.status.success(), "status {:?}\nstdout: {}\nstderr: {}", o.status, String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
}

fn round_trip(make: fn(&Path, &Tree), name: &str) {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join(name);
    let out = dir.path().join("out");
    let tree = sample();
    make(&archive, &tree);
    assert_ok(&extract(&archive, &out, &[], &[]));
    assert_eq!(read_tree(&out), tree);
    assert!(!archive.exists(), "archive should be gone");
    assert!(side_files(&archive).is_empty());
}

#[test]
fn zip_extracts_in_place() {
    round_trip(make_zip, "a.zip");
}

#[test]
fn tar_extracts_in_place() {
    round_trip(make_tar, "a.tar");
}

fn make_7z_solid(path: &Path, tree: &Tree) {
    let mut w = sevenz_rust2::ArchiveWriter::create(path).unwrap();
    // Several solid blocks of a few files each, as `7z -ms=<size>` makes.
    let names: Vec<_> = tree.keys().collect();
    for group in names.chunks(4) {
        let entries = group.iter().map(|n| sevenz_rust2::ArchiveEntry::new_file(n)).collect();
        let readers = group.iter().map(|n| sevenz_rust2::SourceReader::new(tree[*n].as_slice())).collect();
        w.push_archive_entries(entries, readers).unwrap();
    }
    w.push_archive_entry::<&[u8]>(sevenz_rust2::ArchiveEntry::new_directory("empty-dir"), None).unwrap();
    w.finish().unwrap();
}

fn make_7z_files(path: &Path, tree: &Tree) {
    let mut w = sevenz_rust2::ArchiveWriter::create(path).unwrap();
    for (name, bytes) in tree {
        w.push_archive_entry(sevenz_rust2::ArchiveEntry::new_file(name), Some(bytes.as_slice())).unwrap();
    }
    w.finish().unwrap();
}

#[test]
fn sevenz_solid_extracts_in_place() {
    round_trip(make_7z_solid, "a.7z");
}

#[test]
fn sevenz_non_solid_extracts_in_place() {
    round_trip(make_7z_files, "a.7z");
}

#[test]
fn crash_at_every_step_then_resume() {
    for make in [make_zip as fn(&Path, &Tree), make_tar, make_7z_solid, make_7z_files] {
        for crash in ["flush:1", "commit:1", "flush:3", "commit:3", "commit:9", "flush:14"] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("a.arc");
            let out = dir.path().join("out");
            let tree = sample();
            make(&archive, &tree);
            let original = fs::read(&archive).unwrap();

            let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", crash), ("MOLTZIP_BATCH_UNITS", "1")]);
            if o.status.success() {
                // Fewer batches than the crash point: the run simply finished.
                assert_eq!(read_tree(&out), tree, "{crash}");
                continue;
            }
            assert_eq!(o.status.code(), Some(99), "{crash}: {}", String::from_utf8_lossy(&o.stderr));
            // What is left must be an untouched prefix of the original.
            let left = fs::read(&archive).unwrap();
            assert_eq!(&original[..left.len()], &left[..], "{crash}: archive prefix changed");

            assert_ok(&extract(&archive, &out, &[], &[("MOLTZIP_BATCH_UNITS", "1")]));
            assert_eq!(read_tree(&out), tree, "{crash}");
            assert!(!archive.exists());
            assert!(side_files(&archive).is_empty());
        }
    }
}

#[test]
fn keep_archive_leaves_it_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    let out = dir.path().join("out");
    let tree = sample();
    make_zip(&archive, &tree);
    let before = fs::read(&archive).unwrap();
    assert_ok(&extract(&archive, &out, &["--keep-archive"], &[("MOLTZIP_BATCH_UNITS", "2")]));
    assert_eq!(read_tree(&out), tree);
    assert_eq!(fs::read(&archive).unwrap(), before);
    assert!(side_files(&archive).is_empty());
}

#[test]
fn existing_file_is_refused_with_nothing_changed() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    let out = dir.path().join("out");
    make_zip(&archive, &sample());
    let before = fs::read(&archive).unwrap();
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("readme.txt"), b"mine").unwrap();
    let o = extract(&archive, &out, &[], &[]);
    assert!(!o.status.success());
    assert_eq!(fs::read(&archive).unwrap(), before);
    assert_eq!(fs::read(out.join("readme.txt")).unwrap(), b"mine");
    assert!(side_files(&archive).is_empty());
}

#[test]
fn path_traversal_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("evil.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&archive).unwrap());
    w.start_file("../escape.txt", zip::write::SimpleFileOptions::default()).unwrap();
    w.write_all(b"x").unwrap();
    w.finish().unwrap();
    let before = fs::read(&archive).unwrap();
    let o = extract(&archive, &dir.path().join("out"), &[], &[]);
    assert!(!o.status.success());
    assert_eq!(fs::read(&archive).unwrap(), before);
    assert!(!dir.path().join("escape.txt").exists());
}

#[test]
fn check_reports_less_than_a_normal_extraction() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    make_zip(&archive, &sample());
    let o = moltzip(&["check", archive.to_str().unwrap(), "--keep-free", "0"], &[]);
    assert_ok(&o);
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(s.contains("required"), "{s}");
}

fn restore_after_crash(make: fn(&Path, &Tree), name: &str) {
    for crash in ["commit:2", "flush:3", "commit:6"] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(name);
        let out = dir.path().join("out");
        let tree = sample();
        make(&archive, &tree);
        let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", crash), ("MOLTZIP_BATCH_UNITS", "1")]);
        if o.status.success() {
            continue; // fewer batches than the crash point
        }
        assert_eq!(o.status.code(), Some(99), "{crash}");
        assert_ok(&moltzip(&["restore", archive.to_str().unwrap(), "-o", out.to_str().unwrap()], &[]));
        assert!(side_files(&archive).is_empty(), "{crash}");

        // The restored archive opens as a fresh one and holds exactly what was
        // not extracted; together with the files already out, the whole tree.
        let rest = dir.path().join("rest");
        assert_ok(&extract(&archive, &rest, &[], &[]));
        let mut all = read_tree(&out);
        all.extend(read_tree(&rest));
        assert_eq!(all, tree, "{crash}");
    }
}

#[test]
fn restore_zip() {
    restore_after_crash(make_zip, "a.zip");
}

#[test]
fn restore_zip_is_readable_by_the_zip_crate() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    let out = dir.path().join("out");
    make_zip(&archive, &sample());
    let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", "commit:4"), ("MOLTZIP_BATCH_UNITS", "1")]);
    assert_eq!(o.status.code(), Some(99));
    assert_ok(&moltzip(&["restore", archive.to_str().unwrap(), "-o", out.to_str().unwrap()], &[]));
    let mut z = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    for i in 0..z.len() {
        std::io::copy(&mut z.by_index(i).unwrap(), &mut std::io::sink()).unwrap();
    }
    assert_eq!(z.len() + read_tree(&out).len(), sample().len() + 1);
}

#[test]
fn restore_tar() {
    restore_after_crash(make_tar, "a.tar");
}

#[test]
fn stopped_before_the_progress_file_starts_over() {
    for (make, name) in [(make_zip as fn(&Path, &Tree), "a.zip"), (make_tar, "a.tar")] {
        for crash in ["start:1", "start:2"] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join(name);
            let out = dir.path().join("out");
            let tree = sample();
            make(&archive, &tree);
            let original = fs::read(&archive).unwrap();
            let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", crash)]);
            assert_eq!(o.status.code(), Some(99), "{name} {crash}");
            assert!(!side_files(&archive).is_empty(), "{name} {crash}");
            assert_eq!(fs::read(&archive).unwrap(), original, "{name} {crash}");
            assert_ok(&extract(&archive, &out, &[], &[]));
            assert_eq!(read_tree(&out), tree, "{name} {crash}");
            assert!(!archive.exists() && side_files(&archive).is_empty(), "{name} {crash}");
        }
    }
}

#[test]
fn side_files_of_others_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    make_zip(&archive, &sample());
    let before = fs::read(&archive).unwrap();
    let tail = dir.path().join("a.zip.moltzip-tail");
    fs::write(&tail, b"not ours").unwrap();
    let o = extract(&archive, &dir.path().join("out"), &[], &[]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("in the way"));
    assert_eq!(fs::read(&archive).unwrap(), before);
    assert_eq!(fs::read(&tail).unwrap(), b"not ours");
}

#[test]
fn planted_progress_files_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    let out = dir.path().join("out");
    make_zip(&archive, &sample());
    let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", "commit:2"), ("MOLTZIP_BATCH_UNITS", "1")]);
    assert_eq!(o.status.code(), Some(99));
    let before = fs::read(&archive).unwrap();
    // Another user (another state folder) has no record of this extraction.
    let other = dir.path().join("other-state");
    let mut c = Command::new(env!("CARGO_BIN_EXE_moltzip"));
    let o = c
        .args(["extract", archive.to_str().unwrap(), "-o", out.to_str().unwrap(), "--keep-free", "0", "--yes"])
        .env("MOLTZIP_STATE_DIR", &other)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not followed"));
    assert_eq!(fs::read(&archive).unwrap(), before);
}

#[test]
fn zero_runs_become_holes_and_read_back_identical() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    let out = dir.path().join("out");
    let mut tree = Tree::new();
    let mut disk = vec![0u8; 8 * 1024 * 1024];
    disk[..4096].copy_from_slice(&data(1, 4096));
    let end = disk.len() - 100;
    disk[end..].copy_from_slice(&data(2, 100));
    tree.insert("vm.img".into(), disk);
    tree.insert("zeros.bin".into(), vec![0u8; 3 * 1024 * 1024]);
    make_zip(&archive, &tree);
    let o = extract(&archive, &out, &[], &[]);
    assert_ok(&o);
    assert_eq!(read_tree(&out), tree);
    assert!(String::from_utf8_lossy(&o.stdout).contains("left unallocated"));
}

// ---- Compressed tar ----

fn tar_bytes(tree: &Tree) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("t.tar");
    make_tar(&p, tree);
    fs::read(p).unwrap()
}

fn gz(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn bz(b: &[u8]) -> Vec<u8> {
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn xz(b: &[u8]) -> Vec<u8> {
    let mut e = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(1)).unwrap();
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn zst(b: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(b, ruzstd::encoding::CompressionLevel::Fastest)
}

/// Compresses the tar in independent pieces of `chunk` bytes, as pigz -i,
/// pbzip2, pzstd and multi-stream xz do. Pieces split files in the middle.
fn segmented(path: &Path, tree: &Tree, chunk: usize, enc: fn(&[u8]) -> Vec<u8>) {
    let t = tar_bytes(tree);
    let out: Vec<u8> = t.chunks(chunk).flat_map(enc).collect();
    fs::write(path, out).unwrap();
}

fn make_tgz(p: &Path, t: &Tree) {
    segmented(p, t, usize::MAX, gz)
}
fn make_tgz_multi(p: &Path, t: &Tree) {
    segmented(p, t, 50_000, gz)
}
fn make_tbz_multi(p: &Path, t: &Tree) {
    segmented(p, t, 70_000, bz)
}
fn make_txz(p: &Path, t: &Tree) {
    segmented(p, t, usize::MAX, xz)
}
fn make_txz_multi(p: &Path, t: &Tree) {
    segmented(p, t, 60_000, xz)
}
fn make_tzst_multi(p: &Path, t: &Tree) {
    segmented(p, t, 40_000, zst)
}

#[test]
fn compressed_tars_extract_in_place() {
    round_trip(make_tgz, "a.tar.gz");
    round_trip(make_tgz_multi, "a.tgz");
    round_trip(make_tbz_multi, "a.tar.bz2");
    round_trip(make_txz, "a.tar.xz");
    round_trip(make_txz_multi, "a.txz");
    round_trip(make_tzst_multi, "a.tar.zst");
}

#[test]
fn compressed_tar_default_output_drops_both_extensions() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("photos.tar.gz");
    make_tgz(&archive, &sample());
    assert_ok(&moltzip(&["extract", archive.to_str().unwrap(), "--keep-free", "0", "--yes"], &[]));
    assert_eq!(read_tree(&dir.path().join("photos")), sample());
}

#[test]
fn compressed_tar_crash_then_resume_frees_the_front() {
    let mut kinds = ["gz", "bz2", "xz", "zst", "gz, one member"].into_iter();
    for make in [make_tgz_multi as fn(&Path, &Tree), make_tbz_multi, make_txz_multi, make_tzst_multi, make_tgz] {
        let kind = kinds.next().unwrap();
        for crash in ["flush:1", "commit:1", "flush:3", "commit:6", "flush:9", "commit:9"] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("a.tar.x");
            let out = dir.path().join("out");
            let tree = sample();
            make(&archive, &tree);
            let original = fs::read(&archive).unwrap();

            let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", crash), ("MOLTZIP_BATCH_UNITS", "1")]);
            assert_eq!(o.status.code(), Some(99), "{kind} {crash}: {}", String::from_utf8_lossy(&o.stderr));
            // Same length; every byte either untouched or freed to zero.
            let left = fs::read(&archive).unwrap();
            assert_eq!(left.len(), original.len(), "{crash}");
            assert!(left.iter().zip(&original).all(|(a, b)| a == b || *a == 0), "{crash}: archive bytes changed");
            if crash == "flush:9" && !std::ptr::fn_addr_eq(make, make_tgz as fn(&Path, &Tree)) {
                // Eight batches were committed and freed behind.
                assert_eq!(left[0], 0, "{crash}: nothing was freed");
            }

            assert_ok(&extract(&archive, &out, &[], &[("MOLTZIP_BATCH_UNITS", "1")]));
            assert_eq!(read_tree(&out), tree, "{crash}");
            assert!(!archive.exists());
            assert!(side_files(&archive).is_empty());
        }
    }
}

#[test]
fn damaged_compressed_tar_is_refused_with_nothing_changed() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar.gz");
    make_tgz_multi(&archive, &sample());
    let mut bytes = fs::read(&archive).unwrap();
    let n = bytes.len();
    bytes[n - 9] ^= 0xFF; // inside the last member's CRC
    fs::write(&archive, &bytes).unwrap();
    let out = dir.path().join("out");
    let o = extract(&archive, &out, &[], &[]);
    assert!(!o.status.success());
    assert_eq!(fs::read(&archive).unwrap(), bytes);
    assert!(!out.exists());
    assert!(side_files(&archive).is_empty());
}

#[test]
fn compressed_tar_keep_archive_leaves_it_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar.zst");
    make_tzst_multi(&archive, &sample());
    let before = fs::read(&archive).unwrap();
    let out = dir.path().join("out");
    assert_ok(&extract(&archive, &out, &["--keep-archive"], &[]));
    assert_eq!(read_tree(&out), sample());
    assert_eq!(fs::read(&archive).unwrap(), before);
}

// ---- ZIP methods the zip crate would need C for ----

/// A minimal ZIP writer for entries compressed outside the zip crate.
fn make_zip_raw(path: &Path, entries: &[(&str, u16, Vec<u8>, &[u8])]) {
    make_zip_raw_flags(path, entries, 0)
}

fn make_zip_raw_flags(path: &Path, entries: &[(&str, u16, Vec<u8>, &[u8])], flags: u16) {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, method, packed, plain) in entries {
        let crc = crc32fast::hash(plain);
        let offset = out.len() as u32;
        let mut h = Vec::new();
        h.extend_from_slice(&[20, 0]);
        h.extend_from_slice(&flags.to_le_bytes());
        h.extend_from_slice(&method.to_le_bytes());
        h.extend_from_slice(&[0, 0, 0x21, 0]); // time, date
        h.extend_from_slice(&crc.to_le_bytes());
        h.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        h.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        h.extend_from_slice(&(name.len() as u16).to_le_bytes());
        h.extend_from_slice(&[0, 0]);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&h);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(packed);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&[20, 0]);
        central.extend_from_slice(&h);
        central.extend_from_slice(&[0; 10]); // comment len, disk, attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_start = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    let n = entries.len() as u16;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    fs::write(path, out).unwrap();
}

#[test]
fn zip_with_bzip2_zstd_and_xz_entries() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("m.zip");
    let (a, b, c) = (data(1, 90_000), data(2, 70_000), data(3, 50_000));
    make_zip_raw(&archive, &[("a.bin", 12, bz(&a), &a), ("b.bin", 93, zst(&b), &b), ("c.bin", 95, xz(&c), &c)]);
    let out = dir.path().join("out");
    assert_ok(&extract(&archive, &out, &[], &[]));
    let t = read_tree(&out);
    assert_eq!((&t["a.bin"], &t["b.bin"], &t["c.bin"]), (&a, &b, &c));
}

#[test]
fn zip_entry_with_wrong_crc_fails_before_the_archive_is_cut() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("m.zip");
    let a = data(1, 90_000);
    let mut wrong = a.clone();
    wrong[0] ^= 1;
    make_zip_raw(&archive, &[("a.bin", 93, zst(&wrong), &a)]);
    let before = fs::read(&archive).unwrap();
    let o = extract(&archive, &dir.path().join("out"), &[], &[]);
    assert!(!o.status.success());
    assert_eq!(fs::read(&archive).unwrap(), before);
}

#[test]
fn zip_with_unknown_method_is_refused_up_front() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("m.zip");
    let a = data(1, 1000);
    make_zip_raw(&archive, &[("a.bin", 0, a.clone(), &a), ("b.bin", 6, a.clone(), &a)]);
    let before = fs::read(&archive).unwrap();
    let o = extract(&archive, &dir.path().join("out"), &[], &[]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not supported"), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fs::read(&archive).unwrap(), before);
    assert!(!dir.path().join("out").exists());
}

// ---- Links ----

fn tar_with_links(links: &[(&str, &str, tar::EntryType)]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, bytes) in &sample() {
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, bytes.as_slice()).unwrap();
    }
    for (name, target, ty) in links {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(*ty);
        h.set_size(0);
        h.set_mode(0o777);
        b.append_link(&mut h, name, target).unwrap();
    }
    b.into_inner().unwrap()
}

/// A symlink, or the small file written in its place where Windows refuses.
fn link_target(p: &Path) -> String {
    match fs::read_link(p) {
        Ok(t) => t.to_string_lossy().replace('\\', "/"),
        Err(_) => String::from_utf8(fs::read(p).unwrap()).unwrap(),
    }
}

#[test]
fn tar_links_are_made_after_the_files() {
    use tar::EntryType::{Link, Symlink};
    let links = [
        ("links/readme-sym", "../readme.txt", Symlink),
        ("links/data-dir", "../data", Symlink),
        ("links/hard.bin", "data/part03.bin", Link),
    ];
    for (name, gzip) in [("l.tar", false), ("l.tar.gz", true)] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(name);
        let t = tar_with_links(&links);
        fs::write(&archive, if gzip { gz(&t) } else { t }).unwrap();
        let out = dir.path().join("out");
        let o = extract(&archive, &out, &[], &[]);
        assert_ok(&o);
        assert!(String::from_utf8_lossy(&o.stdout).contains("3 links made"));
        assert_eq!(link_target(&out.join("links/readme-sym")), "../readme.txt");
        assert_eq!(link_target(&out.join("links/data-dir")), "../data");
        assert_eq!(fs::read(out.join("links/hard.bin")).unwrap(), sample()["data/part03.bin"]);
        assert!(!archive.exists());
    }
}

#[test]
fn links_leaving_the_output_folder_are_refused() {
    use tar::EntryType::Symlink;
    for links in [
        vec![("evil", "../../outside", Symlink)],
        vec![("evil", "/etc/passwd", Symlink)],
        // "up" is in the tree, but walking through it climbs out.
        vec![("data/up", "..", Symlink), ("evil", "data/up/..", Symlink)],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("l.tar");
        fs::write(&archive, tar_with_links(&links)).unwrap();
        let before = fs::read(&archive).unwrap();
        let out = dir.path().join("out");
        let o = extract(&archive, &out, &[], &[]);
        assert!(!o.status.success(), "{links:?}");
        assert_eq!(fs::read(&archive).unwrap(), before);
        assert!(!out.exists());
    }
}

#[test]
fn tar_links_survive_a_crash() {
    use tar::EntryType::{Link, Symlink};
    let links = [("s", "readme.txt", Symlink), ("h", "readme.txt", Link)];
    for crash in ["commit:3", "commit:15"] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("l.tar");
        fs::write(&archive, tar_with_links(&links)).unwrap();
        let out = dir.path().join("out");
        let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", crash), ("MOLTZIP_BATCH_UNITS", "1")]);
        assert_eq!(o.status.code(), Some(99), "{}", String::from_utf8_lossy(&o.stderr));
        assert_ok(&extract(&archive, &out, &[], &[]));
        assert_eq!(link_target(&out.join("s")), "readme.txt");
        assert_eq!(fs::read(out.join("h")).unwrap(), b"hello\n");
    }
}

// ---- Passwords ----

/// Traditional PKWARE encryption ("ZipCrypto"), for test archives only.
fn zipcrypto(password: &[u8], crc: u32, plain: &[u8]) -> Vec<u8> {
    fn crc_byte(c: u32, b: u8) -> u32 {
        let mut c = c ^ b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
        c
    }
    let mut k = [0x1234_5678u32, 0x2345_6789, 0x3456_7890];
    let update = |k: &mut [u32; 3], b: u8| {
        k[0] = crc_byte(k[0], b);
        k[1] = (k[1].wrapping_add(k[0] & 0xFF)).wrapping_mul(134_775_813).wrapping_add(1);
        k[2] = crc_byte(k[2], (k[1] >> 24) as u8);
    };
    for &b in password {
        update(&mut k, b);
    }
    let mut header = data(7, 12);
    header[11] = (crc >> 24) as u8;
    header
        .iter()
        .chain(plain)
        .map(|&b| {
            let t = (k[2] | 2) as u16;
            let c = b ^ ((t.wrapping_mul(t ^ 1)) >> 8) as u8;
            update(&mut k, b);
            c
        })
        .collect()
}

fn make_zip_encrypted(path: &Path, tree: &Tree, aes: bool) {
    if !aes {
        let entries: Vec<_> = tree
            .iter()
            .map(|(n, b)| (n.as_str(), 0u16, zipcrypto(b"s3cret", crc32fast::hash(b), b), b.as_slice()))
            .collect();
        return make_zip_raw_flags(path, &entries, 1);
    }
    let mut w = zip::ZipWriter::new(fs::File::create(path).unwrap());
    for (name, bytes) in tree {
        let o = zip::write::SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, "s3cret");
        w.start_file(name, o).unwrap();
        w.write_all(bytes).unwrap();
    }
    w.finish().unwrap();
}

fn make_7z_encrypted(path: &Path, tree: &Tree) {
    let mut w = sevenz_rust2::ArchiveWriter::create(path).unwrap();
    w.set_content_methods(vec![
        sevenz_rust2::encoder_options::AesEncoderOptions::new("s3cret".into()).into(),
        sevenz_rust2::EncoderMethod::LZMA2.into(),
    ]);
    for (name, bytes) in tree {
        w.push_archive_entry(sevenz_rust2::ArchiveEntry::new_file(name), Some(bytes.as_slice())).unwrap();
    }
    w.finish().unwrap();
}

#[test]
fn encrypted_archives_need_the_right_password() {
    type Make = fn(&Path, &Tree);
    let makers: [(&str, Make); 3] = [
        ("zipcrypto.zip", |p, t| make_zip_encrypted(p, t, false)),
        ("aes.zip", |p, t| make_zip_encrypted(p, t, true)),
        ("aes.7z", make_7z_encrypted),
    ];
    for (name, make) in makers {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(name);
        let out = dir.path().join("out");
        make(&archive, &sample());
        let before = fs::read(&archive).unwrap();

        let o = extract(&archive, &out, &[], &[]);
        assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("password"), "{name}");
        let o = extract(&archive, &out, &["--password", "wrong"], &[]);
        assert!(!o.status.success(), "{name}: wrong password accepted");
        assert_eq!(fs::read(&archive).unwrap(), before, "{name}: archive changed");
        assert!(side_files(&archive).is_empty() || !out.exists() || read_tree(&out).is_empty(), "{name}");
        // A failed run may leave progress; the right password resumes it.
        assert_ok(&extract(&archive, &out, &[], &[("MOLTZIP_PASSWORD", "s3cret")]));
        assert_eq!(read_tree(&out), sample(), "{name}");
        assert!(!archive.exists());
    }
}

// ---- Split archives ----

/// Cuts an archive into pieces `name.001`, `name.002`, ... as 7-Zip's
/// "split to volumes" does, and returns the first piece.
fn split(archive: &Path, piece: usize) -> PathBuf {
    let bytes = fs::read(archive).unwrap();
    fs::remove_file(archive).unwrap();
    for (i, c) in bytes.chunks(piece).enumerate() {
        fs::write(format!("{}.{:03}", archive.display(), i + 1), c).unwrap();
    }
    PathBuf::from(format!("{}.001", archive.display()))
}

fn pieces(first: &Path) -> usize {
    let dir = first.parent().unwrap();
    let stem = first.file_name().unwrap().to_string_lossy().trim_end_matches(".001").to_string();
    fs::read_dir(dir)
        .unwrap()
        .filter(|e| {
            let n = e.as_ref().unwrap().file_name().to_string_lossy().into_owned();
            n.starts_with(&stem) && n.len() == stem.len() + 4 && n[stem.len() + 1..].bytes().all(|b| b.is_ascii_digit())
        })
        .count()
}

#[test]
fn split_archives_extract_in_place_and_resume() {
    for (name, make) in [
        ("s.zip", make_zip as fn(&Path, &Tree)),
        ("s.7z", make_7z_files),
        ("s.tar", make_tar),
        ("s.tar.gz", make_tgz_multi),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(name);
        make(&archive, &sample());
        let first = split(&archive, 100_000);
        let total = pieces(&first);
        assert!(total >= 3, "{name}: {total} pieces");

        let out = dir.path().join("out");
        let o = extract(&first, &out, &[], &[("MOLTZIP_CRASH_AT", "commit:4"), ("MOLTZIP_BATCH_UNITS", "1")]);
        assert_eq!(o.status.code(), Some(99), "{name}: {}", String::from_utf8_lossy(&o.stderr));
        if !name.ends_with(".gz") {
            assert!(pieces(&first) <= total, "{name}");
        }
        assert_ok(&extract(&first, &out, &[], &[]));
        assert_eq!(read_tree(&out), sample(), "{name}");
        assert_eq!(pieces(&first), 0, "{name}: pieces left");
        assert!(side_files(&first).is_empty());
    }
}

#[test]
fn split_archive_default_output_and_missing_piece() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("photos.zip");
    make_zip(&archive, &sample());
    let first = split(&archive, 60_000);
    // Opening a later piece points to the first.
    let o = extract(&dir.path().join("photos.zip.002"), &dir.path().join("o"), &[], &[]);
    assert!(String::from_utf8_lossy(&o.stderr).contains(".001"));
    // A missing middle piece is refused.
    let third = dir.path().join("photos.zip.003");
    let saved = fs::read(&third).unwrap();
    fs::remove_file(&third).unwrap();
    let o = extract(&first, &dir.path().join("o"), &[], &[]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("missing"), "{}", String::from_utf8_lossy(&o.stderr));
    fs::write(&third, saved).unwrap();
    assert_ok(&moltzip(&["extract", first.to_str().unwrap(), "--keep-free", "0", "--yes"], &[]));
    assert_eq!(read_tree(&dir.path().join("photos")), sample());
}

// ---- 7z restore ----

#[test]
fn restore_7z_solid() {
    restore_after_crash(make_7z_solid, "a.7z");
}

#[test]
fn restore_7z_non_solid() {
    restore_after_crash(make_7z_files, "a.7z");
}

#[test]
fn restored_7z_is_readable_by_the_7z_crate() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.7z");
    let out = dir.path().join("out");
    make_7z_solid(&archive, &sample());
    let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", "commit:3"), ("MOLTZIP_BATCH_UNITS", "1")]);
    assert_eq!(o.status.code(), Some(99));
    assert_ok(&moltzip(&["restore", archive.to_str().unwrap(), "-o", out.to_str().unwrap()], &[]));
    let rest = dir.path().join("rest");
    sevenz_rust2::decompress_file(&archive, &rest).unwrap();
    let mut all = read_tree(&out);
    all.extend(read_tree(&rest));
    assert_eq!(all, sample());
}

#[test]
fn restore_before_any_cut_leaves_the_archive_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.7z");
    let out = dir.path().join("out");
    make_7z_files(&archive, &sample());
    let before = fs::read(&archive).unwrap();
    let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", "flush:1"), ("MOLTZIP_BATCH_UNITS", "1")]);
    assert_eq!(o.status.code(), Some(99));
    assert_ok(&moltzip(&["restore", archive.to_str().unwrap(), "-o", out.to_str().unwrap()], &[]));
    assert_eq!(fs::read(&archive).unwrap(), before);
    assert!(side_files(&archive).is_empty());
}

/// A few large files, for freeing the archive while one is still decoding.
fn large() -> Tree {
    let mut t = Tree::new();
    t.insert("a.txt".into(), b"first\n".to_vec());
    t.insert("big/one.bin".into(), data(7, 900_000));
    t.insert("big/two.bin".into(), [data(8, 300_000), vec![0; 400_000], data(9, 200_001)].concat());
    t.insert("z.bin".into(), data(10, 70_000));
    t
}

fn make_7z_with(path: &Path, tree: &Tree, methods: Vec<sevenz_rust2::EncoderConfiguration>) {
    let mut w = sevenz_rust2::ArchiveWriter::create(path).unwrap();
    w.set_content_methods(methods);
    let entries = tree.keys().map(|n| sevenz_rust2::ArchiveEntry::new_file(n)).collect();
    let readers = tree.values().map(|b| sevenz_rust2::SourceReader::new(b.as_slice())).collect();
    w.push_archive_entries(entries, readers).unwrap();
    w.finish().unwrap();
}

/// Streams every unit in small steps, crashing at each stage in turn.
fn stream_crashes(make: &dyn Fn(&Path, &Tree), name: &str) {
    let step = [("MOLTZIP_STREAM", "1"), ("MOLTZIP_STREAM_STEP", "100000")];
    for crash in ["flush:1", "commit:1", "flush:2", "commit:3", "flush:5", "commit:6", "flush:7", "commit:8", "flush:15"] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(name);
        let out = dir.path().join("out");
        let tree = large();
        make(&archive, &tree);
        let original = fs::read(&archive).unwrap();

        let o = extract(&archive, &out, &[], &[step[0], step[1], ("MOLTZIP_CRASH_AT", crash)]);
        if o.status.code() == Some(0) && crash == "flush:15" {
            continue; // done in fewer steps
        }
        assert_eq!(o.status.code(), Some(99), "{name} {crash}: {}", String::from_utf8_lossy(&o.stderr));
        let left = fs::read(&archive).unwrap();
        assert!(left.iter().zip(&original).all(|(a, b)| a == b || *a == 0), "{name} {crash}: archive bytes changed");

        // A second crash, on the way back up, then the rest.
        let o = extract(&archive, &out, &[], &[step[0], step[1], ("MOLTZIP_CRASH_AT", "flush:2")]);
        assert!(matches!(o.status.code(), Some(0 | 99)), "{name} {crash}: {}", String::from_utf8_lossy(&o.stderr));
        if o.status.code() == Some(99) {
            // Going on without the settings must work as well.
            assert_ok(&extract(&archive, &out, &[], &[]));
        }
        assert!(read_tree(&out) == tree, "{name} {crash}: wrong files");
        assert!(!archive.exists());
        assert!(side_files(&archive).is_empty());
    }
}

#[test]
fn zip_entries_are_freed_half_way() {
    stream_crashes(&make_zip, "a.zip");
}

#[test]
fn zip_entries_of_other_methods_are_freed_half_way() {
    let make = |p: &Path, t: &Tree| {
        type Encoder = fn(&[u8]) -> Vec<u8>;
        let encoders: [(u16, Encoder); 4] = [(12, bz), (93, zst), (95, xz), (0, |b| b.to_vec())];
        let entries: Vec<_> = t
            .iter()
            .zip(encoders.iter().cycle())
            .map(|((n, b), (m, enc))| (n.as_str(), *m, enc(b), b.as_slice()))
            .collect();
        make_zip_raw(p, &entries);
    };
    stream_crashes(&make, "a.zip");
}

#[test]
fn tar_members_are_freed_half_way() {
    stream_crashes(&make_tar, "a.tar");
}

#[test]
fn sevenz_blocks_are_freed_half_way() {
    use sevenz_rust2::EncoderMethod as M;
    stream_crashes(&|p, t| make_7z_with(p, t, vec![M::LZMA2.into()]), "lzma2.7z");
    stream_crashes(&|p, t| make_7z_with(p, t, vec![M::LZMA.into(), M::BCJ_X86_FILTER.into()]), "x86.7z");
    stream_crashes(&|p, t| make_7z_with(p, t, vec![M::COPY.into()]), "copy.7z");
}

#[test]
fn damage_in_a_large_file_is_found_before_anything_is_freed() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    let mut tree = large();
    tree.remove("z.bin");
    make_zip_raw(&archive, &[("one.bin", 0, tree["big/one.bin"].clone(), &tree["big/one.bin"])]);
    let mut bytes = fs::read(&archive).unwrap();
    bytes[800_000] ^= 1;
    fs::write(&archive, &bytes).unwrap();
    let o = extract(&archive, &dir.path().join("out"), &[], &[("MOLTZIP_STREAM", "1"), ("MOLTZIP_STREAM_STEP", "100000")]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("checksum"), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(fs::read(&archive).unwrap() == bytes);
}

#[test]
fn a_changed_part_file_is_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar");
    let out = dir.path().join("out");
    make_tar(&archive, &large());
    let env = [("MOLTZIP_STREAM", "1"), ("MOLTZIP_STREAM_STEP", "100000"), ("MOLTZIP_CRASH_AT", "commit:4")];
    assert_eq!(extract(&archive, &out, &[], &env).status.code(), Some(99));
    let part = out.join("big/two.bin.moltzip-part");
    let mut b = fs::read(&part).unwrap();
    b[10] ^= 1;
    fs::write(&part, &b).unwrap();
    let o = extract(&archive, &out, &[], &[]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("was changed outside"), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(archive.exists() && fs::read(&part).unwrap() == b);
}

/// Cuts a ZIP into `x.z01`, ..., `x.zip`, as `zip -s` does: a marker first,
/// and places in the index given as piece number and offset in that piece.
fn span(archive: &Path, piece: usize) -> usize {
    let mut b = fs::read(archive).unwrap();
    let end = b.len() - 22;
    let u32_at = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
    let index = u32_at(&b, end + 16) + 4;
    b.splice(0..0, *b"PK\x07\x08");
    let end = end + 4;
    let mut at = index;
    let place = |b: &mut Vec<u8>, disk: usize, offset: usize, v: usize| {
        b[disk..disk + 2].copy_from_slice(&((v / piece) as u16).to_le_bytes());
        b[offset..offset + 4].copy_from_slice(&((v % piece) as u32).to_le_bytes());
    };
    while at < end {
        let v = u32_at(&b, at + 42) + 4;
        place(&mut b, at + 34, at + 42, v);
        at += 46 + [28, 30, 32].iter().map(|i| u16::from_le_bytes([b[at + i], b[at + i + 1]]) as usize).sum::<usize>();
    }
    place(&mut b, end + 6, end + 16, index);
    let last = (b.len() - 1) / piece;
    b[end + 4..end + 6].copy_from_slice(&(last as u16).to_le_bytes());
    fs::remove_file(archive).unwrap();
    for (i, c) in b.chunks(piece).enumerate() {
        let ext = if i == last { "zip".to_string() } else { format!("z{:02}", i + 1) };
        fs::write(archive.with_extension(ext), c).unwrap();
    }
    last + 1
}

fn files_in(dir: &Path) -> usize {
    fs::read_dir(dir).unwrap().filter(|e| e.as_ref().unwrap().path().is_file()).count()
}

#[test]
fn spanned_zips_extract_in_place_and_resume() {
    for piece in [90_000, 137_111, 600_000] {
        for crash in ["", "flush:1", "commit:1", "flush:4", "commit:7", "commit:12"] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("s.zip");
            let out = dir.path().join("out");
            make_zip(&archive, &sample());
            assert!(span(&archive, piece) >= 2);
            if !crash.is_empty() {
                let o = extract(&archive, &out, &[], &[("MOLTZIP_CRASH_AT", crash), ("MOLTZIP_BATCH_UNITS", "1")]);
                assert_eq!(o.status.code(), Some(99), "{crash}: {}", String::from_utf8_lossy(&o.stderr));
                assert!(archive.exists());
            }
            assert_ok(&extract(&archive, &out, &[], &[]));
            assert!(read_tree(&out) == sample(), "{piece} {crash}");
            assert_eq!(files_in(dir.path()), 0, "{piece} {crash}: pieces left");
        }
    }
}

#[test]
fn spanned_zip_with_a_missing_piece_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("s.zip");
    make_zip(&archive, &sample());
    let n = span(&archive, 90_000);
    let o = moltzip(&["check", archive.with_extension("z01").to_str().unwrap()], &[]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("open s.zip"));
    fs::remove_file(archive.with_extension("z03")).unwrap();
    let o = extract(&archive, &dir.path().join("out"), &[], &[]);
    assert!(!o.status.success());
    let e = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(e.contains(&format!("this ZIP has {n} pieces, but 3 were found")), "{e}");
    assert_eq!(files_in(dir.path()), n - 1);
}

#[test]
fn sevenz_symlinks_are_made_after_the_files() {
    let make = |p: &Path| {
        let mut w = sevenz_rust2::ArchiveWriter::create(p).unwrap();
        for (name, data, link) in
            [("dir/a.txt", "hello", false), ("dir/l", "a.txt", true), ("evil", "../../out.txt", true)]
        {
            let mut e = sevenz_rust2::ArchiveEntry::new_file(name);
            if link {
                e.has_windows_attributes = true;
                e.windows_attributes = 0x8000 | 0o120777 << 16;
            }
            w.push_archive_entry(e, Some(data.as_bytes())).unwrap();
        }
        w.finish().unwrap();
    };
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.7z");
    let out = dir.path().join("out");
    make(&archive);
    assert_ok(&extract(&archive, &out, &[], &[]));
    assert_eq!(fs::read(out.join("dir/a.txt")).unwrap(), b"hello");
    assert_eq!(link_target(&out.join("dir/l")), "a.txt");
    // One that points outside stays a plain file.
    assert!(fs::symlink_metadata(out.join("evil")).unwrap().is_file());
    assert_eq!(fs::read(out.join("evil")).unwrap(), b"../../out.txt");
}

/// The archives in `fixtures/rar`: files, password, and (path, size, CRC-32).
type RarCase = (Vec<PathBuf>, Option<String>, Vec<(String, u64, u32)>);

fn rar_cases() -> Vec<RarCase> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rar");
    let mut cases: Vec<RarCase> = Vec::new();
    for line in fs::read_to_string(dir.join("expected.txt")).unwrap().lines().filter(|l| !l.starts_with('#')) {
        if let Some(l) = line.strip_prefix("  ") {
            let mut w = l.splitn(3, ' ');
            let crc = u32::from_str_radix(w.next().unwrap(), 16).unwrap();
            let len = w.next().unwrap().parse().unwrap();
            cases.last_mut().unwrap().2.push((w.next().unwrap().to_string(), len, crc));
            continue;
        }
        let (name, pw) = line.split_once(' ').unwrap();
        let mut files = vec![dir.join(name)];
        if let Some(i) = name.find(".part") {
            let rest = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path());
            files.extend(rest.filter(|p| {
                let n = p.file_name().unwrap().to_string_lossy().into_owned();
                n.starts_with(&name[..i + 5]) && n != name
            }));
        }
        cases.push((files, (pw != "-").then(|| pw.to_string()), Vec::new()));
    }
    assert!(cases.len() >= 10);
    cases
}

/// Extracts every case; `crash_step` crashes again and again on the way.
fn rar_run(envs: &[(&str, &str)], crash: bool) {
    for (files, pw, expected) in rar_cases() {
        let dir = tempfile::tempdir().unwrap();
        for f in &files {
            fs::copy(f, dir.path().join(f.file_name().unwrap())).unwrap();
        }
        let archive = dir.path().join(files[0].file_name().unwrap());
        let out = dir.path().join("out");
        let extra: Vec<&str> = pw.iter().flat_map(|p| ["-p", p.as_str()]).collect();
        for at in ["commit:1", "flush:2", "commit:2", "flush:3"].iter().filter(|_| crash) {
            let o = extract(&archive, &out, &extra, &[envs, &[("MOLTZIP_CRASH_AT", *at)]].concat());
            match o.status.code() {
                Some(0) => break,
                Some(99) => {}
                _ => panic!("{} {at}: {}", archive.display(), String::from_utf8_lossy(&o.stderr)),
            }
        }
        if archive.exists() {
            assert_ok(&extract(&archive, &out, &extra, envs));
        }
        let tree = read_tree(&out);
        assert_eq!(tree.len(), expected.len(), "{}", archive.display());
        for (path, len, crc) in &expected {
            let b = tree.get(path).unwrap_or_else(|| panic!("{}: no {path}", archive.display()));
            assert_eq!((b.len() as u64, crc32fast::hash(b)), (*len, *crc), "{}: {path}", archive.display());
        }
        assert_eq!(files_in(dir.path()), 0, "{}: something is left", archive.display());
    }
}

#[test]
fn rar_extracts_in_place() {
    rar_run(&[], false);
}

#[test]
fn rar_files_are_freed_half_way() {
    rar_run(&[("MOLTZIP_STREAM", "1"), ("MOLTZIP_STREAM_STEP", "70000")], true);
}

#[test]
fn rar_wrong_password_and_missing_piece_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    for (files, pw, _) in rar_cases() {
        for f in &files {
            fs::copy(f, dir.path().join(f.file_name().unwrap())).unwrap();
        }
        let archive = dir.path().join(files[0].file_name().unwrap());
        let out = dir.path().join("out");
        let refused = |extra: &[&str], what: &str| {
            let o = extract(&archive, &out, extra, &[]);
            let e = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(!o.status.success() && e.contains(what), "{}: {e}", archive.display());
            assert!(archive.exists() && !out.exists() && side_files(&archive).is_empty());
        };
        if pw.is_some() {
            refused(&[], "encrypted");
            refused(&["-p", "not this"], "password");
        }
        if files.len() > 2 {
            let mut names: Vec<_> = files.iter().map(|f| f.file_name().unwrap()).collect();
            names.sort();
            fs::remove_file(dir.path().join(names.last().unwrap())).unwrap();
            refused(&[], "missing");
            fs::remove_file(dir.path().join(names[1])).unwrap();
            refused(&[], "missing");
        }
    }
}

/// `tar -cf x.tar .` starts with an entry for the folder itself.
#[test]
fn tar_of_the_current_folder_extracts() {
    let tree = sample();
    let mut b = tar::Builder::new(Vec::new());
    let mut dir = tar::Header::new_ustar();
    dir.set_entry_type(tar::EntryType::Directory);
    dir.set_size(0);
    dir.set_mode(0o755);
    dir.as_mut_bytes()[..2].copy_from_slice(b"./");
    dir.set_cksum();
    b.append(&dir, std::io::empty()).unwrap();
    for (name, data) in &tree {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, format!("./{name}"), data.as_slice()).unwrap();
    }
    let bytes = b.into_inner().unwrap();
    let step = [("MOLTZIP_STREAM_STEP", "50000")];
    for (name, bytes) in [("a.tar", bytes.clone()), ("a.tar.gz", gz(&bytes)), ("a.tar.zst", zst(&bytes))] {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join(name);
        fs::write(&archive, bytes).unwrap();
        let out = tmp.path().join("out");
        let o = extract(&archive, &out, &[], &[&step[..], &[("MOLTZIP_CRASH_AT", "commit:1")]].concat());
        assert_eq!(o.status.code(), Some(99), "{name}: {}", String::from_utf8_lossy(&o.stderr));
        assert_ok(&extract(&archive, &out, &[], &step));
        assert_eq!(read_tree(&out), tree, "{name}");
    }
}

#[test]
fn zip_and_7z_of_the_current_folder_extract() {
    let tmp = tempfile::tempdir().unwrap();
    let expected = Tree::from([("a.txt".to_string(), b"one".to_vec())]);

    let zip = tmp.path().join("a.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&zip).unwrap());
    let opts = zip::write::SimpleFileOptions::default();
    w.add_directory("./", opts).unwrap();
    // Other tools drop a leading slash too.
    w.start_file("/a.txt", opts).unwrap();
    w.write_all(b"one").unwrap();
    w.finish().unwrap();

    let sevenz = tmp.path().join("b.7z");
    let mut w = sevenz_rust2::ArchiveWriter::create(&sevenz).unwrap();
    w.push_archive_entry::<&[u8]>(sevenz_rust2::ArchiveEntry::new_directory("."), None).unwrap();
    w.push_archive_entry(sevenz_rust2::ArchiveEntry::new_file("./a.txt"), Some(&b"one"[..])).unwrap();
    w.finish().unwrap();

    for a in [zip, sevenz] {
        let out = a.with_extension("out");
        assert_ok(&extract(&a, &out, &[], &[]));
        assert_eq!(read_tree(&out), expected);
    }
}

#[test]
fn old_tar_extracts_and_sparse_tar_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let old = tmp.path().join("old.tar");
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_old();
    h.set_size(3);
    h.set_mode(0o644);
    b.append_data(&mut h, "a.txt", &b"one"[..]).unwrap();
    fs::write(&old, b.into_inner().unwrap()).unwrap();
    let out = tmp.path().join("out");
    assert_ok(&extract(&old, &out, &[], &[]));
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"one");

    let sparse = tmp.path().join("sparse.tar");
    let mut b = tar::Builder::new(Vec::new());
    b.append_pax_extensions([("GNU.sparse.major", &b"1"[..]), ("GNU.sparse.name", b"a.txt")]).unwrap();
    let mut h = tar::Header::new_ustar();
    h.set_size(3);
    b.append_data(&mut h, "GNUSparseFile.0/a.txt", &b"one"[..]).unwrap();
    let bytes = b.into_inner().unwrap();
    for bytes in [gz(&bytes), bytes] {
        fs::write(&sparse, &bytes).unwrap();
        let o = extract(&sparse, &tmp.path().join("out2"), &[], &[]);
        assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("sparse"));
        assert_eq!(fs::read(&sparse).unwrap(), bytes);
    }
}

/// 7-Zip's threads each start with an empty dictionary, in the middle of the
/// block. MoltZip's own decoder must forget the byte before that too.
#[test]
fn sevenz_with_dictionary_resets_is_freed_half_way() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.7z");
    let out = dir.path().join("out");
    let line = |i: u32| format!("line {} of the file, {}\n", i, i.wrapping_mul(2654435761) >> 12);
    let tree = Tree::from([
        ("a.txt".to_string(), (0..90_000).flat_map(|i| line(i).into_bytes()).collect()),
        ("b.txt".to_string(), (0..60_000).flat_map(|i| line(i * 3).into_bytes()).collect()),
    ]);
    let mut w = sevenz_rust2::ArchiveWriter::create(&archive).unwrap();
    // Chunks are at least as long as the dictionary, 256 KB at level 0.
    w.set_content_methods(vec![
        sevenz_rust2::encoder_options::Lzma2Options::from_level_mt(0, 4, 300_001).into(),
    ]);
    let entries = tree.keys().map(|n| sevenz_rust2::ArchiveEntry::new_file(n)).collect();
    let readers = tree.values().map(|b| sevenz_rust2::SourceReader::new(b.as_slice())).collect();
    w.push_archive_entries(entries, readers).unwrap();
    w.finish().unwrap();
    assert_ok(&extract(&archive, &out, &[], &[("MOLTZIP_STREAM", "1"), ("MOLTZIP_STREAM_STEP", "200000")]));
    assert_eq!(read_tree(&out), tree);
}
