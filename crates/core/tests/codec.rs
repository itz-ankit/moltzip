//! Decoders against files made by the real tools. Each file is decoded once
//! straight through, then once more in many short lives: at each point the
//! state is saved, the decoder dropped, and every archive byte before
//! `consumed()` overwritten, so that a decoder reading freed data fails.
//!
//! Needs `xz`, `bzip2`, `gzip` and a libarchive `tar`; a missing tool skips
//! its cases, and says so.

use rayon::prelude::*;
use moltzip_core::codec::{Decoder, Loader, Saver, Src, bzip2::Bzip2, inflate::Gzip, xz::Xz, zstd::Zstd};
use std::io::{Cursor, Write};
use std::process::{Command, Stdio};

type Load = fn(Src, &mut Loader) -> std::io::Result<Box<dyn Decoder>>;
type Open = fn(Src) -> Box<dyn Decoder>;

fn src(b: &[u8], at: u64) -> Src {
    Src::new(Box::new(Cursor::new(b.to_vec())), at, b.len() as u64).unwrap()
}

fn all(d: &mut dyn Decoder) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 77_777];
    loop {
        match d.read(&mut buf, false)? {
            0 => break,
            n => out.extend_from_slice(&buf[..n]),
        }
    }
    assert!(d.finished());
    Ok(out)
}

fn in_lives(packed: &[u8], open: Open, load: Load, step: usize) -> (Vec<u8>, usize) {
    let mut packed = packed.to_vec();
    let mut d = open(src(&packed, 0));
    let mut out = Vec::new();
    let mut buf = vec![0u8; 10_007];
    let mut lives = 1;
    let mut since = 0;
    while !d.finished() {
        let n = d.read(&mut buf, since >= step).unwrap();
        out.extend_from_slice(&buf[..n]);
        since += n;
        if since >= step && d.at_point() && !d.finished() {
            let mut s = Saver::default();
            d.save(&mut s);
            let at = d.consumed();
            packed[..at as usize].fill(0xA5);
            d = load(src(&packed, at), &mut Loader(&s.0)).unwrap();
            lives += 1;
            since = 0;
        }
    }
    (out, lives)
}

fn sample() -> Vec<u8> {
    // Text, code-like and random stretches, with long and short repeats.
    let mut x = 88172645463325252u64;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut v = Vec::new();
    while v.len() < 6_000_000 {
        match rnd() % 6 {
            0 => (0..rnd() % 40_000).for_each(|_| v.push(rnd() as u8)),
            1 => v.resize(v.len() + (rnd() % 90_000) as usize, (rnd() % 3) as u8),
            2 if v.len() > 1000 => {
                let from = (rnd() as usize) % (v.len() - 900);
                let n = (rnd() as usize % 50_000).min(v.len() - from);
                v.extend_from_within(from..from + n);
            }
            _ => (0..rnd() % 3000).for_each(|_| {
                let w = ["the ", "archive ", "molts ", "\r\n", "0x", "fn ", "\u{e8}\0\0\u{1}"][rnd() as usize % 7];
                v.extend_from_slice(w.as_bytes());
                v.push(b'a' + (rnd() % 26) as u8);
            }),
        }
    }
    v
}

fn pipe(cmd: &str, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut c = Command::new(cmd).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().ok()?;
    let mut stdin = c.stdin.take().unwrap();
    let input = input.to_vec();
    let t = std::thread::spawn(move || stdin.write_all(&input));
    let o = c.wait_with_output().unwrap();
    t.join().unwrap().ok()?;
    o.status.success().then_some(o.stdout)
}

fn check(name: &str, packed: Option<Vec<u8>>, plain: &[u8], open: Open, load: Load) {
    let Some(packed) = packed else {
        eprintln!("SKIPPED {name}: tool missing");
        return;
    };
    let out = all(&mut *open(src(&packed, 0))).unwrap();
    let differs = out.iter().zip(plain).position(|(a, b)| a != b);
    assert!(out == plain, "{name}: {} bytes, not {}; first difference at {differs:?}", out.len(), plain.len());
    for step in [1, 300_000] {
        // One life per point is slow with big windows; sample is enough.
        let part = if step == 1 { 40_000 } else { step };
        let (out, lives) = in_lives(&packed, open, load, part);
        assert!(out == plain, "{name}: wrong output after resuming");
        eprintln!("{name}: {} -> {} bytes in {lives} lives", packed.len(), plain.len());
    }
    // Damage must never pass for good data. A zstd frame need not have a
    // checksum (bit 2 of its fifth byte), and macOS's tar may leave it out;
    // then only a cut can be noticed for certain.
    let sums = !name.starts_with("zstd") || packed[4] & 4 != 0;
    if !sums {
        eprintln!("{name}: made without a checksum, so only cuts are tested");
    }
    for i in 1..40 {
        let mut b = packed.clone();
        let at = b.len() * i / 40;
        b[at] ^= 1 << (i % 8);
        if let Ok(out) = all(&mut *open(src(&b, 0))) {
            assert!(out == plain || !sums, "{name}: damage at {at} went unnoticed");
        }
        assert!(all(&mut *open(src(&packed[..at], 0))).is_err(), "{name}: cut at {at} went unnoticed");
    }
}

fn windows_tar(args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    // libarchive's tar, used as a plain compressor for a tar of one file.
    let tar = if cfg!(windows) { r"C:\Windows\System32\tar.exe" } else { "bsdtar" };
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), input).unwrap();
    // The same time in every tar, so two tars of one file are equal.
    let f = std::fs::File::options().write(true).open(dir.path().join("f")).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000)).unwrap();
    drop(f);
    let o = Command::new(tar).current_dir(dir.path()).args(["-cf", "-"]).args(args).arg("f").output().ok()?;
    o.status.success().then_some(o.stdout)
}

#[test]
fn xz_files() {
    let p = sample();
    let open: Open = |s| Box::new(Xz::new(s));
    let load: Load = |s, l| Ok(Box::new(Xz::load(s, l)?));
    let cases = [
        &["-c", "-T1", "-6"][..],
        &["-c", "-T1", "-9e", "--check=sha256"],
        &["-c", "-T1", "-0", "--check=crc32"],
        &["-c", "--block-size=500000", "--check=none"],
        &["-c", "-T1", "--x86", "--lzma2=preset=6"],
        &["-c", "-T1", "--arm", "--lzma2=preset=1"],
        &["-c", "-T1", "--armthumb", "--lzma2=preset=1"],
        &["-c", "-T1", "--arm64", "--lzma2=preset=1"],
        &["-c", "-T1", "--powerpc", "--lzma2=preset=1"],
        &["-c", "-T1", "--sparc", "--lzma2=preset=1"],
        &["-c", "-T1", "--delta=dist=4", "--x86", "--lzma2=preset=1,lc=0,lp=2,pb=0"],
        &["-c", "-T1", "--lzma2=preset=6,dict=65536,lc=4"],
    ];
    // rayon keeps to the number of processors.
    cases.par_iter().for_each(|&args| {
        if args.contains(&"--check=none") {
            // No checksum: damage can't be noticed, only decoding is tested.
            if let Some(b) = pipe("xz", args, &p) {
                assert!(in_lives(&b, open, load, 100_000).0 == p);
            }
            return;
        }
        check(&format!("xz {args:?}"), pipe("xz", args, &p), &p, open, load);
    });
}

#[test]
fn bzip2_files() {
    let p = sample();
    let open: Open = |s| Box::new(Bzip2::new(s));
    let load: Load = |s, l| Ok(Box::new(Bzip2::load(s, l)?));
    for level in ["-1", "-9"] {
        check(&format!("bzip2 {level}"), pipe("bzip2", &["-c", level], &p), &p, open, load);
    }
    if let (Some(a), Some(b)) = (pipe("bzip2", &["-c"], &p[..70_000]), pipe("bzip2", &["-c"], &p[70_000..])) {
        assert!(in_lives(&[a, b].concat(), open, load, 1).0 == p);
    }
}

#[test]
fn gzip_files() {
    let p = sample();
    let open: Open = |s| Box::new(Gzip::new(s));
    let load: Load = |s, l| Ok(Box::new(Gzip::load(s, l)?));
    for level in ["-1", "-9"] {
        check(&format!("gzip {level}"), pipe("gzip", &["-c", level], &p), &p, open, load);
    }
    if let (Some(a), Some(b)) = (pipe("gzip", &["-c"], &p[..70_000]), pipe("gzip", &["-c"], &p[70_000..])) {
        assert!(in_lives(&[a, b, vec![0; 512]].concat(), open, load, 1).0 == p);
    }
}

#[test]
fn zstd_files() {
    let p = sample();
    // Only a tar that isn't compressed is padded to whole records.
    let mut plain = windows_tar(&[], &p);
    if let Some(t) = &mut plain {
        t.truncate(512 + p.len().next_multiple_of(512) + 1024);
    }
    let open: Open = |s| Box::new(Zstd::new(s));
    let load: Load = |s, l| Ok(Box::new(Zstd::load(s, l)?));
    let made = pipe("zstd", &["-c", "-3", "--check"], &p);
    assert!(made.as_ref().is_none_or(|b| b[4] & 4 != 0), "zstd was told to add a checksum");
    check("zstd tool", made, &p, open, load);
    for level in ["1", "3", "9", "19"] {
        let opt = format!("zstd:compression-level={level}");
        let packed = windows_tar(&["--zstd", "--options", &opt], &p);
        let Some(plain) = &plain else { return eprintln!("SKIPPED zstd: no libarchive tar") };
        check(&format!("zstd {level}"), packed, plain, open, load);
    }
}
