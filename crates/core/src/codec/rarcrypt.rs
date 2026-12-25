//! The hashes, key derivations and ciphers RAR uses.

use super::xz::Sha256;
use super::{Loader, Saver, bad};
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

/// AES-CBC decryption with a 128- or 256-bit key.
pub struct Aes {
    key: Key,
    /// The last encrypted block, which the next one is combined with.
    pub iv: [u8; 16],
}

enum Key {
    K128(Box<aes::Aes128>),
    K256(Box<aes::Aes256>),
}

impl Aes {
    /// `key` is 16 or 32 bytes long.
    pub fn new(key: &[u8], iv: [u8; 16]) -> Self {
        let key = if key.len() == 16 {
            Key::K128(Box::new(aes::Aes128::new(GenericArray::from_slice(key))))
        } else {
            Key::K256(Box::new(aes::Aes256::new(GenericArray::from_slice(key))))
        };
        Self { key, iv }
    }

    /// `data` is whole blocks of 16 bytes.
    pub fn decrypt(&mut self, data: &mut [u8]) {
        let mut before = [0u8; 1024];
        for chunk in data.chunks_mut(1024) {
            let n = chunk.len();
            before[..n].copy_from_slice(chunk);
            for run in chunk.chunks_mut(128) {
                let mut blocks = [GenericArray::from([0u8; 16]); 8];
                let count = run.len() / 16;
                for (b, c) in blocks.iter_mut().zip(run.chunks_exact(16)) {
                    b.copy_from_slice(c);
                }
                match &self.key {
                    Key::K128(k) => k.decrypt_blocks(&mut blocks[..count]),
                    Key::K256(k) => k.decrypt_blocks(&mut blocks[..count]),
                }
                for (b, c) in blocks.iter().zip(run.chunks_exact_mut(16)) {
                    c.copy_from_slice(b);
                }
            }
            for (c, p) in chunk.iter_mut().zip(self.iv.iter().chain(&before)) {
                *c ^= p;
            }
            self.iv.copy_from_slice(&before[n - 16..n]);
        }
    }
}

#[derive(Clone)]
pub struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self { h: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0], buf: [0; 64], len: 0 }
    }
}

impl Sha1 {
    /// Returns the last 16 words of the message schedule.
    fn block(h: &mut [u32; 5], b: &[u8]) -> [u32; 16] {
        let mut w = [0u32; 80];
        for (x, c) in w.iter_mut().zip(b.chunks_exact(4)) {
            *x = u32::from_be_bytes(c.try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, x) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A82_7999),
                1 => (b ^ c ^ d, 0x6ED9_EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*x);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
        w[64..].try_into().unwrap()
    }

    /// RAR 3 and 4 hash through a routine that overwrites each whole block it
    /// takes straight from `data`. It matters for long passwords, and archives
    /// depend on it.
    fn feed(&mut self, data: &mut [u8], overwrite: bool) {
        let have = (self.len % 64) as usize;
        self.len += data.len() as u64;
        if have + data.len() < 64 {
            self.buf[have..have + data.len()].copy_from_slice(data);
            return;
        }
        let mut at = 0;
        if have > 0 {
            at = 64 - have;
            self.buf[have..].copy_from_slice(&data[..at]);
            Self::block(&mut self.h, &self.buf);
        }
        while at + 64 <= data.len() {
            let w = Self::block(&mut self.h, &data[at..at + 64]);
            if overwrite {
                for (c, x) in data[at..at + 64].chunks_exact_mut(4).zip(w) {
                    c.copy_from_slice(&x.to_le_bytes());
                }
            }
            at += 64;
        }
        let rest = data.len() - at;
        self.buf[..rest].copy_from_slice(&data[at..]);
    }

    pub fn finish(mut self) -> [u32; 5] {
        let bits = self.len * 8;
        let have = (self.len % 64) as usize;
        self.buf[have] = 0x80;
        self.buf[have + 1..].fill(0);
        if have >= 56 {
            Self::block(&mut self.h, &self.buf);
            self.buf.fill(0);
        }
        self.buf[56..].copy_from_slice(&bits.to_be_bytes());
        Self::block(&mut self.h, &self.buf);
        self.h
    }
}

/// HMAC-SHA-256 with the key already taken in.
#[derive(Clone)]
struct Hmac {
    inner: Sha256,
    outer: Sha256,
}

impl Hmac {
    fn new(key: &[u8]) -> Self {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            let mut h = Sha256::default();
            h.update(key);
            k[..32].copy_from_slice(&h.finish());
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let (mut inner, mut outer) = (Sha256::default(), Sha256::default());
        inner.update(&k.map(|b| b ^ 0x36));
        outer.update(&k.map(|b| b ^ 0x5C));
        Self { inner, outer }
    }

    fn of(&self, data: &[u8]) -> [u8; 32] {
        let (mut i, mut o) = (self.inner.clone(), self.outer.clone());
        i.update(data);
        o.update(&i.finish());
        o.finish()
    }
}

pub fn hmac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    Hmac::new(key).of(data)
}

#[derive(Clone, Debug)]
pub struct Rar5Keys {
    pub key: [u8; 32],
    pub hash: [u8; 32],
    pub check: [u8; 8],
}

type Cache<K, V> = Mutex<Option<HashMap<K, V>>>;

/// Derived keys are kept: every file of an archive usually shares them, and
/// each takes tens of thousands of hash rounds.
fn cached<K: std::hash::Hash + Eq, V: Clone>(cache: &Cache<K, Arc<V>>, k: K, make: impl FnOnce(&K) -> V) -> V {
    let mut c = cache.lock().unwrap();
    let c = c.get_or_insert_default();
    if let Some(v) = c.get(&k) {
        return V::clone(v);
    }
    let v = make(&k);
    c.insert(k, Arc::new(v.clone()));
    v
}

/// PBKDF2-HMAC-SHA-256, read off at three depths.
pub fn rar5_keys(password: &str, salt: &[u8; 16], log_count: u8) -> Rar5Keys {
    static CACHE: Cache<(String, [u8; 16], u8), Arc<Rar5Keys>> = Mutex::new(None);
    cached(&CACHE, (password.to_string(), *salt, log_count), |_| {
        let mac = Hmac::new(password.as_bytes());
        let mut u = mac.of(&[&salt[..], &[0, 0, 0, 1]].concat());
        let mut sum = u;
        let mut run = |rounds: u32| {
            for _ in 0..rounds {
                u = mac.of(&u);
                sum.iter_mut().zip(u).for_each(|(s, x)| *s ^= x);
            }
            sum
        };
        let key = run((1u32 << log_count.min(24)) - 1);
        let hash = run(16);
        let mut check = [0u8; 8];
        run(16).iter().enumerate().for_each(|(i, b)| check[i % 8] ^= b);
        Rar5Keys { key, hash, check }
    })
}

/// RAR 3 and 4: 2^18 rounds of SHA-1 over the password and salt.
pub fn rar4_key(password: &str, salt: Option<[u8; 8]>) -> ([u8; 16], [u8; 16]) {
    static CACHE: Cache<(String, Option<[u8; 8]>), Arc<([u8; 16], [u8; 16])>> = Mutex::new(None);
    cached(&CACHE, (password.to_string(), salt), |_| {
        let mut raw: Vec<u8> = password.encode_utf16().take(127).flat_map(u16::to_le_bytes).collect();
        raw.extend(salt.iter().flatten());
        let mut h = Sha1::default();
        let mut iv = [0u8; 16];
        for i in 0..1u32 << 18 {
            h.feed(&mut raw, true);
            let mut n = i.to_le_bytes();
            h.feed(&mut n[..3], false);
            if i % (1 << 14) == 0 {
                iv[(i >> 14) as usize] = h.clone().finish()[4] as u8;
            }
        }
        let mut key = [0u8; 16];
        for (k, w) in key.chunks_exact_mut(4).zip(h.finish()) {
            k.copy_from_slice(&w.to_le_bytes());
        }
        (key, iv)
    })
}

#[derive(Clone)]
struct Blake2s {
    h: [u32; 8],
    buf: [u8; 64],
    have: usize,
    len: u64,
    last_node: bool,
}

const IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A, 0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

impl Blake2s {
    /// A node of the BLAKE2sp tree: eight leaves below one root.
    fn node(offset: u32, depth: u32, last_node: bool) -> Self {
        let mut h = IV;
        h[0] ^= 32 | 8 << 16 | 2 << 24;
        h[2] ^= offset;
        h[3] ^= depth << 16 | 32 << 24;
        Self { h, buf: [0; 64], have: 0, len: 0, last_node }
    }

    fn block(&mut self, last: bool) {
        let m: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(self.buf[4 * i..4 * i + 4].try_into().unwrap()));
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.len as u32;
        v[13] ^= (self.len >> 32) as u32;
        if last {
            v[14] = !v[14];
            if self.last_node {
                v[15] = !v[15];
            }
        }
        let mut g = |a: usize, b: usize, c: usize, d: usize, x: u32, y: u32| {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        };
        for s in &SIGMA {
            g(0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(&mut self, mut d: &[u8]) {
        while !d.is_empty() {
            // A full block waits until more follows: the last one is special.
            if self.have == 64 {
                self.len += 64;
                self.block(false);
                self.have = 0;
            }
            let n = d.len().min(64 - self.have);
            self.buf[self.have..self.have + n].copy_from_slice(&d[..n]);
            self.have += n;
            d = &d[n..];
        }
    }

    fn finish(mut self) -> [u8; 32] {
        self.len += self.have as u64;
        self.buf[self.have..].fill(0);
        self.block(true);
        let mut out = [0; 32];
        for (o, w) in out.chunks_exact_mut(4).zip(self.h) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// BLAKE2sp: 64-byte pieces dealt out to eight BLAKE2s in turn.
#[derive(Clone)]
pub struct Blake2sp {
    leaves: [Blake2s; 8],
    pos: u64,
}

impl Default for Blake2sp {
    fn default() -> Self {
        Self { leaves: std::array::from_fn(|i| Blake2s::node(i as u32, 0, i == 7)), pos: 0 }
    }
}

impl Blake2sp {
    pub fn update(&mut self, mut d: &[u8]) {
        while !d.is_empty() {
            let n = d.len().min(64 - (self.pos % 64) as usize);
            self.leaves[(self.pos / 64 % 8) as usize].update(&d[..n]);
            self.pos += n as u64;
            d = &d[n..];
        }
    }

    pub fn finish(self) -> [u8; 32] {
        let mut root = Blake2s::node(0, 1, true);
        for l in self.leaves {
            root.update(&l.finish());
        }
        root.finish()
    }

    pub fn save(&self, s: &mut Saver) {
        s.u64(self.pos);
        for l in &self.leaves {
            l.h.iter().for_each(|w| s.u32(*w));
            s.bytes(&l.buf[..l.have]);
            s.u64(l.len);
        }
    }

    pub fn load(l: &mut Loader) -> io::Result<Self> {
        let mut b = Self { pos: l.u64()?, ..Default::default() };
        for leaf in &mut b.leaves {
            for w in &mut leaf.h {
                *w = l.u32()?;
            }
            let buf = l.bytes()?;
            if buf.len() > 64 {
                return Err(bad("the saved decoder state is damaged"));
            }
            leaf.buf[..buf.len()].copy_from_slice(buf);
            leaf.have = buf.len();
            leaf.len = l.u64()?;
        }
        Ok(b)
    }
}
