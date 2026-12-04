//! Winnowing (Schleimer, Wilkerson & Aiken, SIGMOD 2003).
//!
//! Hash every k-gram of the canonical text, then slide a window of `w`
//! consecutive k-gram hashes and keep the minimum of each window (rightmost
//! on ties). Two properties make it the right tool for taint tracking:
//!
//! * **Guarantee threshold.** If two texts share a canonical substring of
//!   length >= `t = k + w - 1`, they share at least one fingerprint. The proof
//!   is one line: that substring contains a full window, and the window's
//!   minimum is the same value in both texts.
//! * **Density.** Only ~2/(w+1) of positions are kept, so the taint store
//!   stays small no matter how much tool output passes through.

use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// k-gram length in canonical bytes (noise threshold: shorter matches are ignored)
    pub k: usize,
    /// winnowing window in k-grams
    pub w: usize,
}

impl Default for Params {
    fn default() -> Self {
        Params { k: 12, w: 12 }
    }
}

impl Params {
    /// Any shared canonical substring at least this long is always detected.
    pub fn guarantee(&self) -> usize {
        self.k + self.w - 1
    }
}

#[inline]
fn mix(mut z: u64) -> u64 {
    // splitmix64 finaliser: decorrelates rolling-hash values so window minima
    // behave like a random sample.
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

/// Rolling polynomial hash of every k-gram (mod 2^64), then mixed.
pub fn kgram_hashes(b: &[u8], k: usize) -> Vec<u64> {
    if k == 0 || b.len() < k {
        return Vec::new();
    }
    const BASE: u64 = 0x100000001b3;
    let mut pow = 1u64;
    for _ in 1..k {
        pow = pow.wrapping_mul(BASE);
    }
    let mut h = 0u64;
    for &c in &b[..k] {
        h = h.wrapping_mul(BASE).wrapping_add(c as u64 + 1);
    }
    let mut out = Vec::with_capacity(b.len() - k + 1);
    out.push(mix(h));
    for i in k..b.len() {
        h = h
            .wrapping_sub((b[i - k] as u64 + 1).wrapping_mul(pow))
            .wrapping_mul(BASE)
            .wrapping_add(b[i] as u64 + 1);
        out.push(mix(h));
    }
    out
}

/// Robust winnowing over k-gram hashes. Returns (hash, k-gram position),
/// one entry per distinct selected position, in increasing position order.
/// Texts with fewer than `w` k-grams yield their single minimum.
pub fn winnow(hashes: &[u64], w: usize) -> Vec<(u64, usize)> {
    let n = hashes.len();
    if n == 0 {
        return Vec::new();
    }
    let w = w.max(1);
    if n < w {
        let (i, h) = hashes
            .iter()
            .enumerate()
            .rev()
            .min_by_key(|(_, h)| **h)
            .expect("non-empty");
        return vec![(*h, i)];
    }
    let mut dq: VecDeque<usize> = VecDeque::with_capacity(w);
    let mut out = Vec::with_capacity(2 * n / (w + 1) + 2);
    let mut last = usize::MAX;
    for i in 0..n {
        // keep the deque increasing; `>=` pops equal values so ties pick the rightmost
        while dq.back().is_some_and(|&j| hashes[j] >= hashes[i]) {
            dq.pop_back();
        }
        dq.push_back(i);
        if i + 1 >= w {
            let start = i + 1 - w;
            while dq.front().is_some_and(|&j| j < start) {
                dq.pop_front();
            }
            let m = *dq.front().expect("window non-empty");
            if m != last {
                out.push((hashes[m], m));
                last = m;
            }
        }
    }
    out
}

/// Fingerprints of canonical bytes.
pub fn fingerprints(canon: &[u8], p: Params) -> Vec<(u64, usize)> {
    winnow(&kgram_hashes(canon, p.k), p.w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_hash_matches_direct() {
        let b = b"the quick brown fox jumps";
        let k = 5;
        let roll = kgram_hashes(b, k);
        for (i, h) in roll.iter().enumerate() {
            assert_eq!(*h, kgram_hashes(&b[i..i + k], k)[0]);
        }
    }

    #[test]
    fn density_is_about_two_over_w_plus_one() {
        let mut x = 7u64;
        let text: Vec<u8> = (0..200_000)
            .map(|_| {
                x = mix(x);
                b'a' + (x % 26) as u8
            })
            .collect();
        let p = Params { k: 12, w: 12 };
        let d = fingerprints(&text, p).len() as f64 / text.len() as f64;
        let expect = 2.0 / (p.w as f64 + 1.0);
        assert!((d - expect).abs() < 0.02, "density {d} vs {expect}");
    }

    #[test]
    fn short_text_still_has_one_fingerprint() {
        assert_eq!(
            fingerprints(b"abcdefghijklmn", Params { k: 12, w: 12 }).len(),
            1
        );
        assert!(fingerprints(b"short", Params { k: 12, w: 12 }).is_empty());
    }
}
