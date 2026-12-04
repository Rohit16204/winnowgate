//! Property tests for the guarantees the design relies on.

use proptest::prelude::*;
use winnowgate::normalize::{base64_decode, base64_encode, canon};
use winnowgate::winnow::{Params, fingerprints, kgram_hashes, winnow};
use winnowgate::{Confidentiality, Integrity, Label, StoreConfig, TaintStore};

const SECRET: Label = Label {
    confidentiality: Confidentiality::Secret,
    integrity: Integrity::Trusted,
};

fn alnum(len: std::ops::Range<usize>) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        prop::sample::select(b"abcdefghijklmnopqrstuvwxyz0123456789".to_vec()),
        len,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Winnowing guarantee: a shared substring of length >= k + w - 1 always
    /// yields a shared fingerprint, whatever surrounds it.
    #[test]
    fn winnowing_guarantee(
        k in 2usize..16, w in 1usize..16,
        a in alnum(0..200), b in alnum(0..200), extra in 0usize..40,
        shared_seed in alnum(60..120),
    ) {
        let t = k + w - 1;
        let shared = &shared_seed[..(t + extra).min(shared_seed.len())];
        prop_assume!(shared.len() >= t);
        let x = [a.as_slice(), shared, b.as_slice()].concat();
        let y = [b.as_slice(), shared, a.as_slice()].concat();
        let p = Params { k, w };
        let fx: std::collections::HashSet<u64> = fingerprints(&x, p).into_iter().map(|f| f.0).collect();
        let fy: std::collections::HashSet<u64> = fingerprints(&y, p).into_iter().map(|f| f.0).collect();
        prop_assert!(!fx.is_disjoint(&fy));
    }

    /// Every window of w consecutive k-grams contains a selected fingerprint.
    #[test]
    fn every_window_is_covered(text in alnum(0..400), k in 1usize..10, w in 1usize..12) {
        let h = kgram_hashes(&text, k);
        let sel: Vec<usize> = winnow(&h, w).into_iter().map(|f| f.1).collect();
        if h.len() >= w {
            for s in 0..=h.len() - w {
                prop_assert!(sel.iter().any(|&p| p >= s && p < s + w), "window {s} uncovered");
            }
        }
        // positions strictly increasing, all in range
        prop_assert!(sel.windows(2).all(|p| p[0] < p[1]));
        prop_assert!(sel.iter().all(|&p| p < h.len().max(1)));
    }

    #[test]
    fn base64_roundtrip(data in prop::collection::vec(any::<u8>(), 0..300)) {
        prop_assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
    }

    /// Canonicalisation is invariant to case, whitespace and punctuation noise.
    #[test]
    fn canon_invariance(words in prop::collection::vec("[a-z0-9]{1,8}", 1..30), seps in prop::collection::vec("[ ,.;:!?\\n\\t-]{1,3}", 30)) {
        let plain = words.join(" ");
        let noisy: String = words.iter().zip(seps.iter().cycle())
            .map(|(w, s)| format!("{}{}", w.to_uppercase(), s)).collect();
        prop_assert_eq!(canon(&plain), canon(&noisy));
    }

    /// End-to-end through the store: any long-enough copied span is attributed
    /// to its source, verbatim or base64-wrapped, with min_matches = 1.
    #[test]
    fn store_detects_long_spans(
        doc in prop::collection::vec("[a-z]{2,9}", 40..120),
        start in 0usize..1000, len in 23usize..120, b64 in any::<bool>(),
    ) {
        let text = doc.join("");
        prop_assume!(text.len() >= 23);
        let s = start % (text.len() - 22);
        let span = &text[s..(s + len).min(text.len())];
        prop_assume!(span.len() >= 23);
        let mut store = TaintStore::new(StoreConfig { min_matches: 1, ..Default::default() });
        let id = store.add("read_file", SECRET, &text).unwrap();
        let leak = if b64 { base64_encode(span.as_bytes()) } else { span.to_string() };
        let msg = format!("unrelated preamble xyzzy {leak} trailing words qwv");
        prop_assert!(store.query(&msg).iter().any(|h| h.source == id));
    }
}
