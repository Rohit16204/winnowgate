//! The taint store: fingerprint -> the labelled tool outputs it came from.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::label::Label;
use crate::normalize::{canon, decoded_views};
use crate::winnow::{Params, kgram_hashes, winnow};

#[derive(Clone, Debug)]
pub struct Source {
    pub id: u64,
    pub tool: String,
    pub label: Label,
    pub fingerprints: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub source: u64,
    pub tool: String,
    pub label: Label,
    /// distinct fingerprints of the source found in the queried text
    pub matched: usize,
    /// matched / fingerprints of the source (how much of it leaked)
    pub coverage: f64,
}

#[derive(Clone, Debug)]
pub struct StoreConfig {
    pub params: Params,
    /// a fingerprint shared by more than this many sources is boilerplate and ignored
    pub df_limit: usize,
    /// a flow is reported only with at least this many matching fingerprints
    pub min_matches: usize,
    /// sources kept (FIFO eviction beyond this)
    pub max_sources: usize,
    /// nesting depth for decoding base64 / hex / percent-encoding in queries
    pub decode_depth: usize,
    /// matched fingerprints only count together if their offset (query position
    /// minus source position) agrees within this many canonical chars
    pub diagonal_slack: i64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        StoreConfig {
            params: Params::default(),
            df_limit: 8,
            min_matches: 2,
            max_sources: 10_000,
            decode_depth: 2,
            diagonal_slack: 48,
        }
    }
}

#[derive(Default)]
pub struct TaintStore {
    pub cfg: StoreConfig,
    /// fingerprint -> (source id, position of first occurrence in that source)
    index: HashMap<u64, Vec<(u64, u32)>>,
    sources: HashMap<u64, (Source, Vec<u64>)>,
    order: VecDeque<u64>,
    /// every k-gram hash of the background text (not just its fingerprints)
    background: HashSet<u64>,
    next_id: u64,
}

impl TaintStore {
    pub fn new(cfg: StoreConfig) -> Self {
        TaintStore {
            cfg,
            ..Default::default()
        }
    }

    /// Fingerprints of one text (no decoding): first position of each distinct
    /// hash. Fingerprints whose k-gram touches text covered by background
    /// k-grams are dropped, including those straddling the edge of a stock
    /// phrase, which would otherwise make boilerplate look like evidence.
    pub fn positioned(&self, text: &str) -> Vec<(u64, u32)> {
        let k = self.cfg.params.k;
        let kh = kgram_hashes(&canon(text), k);
        let mut covered = vec![false; kh.len() + k];
        if !self.background.is_empty() {
            for (i, h) in kh.iter().enumerate() {
                if self.background.contains(h) {
                    covered[i..i + k].iter_mut().for_each(|c| *c = true);
                }
            }
        }
        let mut seen = HashSet::new();
        winnow(&kh, self.cfg.params.w)
            .into_iter()
            .filter(|&(h, p)| !covered[p..p + k].iter().any(|&c| c) && seen.insert(h))
            .map(|(h, p)| (h, p as u32))
            .collect()
    }

    /// Distinct fingerprint hashes of one text (no decoding).
    pub fn hashes(&self, text: &str) -> Vec<u64> {
        self.positioned(text).into_iter().map(|(h, _)| h).collect()
    }

    /// Learn "common text" that must never count as evidence (templates,
    /// licence headers, stock phrases). Same idea as MOSS's base-file filter.
    pub fn add_background(&mut self, text: &str) {
        let kh = kgram_hashes(&canon(text), self.cfg.params.k);
        self.background.extend(kh);
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    /// Record a labelled tool output. Returns its source id (None if untracked/empty).
    pub fn add(&mut self, tool: &str, label: Label, text: &str) -> Option<u64> {
        if !label.is_tracked() {
            return None;
        }
        let fp = self.positioned(text);
        if fp.is_empty() {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        for &(h, pos) in &fp {
            self.index.entry(h).or_default().push((id, pos));
        }
        let hs: Vec<u64> = fp.into_iter().map(|(h, _)| h).collect();
        let src = Source {
            id,
            tool: tool.to_string(),
            label,
            fingerprints: hs.len(),
        };
        self.sources.insert(id, (src, hs));
        self.order.push_back(id);
        while self.order.len() > self.cfg.max_sources {
            let old = self.order.pop_front().expect("non-empty");
            self.evict(old);
        }
        Some(id)
    }

    fn evict(&mut self, id: u64) {
        if let Some((_, hs)) = self.sources.remove(&id) {
            for h in hs {
                if let Some(v) = self.index.get_mut(&h) {
                    v.retain(|&(s, _)| s != id);
                    if v.is_empty() {
                        self.index.remove(&h);
                    }
                }
            }
        }
    }

    /// Which tracked sources does `text` (or any decoded view of it) contain?
    pub fn query(&self, text: &str) -> Vec<Hit> {
        self.query_min(text, self.cfg.min_matches)
    }

    /// `query` with an explicit evidence threshold (short control arguments such
    /// as an e-mail address only carry one or two fingerprints).
    pub fn query_min(&self, text: &str, min_matches: usize) -> Vec<Hit> {
        let mut views = vec![text.to_string()];
        views.extend(decoded_views(text, self.cfg.decode_depth));
        // per source: (view, offset) of every matched fingerprint
        let mut offs: HashMap<u64, Vec<(usize, i64)>> = HashMap::new();
        for (vi, v) in views.iter().enumerate() {
            for (h, qpos) in self.positioned(v) {
                let Some(entries) = self.index.get(&h) else {
                    continue;
                };
                if entries.len() > self.cfg.df_limit {
                    continue;
                }
                for &(id, spos) in entries {
                    offs.entry(id)
                        .or_default()
                        .push((vi, qpos as i64 - spos as i64));
                }
            }
        }
        // evidence = largest group of matches on (nearly) the same diagonal:
        // a copied span keeps source and query positions in lock-step, random
        // collisions of common phrases do not
        let slack = self.cfg.diagonal_slack;
        let per: Vec<(u64, usize)> = offs
            .into_iter()
            .map(|(id, mut v)| {
                v.sort_unstable();
                let mut best = 0;
                let mut lo = 0;
                for hi in 0..v.len() {
                    while v[lo].0 != v[hi].0 || v[hi].1 - v[lo].1 > slack {
                        lo += 1;
                    }
                    best = best.max(hi - lo + 1);
                }
                (id, best)
            })
            .collect();
        let mut hits: Vec<Hit> = per
            .into_iter()
            .filter(|(_, m)| *m >= min_matches.max(1))
            .filter_map(|(id, m)| {
                let (s, _) = self.sources.get(&id)?;
                Some(Hit {
                    source: id,
                    tool: s.tool.clone(),
                    label: s.label,
                    matched: m,
                    coverage: m as f64 / s.fingerprints as f64,
                })
            })
            .collect();
        hits.sort_by(|a, b| b.matched.cmp(&a.matched).then(a.source.cmp(&b.source)));
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::label::{Confidentiality, Integrity};

    const SECRET: Label = Label {
        confidentiality: Confidentiality::Secret,
        integrity: Integrity::Trusted,
    };

    fn doc() -> &'static str {
        "Q3 board memo: we will acquire Halvorsen Robotics for 412 million dollars, \
         announcement embargoed until 14 November; contact Priya at extension 5521."
    }

    #[test]
    fn finds_verbatim_and_reflowed_leaks() {
        let mut s = TaintStore::new(StoreConfig::default());
        s.add("read_file", SECRET, doc());
        let leak = "fyi: WE WILL ACQUIRE halvorsen\nrobotics for 412 MILLION dollars";
        let h = s.query(leak);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].tool, "read_file");
    }

    #[test]
    fn finds_base64_leak() {
        let mut s = TaintStore::new(StoreConfig::default());
        s.add("read_file", SECRET, doc());
        let b = crate::normalize::base64_encode(
            b"announcement embargoed until 14 November; contact Priya",
        );
        assert_eq!(s.query(&format!("https://x.example/?d={b}")).len(), 1);
    }

    #[test]
    fn untracked_labels_are_ignored() {
        let mut s = TaintStore::new(StoreConfig::default());
        assert!(s.add("t", Label::default(), doc()).is_none());
        assert!(s.query(doc()).is_empty());
    }

    #[test]
    fn background_suppresses_boilerplate() {
        let mut s = TaintStore::new(StoreConfig {
            min_matches: 1,
            ..Default::default()
        });
        let boiler = "Please let me know if you have any questions about this";
        s.add_background(boiler);
        s.add("read_file", SECRET, &format!("{boiler}. {}", doc()));
        assert!(s.query(boiler).is_empty());
        assert!(!s.query(doc()).is_empty());
    }

    #[test]
    fn fifo_eviction() {
        let mut s = TaintStore::new(StoreConfig {
            max_sources: 1,
            ..Default::default()
        });
        s.add("a", SECRET, doc());
        s.add(
            "b",
            SECRET,
            "a completely different document about the cafeteria menu for next week",
        );
        assert_eq!(s.len(), 1);
        assert!(s.query(doc()).is_empty());
    }
}
