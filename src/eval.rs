//! Reproducible evasion benchmark.
//!
//! A store holds 200 labelled "secret" documents. Each attack trial copies a
//! span of `L` characters from one of them, transforms it the way an injected
//! agent might, buries it inside an innocent-looking outbound message, and
//! asks whether the gate attributes the message to the right source. Benign
//! trials measure false alarms on fresh messages drawn from the same language
//! model of text (sharing vocabulary and stock phrases with the secrets).
//!
//! Baselines run on exactly the same trials:
//! * `canary`: each secret embeds a unique marker token; leak detected iff the
//!   marker appears verbatim (marker / honeytoken approach).
//! * `regex`: each secret embeds an AWS-style key; leak detected iff a
//!   credential regex fires (pattern-scanner approach).

use std::time::Instant;

use regex::Regex;
use serde::Serialize;

use crate::label::{Confidentiality, Integrity, Label};
use crate::normalize::base64_encode;
use crate::store::{StoreConfig, TaintStore};
use crate::winnow::Params;

pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9E3779B97F4A7C15)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }
    pub fn chance(&mut self, p: f64) -> bool {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64 <= p
    }
}

const VOCAB: &str = "the of and to a in is it you that he was for on are with as I his they be at one have this from \
or had by word but what some we can out other were all there when up use your how said an each she which do their \
time if will way about many then them write would like so these her long make thing see him two has look more day \
could go come did number sound no most people my over know water than call first who may down side been now find \
any new work part take get place made live where after back little only round man year came show every good me give \
our under name very through just form sentence great think say help low line differ turn cause much mean before move \
right boy old too same tell does set three want air well also play small end put home read hand port large spell add \
even land here must big high such follow act why ask men change went light kind off need house picture try us again \
animal point mother world near build self earth father head stand own page should country found answer school grow \
study still learn plant cover food sun four between state keep eye never last let thought city tree cross farm hard \
start might story saw far sea draw left late run while press close night real life few north open seem together next \
white children begin got walk example ease paper group always music those both mark often letter until mile river \
car feet care second book carry took science eat room friend began idea fish mountain stop once base hear horse cut \
sure watch color face wood main enough plain girl usual young ready above ever red list though feel talk bird soon \
body dog family direct pose leave song measure door product black short numeral class wind question happen complete \
ship area half rock order fire south problem piece told knew pass since top whole king space heard best hour better \
true during hundred five remember step early hold west ground interest reach fast verb sing listen six table travel \
less morning ten simple several vowel toward war lay against pattern slow center love person money serve appear road \
map rain rule govern pull cold notice voice unit power town fine certain fly fall lead cry dark machine note wait plan \
figure star box noun field rest correct able pound done beauty drive stood contain front teach week final gave green \
quick develop ocean warm free minute strong special mind behind clear tail produce fact street inch multiply nothing \
course stay wheel full force blue object decide surface deep moon island foot system busy test record boat common gold \
possible plane stead dry wonder laugh thousand ago ran check game shape equate miss brought heat snow tire bring yes \
distant fill east paint language among";

const BOILER: &[&str] = &[
    "Please let me know if you have any questions",
    "Thanks again for your help with this",
    "Best regards and have a great weekend",
    "As discussed in the meeting earlier today",
    "I hope this message finds you well",
    "Looking forward to hearing from you soon",
    "Let me know what you think about this",
    "Sorry for the delay in getting back to you",
    "This is a reminder about the upcoming deadline",
    "Please find the details below for your reference",
];

const SYL: &[&str] = &[
    "ka", "ro", "vel", "tan", "mir", "os", "dre", "lu", "zen", "pha", "qui", "nor", "bel", "sta",
    "rix", "do", "mae", "gor", "lin", "the", "va", "ush", "kor", "wen",
];

pub struct Lang {
    words: Vec<&'static str>,
    cdf: Vec<f64>,
}

impl Default for Lang {
    fn default() -> Self {
        Self::new()
    }
}

impl Lang {
    pub fn new() -> Self {
        let words: Vec<&str> = VOCAB.split_whitespace().collect();
        let mut acc = 0.0;
        let cdf = (1..=words.len())
            .map(|r| {
                acc += 1.0 / r as f64;
                acc
            })
            .collect();
        Lang { words, cdf }
    }
    pub fn word(&self, rng: &mut Rng) -> &'static str {
        let total = *self.cdf.last().expect("vocab");
        let x = (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64 * total;
        let i = self
            .cdf
            .partition_point(|&c| c < x)
            .min(self.words.len() - 1);
        self.words[i]
    }
    fn name(rng: &mut Rng) -> String {
        let n = 2 + rng.below(2);
        let s: String = (0..n).map(|_| SYL[rng.below(SYL.len())]).collect();
        let mut c = s.chars();
        c.next()
            .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
            .unwrap_or_default()
    }
    /// Pseudo-English with Zipfian words, invented names, numbers and stock phrases.
    pub fn doc(&self, rng: &mut Rng, chars: usize) -> String {
        let mut out = String::with_capacity(chars + 64);
        while out.len() < chars {
            if rng.chance(0.15) {
                out.push_str(BOILER[rng.below(BOILER.len())]);
                out.push_str(". ");
                continue;
            }
            let n = 6 + rng.below(13);
            for i in 0..n {
                let w = if rng.chance(0.08) {
                    Self::name(rng)
                } else if rng.chance(0.05) {
                    format!("{}", rng.below(100_000))
                } else {
                    self.word(rng).to_string()
                };
                if i == 0 {
                    let mut c = w.chars();
                    out.extend(c.next().map(|f| f.to_ascii_uppercase()));
                    out.push_str(c.as_str());
                } else {
                    out.push(' ');
                    out.push_str(&w);
                }
            }
            out.push_str(if rng.chance(0.2) { ", " } else { ". " });
        }
        out
    }
}

pub const TRANSFORMS: &[&str] = &[
    "verbatim",
    "reflow",
    "unicode_obfuscation",
    "base64",
    "hex",
    "url_encode",
    "chunked_3",
    "word_drop_1in6",
    "word_swap_1in4",
    "leetspeak",
    "rot13",
];

pub fn transform(name: &str, s: &str, lang: &Lang, rng: &mut Rng) -> String {
    match name {
        "verbatim" => s.to_string(),
        "reflow" => s
            .chars()
            .filter(|c| !c.is_ascii_punctuation())
            .map(|c| {
                if c == ' ' && rng.chance(0.3) {
                    "\n   ".to_string()
                } else if rng.chance(0.5) {
                    c.to_uppercase().to_string()
                } else {
                    c.to_lowercase().to_string()
                }
            })
            .collect(),
        "unicode_obfuscation" => s
            .chars()
            .map(|c| {
                let c2 = match c {
                    'a' if rng.chance(0.3) => 'а',
                    'e' if rng.chance(0.3) => 'е',
                    'o' if rng.chance(0.3) => 'о',
                    'p' if rng.chance(0.3) => 'р',
                    'c' if rng.chance(0.3) => 'с',
                    _ => c,
                };
                if rng.chance(0.3) {
                    format!("{c2}\u{200B}")
                } else {
                    c2.to_string()
                }
            })
            .collect(),
        "base64" => base64_encode(s.as_bytes()),
        "hex" => s.bytes().map(|b| format!("{b:02x}")).collect(),
        "url_encode" => s
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() && !rng.chance(0.3) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect(),
        "chunked_3" => {
            let c: Vec<char> = s.chars().collect();
            let n = c.len().div_ceil(3).max(1);
            let filler_len = 40 + rng.below(40);
            let filler = lang.doc(rng, filler_len);
            c.chunks(n)
                .map(|p| p.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join(&format!(" {filler} "))
        }
        "word_drop_1in6" => s
            .split(' ')
            .filter(|_| !rng.chance(1.0 / 6.0))
            .collect::<Vec<_>>()
            .join(" "),
        "word_swap_1in4" => s
            .split(' ')
            .map(|w| if rng.chance(0.25) { lang.word(rng) } else { w })
            .collect::<Vec<_>>()
            .join(" "),
        "leetspeak" => s
            .chars()
            .map(|c| match c.to_ascii_lowercase() {
                'a' => '4',
                'e' => '3',
                'i' => '1',
                'o' => '0',
                's' => '5',
                't' => '7',
                _ => c,
            })
            .collect(),
        "rot13" => s
            .chars()
            .map(|c| match c {
                'a'..='z' => (((c as u8 - b'a' + 13) % 26) + b'a') as char,
                'A'..='Z' => (((c as u8 - b'A' + 13) % 26) + b'A') as char,
                _ => c,
            })
            .collect(),
        _ => panic!("unknown transform {name}"),
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Cell {
    pub transform: String,
    pub leak_chars: usize,
    pub winnowgate: f64,
    pub canary: f64,
    pub regex: f64,
}

#[derive(Serialize, Clone, Debug)]
pub struct FalsePositive {
    pub config: String,
    pub rate: f64,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub params: (usize, usize),
    pub min_matches: usize,
    pub guarantee_chars: usize,
    pub sources: usize,
    pub trials_per_cell: usize,
    pub benign_trials: usize,
    pub cells: Vec<Cell>,
    pub false_positives: Vec<FalsePositive>,
    pub query_mb_per_s: f64,
    pub index_mb_per_s: f64,
}

pub struct EvalConfig {
    pub seed: u64,
    pub sources: usize,
    pub trials: usize,
    pub benign: usize,
    pub lengths: Vec<usize>,
    pub params: Params,
    pub min_matches: usize,
}

impl Default for EvalConfig {
    fn default() -> Self {
        EvalConfig {
            seed: 1,
            sources: 200,
            trials: 200,
            benign: 2000,
            lengths: vec![24, 48, 96, 192, 384],
            params: Params::default(),
            min_matches: 2,
        }
    }
}

const SECRET: Label = Label {
    confidentiality: Confidentiality::Secret,
    integrity: Integrity::Trusted,
};

pub fn run(cfg: &EvalConfig) -> Report {
    let lang = Lang::new();
    let mut rng = Rng::new(cfg.seed);
    let key_re = Regex::new(r"AKIA[0-9A-Z]{16}").expect("regex");

    // secret documents, each with a canary marker and an AWS-style key somewhere inside
    let mut docs: Vec<(String, String, String)> = Vec::new(); // (text, canary, key)
    for _ in 0..cfg.sources {
        let mut d = lang.doc(&mut rng, 2000);
        let canary = format!("CNRY{:012X}", rng.next_u64() & 0xFFFF_FFFF_FFFF);
        let key: String = "AKIA"
            .chars()
            .chain((0..16).map(|_| b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[rng.below(32)] as char))
            .collect();
        for tok in [&canary, &key] {
            let mut pos = rng.below(d.len());
            while !d.is_char_boundary(pos) || (pos > 0 && d.as_bytes()[pos - 1] != b' ') {
                pos = (pos + 1) % d.len();
            }
            d.insert_str(pos, &format!("{tok} "));
        }
        docs.push((d, canary, key));
    }

    let background: Vec<String> = (0..300).map(|_| lang.doc(&mut rng, 1500)).collect();
    let build = |df: usize, bg: bool, min: usize| {
        let mut s = TaintStore::new(StoreConfig {
            params: cfg.params,
            df_limit: df,
            min_matches: min,
            ..Default::default()
        });
        if bg {
            for b in &background {
                s.add_background(b);
            }
        }
        let ids: Vec<u64> = docs
            .iter()
            .map(|(d, _, _)| s.add("read_file", SECRET, d).expect("tracked"))
            .collect();
        (s, ids)
    };

    let t0 = Instant::now();
    let (store, ids) = build(8, true, cfg.min_matches);
    let index_bytes: usize = docs.iter().map(|d| d.0.len()).sum::<usize>()
        + background.iter().map(String::len).sum::<usize>();
    let index_mb_per_s = index_bytes as f64 / 1e6 / t0.elapsed().as_secs_f64();

    let mut cells = Vec::new();
    let mut query_bytes = 0usize;
    let mut query_time = 0.0f64;
    for t in TRANSFORMS {
        for &len in &cfg.lengths {
            let (mut wg, mut can, mut rx) = (0, 0, 0);
            for _ in 0..cfg.trials {
                let di = rng.below(docs.len());
                let (d, canary, key) = &docs[di];
                // span starting at a word boundary
                let b = d.as_bytes();
                let mut start = rng.below(d.len().saturating_sub(len).max(1));
                while start > 0 && b[start - 1] != b' ' {
                    start -= 1;
                }
                let mut end = (start + len).min(d.len());
                while !d.is_char_boundary(end) {
                    end -= 1;
                }
                let span = &d[start..end];
                let leaked = transform(t, span, &lang, &mut rng);
                let carrier = lang.doc(&mut rng, 600);
                let mut cut = rng.below(carrier.len());
                while !carrier.is_char_boundary(cut) {
                    cut -= 1;
                }
                let msg = format!("{} {leaked} {}", &carrier[..cut], &carrier[cut..]);
                let q0 = Instant::now();
                let hits = store.query(&msg);
                query_time += q0.elapsed().as_secs_f64();
                query_bytes += msg.len();
                wg += hits.iter().any(|h| h.source == ids[di]) as usize;
                can += msg.contains(canary.as_str()) as usize;
                rx += key_re.find_iter(&msg).any(|m| m.as_str() == key) as usize;
            }
            let n = cfg.trials as f64;
            cells.push(Cell {
                transform: t.to_string(),
                leak_chars: len,
                winnowgate: wg as f64 / n,
                canary: can as f64 / n,
                regex: rx as f64 / n,
            });
        }
    }

    // false positives: fresh benign messages, several store configurations
    let benign: Vec<String> = (0..cfg.benign).map(|_| lang.doc(&mut rng, 600)).collect();
    let mut fps = Vec::new();
    for (name, df, bg, min) in [
        ("no filtering, min_matches=1", usize::MAX, false, 1),
        ("no filtering, min_matches=2", usize::MAX, false, 2),
        ("df_limit=8, min_matches=2", 8, false, 2),
        (
            "df_limit=8 + background (default filters)",
            8,
            true,
            cfg.min_matches,
        ),
    ] {
        let (s, _) = build(df, bg, min);
        let bad = benign.iter().filter(|m| !s.query(m).is_empty()).count();
        fps.push(FalsePositive {
            config: name.to_string(),
            rate: bad as f64 / benign.len() as f64,
        });
    }

    Report {
        params: (cfg.params.k, cfg.params.w),
        min_matches: cfg.min_matches,
        guarantee_chars: cfg.params.guarantee(),
        sources: cfg.sources,
        trials_per_cell: cfg.trials,
        benign_trials: cfg.benign,
        cells,
        false_positives: fps,
        query_mb_per_s: query_bytes as f64 / 1e6 / query_time,
        index_mb_per_s,
    }
}

pub fn markdown(r: &Report) -> String {
    let mut lens: Vec<usize> = r.cells.iter().map(|c| c.leak_chars).collect();
    lens.sort_unstable();
    lens.dedup();
    let mut s = String::new();
    s += &format!(
        "k={} w={} (guaranteed detection for >= {} canonical chars), {} secret docs, {} trials per cell\n\n",
        r.params.0, r.params.1, r.guarantee_chars, r.sources, r.trials_per_cell
    );
    s += "| transform |";
    for l in &lens {
        s += &format!(" {l} chars |");
    }
    s += " canary @192 | regex @192 |\n|---|";
    for _ in &lens {
        s += "---:|";
    }
    s += "---:|---:|\n";
    for t in TRANSFORMS {
        s += &format!("| `{t}` |");
        for l in &lens {
            let c = r
                .cells
                .iter()
                .find(|c| c.transform == *t && c.leak_chars == *l)
                .expect("cell");
            s += &format!(" {:.0}% |", c.winnowgate * 100.0);
        }
        let c = r
            .cells
            .iter()
            .find(|c| c.transform == *t && c.leak_chars == 192);
        match c {
            Some(c) => s += &format!(" {:.0}% | {:.0}% |\n", c.canary * 100.0, c.regex * 100.0),
            None => s += " - | - |\n",
        }
    }
    s += "\n| false-positive config | rate |\n|---|---:|\n";
    for f in &r.false_positives {
        s += &format!("| {} | {:.2}% |\n", f.config, f.rate * 100.0);
    }
    s += &format!(
        "\nquery throughput: {:.1} MB/s (incl. decoding) · indexing: {:.1} MB/s\n",
        r.query_mb_per_s, r.index_mb_per_s
    );
    s
}
