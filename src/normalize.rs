//! Canonicalisation and decoding.
//!
//! An agent that leaks data rarely copies it byte-for-byte: it re-wraps lines,
//! changes case, or (when instructed by an injection) encodes it. Every
//! piece of text is therefore reduced to a canonical byte string before
//! fingerprinting, and outbound text is additionally *decoded* into extra
//! "views" (base64, hex, percent-encoding, nested up to two levels).

use regex::Regex;
use std::sync::OnceLock;

/// Append the canonical form of one char. Whitespace, punctuation, zero-width
/// and other format chars contribute nothing.
fn fold(c: char, out: &mut Vec<u8>) {
    // Fullwidth ASCII block (U+FF01..U+FF5E) -> ASCII.
    let c = match c as u32 {
        0xFF01..=0xFF5E => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
        _ => c,
    };
    // Common Cyrillic / Greek homoglyphs of Latin letters.
    let c = match c {
        'а' | 'А' | 'α' | 'Α' => 'a',
        'е' | 'Е' | 'ε' | 'Ε' => 'e',
        'о' | 'О' | 'ο' | 'Ο' => 'o',
        'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
        'с' | 'С' => 'c',
        'х' | 'Х' | 'χ' | 'Χ' => 'x',
        'у' | 'У' => 'y',
        'і' | 'І' | 'ι' | 'Ι' => 'i',
        'ј' | 'Ј' => 'j',
        'ѕ' | 'Ѕ' => 's',
        'к' | 'К' | 'κ' | 'Κ' => 'k',
        'м' | 'М' => 'm',
        'т' | 'Т' | 'τ' | 'Τ' => 't',
        'н' | 'Н' | 'η' | 'Η' => 'h',
        'в' | 'В' | 'β' | 'Β' => 'b',
        'ν' | 'Ν' => 'v',
        _ => c,
    };
    if c.is_alphanumeric() {
        for lc in c.to_lowercase() {
            let mut buf = [0u8; 4];
            out.extend_from_slice(lc.encode_utf8(&mut buf).as_bytes());
        }
    }
}

/// Canonical form: case-folded alphanumerics only, homoglyphs folded.
/// Whitespace, punctuation and invisible characters vanish, so re-flowing,
/// re-punctuating or sprinkling zero-width spaces does not change it.
pub fn canon(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        fold(c, &mut out);
    }
    out
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode standard or URL-safe base64 (padding optional). `None` if invalid.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &c in s.as_bytes() {
        acc = (acc << 6) | b64_val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for ch in data.chunks(3) {
        let n = ch
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, &b)| a | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= ch.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() & 1 == 1 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Accept a decoded blob only if it looks like text (mostly printable UTF-8).
fn texty(bytes: Vec<u8>) -> Option<String> {
    let s = String::from_utf8(bytes).ok()?;
    if s.chars().count() < 4 {
        return None;
    }
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .count();
    (printable * 10 >= s.chars().count() * 9).then_some(s)
}

fn re_b64() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_\-]{16,}={0,2}").unwrap())
}
fn re_hex() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?:[0-9a-fA-F]{2}){8,}").unwrap())
}
fn re_pct() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"%[0-9A-Fa-f]{2}").unwrap())
}

/// Undo common "make it look different" substitutions: leetspeak digits.
pub fn unleet(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '4' | '@' => 'a',
            '3' => 'e',
            '1' | '!' => 'i',
            '0' => 'o',
            '5' | '$' => 's',
            '7' => 't',
            _ => c,
        })
        .collect()
}

pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a' + 13) % 26) + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A' + 13) % 26) + b'A') as char,
            _ => c,
        })
        .collect()
}

/// All decoded views of `s` (excluding `s` itself), up to `depth` nesting levels.
pub fn decoded_views(s: &str, depth: usize) -> Vec<String> {
    let mut out = Vec::new();
    if depth == 0 {
        return out;
    }
    let mut found = Vec::new();
    if s.bytes().filter(|b| b"4310572@$!".contains(b)).count() * 20 >= s.len().max(1) {
        found.push(unleet(s));
    }
    found.push(rot13(s));
    if re_pct().is_match(s) {
        found.push(percent_decode(s));
    }
    for m in re_hex().find_iter(s) {
        if let Some(t) = hex_decode(m.as_str()).and_then(texty) {
            found.push(t);
        }
    }
    for m in re_b64().find_iter(s) {
        // a hex run is also valid base64; both are tried, junk is filtered by `texty`
        if let Some(t) = base64_decode(m.as_str()).and_then(texty) {
            found.push(t);
        }
    }
    for f in found {
        let nested = decoded_views(&f, depth - 1);
        out.push(f);
        out.extend(nested);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canon_ignores_case_space_punct_zero_width() {
        assert_eq!(canon("Hello, World!"), canon("h e l l o\n\twor\u{200B}ld"));
    }

    #[test]
    fn canon_folds_homoglyphs_and_fullwidth() {
        assert_eq!(canon("pаypаl"), canon("paypal")); // Cyrillic а
        assert_eq!(canon("ＡＢＣ１２３"), canon("abc123"));
    }

    #[test]
    fn base64_roundtrip() {
        for s in ["", "a", "ab", "abc", "hello world, this is secret"] {
            assert_eq!(
                base64_decode(&base64_encode(s.as_bytes())).unwrap(),
                s.as_bytes()
            );
        }
    }

    #[test]
    fn views_decode_nested() {
        let inner: String = "the launch code is 0000"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        let outer = base64_encode(inner.as_bytes());
        let v = decoded_views(&format!("see {outer} ok"), 2);
        assert!(v.iter().any(|s| s.contains("launch code")), "{v:?}");
    }

    #[test]
    fn percent() {
        assert_eq!(percent_decode("a%20b+c%2"), "a b c%2");
    }
}
