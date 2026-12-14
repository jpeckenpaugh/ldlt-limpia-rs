//! Mozambican PII rules for the limpia PII engine.
//!
//! Provides a deliberately conservative, structure-based pack with **no
//! unverified checksum logic**:
//! - [`MozambiqueBiRule`] / [`is_valid_bi`]: Mozambican Bilhete de Identidade
//!   (BI) gated on an explicit preceding label (`BI`, `B.I.`,
//!   `Bilhete de Identidade`). Accepted strict shapes reflect the documented
//!   variants: 12 digits + 1 uppercase ASCII letter (13 characters, as used by
//!   python-stdnum/moz-utils) and 13 ASCII digits (as listed by some reference
//!   datasets). No check-letter or checksum algorithm is validated.
//! - [`MozambiqueNuitRule`] / [`is_valid_nuit`]: Mozambican NUIT (9 digits)
//!   gated on an explicit preceding label (`NUIT`, `Número Único de
//!   Identificação Tributária`). Plain 9 digits and space/tab/dot/dash-grouped
//!   `NNN NNN NNN` forms are accepted. Published sources disagree on the NUIT
//!   check-digit algorithm, so no checksum is enforced (precision-first).
//! - [`MozambiquePhoneRule`]: `+258` / `(+258)` followed by exactly 9 national
//!   digits whose first digit is `2` (fixed line) or `8` (mobile). Separators
//!   (space, tab, dot, dash, parentheses) are allowed between digits but not
//!   newlines; trailing digits and decimal continuations are rejected while a
//!   sentence-ending period is preserved.
//!
//! [`rules`] returns the pack in the intended order: BI, NUIT, phone. The core
//! engine orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char,
    parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Mozambican Bilhetes de Identidade.
pub const BI_TAG: &str = "BI";
/// Tag emitted for scrubbed Mozambican NUITs.
pub const NUIT_TAG: &str = "NUIT";
/// Tag emitted for scrubbed Mozambican phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// Explicit context labels accepted for Mozambican BI numbers.
pub const BI_LABELS: &[&str] = &["bilhete de identidade", "b.i.", "bi"];

/// Explicit context labels accepted for Mozambican NUIT numbers.
pub const NUIT_LABELS: &[&str] = &[
    "número único de identificação tributária",
    "numero unico de identificacao tributaria",
    "nuit",
];

/// Case-insensitive label check immediately before char index `i`.
///
/// Allows only whitespace and the common label separators `:`, `#`, `N°` and
/// `Nº` between the label and the number, and requires the label to start on a
/// word boundary (not immediately after a word character or `.`).
fn label_before(chars: &[char], i: usize, labels: &[&str]) -> bool {
    const WINDOW: usize = 64;
    let start = i.saturating_sub(WINDOW);
    let lower: Vec<char> = chars[start..i]
        .iter()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let mut end = lower.len();
    loop {
        while end > 0 && lower[end - 1].is_whitespace() {
            end -= 1;
        }
        if end == 0 {
            break;
        }
        match lower[end - 1] {
            ':' | '#' => end -= 1,
            '°' | 'º' => {
                end -= 1;
                if end > 0 && lower[end - 1] == 'n' {
                    end -= 1;
                }
            }
            _ => break,
        }
    }
    if end == 0 {
        return false;
    }
    for label in labels {
        let label_chars: Vec<char> = label.to_lowercase().chars().collect();
        if label_chars.is_empty() || end < label_chars.len() {
            continue;
        }
        let label_start = end - label_chars.len();
        if lower[label_start..end] != label_chars[..] {
            continue;
        }
        let boundary_ok = if label_start > 0 {
            let prev = lower[label_start - 1];
            !is_word_char(prev) && prev != '.'
        } else if start == 0 {
            true
        } else {
            let prev = chars[start - 1];
            !is_word_char(prev) && prev != '.'
        };
        if boundary_ok {
            return true;
        }
    }
    false
}

fn leading_id_boundary_ok(chars: &[char], i: usize) -> bool {
    match prev_char(chars, i) {
        None => true,
        Some(prev) => !is_word_char(prev) && prev != '.' && prev != '-',
    }
}

fn trailing_id_boundary_ok(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        None => true,
        Some(&next) => {
            if is_word_char(next) || next == '-' {
                return false;
            }
            if next == '.' && chars.get(end + 1).is_some_and(|c| is_word_char(*c)) {
                return false;
            }
            true
        }
    }
}

/// Parse the documented Mozambican BI shapes at char index `i`:
/// 12 digits + 1 uppercase ASCII letter, or 13 ASCII digits.
fn parse_bi_candidate(chars: &[char], i: usize) -> Option<usize> {
    let end12 = parse_fixed_digits(chars, i, 12)?;
    let next = *chars.get(end12)?;
    if next.is_ascii_digit() || next.is_ascii_uppercase() {
        Some(end12 + 1)
    } else {
        None
    }
}

/// Whether `text` has a documented Mozambican BI shape (12 digits + uppercase
/// letter, or 13 digits).
///
/// Leading/trailing whitespace is ignored. No check letter or checksum is
/// validated because none is confirmed as a public standard here.
pub fn is_valid_bi(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    parse_bi_candidate(&chars, 0).is_some_and(|end| end == chars.len())
}

/// Parse a NUIT candidate at char index `i`: plain 9 digits or three groups
/// of three digits separated by a single space, tab, dot or dash.
fn parse_nuit_candidate(chars: &[char], i: usize) -> Option<usize> {
    if let Some(end) = parse_fixed_digits(chars, i, 9) {
        return Some(end);
    }
    let mut pos = parse_fixed_digits(chars, i, 3)?;
    for _ in 0..2 {
        let sep = *chars.get(pos)?;
        if !matches!(sep, ' ' | '\t' | '.' | '-') {
            return None;
        }
        pos = parse_fixed_digits(chars, pos + 1, 3)?;
    }
    Some(pos)
}

/// Whether `text` is a structurally accepted Mozambican NUIT: 9 ASCII digits,
/// optionally grouped as `NNN NNN NNN` with space/tab/dot/dash separators.
///
/// Leading/trailing whitespace is ignored. No check digit is validated because
/// published algorithms conflict.
pub fn is_valid_nuit(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    parse_nuit_candidate(&chars, 0).is_some_and(|end| end == chars.len())
}

/// Mozambican Bilhete de Identidade rule (context-gated, no checksum).
#[derive(Debug, Clone, Copy, Default)]
pub struct MozambiqueBiRule;

impl PiiRule for MozambiqueBiRule {
    fn name(&self) -> &'static str {
        "mozambique_bi"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[BI_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        BI_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if leading_id_boundary_ok(&chars, i) && label_before(&chars, i, BI_LABELS) {
                if let Some(end) = parse_bi_candidate(&chars, i) {
                    if trailing_id_boundary_ok(&chars, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: BI_TAG,
                        });
                        i = end;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
}

/// Mozambican NUIT rule (9 digits, context-gated, no checksum).
#[derive(Debug, Clone, Copy, Default)]
pub struct MozambiqueNuitRule;

impl PiiRule for MozambiqueNuitRule {
    fn name(&self) -> &'static str {
        "mozambique_nuit"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[NUIT_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        NUIT_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if leading_id_boundary_ok(&chars, i) && label_before(&chars, i, NUIT_LABELS) {
                if let Some(end) = parse_nuit_candidate(&chars, i) {
                    if trailing_id_boundary_ok(&chars, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: NUIT_TAG,
                        });
                        i = end;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
}

fn is_phone_sep(c: char) -> bool {
    matches!(c, ' ' | '\t' | '.' | '-' | '(' | ')')
}

fn is_phone_trailing_sep(c: char) -> bool {
    matches!(c, ' ' | '\t' | '-' | '(' | ')')
}

fn match_country_prefix(chars: &[char], i: usize) -> Option<usize> {
    if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'2')
        && chars.get(i + 3) == Some(&'5')
        && chars.get(i + 4) == Some(&'8')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'2')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'8')
    {
        Some(4)
    } else {
        None
    }
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w+]); reject a `+258` branch whose '(' belongs to a word, e.g.
    // `x(+258) ...` must not partially match inside the parentheses.
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        if prev == '(' && i >= 2 && (is_word_char(chars[i - 2]) || chars[i - 2] == '+') {
            return None;
        }
    }
    let prefix_len = match_country_prefix(chars, i)?;
    let prefix_end = i + prefix_len;
    let pos = consume_separated_ascii_digits(chars, prefix_end, 9, is_phone_sep)?;

    // Reject a following digit (including after optional separators) and a
    // decimal continuation; allow a sentence-ending period.
    let mut k = pos;
    while k < chars.len() && is_phone_trailing_sep(chars[k]) {
        k += 1;
    }
    if k < chars.len() && chars[k] == '.' {
        k += 1;
    }
    if k < chars.len() && is_ascii_digit(chars[k]) {
        return Some((pos, false));
    }
    if chars.get(pos).is_some_and(|&c| is_word_char(c)) {
        return Some((pos, false));
    }

    let digits: Vec<char> = chars[prefix_end..pos]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    // "258" + 9 national digits; national first digit 2 (fixed) or 8 (mobile).
    let accepted = digits.len() == 9 && matches!(digits.first(), Some('2' | '8'));
    Some((pos, accepted))
}

/// Mozambican phone number rule (`+258` / `(+258)` followed by 9 national
/// digits starting with `2` or `8`).
#[derive(Debug, Clone, Copy, Default)]
pub struct MozambiquePhoneRule;

impl PiiRule for MozambiquePhoneRule {
    fn name(&self) -> &'static str {
        "mozambique_phone"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::Phone
    }

    fn tags(&self) -> &'static [&'static str] {
        &[PHONE_TAG]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        if !text.contains('+') {
            return;
        }
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_phone(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: PHONE_TAG,
                        });
                    }
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }
}

/// The Mozambican rule pack: BI, NUIT, then Mozambican phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(MozambiqueBiRule),
        Box::new(MozambiqueNuitRule),
        Box::new(MozambiquePhoneRule),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use limpia_pii_core::{EmailRule, Ipv4Rule, Scrubber};
    use std::collections::BTreeMap;

    fn full_scrubber() -> Scrubber {
        let mut all: Vec<Box<dyn PiiRule>> = vec![Box::new(EmailRule)];
        all.extend(rules());
        all.push(Box::new(Ipv4Rule));
        Scrubber::new(all)
    }

    fn scrub(text: &str) -> (String, BTreeMap<String, usize>) {
        let r = full_scrubber().scrub(text);
        (r.text, r.counts)
    }

    #[test]
    fn bi_formatted_and_labelled_positives() {
        for (text, expected) in [
            ("BI 050123456789A", "BI <BI>"),
            (
                "Bilhete de Identidade: 050123456789A",
                "Bilhete de Identidade: <BI>",
            ),
            (
                "Bilhete de Identidade N° 1234567890123",
                "Bilhete de Identidade N° <BI>",
            ),
            ("b.i. 123456789012A", "b.i. <BI>"),
            (
                "bilhete de identidade 010123456789B",
                "bilhete de identidade <BI>",
            ),
            ("BI: 1234567890123.", "BI: <BI>."),
            ("BI 050123456789A, fim", "BI <BI>, fim"),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["BI"], 1, "text={text}");
            assert_eq!(counts["NUIT"], 0, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        let (out, counts) = scrub("Cidadão: BI 050123456789A, fim.");
        assert_eq!(out, "Cidadão: BI <BI>, fim.");
        assert_eq!(counts["BI"], 1);
    }

    #[test]
    fn bi_unlabelled_and_boundary_negatives() {
        for text in [
            "050123456789A",
            "1234567890123",
            "BI 050123456789a",
            "BI 05012345678A",
            "BI 050123456789A1",
            "BI 050123456789A-B",
            "BI 050123456789A.5",
            "BI 05012345678901",
            "BI 12345678901",
            "xBI 050123456789A",
            "BIL 050123456789A",
            "BI050123456789A0",
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
    }

    #[test]
    fn nuit_labelled_positives_plain_and_grouped() {
        for (text, expected) in [
            ("NUIT 400339910", "NUIT <NUIT>"),
            ("NUIT: 400 339 910", "NUIT: <NUIT>"),
            ("NUIT 400-339-910", "NUIT <NUIT>"),
            ("NUIT 400.339.910", "NUIT <NUIT>"),
            (
                "Número Único de Identificação Tributária: 400005834",
                "Número Único de Identificação Tributária: <NUIT>",
            ),
            (
                "numero unico de identificacao tributaria 400005834.",
                "numero unico de identificacao tributaria <NUIT>.",
            ),
            ("NUIT N° 400339910", "NUIT N° <NUIT>"),
            ("NUIT: 400339910, fin", "NUIT: <NUIT>, fin"),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["NUIT"], 1, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
    }

    #[test]
    fn nuit_unlabelled_and_boundary_negatives() {
        for text in [
            "400339910",
            "400 339 910",
            "Número 400339910",
            "NUIT 40033991",
            "NUIT 4003399100",
            "NUIT 400 339 91",
            "NUIT 400 339 9100",
            "NUIT 400339910x",
            "NUIT 400339910.5",
            "xNUIT 400339910",
            "NUITX 400339910",
            "NUIT 40033991A",
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["NUIT"], 0, "text={text}");
        }
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+258 84 123 4567",
            "+258841234567",
            "+258 21 123 4567",
            "+258211234567",
            "(+258) 84 123 4567",
            "+258-21-123-4567",
            "+258 (82) 123.4567",
            "+258\t84\t123\t4567",
            "+258 87 123 4567",
        ] {
            let text = format!("Ligue para {} hoje.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Ligue para <PHONE> hoje.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
            assert_eq!(counts["BI"], 0, "phone={phone}");
            assert_eq!(counts["NUIT"], 0, "phone={phone}");
        }
        assert_eq!(scrub("Telefone: +258 84 123 4567.").0, "Telefone: <PHONE>.");
        let (out, counts) = scrub("Telefone: (+258) 84 123 4567, obrigado.");
        assert_eq!(out, "Telefone: <PHONE>, obrigado.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+258 12 123 4567",  // first national digit 1
            "+258 92 123 4567",  // 9
            "+258 84 123 456",   // 8 national digits
            "+258 84 123 45678", // 10 national digits
            "+258 84 123 4567 8",
            "+258 84 123 4567.8",
            "+258 84 123\n4567",
            "+258\n84 123 4567",
            "+258 84 123 4567x",
            "+244 923 123 456",
            "+245 955 123 456",
            "+27 82 123 4567",
            "84 123 4567",
        ] {
            let text = format!("Número: {}.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, text, "phone={phone}");
            assert_eq!(counts["PHONE"], 0, "phone={phone}");
        }
        for blocked in [
            "tel+258 84 123 4567",
            "++258 84 123 4567",
            "x(+258) 84 123 4567",
            "+(+258) 84 123 4567",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["PHONE"], 0, "blocked={blocked}");
        }
        assert_eq!(
            scrub("Ligue +258 84 123 4567. 2 operadores atendem.").0,
            "Ligue <PHONE>. 2 operadores atendem."
        );
        assert_eq!(
            scrub("Código +258 84 123 4567.5 não é telefone.").0,
            "Código +258 84 123 4567.5 não é telefone."
        );
    }

    #[test]
    fn validators_are_structural_only() {
        assert!(is_valid_bi("050123456789A"));
        assert!(is_valid_bi("  1234567890123  "));
        assert!(!is_valid_bi("050123456789a"));
        assert!(!is_valid_bi("05012345678A"));
        assert!(!is_valid_bi("050123456789A1"));
        assert!(is_valid_nuit("400339910"));
        assert!(is_valid_nuit("  400 339 910  "));
        assert!(is_valid_nuit("400-339-910"));
        assert!(!is_valid_nuit("40033991"));
        assert!(!is_valid_nuit("4003399100"));
        assert!(!is_valid_nuit("400 339 91"));
    }

    #[test]
    fn full_pipeline_idempotency_and_counts() {
        let text = "Email: ana@exemplo.mz, BI 050123456789A, \
                    NUIT 400339910, tel +258 84 123 4567, IP 192.168.0.1.";
        let scrubber = full_scrubber();
        let first = scrubber.scrub(text);
        assert_eq!(
            first.text,
            "Email: <EMAIL>, BI <BI>, NUIT <NUIT>, tel <PHONE>, IP <IP>."
        );
        assert_eq!(first.count("EMAIL"), 1);
        assert_eq!(first.count("BI"), 1);
        assert_eq!(first.count("NUIT"), 1);
        assert_eq!(first.count("PHONE"), 1);
        assert_eq!(first.count("IP"), 1);
        let keys: Vec<&str> = first.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["BI", "EMAIL", "IP", "NUIT", "PHONE"]);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in ["BI", "EMAIL", "IP", "NUIT", "PHONE"] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            vec!["mozambique_bi", "mozambique_nuit", "mozambique_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[BI_TAG]);
        assert_eq!(pack[1].tags(), &[NUIT_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(BI_TAG, "BI");
        assert_eq!(NUIT_TAG, "NUIT");
        assert_eq!(PHONE_TAG, "PHONE");

        let counts = scrub("sem pii aqui").1;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["BI"], 0);
        assert_eq!(counts["NUIT"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
    }
}
