//! Angolan PII rules for the limpia PII engine.
//!
//! Provides a deliberately conservative, structure-based pack with **no
//! invented check digits**:
//! - [`AngolaBiRule`] / [`is_valid_bi`]: Angolan Bilhete de Identidade (BI)
//!   in its documented 14-character structure: 9 digits + 2 uppercase ASCII
//!   letters + 3 digits (for example `000000000LA000`). Accepted on the strict
//!   structure alone (low false-positive shape) and labelled for overlap
//!   resolution. No public checksum algorithm is used.
//! - [`AngolaNifRule`] / [`is_valid_nif`]: Angolan NIF gated on an explicit
//!   preceding label (`NIF`, `Número de Identificação Fiscal`). AGT-published
//!   company/other NIFs are 10 digits (typically starting with `5`), with no
//!   published checksum. Because a citizen's NIF is their BI number, the same
//!   14-character BI structure is tagged `NIF` when immediately preceded by a
//!   NIF label (the core engine resolves the overlap via context labels).
//! - [`AngolaPhoneRule`]: `+244` / `(+244)` followed by exactly 9 national
//!   digits whose first digit is `2` (fixed line) or `9` (mobile). Separators
//!   (space, tab, dot, dash, parentheses) are allowed between digits but not
//!   newlines; trailing digits and decimal continuations are rejected while a
//!   sentence-ending period is preserved.
//!
//! [`rules`] returns the pack in the intended order: BI, NIF, phone. The core
//! engine orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char,
    parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Angolan Bilhetes de Identidade.
pub const BI_TAG: &str = "BI";
/// Tag emitted for scrubbed Angolan NIFs.
pub const NIF_TAG: &str = "NIF";
/// Tag emitted for scrubbed Angolan phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// Explicit context labels accepted for Angolan BI numbers.
pub const BI_LABELS: &[&str] = &["bilhete de identidade", "b.i.", "bi"];

/// Explicit context labels accepted for Angolan NIF numbers.
pub const NIF_LABELS: &[&str] = &[
    "número de identificação fiscal",
    "numero de identificacao fiscal",
    "nif",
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

/// Parse the strict Angolan BI structure at char index `i`:
/// 9 digits, 2 uppercase ASCII letters, 3 digits.
fn parse_bi_candidate(chars: &[char], i: usize) -> Option<usize> {
    let mut pos = parse_fixed_digits(chars, i, 9)?;
    for _ in 0..2 {
        if !chars.get(pos).is_some_and(|c| c.is_ascii_uppercase()) {
            return None;
        }
        pos += 1;
    }
    parse_fixed_digits(chars, pos, 3)
}

/// Whether `text` is a structurally valid Angolan BI number
/// (`9 digits + 2 uppercase letters + 3 digits`, e.g. `000000000LA000`).
///
/// Leading/trailing whitespace is ignored. No check digit is validated because
/// no public Angolan BI checksum algorithm is assumed.
pub fn is_valid_bi(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    parse_bi_candidate(&chars, 0).is_some_and(|end| end == chars.len())
}

/// Whether `text` is a structurally accepted Angolan NIF: either 10 ASCII
/// digits (AGT-assigned company/other NIF) or the 14-character BI structure
/// (citizen NIF equals the BI number).
///
/// Leading/trailing whitespace is ignored. No checksum is validated.
pub fn is_valid_nif(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if parse_bi_candidate(&chars, 0).is_some_and(|end| end == chars.len()) {
        return true;
    }
    chars.len() == 10 && chars.iter().all(|&c| is_ascii_digit(c))
}

/// Angolan Bilhete de Identidade rule (strict structure, no checksum).
#[derive(Debug, Clone, Copy, Default)]
pub struct AngolaBiRule;

impl PiiRule for AngolaBiRule {
    fn name(&self) -> &'static str {
        "angola_bi"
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
            if leading_id_boundary_ok(&chars, i) {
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

/// Angolan NIF rule (context-gated; 10 digits or BI-shaped citizen NIF).
#[derive(Debug, Clone, Copy, Default)]
pub struct AngolaNifRule;

impl PiiRule for AngolaNifRule {
    fn name(&self) -> &'static str {
        "angola_nif"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[NIF_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        NIF_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if leading_id_boundary_ok(&chars, i) && label_before(&chars, i, NIF_LABELS) {
                // Try the 14-character BI-shaped citizen NIF first so its
                // prefix is never truncated to 10 digits.
                let candidate =
                    parse_bi_candidate(&chars, i).or_else(|| parse_fixed_digits(&chars, i, 10));
                if let Some(end) = candidate {
                    if trailing_id_boundary_ok(&chars, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: NIF_TAG,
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
        && chars.get(i + 3) == Some(&'4')
        && chars.get(i + 4) == Some(&'4')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'2')
        && chars.get(i + 2) == Some(&'4')
        && chars.get(i + 3) == Some(&'4')
    {
        Some(4)
    } else {
        None
    }
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w+]); reject a `+244` branch whose '(' belongs to a word, e.g.
    // `x(+244) ...` must not partially match inside the parentheses.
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
    // "244" + 9 national digits; national first digit 2 (fixed) or 9 (mobile).
    let accepted = digits.len() == 9 && matches!(digits.first(), Some('2' | '9'));
    Some((pos, accepted))
}

/// Angolan phone number rule (`+244` / `(+244)` followed by 9 national digits
/// starting with `2` or `9`).
#[derive(Debug, Clone, Copy, Default)]
pub struct AngolaPhoneRule;

impl PiiRule for AngolaPhoneRule {
    fn name(&self) -> &'static str {
        "angola_phone"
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

/// The Angolan rule pack: BI, NIF, then Angolan phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(AngolaBiRule),
        Box::new(AngolaNifRule),
        Box::new(AngolaPhoneRule),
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
            ("BI 000000000LA000", "BI <BI>"),
            (
                "Bilhete de Identidade: 000181960LA019",
                "Bilhete de Identidade: <BI>",
            ),
            (
                "Bilhete de Identidade N° 004797863LA048",
                "Bilhete de Identidade N° <BI>",
            ),
            (
                "bilhete de identidade 123456789BE012",
                "bilhete de identidade <BI>",
            ),
            ("B.I. 123456789HA003", "B.I. <BI>"),
            // The strict 14-char structure is distinctive and accepted unlabelled.
            ("Código 000000000LA000 fim", "Código <BI> fim"),
            ("BI 000000000LA000.", "BI <BI>."),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["BI"], 1, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        let (out, counts) = scrub("Cidadão: BI 000000000LA000, fim.");
        assert_eq!(out, "Cidadão: BI <BI>, fim.");
        assert_eq!(counts["BI"], 1);
    }

    #[test]
    fn bi_unlabelled_and_boundary_negatives() {
        for text in [
            "000000000LA00",
            "000000000LA0000",
            "00000000LA0000",
            "000000000la000",
            "000000000L1000",
            "000000000LA00A",
            "x000000000LA000",
            "000000000LA000x",
            "000000000LA000-1",
            "000000000LA000.1",
            ".000000000LA000",
            "BI000000000LA000",
            "12345678901234",
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
    }

    #[test]
    fn nif_labelled_positives_and_bi_overlap() {
        for (text, expected) in [
            ("NIF 5410003691", "NIF <NIF>"),
            ("NIF: 5410003691", "NIF: <NIF>"),
            (
                "Número de Identificação Fiscal: 5410003691",
                "Número de Identificação Fiscal: <NIF>",
            ),
            (
                "numero de identificacao fiscal 5410003691.",
                "numero de identificacao fiscal <NIF>.",
            ),
            ("NIF N° 5410003691", "NIF N° <NIF>"),
            ("NIF: 5410003691, fin", "NIF: <NIF>, fin"),
            // A citizen's NIF is their BI number; NIF label wins the overlap.
            ("NIF 000000000LA000", "NIF <NIF>"),
            ("NIF: 000181960LA019.", "NIF: <NIF>."),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["NIF"], 1, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
        // Without a NIF label the BI rule tags a BI-shaped number as BI.
        let (out, counts) = scrub("BI 000000000LA000");
        assert_eq!(out, "BI <BI>");
        assert_eq!(counts["BI"], 1);
        assert_eq!(counts["NIF"], 0);
        let (out, counts) = scrub("000000000LA000");
        assert_eq!(out, "<BI>");
        assert_eq!(counts["BI"], 1);
        assert_eq!(counts["NIF"], 0);
    }

    #[test]
    fn nif_unlabelled_and_boundary_negatives() {
        for text in [
            "5410003691",
            "O número 5410003691 não é NIF.",
            "NIF 541000369",
            "NIF 54100036910",
            "NIF 5410003691x",
            "NIF 5410003691.5",
            "NIFx5410003691",
            "X NIF 123456789",
            "NIF 000000000LA00",
            "NIF: 000000000la000",
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["NIF"], 0, "text={text}");
        }
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+244 923 123 456",
            "+244923123456",
            "+244 222 123 456",
            "+244222123456",
            "(+244) 923 123 456",
            "+244-923-123-456",
            "+244 (923) 123.456",
            "+244\t923\t123\t456",
            "+244 991 234 567",
        ] {
            let text = format!("Llámenos al {} hoje.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Llámenos al <PHONE> hoje.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
            assert_eq!(counts["BI"], 0, "phone={phone}");
            assert_eq!(counts["NIF"], 0, "phone={phone}");
        }
        assert_eq!(scrub("Telefone: +244 923 123 456.").0, "Telefone: <PHONE>.");
        let (out, counts) = scrub("Telefone: (+244) 923 123 456, obrigado.");
        assert_eq!(out, "Telefone: <PHONE>, obrigado.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+244 123 123 456",  // first national digit 1
            "+244 323 123 456",  // 3
            "+244 823 123 456",  // 8
            "+244 923 123 45",   // 8 national digits
            "+244 923 123 4567", // 10 national digits
            "+244 923 123 456 7",
            "+244 923 123 456.7",
            "+244 923 123\n456",
            "+244\n923 123 456",
            "+244 923 123 456x",
            "+258 84 123 4567",
            "+245 955 123 456",
            "+55 11 91234-5678",
            "923 123 456",
        ] {
            let text = format!("Número: {}.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, text, "phone={phone}");
            assert_eq!(counts["PHONE"], 0, "phone={phone}");
        }
        for blocked in [
            "tel+244 923 123 456",
            "++244 923 123 456",
            "x(+244) 923 123 456",
            "+(+244) 923 123 456",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["PHONE"], 0, "blocked={blocked}");
        }
        assert_eq!(
            scrub("Llame +244 923 123 456. 2 operadores atienden.").0,
            "Llame <PHONE>. 2 operadores atienden."
        );
        assert_eq!(
            scrub("Código +244 923 123 456.5 no es teléfono.").0,
            "Código +244 923 123 456.5 no es teléfono."
        );
    }

    #[test]
    fn validators_are_structural_only() {
        assert!(is_valid_bi("000000000LA000"));
        assert!(is_valid_bi("  000181960LA019  "));
        assert!(!is_valid_bi("000000000la000"));
        assert!(!is_valid_bi("000000000LA00"));
        assert!(!is_valid_bi("5410003691"));
        assert!(is_valid_nif("5410003691"));
        assert!(is_valid_nif("  5410003691 "));
        assert!(is_valid_nif("000000000LA000"));
        assert!(!is_valid_nif("541000369"));
        assert!(!is_valid_nif("54100036910"));
        assert!(!is_valid_nif("000000000LA00"));
    }

    #[test]
    fn full_pipeline_idempotency_and_counts() {
        let text = "Contacto: ana@exemplo.ao, BI 000000000LA000, \
                    NIF 5410003691, tel +244 923 123 456, IP 192.168.0.1.";
        let scrubber = full_scrubber();
        let first = scrubber.scrub(text);
        assert_eq!(
            first.text,
            "Contacto: <EMAIL>, BI <BI>, NIF <NIF>, tel <PHONE>, IP <IP>."
        );
        assert_eq!(first.count("EMAIL"), 1);
        assert_eq!(first.count("BI"), 1);
        assert_eq!(first.count("NIF"), 1);
        assert_eq!(first.count("PHONE"), 1);
        assert_eq!(first.count("IP"), 1);
        let keys: Vec<&str> = first.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["BI", "EMAIL", "IP", "NIF", "PHONE"]);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in ["BI", "EMAIL", "IP", "NIF", "PHONE"] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["angola_bi", "angola_nif", "angola_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[BI_TAG]);
        assert_eq!(pack[1].tags(), &[NIF_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(BI_TAG, "BI");
        assert_eq!(NIF_TAG, "NIF");
        assert_eq!(PHONE_TAG, "PHONE");

        let counts = scrub("sem pii aqui").1;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["BI"], 0);
        assert_eq!(counts["NIF"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
    }
}
