//! Costa Rican PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`CostaRicaCedulaRule`] / [`is_valid_cedula`]: the 9-digit Costa Rican
//!   cédula física (`1-1234-5678` or plain `112345678`). The TSE does not
//!   publish a check-digit algorithm, so validation is structural only: the
//!   first digit must be `1`–`9`. The strict hyphenated `X-XXXX-XXXX` form is
//!   matched unlabelled; plain 9-digit numbers require an explicit context
//!   label (`CI`, `C.I.`, `Cédula`, `Cédula de Identidad`).
//! - [`CostaRicaDimexRule`] / [`is_valid_dimex`]: the 11- or 12-digit DIMEX
//!   foreigner identity document (`117200012345` or grouped
//!   `1172-00012345`). No checksum is publicly documented, so this rule is
//!   context-gated by labels `DIMEX`, `Residencia`, `Residente`, or
//!   `Cédula de Residencia`; digits must not start with `0` or be all equal.
//! - [`CostaRicaPhoneRule`]: `+506` / `(+506)` followed by exactly 8 national
//!   digits.
//!
//! [`rules`] returns the pack in registration order (CI, DIMEX, phone); the
//! core engine still sorts rules stably by [`limpia_pii_core::RulePhase`].
//!
//! # Scope and limitations
//!
//! No mathematical check digit is used for Costa Rican cédula física or DIMEX
//! because none is officially published; identifiers are recognized by strict
//! length/format and, where needed, explicit context labels. Verification of
//! existence or assignment is out of scope. Cédula jurídica (`3-XXX-XXXXXX`)
//! and NITE (`3-120-...`) are not part of this pack. Phones require the `+506`
//! country code; national-only 8-digit numbers are not matched.

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char,
    parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Costa Rican cédulas.
pub const CI_TAG: &str = "CI";
/// Tag emitted for scrubbed Costa Rican DIMEX numbers.
pub const DIMEX_TAG: &str = "DIMEX";
/// Tag emitted for scrubbed Costa Rican phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const CI_LABELS: &[&str] = &[
    "cédula de identidad",
    "cedula de identidad",
    "cédula",
    "cedula",
    "c.i.",
    "c.i",
    "ci",
];
const DIMEX_LABELS: &[&str] = &[
    "cédula de residencia",
    "cedula de residencia",
    "documento de identidad migratorio",
    "dimex",
    "residencia",
    "residente",
];

fn all_equal(digits: &[u8]) -> bool {
    digits.windows(2).all(|pair| pair[0] == pair[1])
}

fn skip_label_gap_backwards(chars: &[char], start: usize) -> usize {
    let mut j = start;
    loop {
        let before = j;
        while j > 0 && chars[j - 1].is_whitespace() {
            j -= 1;
        }
        if j > 0 && matches!(chars[j - 1], ':' | '#') {
            j -= 1;
            continue;
        }
        if j > 0 && matches!(chars[j - 1], '°' | 'º') {
            if j > 1 && matches!(chars[j - 2], 'N' | 'n') {
                j -= 2;
                continue;
            }
            break;
        }
        if j == before {
            break;
        }
    }
    j
}

fn ends_with_label_ci(chars: &[char], end: usize, label: &str) -> bool {
    let expected: Vec<char> = label.chars().flat_map(|c| c.to_lowercase()).collect();
    let lowered: Vec<char> = chars[..end].iter().flat_map(|c| c.to_lowercase()).collect();
    if expected.is_empty() || lowered.len() < expected.len() {
        return false;
    }
    let start = lowered.len() - expected.len();
    if lowered[start..] != expected[..] {
        return false;
    }
    if start > 0 && (is_word_char(lowered[start - 1]) || lowered[start - 1] == '.') {
        return false;
    }
    true
}

fn has_label_before(chars: &[char], start: usize, labels: &[&str]) -> bool {
    let j = skip_label_gap_backwards(chars, start);
    labels
        .iter()
        .any(|label| ends_with_label_ci(chars, j, label))
}

fn boundaries_ok(chars: &[char], start: usize, end: usize) -> bool {
    if let Some(prev) = prev_char(chars, start) {
        if is_word_char(prev) || prev == '.' || prev == '-' {
            return false;
        }
    }
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) || next == '-' {
            return false;
        }
        if next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return false;
        }
    }
    true
}

/// Parse a cédula candidate at char index `i`: hyphenated `X-XXXX-XXXX`
/// (1-4-4) or plain 9 digits. Returns `(end_char_index, is_hyphenated)`.
fn parse_cedula_candidate(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if let Some(p1) = parse_fixed_digits(chars, i, 1) {
        if chars.get(p1) == Some(&'-') {
            if let Some(p4) = parse_fixed_digits(chars, p1 + 1, 4) {
                if chars.get(p4) == Some(&'-') {
                    if let Some(end) = parse_fixed_digits(chars, p4 + 1, 4) {
                        return Some((end, true));
                    }
                }
            }
        }
    }
    let end = parse_fixed_digits(chars, i, 9)?;
    Some((end, false))
}

/// Parse a DIMEX candidate at char index `i`: 11 or 12 digits, either plain or
/// separated by single hyphens (e.g. `1172-00012345`). The first digit must
/// be `1`–`9` and the digits must not all be equal. Returns `(end, accepted)`.
fn parse_dimex_candidate(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let mut digits: Vec<u8> = Vec::with_capacity(12);
    let mut pos = i;
    while pos < chars.len() {
        let c = chars[pos];
        if is_ascii_digit(c) {
            if digits.len() == 12 {
                return None;
            }
            digits.push(c as u8 - b'0');
            pos += 1;
        } else if c == '-'
            && !digits.is_empty()
            && chars.get(pos + 1).is_some_and(|&n| is_ascii_digit(n))
        {
            pos += 1;
        } else {
            break;
        }
    }
    if digits.len() != 11 && digits.len() != 12 {
        return None;
    }
    if digits[0] == 0 || all_equal(&digits) {
        return Some((pos, false));
    }
    Some((pos, true))
}

/// Whether `text` is structurally a Costa Rican cédula física: 9 digits
/// (`X-XXXX-XXXX` or plain) with a first digit `1`–`9`. No check digit exists,
/// so this checks structure only.
pub fn is_valid_cedula(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() || !matches!(chars[0], '1'..='9') {
        return false;
    }
    parse_cedula_candidate(&chars, 0).is_some_and(|(end, _)| end == chars.len())
}

/// Whether `text` is structurally a Costa Rican DIMEX: 11 or 12 digits
/// (plain or hyphen-grouped), not starting with `0`, and not all equal. No
/// check digit exists, so this checks structure only.
pub fn is_valid_dimex(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() || !matches!(chars[0], '1'..='9') {
        return false;
    }
    parse_dimex_candidate(&chars, 0).is_some_and(|(end, accepted)| end == chars.len() && accepted)
}

/// Costa Rican cédula física rule (9 digits, format-only).
///
/// The hyphenated `X-XXXX-XXXX` form is matched unlabelled. Plain 9-digit
/// numbers are matched only when immediately preceded by a case- and
/// accent-insensitive label (`CI`, `C.I.`, `Cédula`, `Cédula de Identidad`,
/// with optional whitespace / `:` / `#` / `N°` / `Nº` between label and
/// number). The first digit must be `1`–`9`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CostaRicaCedulaRule;

/// Alias for [`CostaRicaCedulaRule`].
pub type CedulaRule = CostaRicaCedulaRule;

impl PiiRule for CostaRicaCedulaRule {
    fn name(&self) -> &'static str {
        "costa_rica_cedula"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CI_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        CI_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if matches!(chars[i], '1'..='9') {
                if let Some((end, hyphenated)) = parse_cedula_candidate(&chars, i) {
                    let label_ok = hyphenated || has_label_before(&chars, i, CI_LABELS);
                    if label_ok && boundaries_ok(&chars, i, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: CI_TAG,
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

/// Costa Rican DIMEX rule (11–12 digits, context-label gated).
///
/// Matches plain or single-hyphen separated 11/12-digit numbers only when
/// immediately preceded by a case- and accent-insensitive label (`DIMEX`,
/// `Residencia`, `Residente`, `Cédula de Residencia`,
/// `Documento de Identidad Migratorio`). Unlabelled numbers are never
/// scrubbed.
#[derive(Debug, Clone, Copy, Default)]
pub struct CostaRicaDimexRule;

/// Alias for [`CostaRicaDimexRule`].
pub type DimexRule = CostaRicaDimexRule;

impl PiiRule for CostaRicaDimexRule {
    fn name(&self) -> &'static str {
        "costa_rica_dimex"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[DIMEX_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        DIMEX_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) && has_label_before(&chars, i, DIMEX_LABELS) {
                if let Some((end, accepted)) = parse_dimex_candidate(&chars, i) {
                    if accepted && boundaries_ok(&chars, i, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: DIMEX_TAG,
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

fn phone_prefix_len(chars: &[char], i: usize) -> Option<usize> {
    if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'0')
        && chars.get(i + 4) == Some(&'6')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'0')
        && chars.get(i + 3) == Some(&'6')
    {
        Some(4)
    } else {
        None
    }
}

fn match_phone(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        // Never fall back to the bare `+506` branch inside a rejected `(+506)`.
        if chars.get(i) == Some(&'+') && prev == '(' {
            return None;
        }
    }
    let prefix_len = phone_prefix_len(chars, i)?;
    let digits_start = i + prefix_len;

    let end = consume_separated_ascii_digits(chars, digits_start, 8, is_phone_sep)?;
    let count = chars[digits_start..end]
        .iter()
        .filter(|c| is_ascii_digit(**c))
        .count();
    if count != 8 {
        return None;
    }

    if chars.get(end).is_some_and(|&c| is_word_char(c)) {
        return None;
    }
    let mut look = end;
    while look < chars.len() && is_phone_trailing_sep(chars[look]) {
        look += 1;
    }
    if chars.get(look) == Some(&'.') {
        look += 1;
    }
    if chars.get(look).is_some_and(|&c| is_ascii_digit(c)) {
        return None;
    }
    Some(end)
}

/// Costa Rican phone rule: `+506` / `(+506)` plus exactly 8 national digits.
///
/// Separators (space, tab, dot, dash, parentheses) are allowed between digits
/// but newlines are not. Numbers attached to a preceding word character or
/// another `+`, numbers with a trailing extra digit or decimal continuation,
/// and national-only numbers without `+506` are intentionally not matched.
#[derive(Debug, Clone, Copy, Default)]
pub struct CostaRicaPhoneRule;

impl PiiRule for CostaRicaPhoneRule {
    fn name(&self) -> &'static str {
        "costa_rica_phone"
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
            if let Some(end) = match_phone(&chars, i) {
                if end > i {
                    out.push(PiiMatch {
                        start: offsets[i],
                        end: offsets[end],
                        tag: PHONE_TAG,
                    });
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }
}

/// The Costa Rican rule pack: cédula, DIMEX, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(CostaRicaCedulaRule),
        Box::new(CostaRicaDimexRule),
        Box::new(CostaRicaPhoneRule),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use limpia_pii_core::{EmailRule, Ipv4Rule, Scrubber, EMAIL_TAG, IP_TAG};

    fn full_scrubber() -> Scrubber {
        let mut all: Vec<Box<dyn PiiRule>> = vec![Box::new(EmailRule)];
        all.extend(rules());
        all.push(Box::new(Ipv4Rule));
        Scrubber::new(all)
    }

    fn scrub(text: &str) -> limpia_pii_core::ScrubResult {
        full_scrubber().scrub(text)
    }

    fn ci_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(CostaRicaCedulaRule)])
            .scrub(text)
            .text
    }

    fn dimex_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(CostaRicaDimexRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(CostaRicaPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn cedula_hyphenated_unlabelled_positives() {
        for ci in [
            "1-1234-5678",
            "5-9876-5432",
            "7-0000-0001",
            "8-1111-2222",
            "9-9999-9999",
        ] {
            let text = format!("Cédula: {ci}.");
            assert_eq!(ci_scrub(&text), "Cédula: <CI>.", "ci={ci}");
            let out = ci_scrub(&format!("valor {ci} fin"));
            assert_eq!(out, "valor <CI> fin", "ci={ci}");
        }
    }

    #[test]
    fn cedula_plain_requires_label() {
        for (raw, expected) in [
            ("CI 112345678", "CI <CI>"),
            ("CI: 112345678", "CI: <CI>"),
            ("ci 112345678", "ci <CI>"),
            ("C.I. 112345678", "C.I. <CI>"),
            ("Cédula 112345678", "Cédula <CI>"),
            ("Cedula 112345678", "Cedula <CI>"),
            ("Cédula de Identidad 112345678", "Cédula de Identidad <CI>"),
            (
                "CÉDULA DE IDENTIDAD N° 112345678",
                "CÉDULA DE IDENTIDAD N° <CI>",
            ),
            (
                "cédula de identidad Nº: 112345678",
                "cédula de identidad Nº: <CI>",
            ),
            ("CI #112345678", "CI #<CI>"),
            ("CI: N° 112345678", "CI: N° <CI>"),
        ] {
            assert_eq!(ci_scrub(raw), expected, "raw={raw}");
        }
        assert_eq!(ci_scrub("CI 112345678."), "CI <CI>.");
        assert_eq!(ci_scrub("Su CI es 112345678."), "Su CI es 112345678.");
    }

    #[test]
    fn cedula_negatives_and_boundaries() {
        for bad in [
            "112345678",
            "1123456789",
            "11234567",
            "0-1234-5678",
            "0-1234-5678 con CI",
            "CI 012345678",
            "CI 11234567",
            "CI 1123456789",
            "CI 1-123-45678",
            "CI 11-1234-5678",
            "CI 1-1234-56789",
            "CI 112345678x",
            "ADNI 112345678",
            "xCI 112345678",
            "CIX 112345678",
        ] {
            assert_eq!(ci_scrub(bad), bad, "bad={bad}");
        }
        for blocked in [
            "x1-1234-5678",
            "1-1234-5678x",
            "1-1234-5678-9",
            "11-1234-5678",
            ".1-1234-5678",
            "1-1234-5678.5",
        ] {
            assert_eq!(ci_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(ci_scrub("(1-1234-5678), fin."), "(<CI>), fin.");
        assert_eq!(ci_scrub("ñandú 1-1234-5678."), "ñandú <CI>.");
    }

    #[test]
    fn cedula_structural_validator() {
        assert!(is_valid_cedula("1-1234-5678"));
        assert!(is_valid_cedula("112345678"));
        assert!(is_valid_cedula(" 5-9876-5432 "));
        assert!(!is_valid_cedula("0-1234-5678"));
        assert!(!is_valid_cedula("11234567"));
        assert!(!is_valid_cedula("1-1234-56789"));
        assert!(!is_valid_cedula("1123456789"));
    }

    #[test]
    fn dimex_labelled_positives() {
        for (raw, expected) in [
            ("DIMEX 117200012345", "DIMEX <DIMEX>"),
            ("DIMEX: 12345678901", "DIMEX: <DIMEX>"),
            ("dimex 1172-00012345", "dimex <DIMEX>"),
            ("Residencia 117200012345", "Residencia <DIMEX>"),
            ("Residencia: 1172-00012345", "Residencia: <DIMEX>"),
            ("Residente 155667788990", "Residente <DIMEX>"),
            (
                "Cédula de Residencia 117200012345",
                "Cédula de Residencia <DIMEX>",
            ),
            ("DIMEX N° 1172-00012345", "DIMEX N° <DIMEX>"),
            ("DIMEX #12345678901", "DIMEX #<DIMEX>"),
        ] {
            assert_eq!(dimex_scrub(raw), expected, "raw={raw}");
        }
        assert_eq!(dimex_scrub("DIMEX: 117200012345."), "DIMEX: <DIMEX>.");
    }

    #[test]
    fn dimex_unlabelled_and_invalid_negatives() {
        for bad in [
            "117200012345",
            "1172-00012345",
            "12345678901",
            "Código 117200012345 no es DIMEX.",
            "DIMEX 1234567890",     // 10 digits
            "DIMEX 1234567890123",  // 13 digits
            "DIMEX 012345678901",   // leading zero
            "DIMEX 11111111111",    // all equal
            "DIMEX 1172--00012345", // double hyphen
            "DIMEX 1172-00012345x",
            "DIMEX 1172-00012345-6",
            "DIMEX 1172000123456",
            "xDIMEX 117200012345",
        ] {
            assert_eq!(dimex_scrub(bad), bad, "bad={bad}");
        }
        assert_eq!(dimex_scrub("DIMEX 117200012345.5"), "DIMEX 117200012345.5");
    }

    #[test]
    fn dimex_structural_validator() {
        assert!(is_valid_dimex("12233445566"));
        assert!(is_valid_dimex("10000000001"));
        assert!(is_valid_dimex("155667788990"));
        assert!(is_valid_dimex("1172-00012345"));
        assert!(!is_valid_dimex("1234567890"));
        assert!(!is_valid_dimex("1234567890123"));
        assert!(!is_valid_dimex("012345678901"));
        assert!(!is_valid_dimex("11111111111"));
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+506 2222 3333",
            "+50622223333",
            "(+506) 8888 7777",
            "+506-2222-3333",
            "+506.2222.3333",
            "+506 (2) 222 3333",
            "+506\t2222\t3333",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> de lunes a viernes.",
                "phone={phone}"
            );
        }
        assert_eq!(phone_scrub("Tel: +506 2222 3333."), "Tel: <PHONE>.");
        assert_eq!(
            phone_scrub("Tel: (+506) 2222 3333, anexo 2."),
            "Tel: <PHONE>, anexo 2."
        );
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+506 2222 333",    // 7 digits
            "+506 2222 33333",  // 9 digits
            "+506 2222 3333 4", // trailing digit after separator
            "+506 2222 3333.5", // decimal continuation
            "+506 2222\n3333",  // newline join
            "+505 2222 3333",   // other country code
            "+503 2222 3333",
            "2222 3333",       // no country code
            "+506 2222 3333x", // trailing word char
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+506 2222 3333",
            "++506 2222 3333",
            "x(+506) 2222 3333",
            "+(+506) 2222 3333",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(
            phone_scrub("Llame al +506 2222 3333. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
    }

    #[test]
    fn phone_with_multibyte_prefix_keeps_byte_spans() {
        let r = scrub("ñandú: (+506) 8888 7777, gracias.");
        assert_eq!(r.text, "ñandú: <PHONE>, gracias.");
        assert_eq!(r.count(PHONE_TAG), 1);
    }

    #[test]
    fn rules_pack_metadata_and_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            vec!["costa_rica_cedula", "costa_rica_dimex", "costa_rica_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CI_TAG]);
        assert_eq!(pack[1].tags(), &[DIMEX_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(CI_TAG, "CI");
        assert_eq!(DIMEX_TAG, "DIMEX");
        assert_eq!(PHONE_TAG, "PHONE");

        let no_pii = scrub("sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "DIMEX", "EMAIL", "IP", "PHONE"]);
        for tag in [EMAIL_TAG, CI_TAG, DIMEX_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Correo: ana@ejemplo.com, ",
            "CI 1-1234-5678, DIMEX 117200012345, ",
            "teléfono +506 2222 3333, IP 192.168.0.1."
        );
        let expected = concat!(
            "Correo: <EMAIL>, ",
            "CI <CI>, DIMEX <DIMEX>, ",
            "teléfono <PHONE>, IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(CI_TAG), 1);
        assert_eq!(first.count(DIMEX_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 1);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, CI_TAG, DIMEX_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "costa_rica_cedula",
                "costa_rica_dimex",
                "costa_rica_phone",
                "ipv4"
            ]
        );
    }
}
