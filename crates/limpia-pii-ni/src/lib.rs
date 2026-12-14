//! Nicaraguan PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`NicaraguaCedulaRule`] / [`is_valid_cedula`]: the Nicaraguan cédula
//!   (13 digits, plain `0010101900001` or hyphenated `001-010190-0001`, with
//!   an optional trailing check letter such as `001-010190-0001N`). Because
//!   the CSE does not publish an official check-letter formula, unlabelled
//!   cédula numbers are not matched: candidates require an explicit context
//!   label (`CI`, `C.I.`, `Cédula`, `Cédula de Identidad`, case- and
//!   accent-insensitive, with optional whitespace / `:` / `#` / `N°` / `Nº`).
//! - [`NicaraguaRucRule`] / [`is_valid_ruc`]: the 14-character Nicaraguan
//!   RUC. Two DGI formats are supported: a `J` / `N` / `R` / `E` prefix
//!   followed by 13 digits (`J0310000000001`), which is matched unlabelled
//!   because of its distinctive prefix; and the cédula-based 14-character form
//!   (13 digits plus check letter, plain or `001-010190-0001N`), which requires
//!   an explicit `RUC` context label and rejects leading `0000`.
//! - [`NicaraguaPhoneRule`]: `+505` / `(+505)` followed by exactly 8 national
//!   digits.
//!
//! [`rules`] returns the pack in registration order (CI, RUC, phone); the
//! core engine still sorts rules stably by [`limpia_pii_core::RulePhase`].
//!
//! # Scope and limitations
//!
//! The Nicaraguan cédula check letter uses an unofficial modulo-23 scheme
//! (alphabet `ABCDEFGHJKLMNPQRSTUVWXY`) and the municipality table is not
//! officially published, so neither is used for validation. Validation here
//! is structural: exact length/grouping plus explicit context labels. A real
//! cédula's 13 digits and trailing letter are matched as one `CI` span when a
//! cédula label is present. `is_valid_cedula` / `is_valid_ruc` check structure
//! only and never claim that an identifier was issued. Phones require the
//! `+505` country code; national-only 8-digit numbers are not matched.

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_ascii_letter,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Nicaraguan cédulas.
pub const CI_TAG: &str = "CI";
/// Tag emitted for scrubbed Nicaraguan RUCs.
pub const RUC_TAG: &str = "RUC";
/// Tag emitted for scrubbed Nicaraguan phone numbers.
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
const RUC_LABELS: &[&str] = &["ruc"];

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

/// Parse a cédula-shaped candidate at char index `i`: plain 13 digits,
/// `XXX-XXXXXX-XXXX` (3-6-4), either form optionally followed by a single
/// check letter. Returns `(end_char_index, 13_digits)`.
fn parse_cedula_candidate(chars: &[char], i: usize) -> Option<(usize, [u8; 13])> {
    let mut digits = [0u8; 13];
    if let Some(p3) = parse_fixed_digits(chars, i, 3) {
        if chars.get(p3) == Some(&'-') {
            if let Some(p6) = parse_fixed_digits(chars, p3 + 1, 6) {
                if chars.get(p6) == Some(&'-') {
                    if let Some(p4) = parse_fixed_digits(chars, p6 + 1, 4) {
                        let mut idx = 0usize;
                        for &c in chars[i..p3]
                            .iter()
                            .chain(chars[p3 + 1..p6].iter())
                            .chain(chars[p6 + 1..p4].iter())
                        {
                            digits[idx] = c as u8 - b'0';
                            idx += 1;
                        }
                        let end = if chars.get(p4).is_some_and(|&c| is_ascii_letter(c)) {
                            p4 + 1
                        } else {
                            p4
                        };
                        return Some((end, digits));
                    }
                }
            }
        }
    }
    let end13 = parse_fixed_digits(chars, i, 13)?;
    for (slot, &c) in digits.iter_mut().zip(chars[i..end13].iter()) {
        *slot = c as u8 - b'0';
    }
    let end = if chars.get(end13).is_some_and(|&c| is_ascii_letter(c)) {
        end13 + 1
    } else {
        end13
    };
    Some((end, digits))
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

fn cedula_digits_accepted(digits: &[u8; 13]) -> bool {
    !all_equal(digits)
}

fn ruc_cedula_digits_accepted(digits: &[u8; 13]) -> bool {
    if digits[..4].iter().all(|&d| d == 0) {
        return false;
    }
    !all_equal(digits)
}

fn letter_ruc_prefix(c: char) -> bool {
    matches!(c.to_ascii_uppercase(), 'J' | 'N' | 'R' | 'E')
}

/// Whether `text` is structurally a Nicaraguan cédula: 13 digits (plain or
/// `XXX-XXXXXX-XXXX`) with an optional trailing check letter. This checks
/// structure only, not issuance and not the unofficial check letter.
pub fn is_valid_cedula(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 13 || !is_ascii_digit(chars[0]) {
        return false;
    }
    parse_cedula_candidate(&chars, 0)
        .is_some_and(|(end, digits)| end == chars.len() && cedula_digits_accepted(&digits))
}

/// Whether `text` is structurally a Nicaraguan RUC: either `J`/`N`/`R`/`E`
/// followed by 13 digits, or the cédula-based 14-character form (13 digits,
/// plain or `XXX-XXXXXX-XXXX`, plus a check letter) without a leading `0000`.
/// This checks structure only, not issuance.
pub fn is_valid_ruc(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() == 14 && letter_ruc_prefix(chars[0]) {
        let mut digits = [0u8; 13];
        let all_digits = chars[1..].iter().all(|&c| is_ascii_digit(c));
        if all_digits {
            for (slot, &c) in digits.iter_mut().zip(chars[1..].iter()) {
                *slot = c as u8 - b'0';
            }
            if !all_equal(&digits) {
                return true;
            }
        }
        return false;
    }
    if chars.first().is_some_and(|&c| is_ascii_digit(c)) {
        if let Some((end, digits)) = parse_cedula_candidate(&chars, 0) {
            return end == chars.len()
                && is_ascii_letter(chars[end - 1])
                && ruc_cedula_digits_accepted(&digits);
        }
    }
    false
}

/// Nicaraguan cédula rule (13 digits, context-label gated).
///
/// Matches plain 13 digits or the grouped `XXX-XXXXXX-XXXX` form, each with
/// an optional trailing check letter, only when immediately preceded by a
/// case- and accent-insensitive label such as `CI`, `C.I.`, `Cédula` or
/// `Cédula de Identidad`. Between label and number only whitespace, `:`, `#`,
/// and an optional `N°` / `Nº` token are allowed. Unlabelled cédula numbers
/// are never scrubbed.
#[derive(Debug, Clone, Copy, Default)]
pub struct NicaraguaCedulaRule;

/// Alias for [`NicaraguaCedulaRule`].
pub type CedulaRule = NicaraguaCedulaRule;

impl PiiRule for NicaraguaCedulaRule {
    fn name(&self) -> &'static str {
        "nicaragua_cedula"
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
            if is_ascii_digit(chars[i]) && has_label_before(&chars, i, CI_LABELS) {
                if let Some((end, digits)) = parse_cedula_candidate(&chars, i) {
                    if cedula_digits_accepted(&digits) && boundaries_ok(&chars, i, end) {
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

/// Nicaraguan RUC rule (14-character DGI format).
///
/// Matches:
/// - a `J`, `N`, `R` or `E` prefix (case-insensitive) followed by 13 digits,
///   plain only, unlabelled;
/// - the cédula-based 14-character form (13 digits, plain or `XXX-XXXXXX-XXXX`,
///   plus a trailing check letter) only when immediately preceded by a `RUC`
///   context label and not starting with four zeros.
#[derive(Debug, Clone, Copy, Default)]
pub struct NicaraguaRucRule;

/// Alias for [`NicaraguaRucRule`].
pub type RucRule = NicaraguaRucRule;

impl PiiRule for NicaraguaRucRule {
    fn name(&self) -> &'static str {
        "nicaragua_ruc"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[RUC_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        RUC_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            let c = chars[i];
            if is_ascii_letter(c) && letter_ruc_prefix(c) {
                if let Some(end) = parse_fixed_digits(&chars, i + 1, 13) {
                    let mut digits = [0u8; 13];
                    for (slot, &d) in digits.iter_mut().zip(chars[i + 1..end].iter()) {
                        *slot = d as u8 - b'0';
                    }
                    if !all_equal(&digits) && boundaries_ok(&chars, i, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: RUC_TAG,
                        });
                        i = end;
                        continue;
                    }
                }
            } else if is_ascii_digit(c) && has_label_before(&chars, i, RUC_LABELS) {
                if let Some((end, digits)) = parse_cedula_candidate(&chars, i) {
                    if is_ascii_letter(chars[end - 1])
                        && ruc_cedula_digits_accepted(&digits)
                        && boundaries_ok(&chars, i, end)
                    {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: RUC_TAG,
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
        && chars.get(i + 4) == Some(&'5')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'0')
        && chars.get(i + 3) == Some(&'5')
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
        // Never fall back to the bare `+505` branch inside a rejected `(+505)`.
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

/// Nicaraguan phone rule: `+505` / `(+505)` plus exactly 8 national digits.
///
/// Separators (space, tab, dot, dash, parentheses) are allowed between digits
/// but newlines are not. Numbers attached to a preceding word character or
/// another `+`, numbers with a trailing extra digit or decimal continuation,
/// and national-only numbers without `+505` are intentionally not matched.
#[derive(Debug, Clone, Copy, Default)]
pub struct NicaraguaPhoneRule;

impl PiiRule for NicaraguaPhoneRule {
    fn name(&self) -> &'static str {
        "nicaragua_phone"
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

/// The Nicaraguan rule pack: cédula, RUC, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(NicaraguaCedulaRule),
        Box::new(NicaraguaRucRule),
        Box::new(NicaraguaPhoneRule),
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
        Scrubber::new(vec![Box::new(NicaraguaCedulaRule)])
            .scrub(text)
            .text
    }

    fn ruc_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(NicaraguaRucRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(NicaraguaPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn cedula_labelled_positives() {
        for (raw, expected) in [
            ("CI 001-010190-0001", "CI <CI>"),
            ("CI: 0010101900001", "CI: <CI>"),
            ("ci 0010101900001", "ci <CI>"),
            ("C.I. 0010101900001", "C.I. <CI>"),
            ("c.i.: 0010101900001", "c.i.: <CI>"),
            ("Cédula 001-010190-0001", "Cédula <CI>"),
            ("Cedula 0010101900001", "Cedula <CI>"),
            (
                "Cédula de Identidad 001-010190-0001",
                "Cédula de Identidad <CI>",
            ),
            (
                "CÉDULA DE IDENTIDAD N° 0010101900001",
                "CÉDULA DE IDENTIDAD N° <CI>",
            ),
            (
                "cédula de identidad Nº: 001-010190-0001",
                "cédula de identidad Nº: <CI>",
            ),
            ("CI #0010101900001", "CI #<CI>"),
            ("CI: N° 0010101900001", "CI: N° <CI>"),
            // Real-world 13 digits + check letter.
            ("Cédula 001-010190-0001N", "Cédula <CI>"),
            ("CI 0010101900001N", "CI <CI>"),
        ] {
            assert_eq!(ci_scrub(raw), expected, "raw={raw}");
        }
        assert_eq!(ci_scrub("CI 001-010190-0001."), "CI <CI>.");
        assert_eq!(
            ci_scrub("Su CI es 0010101900001."),
            "Su CI es 0010101900001."
        );
    }

    #[test]
    fn cedula_unlabelled_and_invalid_negatives() {
        for bad in [
            "0010101900001",
            "001-010190-0001",
            "001-010190-0001N",
            "Número 0010101900001 no es cédula.",
            "CI 001010190000",
            "CI 00101019000011",
            "CI 001010190000111",
            "CI 0010-10190-0001",
            "CI 001-0101900001",
            "CI 0000000000000",
            "CI 0010101900001N1",
            "CI 0010101900001Nx",
            "CI 0010101900001XY",
            "ADNI 0010101900001",
            "xCI 0010101900001",
            "CIX 0010101900001",
        ] {
            assert_eq!(ci_scrub(bad), bad, "bad={bad}");
        }
    }

    #[test]
    fn cedula_structural_validator() {
        assert!(is_valid_cedula("0010101900001"));
        assert!(is_valid_cedula("001-010190-0001"));
        assert!(is_valid_cedula("001-010190-0001N"));
        assert!(is_valid_cedula(" 0010101900001N "));
        assert!(!is_valid_cedula("001010190000"));
        assert!(!is_valid_cedula("001-010190-0001NN"));
        assert!(!is_valid_cedula("0000000000000"));
    }

    #[test]
    fn ruc_valid_letter_prefix_forms() {
        for valid in [
            "J0310000000001",
            "RUC J0310000000001",
            "N0000000000019",
            "R1230003007661",
            "E1230003007661",
            "ruc r1230003007661",
        ] {
            let text = format!("RUC: {valid}.");
            let out = ruc_scrub(&text);
            assert!(out.starts_with("RUC: "), "valid={valid} out={out}");
            assert!(out.ends_with("<RUC>."), "valid={valid} out={out}");
        }
        assert_eq!(ruc_scrub("J0310000000001"), "<RUC>");
        assert_eq!(ruc_scrub("j0310000000001"), "<RUC>");
        assert!(is_valid_ruc("J0310000000001"));
        assert!(is_valid_ruc("R1230003007661"));
    }

    #[test]
    fn ruc_valid_cedula_style_requires_label() {
        for (raw, expected) in [
            ("RUC 001-010190-0001N", "RUC <RUC>"),
            ("RUC: 0010101900001N", "RUC: <RUC>"),
            ("ruc 001-010190-0001N", "ruc <RUC>"),
            ("RUC N° 001-010190-0001N", "RUC N° <RUC>"),
        ] {
            assert_eq!(ruc_scrub(raw), expected, "raw={raw}");
        }
        // Unlabelled cédula-style RUC is left alone (could be a cédula).
        for unlabelled in ["0010101900001N", "001-010190-0001N", "0010101900001"] {
            assert_eq!(ruc_scrub(unlabelled), unlabelled, "raw={unlabelled}");
        }
        assert!(is_valid_ruc("001-010190-0001N"));
        assert!(!is_valid_ruc("001-010190-0001"));
        assert!(!is_valid_ruc("0000300766011M"));
    }

    #[test]
    fn ruc_and_cedula_labels_coexist() {
        let scrubber = Scrubber::new(rules());
        let r = scrubber.scrub("RUC 001-010190-0001N y Cédula 001-020290-0002M.");
        assert_eq!(r.text, "RUC <RUC> y Cédula <CI>.");
        assert_eq!(r.count(RUC_TAG), 1);
        assert_eq!(r.count(CI_TAG), 1);
    }

    #[test]
    fn ruc_invalid_and_boundaries() {
        for bad in [
            "RUC 0000300766011M", // leading four zeros
            "RUC 0000000000000",
            "RUC 1234567890123", // 13 digits only
            "RUC J031000000000", // 12 digits
            "RUC J03100000000011",
            "RUC X0310000000001", // invalid letter prefix
            "RUC A0310000000001",
            "RUC J031000000000A",
            "RUC J0000000000000",
            "RUC 001-010190-0001NN",
        ] {
            assert_eq!(ruc_scrub(bad), bad, "bad={bad}");
        }
        for blocked in [
            "xJ0310000000001",
            "J0310000000001x",
            "1J0310000000001",
            "J03100000000011",
            "-J0310000000001",
            ".J0310000000001",
            "J0310000000001-2",
        ] {
            assert_eq!(ruc_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(ruc_scrub("(J0310000000001), fin."), "(<RUC>), fin.");
        assert_eq!(
            ruc_scrub("ñandú J0310000000001, gracias."),
            "ñandú <RUC>, gracias."
        );
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+505 2222 3333",
            "+50522223333",
            "(+505) 8888 7777",
            "+505-2-222-3333",
            "+505.2222.3333",
            "+505 (2) 222 3333",
            "+505\t2222\t3333",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> de lunes a viernes.",
                "phone={phone}"
            );
        }
        assert_eq!(phone_scrub("Tel: +505 2222 3333."), "Tel: <PHONE>.");
        assert_eq!(
            phone_scrub("Tel: (+505) 2222 3333, anexo 2."),
            "Tel: <PHONE>, anexo 2."
        );
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+505 2222 333",    // 7 digits
            "+505 2222 33333",  // 9 digits
            "+505 2222 3333 4", // trailing digit after separator
            "+505 2222 3333.5", // decimal continuation
            "+505 2222\n3333",  // newline join
            "+506 2222 3333",   // other country code
            "+503 2222 3333",
            "2222 3333",       // no country code
            "+505 2222 3333x", // trailing word char
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+505 2222 3333",
            "++505 2222 3333",
            "x(+505) 2222 3333",
            "+(+505) 2222 3333",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(
            phone_scrub("Llame al +505 2222 3333. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
    }

    #[test]
    fn phone_with_multibyte_prefix_keeps_byte_spans() {
        let r = scrub("ñandú: (+505) 8888 7777, gracias.");
        assert_eq!(r.text, "ñandú: <PHONE>, gracias.");
        assert_eq!(r.count(PHONE_TAG), 1);
    }

    #[test]
    fn rules_pack_metadata_and_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            vec!["nicaragua_cedula", "nicaragua_ruc", "nicaragua_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CI_TAG]);
        assert_eq!(pack[1].tags(), &[RUC_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(CI_TAG, "CI");
        assert_eq!(RUC_TAG, "RUC");
        assert_eq!(PHONE_TAG, "PHONE");

        let no_pii = scrub("sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "EMAIL", "IP", "PHONE", "RUC"]);
        for tag in [EMAIL_TAG, CI_TAG, RUC_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Correo: ana@ejemplo.com, ",
            "CI 001-010190-0001, RUC J0310000000001, ",
            "teléfono +505 2222 3333, IP 192.168.0.1."
        );
        let expected = concat!(
            "Correo: <EMAIL>, ",
            "CI <CI>, RUC <RUC>, ",
            "teléfono <PHONE>, IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(CI_TAG), 1);
        assert_eq!(first.count(RUC_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 1);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, CI_TAG, RUC_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "nicaragua_cedula",
                "nicaragua_ruc",
                "nicaragua_phone",
                "ipv4"
            ]
        );
    }
}
