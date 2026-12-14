//! Peruvian PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`PeruRucRule`]: 11-digit SUNAT RUC (`10`, `15`, `17` or `20` prefix)
//!   validated with the Peruvian modulo-11 check digit. The canonical plain
//!   form `20123456786` and the common `20-123456786` grouping are accepted.
//! - [`PeruDniRule`]: 8-digit Peruvian DNI (`12345678`, or dotted
//!   `12.345.678`) **only** when immediately preceded by an explicit label
//!   (`DNI`, `D.N.I.`, `D.N.I`, `Documento Nacional de Identidad`, with
//!   optional whitespace / `:` / `#` / `N°` / `Nº` before the number).
//! - [`PeruPhoneRule`]: `+51` or `(+51)` followed by either 9 mobile digits
//!   starting with `9`, or 8 Lima landline digits starting with `1`
//!   (area code `1` + 7 local digits).
//!
//! [`rules`] returns the pack in the canonical order (RUC, DNI, phone); the
//! core engine orders rules by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char,
    parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Peruvian RUCs.
pub const RUC_TAG: &str = "RUC";
/// Tag emitted for scrubbed Peruvian DNIs.
pub const DNI_TAG: &str = "DNI";
/// Tag emitted for scrubbed Peruvian phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// SUNAT RUC modulo-11 check digit for the first ten digits.
///
/// Weights `[5, 4, 3, 2, 7, 6, 5, 4, 3, 2]` are applied left-to-right to the
/// first ten digits; let `r = sum % 11`. The check digit is:
///
/// - `1` when `r == 0`
/// - `0` when `r == 1`
/// - `11 - r` otherwise (so `r == 10` also yields `1`)
///
/// Equivalently `(11 - r) % 10`.
pub fn ruc_check_digit(digits: &[u8; 10]) -> u8 {
    const WEIGHTS: [u32; 10] = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
    let mut sum = 0u32;
    for (digit, weight) in digits.iter().zip(WEIGHTS.iter()) {
        sum += u32::from(*digit) * *weight;
    }
    let remainder = sum % 11;
    match remainder {
        0 => 1,
        1 => 0,
        n => (11 - n) as u8,
    }
}

fn has_valid_ruc_prefix(digits: &[u8; 11]) -> bool {
    matches!((digits[0], digits[1]), (1, 0) | (1, 5) | (1, 7) | (2, 0))
}

fn ruc_digits_accepted(digits: &[u8; 11]) -> bool {
    if !has_valid_ruc_prefix(digits) {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let mut body = [0u8; 10];
    body.copy_from_slice(&digits[..10]);
    ruc_check_digit(&body) == digits[10]
}

/// Parse a RUC candidate at char index `i`: plain 11 digits or the grouped
/// `DD-DDDDDDDDD` form. Returns the end char index and its 11 digits.
fn parse_ruc_candidate(chars: &[char], i: usize) -> Option<(usize, [u8; 11])> {
    let mut digits = [0u8; 11];
    if parse_fixed_digits(chars, i, 11).is_some() {
        for (slot, &c) in digits.iter_mut().zip(chars[i..i + 11].iter()) {
            *slot = (c as u8) - b'0';
        }
        return Some((i + 11, digits));
    }
    if parse_fixed_digits(chars, i, 2).is_some()
        && chars.get(i + 2) == Some(&'-')
        && parse_fixed_digits(chars, i + 3, 9).is_some()
    {
        for (slot, &c) in digits.iter_mut().take(2).zip(chars[i..i + 2].iter()) {
            *slot = (c as u8) - b'0';
        }
        for (slot, &c) in digits.iter_mut().skip(2).zip(chars[i + 3..i + 12].iter()) {
            *slot = (c as u8) - b'0';
        }
        return Some((i + 12, digits));
    }
    None
}

fn ruc_boundaries_ok(chars: &[char], start: usize, end: usize) -> bool {
    if let Some(prev) = prev_char(chars, start) {
        if is_word_char(prev) || prev == '.' {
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

/// Peruvian RUC rule (11 digits, SUNAT prefix and modulo-11 validated).
///
/// Accepted forms are the canonical plain 11 digits (`20123456786`) and the
/// common hyphenated grouping `DD-DDDDDDDDD` (`20-123456786`). No other
/// separators are accepted. The match is rejected when attached to a word
/// character, a preceding `.`, a trailing `-`, a trailing digit, or a
/// decimal continuation such as `.5`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeruRucRule;

impl PiiRule for PeruRucRule {
    fn name(&self) -> &'static str {
        "peru_ruc"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[RUC_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["ruc"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) {
                if let Some((end, digits)) = parse_ruc_candidate(&chars, i) {
                    if ruc_boundaries_ok(&chars, i, end) && ruc_digits_accepted(&digits) {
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

const DNI_LABELS: &[&str] = &["documento nacional de identidad", "d.n.i.", "d.n.i", "dni"];

/// Skip the permitted separator gap between a DNI label and its number:
/// whitespace, `:`, `#`, and `N°` / `Nº` tokens.
fn skip_dni_gap_backwards(chars: &[char], start: usize) -> usize {
    let mut j = start;
    loop {
        let before = j;
        while j > 0 && chars[j - 1].is_whitespace() {
            j -= 1;
        }
        if j > 0 && (chars[j - 1] == ':' || chars[j - 1] == '#') {
            j -= 1;
            continue;
        }
        if j > 0 && (chars[j - 1] == '°' || chars[j - 1] == 'º') {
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

fn has_dni_label(chars: &[char], digit_start: usize) -> bool {
    let j = skip_dni_gap_backwards(chars, digit_start);
    for label in DNI_LABELS {
        let label_chars: Vec<char> = label.chars().collect();
        if j < label_chars.len() {
            continue;
        }
        let start = j - label_chars.len();
        let matches = chars[start..j]
            .iter()
            .zip(label_chars.iter())
            .all(|(&c, &l)| c.to_ascii_lowercase() == l);
        if !matches {
            continue;
        }
        if let Some(prev) = prev_char(chars, start) {
            if is_word_char(prev) || prev == '.' {
                continue;
            }
        }
        return true;
    }
    false
}

/// Parse a DNI candidate at char index `i`: plain 8 digits or dotted
/// `DD.DDD.DDD`. Returns the end char index.
fn parse_dni_candidate(chars: &[char], i: usize) -> Option<usize> {
    if let Some(end) = parse_fixed_digits(chars, i, 8) {
        return Some(end);
    }
    if parse_fixed_digits(chars, i, 2).is_some()
        && chars.get(i + 2) == Some(&'.')
        && parse_fixed_digits(chars, i + 3, 3).is_some()
        && chars.get(i + 6) == Some(&'.')
        && parse_fixed_digits(chars, i + 7, 3).is_some()
    {
        return Some(i + 10);
    }
    None
}

fn dni_boundary_after_ok(chars: &[char], end: usize) -> bool {
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) {
            return false;
        }
        if next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return false;
        }
    }
    true
}

/// Peruvian DNI rule (context-gated 8 digits).
///
/// Matches 8 plain digits (`12345678`) or dotted `DD.DDD.DDD` (`12.345.678`)
/// only when immediately preceded by a case-insensitive label: `DNI`,
/// `D.N.I.`, `D.N.I`, or `Documento Nacional de Identidad`. Between label and
/// number only whitespace, `:`, `#`, and an optional `N°` / `Nº` token are
/// allowed. Unlabelled 8-digit numbers are never scrubbed.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeruDniRule;

impl PiiRule for PeruDniRule {
    fn name(&self) -> &'static str {
        "peru_dni"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[DNI_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        DNI_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) {
                if let Some(end) = parse_dni_candidate(&chars, i) {
                    if dni_boundary_after_ok(&chars, end) && has_dni_label(&chars, i) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: DNI_TAG,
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

fn phone_lookahead_ok(chars: &[char], end: usize) -> bool {
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) {
            return false;
        }
    }
    let mut k = end;
    while k < chars.len() && matches!(chars[k], ' ' | '\t' | '-' | '(' | ')') {
        k += 1;
    }
    if k < chars.len() && chars[k] == '.' {
        k += 1;
    }
    if k < chars.len() && is_ascii_digit(chars[k]) {
        return false;
    }
    true
}

/// Match a Peruvian phone number at char index `i`; returns end char index.
fn match_phone(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        // Do not fall back to matching "+51" inside a "(+51)" that was
        // rejected because the opening parenthesis was attached to a word.
        if prev == '(' && chars.get(i) == Some(&'+') {
            return None;
        }
    }
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'1')
        && chars.get(i + 4) == Some(&')')
    {
        5
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'1')
    {
        3
    } else {
        return None;
    };

    let digits_start = i + prefix_len;
    // Mobile: 9 digits starting with 9.
    if let Some(end) = consume_separated_ascii_digits(chars, digits_start, 9, is_phone_sep) {
        let digits: Vec<char> = chars[digits_start..end]
            .iter()
            .copied()
            .filter(|&c| is_ascii_digit(c))
            .collect();
        if digits.len() == 9 && digits[0] == '9' && phone_lookahead_ok(chars, end) {
            return Some(end);
        }
    }
    // Lima landline: area code 1 plus 7 local digits (8 digits total).
    if let Some(end) = consume_separated_ascii_digits(chars, digits_start, 8, is_phone_sep) {
        let digits: Vec<char> = chars[digits_start..end]
            .iter()
            .copied()
            .filter(|&c| is_ascii_digit(c))
            .collect();
        if digits.len() == 8 && digits[0] == '1' && phone_lookahead_ok(chars, end) {
            return Some(end);
        }
    }
    None
}

/// Peruvian phone rule (`+51` / `(+51)` with mobile or Lima landline).
///
/// Supports:
/// - mobile `+51` + 9 digits starting with `9` (e.g. `+51 9 8765 4321`)
/// - Lima landline `+51` + area code `1` + 7 digits (e.g. `+51 1 234 5678`)
///
/// Prefix may be `+51` or `(+51)`. Between the prefix and digits, and between
/// digits, only spaces, tabs, dots, dashes and parentheses are allowed (no
/// newlines). A sentence-ending period is allowed after the number. Numbers
/// attached to a preceding word character or another `+`, numbers with an
/// extra trailing digit (even after separators/decimal point), other country
/// codes, and national-only numbers without `+51` are intentionally not
/// matched.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeruPhoneRule;

impl PiiRule for PeruPhoneRule {
    fn name(&self) -> &'static str {
        "peru_phone"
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

/// The Peruvian rule pack: RUC, DNI, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(PeruRucRule),
        Box::new(PeruDniRule),
        Box::new(PeruPhoneRule),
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

    fn ruc_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(PeruRucRule)]).scrub(text).text
    }

    fn dni_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(PeruDniRule)]).scrub(text).text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(PeruPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn ruc_check_digit_reference_vectors() {
        let body = |s: &str| -> [u8; 10] {
            let mut out = [0u8; 10];
            for (slot, b) in out.iter_mut().zip(s.bytes()) {
                *slot = b - b'0';
            }
            out
        };
        // Independently generated from the SUNAT mod-11 formula.
        assert_eq!(ruc_check_digit(&body("2010007097")), 0);
        assert_eq!(ruc_check_digit(&body("2013131295")), 5);
        assert_eq!(ruc_check_digit(&body("2012345678")), 6);
        assert_eq!(ruc_check_digit(&body("1045678901")), 9);
        assert_eq!(ruc_check_digit(&body("1545678901")), 1);
        assert_eq!(ruc_check_digit(&body("1745678901")), 3);
        assert_eq!(ruc_check_digit(&body("2045678901")), 4);
        // Edge cases: remainder 0 -> 1, remainder 1 -> 0, remainder 10 -> 1.
        assert_eq!(ruc_check_digit(&body("2000000006")), 1);
        assert_eq!(ruc_check_digit(&body("2000000001")), 0);
        assert_eq!(ruc_check_digit(&body("2000000000")), 1);
    }

    #[test]
    fn ruc_valid_plain_and_grouped() {
        for ruc in [
            "20100070970",
            "20131312955",
            "20512528423",
            "20123456786",
            "10456789019",
            "15456789011",
            "17456789013",
            "20456789014",
            "20000000061", // remainder 0
            "20000000010", // remainder 1
            "20000000001", // remainder 10
            "20000000079",
        ] {
            let text = format!("RUC: {}.", ruc);
            assert_eq!(ruc_scrub(&text), "RUC: <RUC>.", "ruc={ruc}");
        }
        assert_eq!(
            ruc_scrub("Contribuyente 20-123456786 registrado."),
            "Contribuyente <RUC> registrado."
        );
        assert_eq!(ruc_scrub("20100070970"), "<RUC>");
    }

    #[test]
    fn ruc_invalid_checksums_and_prefixes() {
        for bad in [
            "20100070971",
            "20100070979",
            "20131312950",
            "20512528424",
            "20000000060",
            "20000000000",
            "30123456781", // invalid prefix 30
            "15123456780", // valid prefix 15, wrong check
            "16123456789", // invalid prefix 16
            "21123456782", // invalid prefix 21
            "01123456781", // invalid prefix 01
            "11111111111",
            "00000000000",
        ] {
            let text = format!("RUC: {}.", bad);
            assert_eq!(ruc_scrub(&text), text, "bad={bad}");
        }
    }

    #[test]
    fn ruc_boundaries_and_malformed_forms() {
        for blocked in [
            "x20100070970",
            "20100070970x",
            "120100070970",
            "201000709700",
            "20100070970-1",
            "20100070970.5",
            "1.20100070970",
            "20-1234567860",
            "20-12345678",
            "2 0-123456786",
            "20--123456786",
        ] {
            assert_eq!(ruc_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(ruc_scrub("Código 20100070970. Fin"), "Código <RUC>. Fin");
        assert_eq!(
            ruc_scrub("ñandú 20100070970, gracias"),
            "ñandú <RUC>, gracias"
        );
        assert_eq!(
            ruc_scrub("a 20100070970 y b 20131312955."),
            "a <RUC> y b <RUC>."
        );
    }

    #[test]
    fn dni_labelled_positives() {
        for (text, expected) in [
            ("DNI 12345678", "DNI <DNI>"),
            ("DNI: 12345678", "DNI: <DNI>"),
            ("DNI:12345678", "DNI:<DNI>"),
            ("dni 12345678", "dni <DNI>"),
            ("Dni: 12345678", "Dni: <DNI>"),
            ("D.N.I. 12345678", "D.N.I. <DNI>"),
            ("D.N.I 12345678", "D.N.I <DNI>"),
            ("d.n.i.: 12345678", "d.n.i.: <DNI>"),
            (
                "Documento Nacional de Identidad 12345678",
                "Documento Nacional de Identidad <DNI>",
            ),
            (
                "documento nacional de identidad N° 12345678",
                "documento nacional de identidad N° <DNI>",
            ),
            (
                "DOCUMENTO NACIONAL DE IDENTIDAD Nº 12345678",
                "DOCUMENTO NACIONAL DE IDENTIDAD Nº <DNI>",
            ),
            ("DNI N° 12345678", "DNI N° <DNI>"),
            ("DNI Nº 12345678", "DNI Nº <DNI>"),
            ("DNI # 12345678", "DNI # <DNI>"),
            ("DNI #12345678", "DNI #<DNI>"),
            ("DNI\t12345678", "DNI\t<DNI>"),
            ("DNI 12.345.678", "DNI <DNI>"),
            ("D.N.I.: 12.345.678", "D.N.I.: <DNI>"),
            ("DNI Nº 12.345.678", "DNI Nº <DNI>"),
        ] {
            assert_eq!(dni_scrub(text), expected, "text={text}");
        }
        assert_eq!(dni_scrub("Su DNI es 12345678."), "Su DNI es 12345678.");
        assert_eq!(dni_scrub("DNI 12345678."), "DNI <DNI>.");
        assert_eq!(dni_scrub("DNI: 12345678, gracias."), "DNI: <DNI>, gracias.");
        assert_eq!(
            dni_scrub("DNI 12345678 y DNI 12.345.678."),
            "DNI <DNI> y DNI <DNI>."
        );
    }

    #[test]
    fn dni_unlabelled_and_boundary_negatives() {
        for bad in [
            "12345678",
            "12.345.678",
            "Código 12345678",
            "ID 12345678",
            "Nro 12345678",
            "documento 12345678",
            "DNI 1234567",
            "DNI 123456789",
            "DNI123456789",
            "DNI 12345678.9",
            "DNI 12345678x",
            "DNI 12.345.67",
            "DNI 123.456.78",
            "DNI 12.345.678.9",
            "xDni 12345678",
            "ADNI 12345678",
        ] {
            assert_eq!(dni_scrub(bad), bad, "bad={bad}");
        }
        // Dotted unlabelled number is left alone as well.
        assert_eq!(dni_scrub("folio 12.345.678 fin"), "folio 12.345.678 fin");
    }

    #[test]
    fn phone_valid_mobile_and_landline_variants() {
        for phone in [
            "+51 9 8765 4321",
            "+51987654321",
            "(+51) 9 1234 5678",
            "+51-9-8765-4321",
            "+51.9.8765.4321",
            "+51 (9) 8765 4321",
            "+51\t9\t8765\t4321",
            "+51 1 234 5678",
            "+5112345678",
            "(+51) 1 234-5678",
            "+51 (1) 234 5678",
            "+51-1-234-5678",
            "+51.1.234.5678",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> de lunes a viernes.",
                "phone={phone}"
            );
        }
        assert_eq!(
            phone_scrub("Celular: +51 9 8765 4321."),
            "Celular: <PHONE>."
        );
        assert_eq!(
            phone_scrub("Fijo: (+51) 1 234 5678, anexo 2."),
            "Fijo: <PHONE>, anexo 2."
        );
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+51 9 8765 432",    // 8 mobile digits
            "+51 9 8765 43210",  // 10 digits
            "+51 1 234 567",     // 7 landline digits
            "+51 1 234 56789",   // 9 digits starting with 1
            "+51 8 7654 3210",   // mobile must start with 9
            "+51 2 234 5678",    // landline must start with 1
            "+51 9 8765\n4321",  // newline join
            "+51 9 8765 4321 9", // trailing digit after separator
            "+51 9 8765 4321-9",
            "+51 9 8765 4321.5",
            "+54 9 11 1234 5678", // other country code
            "+56 9 8765 4321",
            "9 8765 4321",
            "1 234 5678",
            "+51 9 8765 4321x",
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+51 9 8765 4321",
            "++51 9 8765 4321",
            "x(+51) 9 8765 4321",
            "+(+51) 9 8765 4321",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
        // Sentence-ending period followed by another number is accepted.
        assert_eq!(
            phone_scrub("Llame al +51 9 8765 4321. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
    }

    #[test]
    fn rules_pack_metadata_and_counts() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["peru_ruc", "peru_dni", "peru_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[RUC_TAG]);
        assert_eq!(pack[1].tags(), &[DNI_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["DNI", "EMAIL", "IP", "PHONE", "RUC"]);
        for tag in ["EMAIL", "RUC", "DNI", "PHONE", "IP"] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Correo: ruc20100070970@example.com, ",
            "RUC 20-123456786, DNI 12.345.678, ",
            "tel +51 9 8765 4321, IP 192.168.1.10, ",
            "otro +51 1 234 5678."
        );
        let expected = concat!(
            "Correo: <EMAIL>, ",
            "RUC <RUC>, DNI <DNI>, ",
            "tel <PHONE>, IP <IP>, ",
            "otro <PHONE>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(RUC_TAG), 1);
        assert_eq!(first.count(DNI_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 2);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, RUC_TAG, DNI_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        // Order in the effective pipeline: email, RUC, DNI, phone, IP.
        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec!["email", "peru_ruc", "peru_dni", "peru_phone", "ipv4"]
        );
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: DNI 12.345.678, tel (+51) 9 1234 5678, RUC 20100070970.");
        assert_eq!(r.text, "ñandú: DNI <DNI>, tel <PHONE>, RUC <RUC>.");
        assert_eq!(r.count(DNI_TAG), 1);
        assert_eq!(r.count(PHONE_TAG), 1);
        assert_eq!(r.count(RUC_TAG), 1);
    }
}
