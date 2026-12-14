//! Equatorial Guinea PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`EquatorialGuineaDniRule`] / [`is_dni_format`]: 8–10 digit Documento de
//!   Identidad / DNI numbers, gated by an immediately preceding context label
//!   (`DNI`, `Cédula`, `Cedula`, `Documento de Identidad`).
//! - [`EquatorialGuineaNifRule`] / [`is_nif_format`]: 8–12 character
//!   alphanumeric NIF tokens (at least one digit), gated by an immediately
//!   preceding `NIF` / `N.I.F.` label.
//! - [`EquatorialGuineaPhoneRule`]: `+240` / `(+240)` followed by exactly 9
//!   national digits whose first digit is `2`–`9`.
//!
//! [`rules`] returns the Equatorial Guinea rule pack; the core engine orders
//! it by [`limpia_pii_core::RulePhase`].
//!
//! # Scope and assumptions
//!
//! - No publicly verified national checksum for Equatorial Guinea DNI or NIF
//!   numbers is assumed, so both identification rules are **context-gated**
//!   and format-only. Numbers without an adjacent explicit label are left
//!   untouched (precision-first).
//! - DNI numbers are matched as contiguous 8–10 ASCII digits; NIF tokens are
//!   contiguous 8–12 ASCII letters/digits containing at least one digit.
//! - Equatorial Guinea has used a uniform 9-digit national numbering plan
//!   since 2010 (ITU/ORTEL). Phone matching accepts country code `+240` plus
//!   exactly 9 national digits starting with `2`–`9`: `2`/`5` are mobile,
//!   `3` is fixed, `4`/`6`/`7` are reserved ranges and `8`/`9` are
//!   value-added/intelligent-network ranges. Leading digits `0` and `1`
//!   (unused / short codes) are rejected. National-only numbers are not
//!   matched.

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_alnum,
    is_ascii_digit, is_word_char, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Equatorial Guinea DNI numbers.
pub const DNI_TAG: &str = "DNI";
/// Tag emitted for scrubbed Equatorial Guinea NIF numbers.
pub const NIF_TAG: &str = "NIF";
/// Tag emitted for scrubbed Equatorial Guinea phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const DNI_LABELS: &[&str] = &["dni", "cédula", "cedula", "documento de identidad"];
const NIF_LABELS: &[&str] = &["nif", "n.i.f.", "n.i.f"];

/// Check for a context label immediately before char index `i`, allowing
/// whitespace and common label separators (`:`, `#`, `N°`, `Nº`).
fn has_label_before(chars: &[char], i: usize, labels: &[&str]) -> bool {
    let mut pos = i;
    loop {
        while pos > 0 && chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        if pos > 0 && matches!(chars[pos - 1], ':' | '#') {
            pos -= 1;
            continue;
        }
        if pos > 1 && matches!(chars[pos - 1], '°' | 'º') && matches!(chars[pos - 2], 'N' | 'n') {
            pos -= 2;
            continue;
        }
        break;
    }
    if pos == 0 {
        return false;
    }
    for label in labels {
        let label_len = label.chars().count();
        if pos < label_len {
            continue;
        }
        let start = pos - label_len;
        if start > 0 {
            let prev = chars[start - 1];
            if is_word_char(prev) || prev == '.' {
                continue;
            }
        }
        let segment: String = chars[start..pos].iter().collect();
        if segment.to_lowercase() == label.to_lowercase() {
            return true;
        }
    }
    false
}

fn trailing_boundary_ok(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        None => true,
        Some(&next) => {
            !is_word_char(next)
                && next != '-'
                && !(next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)))
        }
    }
}

/// Structural check for an Equatorial Guinea DNI: 8–10 ASCII digits.
///
/// Format-only (no national checksum is assumed); whitespace is trimmed.
pub fn is_dni_format(text: &str) -> bool {
    let trimmed = text.trim();
    let count = trimmed.chars().count();
    (8..=10).contains(&count) && trimmed.chars().all(is_ascii_digit)
}

/// Structural check for an Equatorial Guinea NIF: 8–12 ASCII alphanumeric
/// characters containing at least one digit.
///
/// Format-only (no national checksum is assumed); whitespace is trimmed.
pub fn is_nif_format(text: &str) -> bool {
    let trimmed = text.trim();
    let count = trimmed.chars().count();
    (8..=12).contains(&count)
        && trimmed.chars().all(is_ascii_alnum)
        && trimmed.chars().any(is_ascii_digit)
}

fn parse_dni_number(chars: &[char], i: usize) -> Option<usize> {
    let run = count_ascii_digits(chars, i);
    if !(8..=10).contains(&run) {
        return None;
    }
    let end = i + run;
    trailing_boundary_ok(chars, end).then_some(end)
}

fn match_dni(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    if !has_label_before(chars, i, DNI_LABELS) {
        return None;
    }
    parse_dni_number(chars, i)
}

/// Equatorial Guinea DNI / Documento de Identidad rule (context-gated).
#[derive(Debug, Clone, Copy, Default)]
pub struct EquatorialGuineaDniRule;

impl PiiRule for EquatorialGuineaDniRule {
    fn name(&self) -> &'static str {
        "equatorial_guinea_dni"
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
            if let Some(end) = match_dni(&chars, i) {
                if end > i {
                    out.push(PiiMatch {
                        start: offsets[i],
                        end: offsets[end],
                        tag: DNI_TAG,
                    });
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }
}

fn parse_nif_token(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_alnum(chars[i]) {
        return None;
    }
    let mut end = i;
    while end < chars.len() && is_ascii_alnum(chars[end]) {
        end += 1;
    }
    let len = end - i;
    if !(8..=12).contains(&len) {
        return None;
    }
    if !chars[i..end].iter().any(|&c| is_ascii_digit(c)) {
        return None;
    }
    trailing_boundary_ok(chars, end).then_some(end)
}

fn match_nif(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_alnum(chars[i]) {
        return None;
    }
    if !has_label_before(chars, i, NIF_LABELS) {
        return None;
    }
    parse_nif_token(chars, i)
}

/// Equatorial Guinea NIF rule (context-gated, 8–12 alphanumeric characters).
#[derive(Debug, Clone, Copy, Default)]
pub struct EquatorialGuineaNifRule;

impl PiiRule for EquatorialGuineaNifRule {
    fn name(&self) -> &'static str {
        "equatorial_guinea_nif"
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
            if let Some(end) = match_nif(&chars, i) {
                if end > i {
                    out.push(PiiMatch {
                        start: offsets[i],
                        end: offsets[end],
                        tag: NIF_TAG,
                    });
                    i = end;
                    continue;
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

fn first_national_digit(chars: &[char], start: usize) -> Option<char> {
    let mut pos = start;
    while pos < chars.len() && is_phone_sep(chars[pos]) {
        pos += 1;
    }
    chars.get(pos).copied().filter(|c| is_ascii_digit(*c))
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' || (chars.get(i) == Some(&'+') && prev == '(') {
            return None;
        }
    }
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'2')
        && chars.get(i + 3) == Some(&'4')
        && chars.get(i + 4) == Some(&'0')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'2')
        && chars.get(i + 2) == Some(&'4')
        && chars.get(i + 3) == Some(&'0')
    {
        4
    } else {
        return None;
    };

    let start = i + prefix_len;
    let first = first_national_digit(chars, start)?;
    let end = consume_separated_ascii_digits(chars, start, 9, is_phone_sep)?;

    let mut look = end;
    while look < chars.len() && is_phone_trailing_sep(chars[look]) {
        look += 1;
    }
    if chars.get(look) == Some(&'.') {
        look += 1;
    }
    let trailing_digit = chars.get(look).is_some_and(|c| is_ascii_digit(*c));
    let accepted = matches!(first, '2'..='9') && !trailing_digit;
    Some((end, accepted))
}

/// Equatorial Guinea phone rule: `+240` / `(+240)` followed by exactly 9
/// national digits.
///
/// The first national digit must be `2`–`9` (see crate docs for the accepted
/// numbering-plan ranges). Separators (spaces, tabs, dots, dashes,
/// parentheses) are allowed between digits but newlines are not.
#[derive(Debug, Clone, Copy, Default)]
pub struct EquatorialGuineaPhoneRule;

impl PiiRule for EquatorialGuineaPhoneRule {
    fn name(&self) -> &'static str {
        "equatorial_guinea_phone"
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

/// The Equatorial Guinea rule pack: DNI, NIF, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(EquatorialGuineaDniRule),
        Box::new(EquatorialGuineaNifRule),
        Box::new(EquatorialGuineaPhoneRule),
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
    fn dni_labelled_positives() {
        let cases = [
            ("DNI 12345678", "DNI <DNI>"),
            ("dni: 123456789", "dni: <DNI>"),
            ("DNI 1234567890", "DNI <DNI>"),
            ("Cédula 12345678", "Cédula <DNI>"),
            ("Cédula: 123456789", "Cédula: <DNI>"),
            ("CEDULA Nº 1234567890", "CEDULA Nº <DNI>"),
            (
                "Documento de Identidad 12345678",
                "Documento de Identidad <DNI>",
            ),
            (
                "Documento de Identidad N° 123456789.",
                "Documento de Identidad N° <DNI>.",
            ),
            (
                "documento de identidad: 1234567890",
                "documento de identidad: <DNI>",
            ),
            ("Su DNI #12345678, fin.", "Su DNI #<DNI>, fin."),
        ];
        for (raw, expected) in cases {
            let (out, counts) = scrub(raw);
            assert_eq!(out, expected, "raw={raw}");
            assert_eq!(counts["DNI"], 1, "raw={raw}");
            assert_eq!(counts["NIF"], 0, "raw={raw}");
        }
        assert!(is_dni_format("12345678"));
        assert!(is_dni_format("1234567890"));
        assert!(!is_dni_format("1234567"));
        assert!(!is_dni_format("12345678901"));
        assert!(!is_dni_format("1234567A"));
    }

    #[test]
    fn dni_negatives_and_boundaries() {
        for unlabelled in [
            "12345678",
            "123456789",
            "1234567890",
            "El número 12345678 no es un documento.",
            "DNIX 12345678",
            "ADNI 12345678",
            "DN 12345678",
            "CC 12345678",
        ] {
            let (out, counts) = scrub(unlabelled);
            assert_eq!(out, unlabelled, "unlabelled={unlabelled}");
            assert_eq!(counts["DNI"], 0, "unlabelled={unlabelled}");
        }
        for bad in [
            "DNI 1234567",
            "DNI 12345678901",
            "DNI 12345678x",
            "DNI 12345678-9",
            "DNI 12345678.5",
            "Cédula 1234.5678",
        ] {
            let (out, counts) = scrub(bad);
            assert_eq!(out, bad, "bad={bad}");
            assert_eq!(counts["DNI"], 0, "bad={bad}");
        }
    }

    #[test]
    fn nif_labelled_positives_and_formats() {
        let cases = [
            ("NIF 12345678", "NIF <NIF>"),
            ("nif: 123456789", "nif: <NIF>"),
            ("NIF 123456789012", "NIF <NIF>"),
            ("NIF A12345678", "NIF <NIF>"),
            ("N.I.F. A1234567890B", "N.I.F. <NIF>"),
            ("N.I.F: 12345678A", "N.I.F: <NIF>"),
            ("NIF Nº 1234567890", "NIF Nº <NIF>"),
            ("Su NIF #A12345678.", "Su NIF #<NIF>."),
        ];
        for (raw, expected) in cases {
            let (out, counts) = scrub(raw);
            assert_eq!(out, expected, "raw={raw}");
            assert_eq!(counts["NIF"], 1, "raw={raw}");
            assert_eq!(counts["DNI"], 0, "raw={raw}");
        }
        assert!(is_nif_format("12345678"));
        assert!(is_nif_format("A1234567890B"));
        assert!(!is_nif_format("ABCDEFGH"));
        assert!(!is_nif_format("1234567"));
        assert!(!is_nif_format("1234567890123"));
    }

    #[test]
    fn nif_negatives_and_boundaries() {
        for unlabelled in [
            "A12345678",
            "123456789",
            "El NIFX A12345678 no vale.",
            "XNIF A12345678",
            "Documento A12345678",
        ] {
            let (out, counts) = scrub(unlabelled);
            assert_eq!(out, unlabelled, "unlabelled={unlabelled}");
            assert_eq!(counts["NIF"], 0, "unlabelled={unlabelled}");
        }
        for bad in [
            "NIF 1234567",
            "NIF 1234567890123",
            "NIF ABCDEFGH",
            "NIF A1234567890BC",
            "NIF A12345678ñ",
            "NIF A12345678-9",
            "NIF A12345678.5",
            "NIF A1234-5678",
        ] {
            let (out, counts) = scrub(bad);
            assert_eq!(out, bad, "bad={bad}");
            assert_eq!(counts["NIF"], 0, "bad={bad}");
        }
    }

    #[test]
    fn phone_valid_formats() {
        for phone in [
            "+240 222 123 456",
            "+240 333 091 234",
            "+240 555 123 456",
            "+240 999 123 456",
            "+240222123456",
            "(+240) 222 123 456",
            "+240 (333) 091-234",
            "+240-555-123-456",
            "+240.222.123.456",
            "+240\t222\t123\t456",
            "(+240)222123456",
        ] {
            let text = format!("Llame al {} hoy.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Llame al <PHONE> hoy.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
            assert_eq!(counts["DNI"], 0);
            assert_eq!(counts["NIF"], 0);
        }
        let (out, counts) = scrub("Teléfono: +240 222 123 456. 2 operadores.");
        assert_eq!(out, "Teléfono: <PHONE>. 2 operadores.");
        assert_eq!(counts["PHONE"], 1);
        let (out, counts) = scrub("Malabo: +240 333 091 234, gracias.");
        assert_eq!(out, "Malabo: <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+240 022 123 456",
            "+240 122 123 456",
            "+240 222 123 45",
            "+240 222 123 4567",
            "+240 222 123 456 9",
            "+240 222 123 456-9",
            "+240 222 123 456.9",
            "+240 222\n123 456",
            "+240\n222 123 456",
            "+34 612 345 678",
            "+351 912 345 678",
            "+1 415 555 0100",
            "222 123 456",
        ] {
            let text = format!("Número: {}.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, text, "phone={phone}");
            assert_eq!(counts["PHONE"], 0, "phone={phone}");
        }
        for blocked in [
            "tel+240 222 123 456",
            "++240 222 123 456",
            "x+240 222 123 456",
            "a(+240) 222 123 456",
            "+(+240) 222 123 456",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["PHONE"], 0, "blocked={blocked}");
        }
    }

    #[test]
    fn rules_pack_metadata_tags_and_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            vec![
                "equatorial_guinea_dni",
                "equatorial_guinea_nif",
                "equatorial_guinea_phone"
            ]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[DNI_TAG]);
        assert_eq!(pack[1].tags(), &[NIF_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(DNI_TAG, "DNI");
        assert_eq!(NIF_TAG, "NIF");
        assert_eq!(PHONE_TAG, "PHONE");
        assert_eq!(pack[0].context_labels(), DNI_LABELS);
        assert_eq!(pack[1].context_labels(), NIF_LABELS);

        let counts = full_scrubber().scrub("sin pii aquí").counts;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["DNI"], 0);
        assert_eq!(counts["NIF"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
        let keys: Vec<&str> = counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["DNI", "EMAIL", "IP", "NIF", "PHONE"]);
    }

    #[test]
    fn full_pipeline_with_core_rules_and_idempotency() {
        let text = "E-mail ana@ejemplo.gq, DNI 12345678, NIF A12345678, \
                    teléfono +240 222 123 456, IP 192.168.0.30.";
        let (out, counts) = scrub(text);
        assert_eq!(
            out,
            "E-mail <EMAIL>, DNI <DNI>, NIF <NIF>, \
             teléfono <PHONE>, IP <IP>."
        );
        assert_eq!(counts["EMAIL"], 1);
        assert_eq!(counts["DNI"], 1);
        assert_eq!(counts["NIF"], 1);
        assert_eq!(counts["PHONE"], 1);
        assert_eq!(counts["IP"], 1);

        let second = scrub(&out);
        assert_eq!(second.0, out);
        for tag in ["EMAIL", "DNI", "NIF", "PHONE", "IP"] {
            assert_eq!(second.1[tag], 0, "tag={tag}");
        }

        // Multi-byte accents before labels keep byte offsets valid.
        let accented = scrub("Cédula: 123456789; NIF: 1234567890; +240333091234");
        assert_eq!(accented.0, "Cédula: <DNI>; NIF: <NIF>; <PHONE>");
        assert_eq!(accented.1["DNI"], 1);
        assert_eq!(accented.1["NIF"], 1);
        assert_eq!(accented.1["PHONE"], 1);
    }
}
