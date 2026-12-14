//! Honduran PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`HondurasDniRule`] / [`is_valid_dni`]: Honduran DNI / Tarjeta de
//!   Identidad, 13 digits (plain or `4-4-5` hyphen/space grouped). No reliable
//!   public checksum is documented for the DNI, so the rule is context-gated
//!   by an explicit label (`DNI`, `Identidad`, `Tarjeta de Identidad`,
//!   `Documento Nacional de Identificación`, `Cédula`, etc.).
//! - [`HondurasRtnRule`] / [`is_valid_rtn`]: Honduran RTN (Registro Tributario
//!   Nacional), 14 digits (plain or `4-4-6` hyphen/space grouped). The SAR
//!   does not publish a checksum and community sources disagree, so the rule
//!   is context-gated by an explicit `RTN` / `Registro Tributario Nacional`
//!   label instead of applying an unverified checksum.
//! - [`HondurasPhoneRule`]: `+504` / `(+504)` phone numbers with exactly 8
//!   national digits.
//!
//! [`is_valid_dni`] and [`is_valid_rtn`] check structural format only (no
//! checksum exists/ is verified for these identifiers). [`rules`] returns the
//! country pack in registration order; the core engine still sorts rules
//! stably by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Honduran DNI numbers.
pub const DNI_TAG: &str = "DNI";
/// Tag emitted for scrubbed Honduran RTNs.
pub const RTN_TAG: &str = "RTN";
/// Tag emitted for scrubbed Honduran phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const DNI_LABELS: &[&str] = &[
    "dni",
    "identidad",
    "tarjeta de identidad",
    "documento nacional de identificación",
    "documento nacional de identificacion",
    "documento de identificación",
    "documento de identificacion",
    "cédula",
    "cedula",
    "cédula de identidad",
    "cedula de identidad",
];
const RTN_LABELS: &[&str] = &["rtn", "registro tributario nacional"];

// ---------------------------------------------------------------------------
// Context labels
// ---------------------------------------------------------------------------

fn has_label_before(chars: &[char], index: usize, labels: &[&str]) -> bool {
    let mut pos = index;
    loop {
        while pos > 0 && chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        if pos > 0 && matches!(chars[pos - 1], ':' | '#' | '.') {
            pos -= 1;
            continue;
        }
        if pos > 0 && matches!(chars[pos - 1], '°' | 'º') {
            if pos > 1 && matches!(chars[pos - 2], 'n' | 'N') {
                pos -= 2;
                continue;
            }
        }
        break;
    }
    if pos == 0 {
        return false;
    }
    let before: Vec<char> = chars[..pos].iter().flat_map(|c| c.to_lowercase()).collect();
    for label in labels {
        let label_chars: Vec<char> = label.to_lowercase().chars().collect();
        if label_chars.is_empty() || before.len() < label_chars.len() {
            continue;
        }
        let start = before.len() - label_chars.len();
        if before[start..] != label_chars[..] {
            continue;
        }
        if start > 0 && is_word_char(before[start - 1]) {
            continue;
        }
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Shared numeric parsing / boundaries
// ---------------------------------------------------------------------------

fn parse_grouped_at(chars: &[char], start: usize, group_lengths: &[usize]) -> Option<usize> {
    let mut pos = start;
    for (group_index, &group_len) in group_lengths.iter().enumerate() {
        if group_index > 0 {
            match chars.get(pos) {
                Some(' ' | '-') => pos += 1,
                _ => return None,
            }
        }
        for _ in 0..group_len {
            let c = *chars.get(pos)?;
            if !is_ascii_digit(c) {
                return None;
            }
            pos += 1;
        }
    }
    Some(pos)
}

fn parse_plain_or_grouped_at(
    chars: &[char],
    start: usize,
    total_digits: usize,
    group_lengths: &[usize],
) -> Option<usize> {
    if let Some(end) = start.checked_add(total_digits) {
        if end <= chars.len() && chars[start..end].iter().all(|c| is_ascii_digit(*c)) {
            return Some(end);
        }
    }
    parse_grouped_at(chars, start, group_lengths)
}

fn id_boundary_before(chars: &[char], i: usize) -> bool {
    prev_char(chars, i).is_none_or(|c| !is_word_char(c) && c != '-' && c != '.')
}

fn id_boundary_after(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        None => true,
        Some(&next) => {
            if is_word_char(next) || next == '-' {
                return false;
            }
            if next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
                return false;
            }
            true
        }
    }
}

// ---------------------------------------------------------------------------
// DNI
// ---------------------------------------------------------------------------

fn parse_dni_at(chars: &[char], start: usize) -> Option<usize> {
    parse_plain_or_grouped_at(chars, start, 13, &[4, 4, 5])
}

/// Whether `text` is a structurally valid Honduran DNI number: 13 digits,
/// plain or `4-4-5` grouped with spaces/hyphens.
///
/// This is a format check only; there is no verified public DNI checksum.
pub fn is_valid_dni(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(parse_dni_at(&chars, 0), Some(end) if end == chars.len())
}

/// Honduran DNI rule (13 digits, context-gated by an explicit label).
#[derive(Debug, Clone, Copy, Default)]
pub struct HondurasDniRule;

impl PiiRule for HondurasDniRule {
    fn name(&self) -> &'static str {
        "honduras_dni"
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
        if text.len() < 13 {
            return;
        }
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i])
                && id_boundary_before(&chars, i)
                && has_label_before(&chars, i, DNI_LABELS)
            {
                if let Some(end) = parse_dni_at(&chars, i) {
                    if id_boundary_after(&chars, end) {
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

// ---------------------------------------------------------------------------
// RTN
// ---------------------------------------------------------------------------

fn parse_rtn_at(chars: &[char], start: usize) -> Option<usize> {
    parse_plain_or_grouped_at(chars, start, 14, &[4, 4, 6])
}

/// Whether `text` is a structurally valid Honduran RTN number: 14 digits,
/// plain or `4-4-6` grouped with spaces/hyphens.
///
/// This is a format check only; no reliable public RTN checksum is used.
pub fn is_valid_rtn(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(parse_rtn_at(&chars, 0), Some(end) if end == chars.len())
}

/// Honduran RTN rule (14 digits, context-gated by an explicit label).
#[derive(Debug, Clone, Copy, Default)]
pub struct HondurasRtnRule;

impl PiiRule for HondurasRtnRule {
    fn name(&self) -> &'static str {
        "honduras_rtn"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[RTN_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        RTN_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        if text.len() < 14 {
            return;
        }
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i])
                && id_boundary_before(&chars, i)
                && has_label_before(&chars, i, RTN_LABELS)
            {
                if let Some(end) = parse_rtn_at(&chars, i) {
                    if id_boundary_after(&chars, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: RTN_TAG,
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

// ---------------------------------------------------------------------------
// Phone
// ---------------------------------------------------------------------------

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
        && chars.get(i + 4) == Some(&'4')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'0')
        && chars.get(i + 3) == Some(&'4')
    {
        Some(4)
    } else {
        None
    }
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' || prev == '(' {
            return None;
        }
    }
    let prefix_len = phone_prefix_len(chars, i)?;
    let start = i + prefix_len;
    let after = consume_separated_ascii_digits(chars, start, 8, is_phone_sep)?;
    let digits: Vec<char> = chars[i..after]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    if digits.len() != 11 {
        return Some((after, false));
    }
    if chars.get(after).is_some_and(|&next| is_word_char(next)) {
        return Some((after, false));
    }
    let mut look = after;
    while look < chars.len() && is_phone_trailing_sep(chars[look]) {
        look += 1;
    }
    if chars.get(look) == Some(&'.') {
        look += 1;
    }
    if chars.get(look).is_some_and(|c| is_ascii_digit(*c)) {
        return Some((after, false));
    }
    Some((after, true))
}

/// Honduran phone rule (`+504` / `(+504)` plus 8 national digits).
///
/// Spaces, tabs, dots, dashes and parentheses are allowed as separators
/// (never newlines). No leading-digit range is imposed because the task
/// format is defined solely by the `+504` prefix and 8 national digits.
#[derive(Debug, Clone, Copy, Default)]
pub struct HondurasPhoneRule;

impl PiiRule for HondurasPhoneRule {
    fn name(&self) -> &'static str {
        "honduras_phone"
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

/// The Honduran rule pack: DNI, RTN, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(HondurasDniRule),
        Box::new(HondurasRtnRule),
        Box::new(HondurasPhoneRule),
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

    fn dni_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(HondurasDniRule)])
            .scrub(text)
            .text
    }

    fn rtn_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(HondurasRtnRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(HondurasPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn dni_and_rtn_format_validators() {
        for dni in [
            "0801199012345",
            "0801-1990-12345",
            "0801 1990 12345",
            "0501198512345",
            "  0801-1990-12345  ",
        ] {
            assert!(is_valid_dni(dni), "dni={dni}");
        }
        for invalid in [
            "080119901234",   // 12 digits
            "08011990123456", // 14 digits
            "0801-1990-123456",
            "0801-199-12345",
            "0801--1990-12345",
            "0801-1990-1234a",
            "x0801199012345",
            "",
        ] {
            assert!(!is_valid_dni(invalid), "dni={invalid}");
        }
        for rtn in [
            "08011990123456",
            "0801-1990-123456",
            "0801 1990 123456",
            "01019002005278",
            "0101-9002-005278",
            "  01019002005278  ",
        ] {
            assert!(is_valid_rtn(rtn), "rtn={rtn}");
        }
        for invalid in [
            "0801199012345",   // 13 digits
            "080119901234567", // 15 digits
            "0801-1990-12345",
            "0801-1990-1234567",
            "0801-1990-12345a",
            "0801--1990-123456",
            "x08011990123456",
            "",
        ] {
            assert!(!is_valid_rtn(invalid), "rtn={invalid}");
        }
    }

    #[test]
    fn dni_labelled_valid_forms() {
        for (text, expected) in [
            ("DNI 0801199012345", "DNI <DNI>"),
            ("DNI: 0801-1990-12345", "DNI: <DNI>"),
            ("dni 0801 1990 12345", "dni <DNI>"),
            ("Identidad 0801199012345", "Identidad <DNI>"),
            ("Identidad N° 0801-1990-12345", "Identidad N° <DNI>"),
            ("Identidad Nº: 0801199012345", "Identidad Nº: <DNI>"),
            (
                "Tarjeta de Identidad 0801-1990-12345",
                "Tarjeta de Identidad <DNI>",
            ),
            (
                "TARJETA DE IDENTIDAD N° 0801199012345",
                "TARJETA DE IDENTIDAD N° <DNI>",
            ),
            (
                "Documento Nacional de Identificación: 0801199012345",
                "Documento Nacional de Identificación: <DNI>",
            ),
            (
                "Documento Nacional de Identificacion 0801-1990-12345",
                "Documento Nacional de Identificacion <DNI>",
            ),
            (
                "Documento de Identificación 0801199012345",
                "Documento de Identificación <DNI>",
            ),
            ("Cédula 0801-1990-12345", "Cédula <DNI>"),
            ("Cedula: 0801199012345", "Cedula: <DNI>"),
            (
                "CÉDULA DE IDENTIDAD 0801199012345",
                "CÉDULA DE IDENTIDAD <DNI>",
            ),
            (
                "Cédula de Identidad N° 0801-1990-12345",
                "Cédula de Identidad N° <DNI>",
            ),
            ("DNI. 0801199012345", "DNI. <DNI>"),
            ("Su DNI: 0801-1990-12345.", "Su DNI: <DNI>."),
        ] {
            assert_eq!(dni_scrub(text), expected, "text={text}");
        }
        assert_eq!(
            dni_scrub("DNI 0801199012345 y DNI: 0801-1990-12345."),
            "DNI <DNI> y DNI: <DNI>."
        );
    }

    #[test]
    fn dni_unlabelled_and_invalid_negatives() {
        for unchanged in [
            "0801199012345", // unlabelled
            "0801-1990-12345",
            "El número 0801199012345 no es un DNI.",
            "DNI es 0801199012345", // label not immediately adjacent
            "ADNI 0801199012345",   // label not on a word boundary
            "DNI2 0801199012345",
            "RTN 0801199012345",    // 13 digits under RTN label
            "DNI 0801-1990-123456", // 14 digits
            "DNI: 08011990123456",
            "DNI: 080119901234", // 12 digits
            "DNI: 0801 1990 123456",
            "DNI: 0801-199-12345",
            "DNI: 0801--1990-12345",
            "DNI: 0801199012345x",
            "DNI: 0801199012345.5",
            "xDNI 0801199012345",
            "DNI: x0801199012345",
        ] {
            assert_eq!(dni_scrub(unchanged), unchanged, "unchanged={unchanged}");
        }
        // A 14-digit RTN is left untouched by the DNI rule.
        assert_eq!(dni_scrub("DNI 0801-1990-123456"), "DNI 0801-1990-123456");
        assert_eq!(dni_scrub("(DNI: 0801199012345)."), "(DNI: <DNI>).");
    }

    #[test]
    fn rtn_labelled_valid_forms() {
        for (text, expected) in [
            ("RTN 08011990123456", "RTN <RTN>"),
            ("RTN: 0801-1990-123456", "RTN: <RTN>"),
            ("rtn 01019002005278", "rtn <RTN>"),
            ("Rtn: 0101-9002-005278", "Rtn: <RTN>"),
            ("RTN 0801 1990 123456", "RTN <RTN>"),
            ("RTN. 01019002005278", "RTN. <RTN>"),
            (
                "Registro Tributario Nacional N° 08011990123456",
                "Registro Tributario Nacional N° <RTN>",
            ),
            (
                "REGISTRO TRIBUTARIO NACIONAL: 0801-1990-123456",
                "REGISTRO TRIBUTARIO NACIONAL: <RTN>",
            ),
            ("Su RTN: 01019002005278.", "Su RTN: <RTN>."),
        ] {
            assert_eq!(rtn_scrub(text), expected, "text={text}");
        }
        assert_eq!(
            rtn_scrub("RTN 08011990123456 y RTN: 0101-9002-005278."),
            "RTN <RTN> y RTN: <RTN>."
        );
    }

    #[test]
    fn rtn_unlabelled_and_invalid_negatives() {
        for unchanged in [
            "08011990123456", // unlabelled
            "0801-1990-123456",
            "01019002005278",
            "El número 08011990123456 no es un RTN.",
            "RTN es 08011990123456", // label not immediately adjacent
            "XRTN 08011990123456",   // label not on a word boundary
            "RTN2 08011990123456",
            "DNI 08011990123456",   // 14 digits under DNI label
            "RTN 0801199012345",    // 13 digits
            "RTN: 080119901234567", // 15 digits
            "RTN: 0801-1990-12345",
            "RTN: 0801-1990-1234567",
            "RTN: 0801--1990-123456",
            "RTN: 0801-1990-12345a",
            "RTN: 08011990123456x",
            "RTN: 08011990123456.5",
            "xRTN 08011990123456",
            "RTN: x08011990123456",
        ] {
            assert_eq!(rtn_scrub(unchanged), unchanged, "unchanged={unchanged}");
        }
        assert_eq!(rtn_scrub("(RTN: 0801-1990-123456)."), "(RTN: <RTN>).");
    }

    #[test]
    fn phone_valid_formats() {
        for phone in [
            "+504 2222 3333",
            "+50422223333",
            "(+504) 3123 4567",
            "+504-9876-5432",
            "+504.2234.5678",
            "+504\t2234\t5678",
            "+504 8123 4567",
            "+504 1234 5678",
            "(+504) 2234 5678",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> hoy.",
                "phone={phone}"
            );
        }
        assert_eq!(phone_scrub("Tel: +504 2222 3333."), "Tel: <PHONE>.");
        assert_eq!(
            phone_scrub("Llame al +504 2222 3333. 2 operadores."),
            "Llame al <PHONE>. 2 operadores."
        );
        assert_eq!(
            phone_scrub("Fijo (+504) 2222 3333, anexo 2."),
            "Fijo <PHONE>, anexo 2."
        );
    }

    #[test]
    fn phone_negatives_and_boundaries() {
        for phone in [
            "+504 222 3333",   // 7 national digits
            "+504 2222 33333", // 9 national digits
            "+504 2222\n3333", // newline join
            "+504 2222 3333 4",
            "+504 2222 3333-4",
            "+504 2222 3333.5",
            "+504 2222 3333x",
            "+503 2222 3333", // other country code
            "+502 2222 3333",
            "+1 415 555 0100",
            "2222 3333", // no country code
        ] {
            let text = format!("Número: {phone}.");
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+504 2222 3333",
            "++504 2222 3333",
            "x(+504) 2222 3333",
            "+(+504) 2222 3333",
            "x+504 3123 4567",
            "((+504) 2222 3333",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_counts() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            vec!["honduras_dni", "honduras_rtn", "honduras_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[DNI_TAG]);
        assert_eq!(pack[1].tags(), &[RTN_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(pack[0].context_labels(), DNI_LABELS);
        assert_eq!(pack[1].context_labels(), RTN_LABELS);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["DNI", "EMAIL", "IP", "PHONE", "RTN"]);
        for tag in [DNI_TAG, RTN_TAG, PHONE_TAG, EMAIL_TAG, IP_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Contacto: ana@ejemplo.hn, DNI 0801-1990-12345, ",
            "RTN 0801-1990-123456, tel (+504) 3123 4567, ",
            "IP 192.168.0.1 y documento sin etiqueta 0801199012345."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, DNI <DNI>, ",
            "RTN <RTN>, tel <PHONE>, ",
            "IP <IP> y documento sin etiqueta 0801199012345."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(DNI_TAG), 1);
        assert_eq!(first.count(RTN_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 1);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, DNI_TAG, RTN_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "honduras_dni",
                "honduras_rtn",
                "honduras_phone",
                "ipv4"
            ]
        );
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: DNI 0801-1990-12345, RTN 01019002005278, tel +504 3123 4567.");
        assert_eq!(r.text, "ñandú: DNI <DNI>, RTN <RTN>, tel <PHONE>.");
        assert_eq!(r.count(DNI_TAG), 1);
        assert_eq!(r.count(RTN_TAG), 1);
        assert_eq!(r.count(PHONE_TAG), 1);
    }
}
