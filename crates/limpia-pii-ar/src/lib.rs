//! Argentine PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`CuitCuilRule`]: Argentine CUIT/CUIL identifiers (11 digits, plain or
//!   hyphenated) with prefix and modulo-11 check-digit validation. Individual
//!   prefixes emit [`CUIL_TAG`]; company prefixes emit [`CUIT_TAG`].
//! - [`ArgentinaDniRule`]: 7–8 digit DNI numbers (plain or dot-grouped) only
//!   when immediately preceded by an explicit label such as `DNI`, `D.N.I.` or
//!   `Documento Nacional de Identidad`.
//! - [`ArgentinaPhoneRule`]: `+54` / `(+54)` phone numbers with 10 national
//!   digits, or 11 national digits starting with `9` for mobile numbers.
//!
//! [`rules`] returns the country pack in registration order; the core engine
//! still sorts rules stably by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Argentine company tax identifiers (CUIT).
pub const CUIT_TAG: &str = "CUIT";
/// Tag emitted for scrubbed Argentine individual labour identifiers (CUIL).
pub const CUIL_TAG: &str = "CUIL";
/// Tag emitted for scrubbed Argentine DNI numbers.
pub const DNI_TAG: &str = "DNI";
/// Tag emitted for scrubbed Argentine phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const CUIT_CUIL_WEIGHTS: [u32; 10] = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];

/// Modulo-11 check digit for the first ten digits of a CUIT/CUIL.
fn cuit_cuil_check_digit(digits: &[u8; 11]) -> u8 {
    let sum: u32 = CUIT_CUIL_WEIGHTS
        .iter()
        .zip(digits[..10].iter())
        .map(|(&weight, &digit)| weight * u32::from(digit))
        .sum();
    match 11 - (sum % 11) {
        11 => 0,
        10 => 9,
        n => n as u8,
    }
}

fn cuit_cuil_tag(prefix: u8) -> Option<&'static str> {
    match prefix {
        20 | 23 | 24 | 27 => Some(CUIL_TAG),
        30 | 33 | 34 => Some(CUIT_TAG),
        _ => None,
    }
}

fn digit_at(chars: &[char], index: usize) -> Option<u8> {
    chars
        .get(index)
        .filter(|c| is_ascii_digit(**c))
        .map(|c| *c as u8 - b'0')
}

/// Parse a plain or hyphenated (2-8-1) CUIT/CUIL starting at char index `i`.
/// Returns `(end_char_index, tag)` only for a valid prefix and check digit.
fn parse_cuit_cuil(chars: &[char], i: usize) -> Option<(usize, &'static str)> {
    let prefix_end = parse_fixed_digits(chars, i, 2)?;
    let mut digits = [0u8; 11];
    digits[0] = digit_at(chars, i)?;
    digits[1] = digit_at(chars, i + 1)?;

    let end = if chars.get(prefix_end) == Some(&'-') {
        let body_start = prefix_end + 1;
        let body_end = parse_fixed_digits(chars, body_start, 8)?;
        if chars.get(body_end) != Some(&'-') {
            return None;
        }
        let check_end = parse_fixed_digits(chars, body_end + 1, 1)?;
        for (offset, slot) in digits[2..10].iter_mut().enumerate() {
            *slot = digit_at(chars, body_start + offset)?;
        }
        digits[10] = digit_at(chars, body_end + 1)?;
        check_end
    } else {
        let end = parse_fixed_digits(chars, i, 11)?;
        for (offset, slot) in digits.iter_mut().enumerate().skip(2) {
            *slot = digit_at(chars, i + offset)?;
        }
        end
    };

    let prefix = digits[0] * 10 + digits[1];
    let tag = cuit_cuil_tag(prefix)?;
    if cuit_cuil_check_digit(&digits) != digits[10] {
        return None;
    }
    Some((end, tag))
}

/// Argentine CUIT/CUIL rule.
#[derive(Debug, Clone, Copy, Default)]
pub struct CuitCuilRule;

impl PiiRule for CuitCuilRule {
    fn name(&self) -> &'static str {
        "cuit_cuil"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CUIT_TAG, CUIL_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["cuit", "cuil"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) {
                if let Some((end, tag)) = parse_cuit_cuil(&chars, i) {
                    let prev_ok = prev_char(&chars, i)
                        .is_none_or(|c| !is_word_char(c) && c != '-' && c != '.');
                    let next_ok = match chars.get(end) {
                        None => true,
                        Some(&next) => {
                            !is_word_char(next)
                                && next != '-'
                                && !(next == '.'
                                    && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)))
                        }
                    };
                    if prev_ok && next_ok {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag,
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

fn ends_with_dni_label(chars: &[char], end: usize) -> bool {
    for label in DNI_LABELS {
        let label_chars: Vec<char> = label.chars().collect();
        if end < label_chars.len() {
            continue;
        }
        let start = end - label_chars.len();
        if start > 0 && is_word_char(chars[start - 1]) {
            continue;
        }
        if chars[start..end]
            .iter()
            .zip(label_chars.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return true;
        }
    }
    false
}

/// Check the label immediately before a DNI candidate at char index `i`.
fn has_dni_label_before(chars: &[char], i: usize) -> bool {
    let mut pos = i;
    while pos > 0 {
        let c = chars[pos - 1];
        let is_n_degree =
            matches!(c, 'N' | 'n') && chars.get(pos).is_some_and(|next| matches!(next, '°' | 'º'));
        if c.is_whitespace() || matches!(c, ':' | '#' | '°' | 'º') || is_n_degree {
            pos -= 1;
        } else {
            break;
        }
    }
    ends_with_dni_label(chars, pos)
}

fn dni_boundary_after(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        None => true,
        Some(&next) => {
            !is_word_char(next)
                && !(next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)))
        }
    }
}

/// Parse a 7–8 digit DNI (plain or dot-grouped) starting at char index `i`.
fn parse_dni_number(chars: &[char], i: usize) -> Option<usize> {
    let run = count_ascii_digits(chars, i);
    if (run == 1 || run == 2) && chars.get(i + run) == Some(&'.') {
        let first_group_end = i + run;
        let second_end = parse_fixed_digits(chars, first_group_end + 1, 3)?;
        if chars.get(second_end) != Some(&'.') {
            return None;
        }
        let third_end = parse_fixed_digits(chars, second_end + 1, 3)?;
        return dni_boundary_after(chars, third_end).then_some(third_end);
    }
    if run == 7 || run == 8 {
        let end = i + run;
        return dni_boundary_after(chars, end).then_some(end);
    }
    None
}

/// Argentine DNI rule (context-gated by an explicit label).
#[derive(Debug, Clone, Copy, Default)]
pub struct ArgentinaDniRule;

impl PiiRule for ArgentinaDniRule {
    fn name(&self) -> &'static str {
        "argentina_dni"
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
            if is_ascii_digit(chars[i]) && has_dni_label_before(&chars, i) {
                if let Some(end) = parse_dni_number(&chars, i) {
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
        && chars.get(i + 3) == Some(&'4')
        && chars.get(i + 4) == Some(&')')
    {
        Some(5)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'4')
    {
        Some(3)
    } else {
        None
    }
}

fn first_national_digit(chars: &[char], start: usize) -> Option<char> {
    let mut pos = start;
    while pos < chars.len() && is_phone_sep(chars[pos]) {
        pos += 1;
    }
    chars.get(pos).copied().filter(|c| is_ascii_digit(*c))
}

/// Match a phone candidate at char index `i`.
/// Returns `(end_char_index_through_last_digit, accepted)` when a prefix and
/// a complete national number were found.
fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
    }
    let prefix_len = phone_prefix_len(chars, i)?;
    let start = i + prefix_len;
    let first = first_national_digit(chars, start)?;

    let after_digits = if first == '9' {
        // A leading 9 marks a mobile number, which requires 11 national digits.
        consume_separated_ascii_digits(chars, start, 11, is_phone_sep)?
    } else {
        consume_separated_ascii_digits(chars, start, 10, is_phone_sep)?
    };

    // Reject a further digit after optional trailing separators (and a single
    // sentence-ending period). A period followed directly by a digit counts
    // as part of a longer number.
    let mut look = after_digits;
    while look < chars.len() && is_phone_trailing_sep(chars[look]) {
        look += 1;
    }
    if chars.get(look) == Some(&'.') {
        look += 1;
    }
    if chars.get(look).is_some_and(|c| is_ascii_digit(*c)) {
        return Some((after_digits, false));
    }
    Some((after_digits, true))
}

/// Argentine phone number rule (`+54` / `(+54)` plus 10 or mobile 11 digits).
#[derive(Debug, Clone, Copy, Default)]
pub struct ArgentinaPhoneRule;

impl PiiRule for ArgentinaPhoneRule {
    fn name(&self) -> &'static str {
        "argentina_phone"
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

/// The Argentine rule pack: CUIT/CUIL, DNI, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(CuitCuilRule),
        Box::new(ArgentinaDniRule),
        Box::new(ArgentinaPhoneRule),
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

    /// Independent check-digit implementation used to build test vectors.
    fn independent_check_digit(ten: &str) -> char {
        let weights = [5u32, 4, 3, 2, 7, 6, 5, 4, 3, 2];
        let sum: u32 = ten
            .chars()
            .zip(weights)
            .map(|(c, w)| c.to_digit(10).unwrap() * w)
            .sum();
        match 11 - (sum % 11) {
            11 => '0',
            10 => '9',
            n => char::from_digit(n, 10).unwrap(),
        }
    }

    fn make_id(prefix: &str, body: &str) -> String {
        let ten = format!("{prefix}{body}");
        assert_eq!(ten.len(), 10);
        format!("{ten}{}", independent_check_digit(&ten))
    }

    #[test]
    fn cuit_cuil_valid_hardcoded_vectors() {
        let valid = [
            ("20123456786", CUIL_TAG),
            ("23-45678901-3", CUIL_TAG),
            ("24123456781", CUIL_TAG),
            ("27-12345678-0", CUIL_TAG),
            ("30-12345678-1", CUIT_TAG),
            ("33123456780", CUIT_TAG),
            ("34-12345678-7", CUIT_TAG),
        ];
        for (raw, expected_tag) in valid {
            let text = format!("Identificador: {raw} fin");
            let (out, counts) = scrub(&text);
            assert_eq!(
                out,
                "Identificador: <ID> fin".replace("<ID>", &format!("<{expected_tag}>"))
            );
            assert_eq!(counts[expected_tag], 1);
            let other = if expected_tag == CUIT_TAG {
                CUIL_TAG
            } else {
                CUIT_TAG
            };
            assert_eq!(counts[other], 0, "raw={raw}");
        }
    }

    #[test]
    fn cuit_cuil_prefix_distinction_and_generated_vectors() {
        let cuil_bodies = ["12345678", "87654321"];
        let cuit_bodies = ["12345678", "87654321"];
        for prefix in ["20", "23", "24", "27"] {
            for body in cuil_bodies {
                let id = make_id(prefix, body);
                let (out, counts) = scrub(&format!("x {id} y"));
                assert_eq!(out, "x <CUIL> y", "id={id}");
                assert_eq!(counts["CUIL"], 1);
                assert_eq!(counts["CUIT"], 0);
            }
        }
        for prefix in ["30", "33", "34"] {
            for body in cuit_bodies {
                let id = make_id(prefix, body);
                let (out, counts) = scrub(&format!("x {id} y"));
                assert_eq!(out, "x <CUIT> y", "id={id}");
                assert_eq!(counts["CUIT"], 1);
                assert_eq!(counts["CUIL"], 0);
            }
        }
        // Formatted form flips to the appropriate tag too.
        let cuil = make_id("27", "12345678");
        let formatted = format!("{}-{}-{}", &cuil[..2], &cuil[2..10], &cuil[10..]);
        assert_eq!(scrub(&formatted).0, "<CUIL>");
        let cuit = make_id("33", "12345678");
        let formatted = format!("{}-{}-{}", &cuit[..2], &cuit[2..10], &cuit[10..]);
        assert_eq!(scrub(&formatted).0, "<CUIT>");
    }

    #[test]
    fn cuit_cuil_invalid_checksums_and_prefixes() {
        // The illustrative `20-12345678-9` has the wrong check digit (6 is correct).
        let invalid = [
            "20-12345678-9",
            "20123456789",
            "23-45678901-0",
            "30123456788",
            "33-12345678-1",
            "34123456780",
        ];
        for raw in invalid {
            let text = format!("CUIT: {raw} fin");
            assert_eq!(scrub(&text).0, text, "invalid={raw}");
        }
        // Wrong checksum with otherwise valid prefixes/format.
        for prefix in ["20", "23", "24", "27", "30", "33", "34"] {
            let valid = make_id(prefix, "12345678");
            let wrong_digit = if valid.ends_with('0') { '1' } else { '0' };
            let wrong = format!("{}{}", &valid[..10], wrong_digit);
            assert_eq!(scrub(&wrong).0, wrong, "wrong={wrong}");
        }
        // Disallowed prefixes, even with a matching checksum.
        for prefix in ["21", "22", "25", "26", "28", "29", "31", "32", "35", "40"] {
            let id = make_id(prefix, "12345678");
            assert_eq!(scrub(&id).0, id, "prefix={prefix}");
        }
    }

    #[test]
    fn cuit_cuil_boundaries_and_longer_runs() {
        for blocked in [
            "x20123456786",
            "20123456786x",
            "-20123456786",
            "20123456786-",
            "120123456786",
            "201234567861",
            "20-12345678-6-7",
            "20-12345678-6x",
            "x20-12345678-6",
            "20-12345678-61",
            ".20123456786",
            "20123456786.5",
        ] {
            assert_eq!(scrub(blocked).0, blocked, "blocked={blocked}");
        }
        // Sentence-ending period and surrounding punctuation are allowed.
        let (out, counts) = scrub("(CUIT 30-12345678-1), fin.");
        assert_eq!(out, "(CUIT <CUIT>), fin.");
        assert_eq!(counts["CUIT"], 1);
        let (out, _) = scrub("CUIT: 20123456786.");
        assert_eq!(out, "CUIT: <CUIL>.");
    }

    #[test]
    fn dni_labelled_positives() {
        let cases = [
            ("DNI 12.345.678", "DNI <DNI>"),
            ("DNI 1.234.567", "DNI <DNI>"),
            ("DNI 12345678", "DNI <DNI>"),
            ("DNI 1234567", "DNI <DNI>"),
            ("dni: 12.345.678", "dni: <DNI>"),
            ("D.N.I. 12.345.678", "D.N.I. <DNI>"),
            ("D.N.I 12345678", "D.N.I <DNI>"),
            ("d.n.i.: 1.234.567", "d.n.i.: <DNI>"),
            (
                "Documento Nacional de Identidad 12.345.678",
                "Documento Nacional de Identidad <DNI>",
            ),
            (
                "DOCUMENTO NACIONAL DE IDENTIDAD N° 12345678",
                "DOCUMENTO NACIONAL DE IDENTIDAD N° <DNI>",
            ),
            (
                "documento nacional de identidad Nº: 1.234.567",
                "documento nacional de identidad Nº: <DNI>",
            ),
            ("DNI N° 12.345.678", "DNI N° <DNI>"),
            ("DNI Nº 12.345.678", "DNI Nº <DNI>"),
            ("DNI #12345678", "DNI #<DNI>"),
            ("DNI# 12.345.678", "DNI# <DNI>"),
            ("DNI: N° 12.345.678", "DNI: N° <DNI>"),
            ("DNI:12.345.678", "DNI:<DNI>"),
            ("Su DNI: 12.345.678.", "Su DNI: <DNI>."),
        ];
        for (raw, expected) in cases {
            let (out, counts) = scrub(raw);
            assert_eq!(out, expected, "raw={raw}");
            assert_eq!(counts["DNI"], 1, "raw={raw}");
            assert_eq!(counts["CUIT"], 0);
            assert_eq!(counts["CUIL"], 0);
        }
    }

    #[test]
    fn dni_unlabelled_and_invalid_negatives() {
        for unlabelled in [
            "12.345.678",
            "1.234.567",
            "12345678",
            "El número 12.345.678 no es un documento.",
            "folio 12345678",
            "teléfono 12.345.678",
            "Su DNI es 12.345.678.",
        ] {
            assert_eq!(scrub(unlabelled).0, unlabelled, "unlabelled={unlabelled}");
        }
        for bad in [
            "DNI 123456",
            "DNI 123456789",
            "DNI 12.345.678.9",
            "DNI 12.345.6789",
            "DNI 12.34.567",
            "DNI 1234.5678",
            "DNI 12345678x",
            "DNI 12.345.6780",
            "ADNI 12.345.678",
            "DNIX 12.345.678",
            "DN 12.345.678",
        ] {
            assert_eq!(scrub(bad).0, bad, "bad={bad}");
        }
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+54 11 1234 5678",
            "+54 11 1234-5678",
            "+541112345678",
            "+54 (11) 1234.5678",
            "+54-11-1234-5678",
            "(+54) 9 11 1234 5678",
            "+54 9 11 1234-5678",
            "+5491112345678",
            "(+54) 351 123 4567",
            "+54\t11\t1234\t5678",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Llámenos al <PHONE> hoy.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
        }
        // Sentence-ending period followed by another sentence/number is fine.
        let (out, counts) = scrub("Llame al +54 9 11 1234 5678. 2 operadores.");
        assert_eq!(out, "Llame al <PHONE>. 2 operadores.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+54 11 1234 567",
            "+54 11 1234 56789",
            "+54 9 11 1234 567 89",
            "+54 1 11 1234 5678",
            "+54 9 11 1234 567",
            "+54 9 11 12345678901",
            "+1 415 555 0100",
            "+55 11 1234 5678",
            "54 11 1234 5678",
            "+54 11 1234\n5678",
            "+54 11 1234 5678.5",
            "+54 11 1234 5678 9",
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(scrub(&text).0, text, "phone={phone}");
        }
        for blocked in [
            "tel+54 11 1234 5678",
            "++54 11 1234 5678",
            "x+54 9 11 1234 5678",
        ] {
            assert_eq!(scrub(blocked).0, blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn phone_span_starts_at_prefix_and_multibyte_prefix() {
        let text = "ñandú: (+54) 9 11 1234 5678, gracias.";
        let (out, counts) = scrub(text);
        assert_eq!(out, "ñandú: <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);

        // A non-9 11-digit national number is not accepted; the first 10 digits
        // are also blocked by the trailing-digit lookahead, leaving it whole.
        let bad = "Código +54 1 11 1234 5678 fin.";
        assert_eq!(scrub(bad).0, bad);
    }

    #[test]
    fn rules_pack_metadata_and_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["cuit_cuil", "argentina_dni", "argentina_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CUIT_TAG, CUIL_TAG]);
        assert_eq!(pack[1].tags(), &[DNI_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);

        let counts = scrub("sin pii").1;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["CUIT"], 0);
        assert_eq!(counts["CUIL"], 0);
        assert_eq!(counts["DNI"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
        let keys: Vec<&str> = counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CUIL", "CUIT", "DNI", "EMAIL", "IP", "PHONE"]);
    }

    #[test]
    fn idempotent_pipeline_with_core_rules() {
        let dirty = concat!(
            "Contacto: ana@ejemplo.com, CUIT 30-12345678-1, ",
            "DNI 12.345.678, teléfono +54 9 11 1234 5678, ",
            "IP 192.168.0.1 y CUIL 20-12345678-6."
        );
        let first = full_scrubber().scrub(dirty);
        assert_eq!(
            first.text,
            "Contacto: <EMAIL>, CUIT <CUIT>, DNI <DNI>, teléfono <PHONE>, IP <IP> y CUIL <CUIL>."
        );
        assert_eq!(first.count("EMAIL"), 1);
        assert_eq!(first.count("CUIT"), 1);
        assert_eq!(first.count("CUIL"), 1);
        assert_eq!(first.count("DNI"), 1);
        assert_eq!(first.count("PHONE"), 1);
        assert_eq!(first.count("IP"), 1);

        let second = full_scrubber().scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in ["EMAIL", "CUIT", "CUIL", "DNI", "PHONE", "IP"] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }
    }
}
