//! Brazilian PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`CpfRule`] / [`is_valid_cpf`]: Brazilian CPF (11 digits) in formatted
//!   (`123.456.789-09`) or plain (`12345678909`) form, validated with both
//!   modulo-11 check digits.
//! - [`CnpjRule`] / [`is_valid_cnpj`]: Brazilian CNPJ (14 digits) in formatted
//!   (`12.345.678/0001-95`) or plain (`12345678000195`) form, validated with
//!   both modulo-11 check digits.
//! - [`BrazilPhoneRule`]: `+55` / `(+55)` followed by 10 or 11 national digits
//!   (DDD + landline or DDD + 9-digit mobile starting with 9).
//!
//! [`rules`] returns the country pack in the intended order: CPF, CNPJ, phone.
//! The core engine still orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Brazilian CPF numbers.
pub const CPF_TAG: &str = "CPF";
/// Tag emitted for scrubbed Brazilian CNPJ numbers.
pub const CNPJ_TAG: &str = "CNPJ";
/// Tag emitted for scrubbed Brazilian phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const CPF_WEIGHTS_FIRST: [u32; 9] = [10, 9, 8, 7, 6, 5, 4, 3, 2];
const CPF_WEIGHTS_SECOND: [u32; 10] = [11, 10, 9, 8, 7, 6, 5, 4, 3, 2];
const CNPJ_WEIGHTS_FIRST: [u32; 12] = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
const CNPJ_WEIGHTS_SECOND: [u32; 13] = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];

fn all_equal_digits(digits: &[u8]) -> bool {
    digits.windows(2).all(|pair| pair[0] == pair[1])
}

/// Whether `text` (e.g. `123.456.789-09` or `12345678909`) is a valid CPF.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one valid CPF. All-equal digit sequences are rejected.
pub fn is_valid_cpf(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if let Some(end) = parse_cpf_formatted(&chars, 0) {
        return end == chars.len() && cpf_valid(&digits_from_chars(&chars));
    }
    if chars.len() == 11 && chars.iter().all(|&c| is_ascii_digit(c)) {
        return cpf_valid(&digits_from_chars(&chars));
    }
    false
}

fn cpf_check_digit(digits: &[u8], weights: &[u32]) -> u8 {
    let sum: u32 = digits
        .iter()
        .zip(weights.iter())
        .map(|(&d, &w)| u32::from(d) * w)
        .sum();
    ((sum * 10) % 11 % 10) as u8
}

fn cpf_valid(digits: &[u8]) -> bool {
    if digits.len() != 11 || all_equal_digits(digits) {
        return false;
    }
    let first = cpf_check_digit(&digits[..9], &CPF_WEIGHTS_FIRST);
    if digits[9] != first {
        return false;
    }
    let second = cpf_check_digit(&digits[..10], &CPF_WEIGHTS_SECOND);
    digits[10] == second
}

fn cnpj_check_digit(digits: &[u8], weights: &[u32]) -> u8 {
    let sum: u32 = digits
        .iter()
        .zip(weights.iter())
        .map(|(&d, &w)| u32::from(d) * w)
        .sum();
    let remainder = sum % 11;
    if remainder < 2 {
        0
    } else {
        (11 - remainder) as u8
    }
}

fn cnpj_valid(digits: &[u8]) -> bool {
    if digits.len() != 14 || all_equal_digits(digits) {
        return false;
    }
    let first = cnpj_check_digit(&digits[..12], &CNPJ_WEIGHTS_FIRST);
    if digits[12] != first {
        return false;
    }
    let second = cnpj_check_digit(&digits[..13], &CNPJ_WEIGHTS_SECOND);
    digits[13] == second
}

/// Whether `text` (e.g. `12.345.678/0001-95` or `12345678000195`) is a valid
/// CNPJ.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one valid CNPJ. All-equal digit sequences are rejected.
pub fn is_valid_cnpj(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if let Some(end) = parse_cnpj_formatted(&chars, 0) {
        return end == chars.len() && cnpj_valid(&digits_from_chars(&chars));
    }
    if chars.len() == 14 && chars.iter().all(|&c| is_ascii_digit(c)) {
        return cnpj_valid(&digits_from_chars(&chars));
    }
    false
}

fn parse_cpf_formatted(chars: &[char], i: usize) -> Option<usize> {
    let mut pos = parse_fixed_digits(chars, i, 3)?;
    if chars.get(pos) != Some(&'.') {
        return None;
    }
    pos = parse_fixed_digits(chars, pos + 1, 3)?;
    if chars.get(pos) != Some(&'.') {
        return None;
    }
    pos = parse_fixed_digits(chars, pos + 1, 3)?;
    if chars.get(pos) != Some(&'-') {
        return None;
    }
    parse_fixed_digits(chars, pos + 1, 2)
}

fn parse_cnpj_formatted(chars: &[char], i: usize) -> Option<usize> {
    let mut pos = parse_fixed_digits(chars, i, 2)?;
    if chars.get(pos) != Some(&'.') {
        return None;
    }
    pos = parse_fixed_digits(chars, pos + 1, 3)?;
    if chars.get(pos) != Some(&'.') {
        return None;
    }
    pos = parse_fixed_digits(chars, pos + 1, 3)?;
    if chars.get(pos) != Some(&'/') {
        return None;
    }
    pos = parse_fixed_digits(chars, pos + 1, 4)?;
    if chars.get(pos) != Some(&'-') {
        return None;
    }
    parse_fixed_digits(chars, pos + 1, 2)
}

fn digits_from_chars(chars: &[char]) -> Vec<u8> {
    chars
        .iter()
        .filter_map(|&c| c.to_digit(10).map(|d| d as u8))
        .collect()
}

fn trailing_boundary_ok(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        None => true,
        Some(&next) => !is_word_char(next) && next != '-',
    }
}

fn match_cpf(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w.])
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' {
            return None;
        }
    }
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    if let Some(end) = parse_cpf_formatted(chars, i) {
        let digits = digits_from_chars(&chars[i..end]);
        let accepted = trailing_boundary_ok(chars, end) && cpf_valid(&digits);
        return Some((end, accepted));
    }
    let run = count_ascii_digits(chars, i);
    if run != 11 {
        return None;
    }
    let end = i + run;
    let digits = digits_from_chars(&chars[i..end]);
    let accepted = trailing_boundary_ok(chars, end) && cpf_valid(&digits);
    Some((end, accepted))
}

fn match_cnpj(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w.])
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' {
            return None;
        }
    }
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    if let Some(end) = parse_cnpj_formatted(chars, i) {
        let digits = digits_from_chars(&chars[i..end]);
        let accepted = trailing_boundary_ok(chars, end) && cnpj_valid(&digits);
        return Some((end, accepted));
    }
    let run = count_ascii_digits(chars, i);
    if run != 14 {
        return None;
    }
    let end = i + run;
    let digits = digits_from_chars(&chars[i..end]);
    let accepted = trailing_boundary_ok(chars, end) && cnpj_valid(&digits);
    Some((end, accepted))
}

/// Brazilian CPF rule (mod-11 validated, formatted or plain).
#[derive(Debug, Clone, Copy, Default)]
pub struct CpfRule;

impl PiiRule for CpfRule {
    fn name(&self) -> &'static str {
        "cpf"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CPF_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["cpf"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_cpf(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: CPF_TAG,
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

/// Brazilian CNPJ rule (mod-11 validated, formatted or plain).
#[derive(Debug, Clone, Copy, Default)]
pub struct CnpjRule;

impl PiiRule for CnpjRule {
    fn name(&self) -> &'static str {
        "cnpj"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CNPJ_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["cnpj"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_cnpj(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: CNPJ_TAG,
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

fn is_phone_sep(c: char) -> bool {
    matches!(c, ' ' | '\t' | '.' | '-' | '(' | ')')
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w+]): also never start the `+55` branch inside `(+55)`.
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' || (chars[i] == '+' && prev == '(') {
            return None;
        }
    }
    // (?:\(\+55\)|\+55)
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'5')
        && chars.get(i + 4) == Some(&')')
    {
        5
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'5')
    {
        3
    } else {
        return None;
    };

    let prefix_end = i + prefix_len;
    // At least 10 national digits (DDD + 8-digit landline).
    let end10 = match consume_separated_ascii_digits(chars, prefix_end, 10, is_phone_sep) {
        Some(end) => end,
        None => return Some((prefix_end, false)),
    };

    // An optional 11th digit (DDD + 9-digit mobile), allowing separators
    // before it. Any further digit after the chosen length is rejected below.
    let mut k = end10;
    while k < chars.len() && is_phone_sep(chars[k]) {
        k += 1;
    }
    let (end, digit_count) = if k < chars.len() && is_ascii_digit(chars[k]) {
        (k + 1, 11usize)
    } else {
        (end10, 10usize)
    };
    debug_assert!(digit_count == 10 || digit_count == 11);

    // Reject if another digit follows after optional trailing separators.
    // A sentence-ending period is allowed because it is only rejected when
    // followed by a digit.
    let mut look = end;
    while look < chars.len() && is_phone_sep(chars[look]) {
        look += 1;
    }
    if look < chars.len() && is_ascii_digit(chars[look]) {
        return Some((end, false));
    }
    let digits = digits_from_chars(&chars[prefix_end..end]);
    let ddd_ok = digits.first().is_some_and(|&d| d != 0);
    let mobile_ok = digit_count == 10 || digits.get(2) == Some(&9);
    Some((end, ddd_ok && mobile_ok))
}

/// Brazilian phone rule: `+55` / `(+55)` followed by 10 or 11 national digits.
///
/// The DDD first digit must be `1`-`9`. The 11-digit mobile form requires the
/// third national digit (first subscriber digit after the DDD) to be `9`.
/// Separators (spaces, tabs, dots, dashes, parentheses) are allowed between
/// digits but newlines are not.
#[derive(Debug, Clone, Copy, Default)]
pub struct BrazilPhoneRule;

impl PiiRule for BrazilPhoneRule {
    fn name(&self) -> &'static str {
        "brazil_phone"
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

/// The Brazilian rule pack: CPF, CNPJ, then Brazilian phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(CpfRule),
        Box::new(CnpjRule),
        Box::new(BrazilPhoneRule),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use limpia_pii_core::{EmailRule, Ipv4Rule, Scrubber};

    // Independent implementations used only to construct test vectors, so the
    // tests do not rely on production validation helpers to generate inputs.
    fn test_cpf(base9: &str) -> String {
        assert_eq!(base9.len(), 9);
        let d: Vec<u32> = base9.chars().map(|c| c.to_digit(10).unwrap()).collect();
        let sum1: u32 = (0..9).map(|i| d[i] * (10 - i as u32)).sum();
        let rem1 = (sum1 * 10) % 11;
        let dv1 = if rem1 == 10 { 0 } else { rem1 };
        let mut d10 = d.clone();
        d10.push(dv1);
        let sum2: u32 = (0..10).map(|i| d10[i] * (11 - i as u32)).sum();
        let rem2 = (sum2 * 10) % 11;
        let dv2 = if rem2 == 10 { 0 } else { rem2 };
        format!("{}{}{}", base9, dv1, dv2)
    }

    fn format_cpf(plain: &str) -> String {
        format!(
            "{}.{}.{}-{}",
            &plain[0..3],
            &plain[3..6],
            &plain[6..9],
            &plain[9..11]
        )
    }

    fn test_cnpj(base12: &str) -> String {
        assert_eq!(base12.len(), 12);
        let d: Vec<u32> = base12.chars().map(|c| c.to_digit(10).unwrap()).collect();
        let w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        let sum1: u32 = d.iter().zip(w1.iter()).map(|(a, b)| a * b).sum();
        let r1 = sum1 % 11;
        let dv1 = if r1 < 2 { 0 } else { 11 - r1 };
        let mut d13 = d.clone();
        d13.push(dv1);
        let w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        let sum2: u32 = d13.iter().zip(w2.iter()).map(|(a, b)| a * b).sum();
        let r2 = sum2 % 11;
        let dv2 = if r2 < 2 { 0 } else { 11 - r2 };
        format!("{}{}{}", base12, dv1, dv2)
    }

    fn format_cnpj(plain: &str) -> String {
        format!(
            "{}.{}.{}/{}-{}",
            &plain[0..2],
            &plain[2..5],
            &plain[5..8],
            &plain[8..12],
            &plain[12..14]
        )
    }

    fn full_scrubber() -> Scrubber {
        let mut all: Vec<Box<dyn PiiRule>> = vec![Box::new(EmailRule)];
        all.extend(rules());
        all.push(Box::new(Ipv4Rule));
        Scrubber::new(all)
    }

    fn scrub(text: &str) -> (String, std::collections::BTreeMap<String, usize>) {
        let r = full_scrubber().scrub(text);
        (r.text, r.counts)
    }

    #[test]
    fn cpf_hardcoded_valid_and_invalid_vectors() {
        for valid in [
            "529.982.247-25",
            "52998224725",
            "111.444.777-35",
            "11144477735",
            "123.456.789-09",
            "12345678909",
        ] {
            assert!(is_valid_cpf(valid), "valid={valid}");
            let text = format!("CPF: {}.", valid);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "CPF: <CPF>.", "valid={valid}");
            assert_eq!(counts["CPF"], 1);
            assert_eq!(counts["CNPJ"], 0);
        }
        for invalid in [
            "529.982.247-24",
            "529.982.247-26",
            "52998224724",
            "111.444.777-34",
            "123.456.789-08",
            "123.456.789-19",
        ] {
            assert!(!is_valid_cpf(invalid), "invalid={invalid}");
            let (out, counts) = scrub(invalid);
            assert_eq!(out, invalid, "invalid={invalid}");
            assert_eq!(counts["CPF"], 0);
        }
    }

    #[test]
    fn cpf_generated_vectors_and_all_equal_rejection() {
        for base in [
            "529982247",
            "111444777",
            "123456789",
            "390533447",
            "012345678",
        ] {
            let plain = test_cpf(base);
            let formatted = format_cpf(&plain);
            assert!(is_valid_cpf(&plain), "plain={plain}");
            assert!(is_valid_cpf(&formatted), "formatted={formatted}");
            assert_eq!(scrub(&plain).0, "<CPF>");
            assert_eq!(scrub(&formatted).0, "<CPF>");
            // Flip each check digit to make sure both are enforced.
            let mut bad_last: Vec<char> = plain.chars().collect();
            let d = bad_last[10].to_digit(10).unwrap();
            bad_last[10] = char::from_digit((d + 1) % 10, 10).unwrap();
            let bad_last: String = bad_last.into_iter().collect();
            assert!(!is_valid_cpf(&bad_last), "bad_last={bad_last}");
            assert_eq!(scrub(&bad_last).0, bad_last);
        }
        for repeated in [
            "000.000.000-00",
            "111.111.111-11",
            "222.222.222-22",
            "999.999.999-99",
            "00000000000",
            "11111111111",
        ] {
            assert!(!is_valid_cpf(repeated), "repeated={repeated}");
            let (out, counts) = scrub(repeated);
            assert_eq!(out, repeated, "repeated={repeated}");
            assert_eq!(counts["CPF"], 0);
        }
    }

    #[test]
    fn cpf_boundaries_and_malformed_forms() {
        for blocked in [
            "cpf52998224725",
            "x52998224725",
            "52998224725x",
            "152998224725",
            "529982247251",
            ".529.982.247-25",
            "1.529.982.247-25",
            "529.982.247-25x",
            "529.982.247-255",
            "529.982.247-25-6",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["CPF"], 0);
        }
        for malformed in [
            "529.982.247/25",
            "529.982.24-25",
            "5299822472",
            "529982247250",
            "529.98.247-25",
        ] {
            let (out, _) = scrub(malformed);
            assert_eq!(out, malformed, "malformed={malformed}");
        }
        // Sentence punctuation around valid ids still matches.
        let (out, counts) = scrub("(529.982.247-25), fim.");
        assert_eq!(out, "(<CPF>), fim.");
        assert_eq!(counts["CPF"], 1);
    }

    #[test]
    fn cnpj_hardcoded_valid_and_invalid_vectors() {
        for valid in [
            "12.345.678/0001-95",
            "12345678000195",
            "11.222.333/0001-81",
            "11222333000181",
            "11.444.777/0001-61",
            "11444777000161",
        ] {
            assert!(is_valid_cnpj(valid), "valid={valid}");
            let text = format!("CNPJ: {}.", valid);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "CNPJ: <CNPJ>.", "valid={valid}");
            assert_eq!(counts["CNPJ"], 1);
            assert_eq!(counts["CPF"], 0);
        }
        for invalid in [
            "12.345.678/0001-94",
            "12.345.678/0001-96",
            "12345678000194",
            "11.222.333/0001-80",
            "11.444.777/0001-60",
        ] {
            assert!(!is_valid_cnpj(invalid), "invalid={invalid}");
            let (out, counts) = scrub(invalid);
            assert_eq!(out, invalid, "invalid={invalid}");
            assert_eq!(counts["CNPJ"], 0);
        }
    }

    #[test]
    fn cnpj_generated_vectors_and_all_equal_rejection() {
        for base in [
            "112223330001",
            "123456780001",
            "114447770001",
            "390533447001",
        ] {
            let plain = test_cnpj(base);
            let formatted = format_cnpj(&plain);
            assert!(is_valid_cnpj(&plain), "plain={plain}");
            assert!(is_valid_cnpj(&formatted), "formatted={formatted}");
            assert_eq!(scrub(&plain).0, "<CNPJ>");
            assert_eq!(scrub(&formatted).0, "<CNPJ>");
            let mut bad_last: Vec<char> = plain.chars().collect();
            let d = bad_last[13].to_digit(10).unwrap();
            bad_last[13] = char::from_digit((d + 1) % 10, 10).unwrap();
            let bad_last: String = bad_last.into_iter().collect();
            assert!(!is_valid_cnpj(&bad_last), "bad_last={bad_last}");
            assert_eq!(scrub(&bad_last).0, bad_last);
        }
        for repeated in [
            "00.000.000/0000-00",
            "11.111.111/1111-11",
            "22.222.222/2222-22",
            "99.999.999/9999-99",
            "00000000000000",
            "11111111111111",
        ] {
            assert!(!is_valid_cnpj(repeated), "repeated={repeated}");
            let (out, counts) = scrub(repeated);
            assert_eq!(out, repeated, "repeated={repeated}");
            assert_eq!(counts["CNPJ"], 0);
        }
    }

    #[test]
    fn cnpj_boundaries_and_malformed_forms() {
        for blocked in [
            "cnpj12345678000195",
            "x12345678000195",
            "12345678000195x",
            "112345678000195",
            "123456780001951",
            ".12.345.678/0001-95",
            "1.12.345.678/0001-95",
            "12.345.678/0001-95x",
            "12.345.678/0001-955",
            "12.345.678/0001-95-6",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["CNPJ"], 0);
        }
        for malformed in [
            "12.345.678/0001/95",
            "12.345.678/001-95",
            "1234567800019",
            "123456780001950",
        ] {
            let (out, _) = scrub(malformed);
            assert_eq!(out, malformed, "malformed={malformed}");
        }
        let (out, counts) = scrub("(12.345.678/0001-95), fim.");
        assert_eq!(out, "(<CNPJ>), fim.");
        assert_eq!(counts["CNPJ"], 1);
    }

    #[test]
    fn phone_valid_formats_landline_and_mobile() {
        for phone in [
            "+55 11 91234-5678",
            "+5511912345678",
            "+55 11 2345 6789",
            "+551123456789",
            "(+55) 11 91234-5678",
            "(+55) 11 2345-6789",
            "+55-11-2345-6789",
            "+55 (11) 91234.5678",
            "+55 21 3456 7890",
            "+55 91 91234 5678",
            "+55 11 9 1234 5678",
        ] {
            let text = format!("Ligue para {} agora.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Ligue para <PHONE> agora.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
            assert_eq!(counts["CPF"], 0);
            assert_eq!(counts["CNPJ"], 0);
        }
        // Sentence-ending period or comma after the final digit still matches.
        let (out, counts) = scrub("Contato: +55 11 91234-5678. Obrigado.");
        assert_eq!(out, "Contato: <PHONE>. Obrigado.");
        assert_eq!(counts["PHONE"], 1);
        let (out, counts) = scrub("Contato: +55 11 91234-5678, obrigado.");
        assert_eq!(out, "Contato: <PHONE>, obrigado.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+55 11 9123 456",    // 9 national digits
            "+55 11 2345 678",    // 9 national digits
            "+55 11 91234 56789", // 12 national digits
            "+55 11 81234-5678",  // 11 digits but not mobile starting 9
            "+55 11 71234-5678",
            "+55 01 2345 6789",    // DDD cannot start 0
            "+55 11 91234-5678 9", // trailing extra digit after separator
            "+55 11 91234-5678\t9",
            "+55 11 2345-6789 0",
            "+55 11 91234-56789",
            "+55 11 91234-5678.9",
            "+55 11 2345\n6789",
            "+55 11 91234\n5678",
            "+55\n11 91234-5678",
            "+56 9 8765 4321",
            "+1 415 555 0100",
            "+54 11 91234-5678",
            "55 11 91234-5678",
            "11 91234-5678",
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(scrub(&text).0, text, "phone={phone}");
        }
        // Leading boundary: word char or extra '+' blocks the prefix.
        for blocked in [
            "tel+55 11 91234-5678",
            "x+55 11 2345-6789",
            "++55 11 91234-5678",
            "a(+55) 11 91234-5678",
        ] {
            let (out, _) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn phone_span_excludes_trailing_separators_and_handles_multibyte_prefix() {
        let (out, counts) = scrub("Llámanos: (+55) 11 91234-5678, gracias.");
        assert_eq!(out, "Llámanos: <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);
        let (out, counts) = scrub("ñandú +55 11 2345-6789.");
        assert_eq!(out, "ñandú <PHONE>.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn full_pipeline_email_ip_and_idempotency() {
        let text = "E-mail joao@exemplo.com.br, CPF 529.982.247-25, \
                    CNPJ 12.345.678/0001-95, telefone +55 11 91234-5678, \
                    IP 192.168.0.10.";
        let (out, counts) = scrub(text);
        assert_eq!(
            out,
            "E-mail <EMAIL>, CPF <CPF>, CNPJ <CNPJ>, \
             telefone <PHONE>, IP <IP>."
        );
        assert_eq!(counts["EMAIL"], 1);
        assert_eq!(counts["CPF"], 1);
        assert_eq!(counts["CNPJ"], 1);
        assert_eq!(counts["PHONE"], 1);
        assert_eq!(counts["IP"], 1);

        // Scrubbing the already-scrubbed output changes nothing further.
        let second = scrub(&out);
        assert_eq!(second.0, out);
        assert_eq!(second.1["CPF"], 0);
        assert_eq!(second.1["CNPJ"], 0);
        assert_eq!(second.1["PHONE"], 0);

        // Plain CPF/CNPJ coexist with phone digits in the same document.
        let (out, counts) = scrub("12345678909 12345678000195 +5511912345678");
        assert_eq!(out, "<CPF> <CNPJ> <PHONE>");
        assert_eq!(counts["CPF"], 1);
        assert_eq!(counts["CNPJ"], 1);
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn rules_pack_metadata_tags_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["cpf", "cnpj", "brazil_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CPF_TAG]);
        assert_eq!(pack[1].tags(), &[CNPJ_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(CPF_TAG, "CPF");
        assert_eq!(CNPJ_TAG, "CNPJ");
        assert_eq!(PHONE_TAG, "PHONE");

        let counts = full_scrubber().scrub("sem pii aqui").counts;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["CPF"], 0);
        assert_eq!(counts["CNPJ"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);

        let keys: Vec<&str> = counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CNPJ", "CPF", "EMAIL", "IP", "PHONE"]);
    }
}
