//! Portuguese PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`NifRule`] / [`nif_check_digit`] / [`is_valid_nif`]: Portuguese NIF
//!   (9 digits with the standard modulo-11 check digit, weights 9..2, where
//!   remainders 0 and 1 map to check digit 0 and a leading `45` is required for
//!   the non-resident individual `4` range). Plain or consistently grouped
//!   (`123 456 789`, `123.456.789`, `123-456-789`).
//! - [`CcRule`] / [`is_cc_format`]: Portuguese Cartão de Cidadão number
//!   (`12345678 9 ZZ4` or plain `123456789ZZ4`), **context-gated** by labels
//!   `CC`, `Cartão de Cidadão` and `Cartao de Cidadao`. The check digits are
//!   not verified (see scope note below).
//! - [`PortugalPhoneRule`]: `+351` / `(+351)` followed by exactly 9 national
//!   digits whose first digit is `2`/`3` (landline) or `9` (mobile).
//!
//! [`rules`] returns the Portuguese rule pack; the core engine orders it by
//! [`limpia_pii_core::RulePhase`].
//!
//! # Scope and assumptions
//!
//! - NIF first-digit validation accepts `1, 2, 3, 5, 6, 7, 8, 9` and `45`
//!   (non-resident individuals); `0`, other `4x` prefixes and all-zero numbers
//!   are rejected.
//! - The Cartão de Cidadão check digits are not validated because no compact,
//!   independently confirmed checksum implementation is assumed here.
//!   [`CcRule`] therefore only matches structurally valid numbers immediately
//!   preceded by an explicit context label, to keep false positives low.

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_ascii_letter, is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Portuguese NIF numbers.
pub const NIF_TAG: &str = "NIF";
/// Tag emitted for scrubbed Portuguese Cartão de Cidadão numbers.
pub const CC_TAG: &str = "CC";
/// Tag emitted for scrubbed Portuguese phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const NIF_WEIGHTS: [u32; 8] = [9, 8, 7, 6, 5, 4, 3, 2];

/// Modulo-11 check digit for the first eight digits of a Portuguese NIF.
///
/// Weights are `9, 8, 7, 6, 5, 4, 3, 2`; the check digit is `11 - sum % 11`,
/// with results `10` and `11` mapped to `0`.
pub fn nif_check_digit(first_eight: &[u8; 8]) -> u8 {
    let sum: u32 = first_eight
        .iter()
        .zip(NIF_WEIGHTS.iter())
        .map(|(&digit, &weight)| u32::from(digit) * weight)
        .sum();
    let remainder = sum % 11;
    if remainder < 2 {
        0
    } else {
        (11 - remainder) as u8
    }
}

fn nif_prefix_ok(digits: &[u8; 9]) -> bool {
    match digits[0] {
        1 | 2 | 3 | 5 | 6 | 7 | 8 | 9 => true,
        4 => digits[1] == 5,
        _ => false,
    }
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

/// Parse a plain or consistently grouped NIF starting at char index `i`.
/// Returns `(end_char_index, valid)` without applying outer boundaries.
fn parse_nif_at(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let plain_run = count_ascii_digits(chars, i);
    let (end, digits) = if plain_run == 9 {
        let mut digits = [0u8; 9];
        for (offset, slot) in digits.iter_mut().enumerate() {
            *slot = chars[i + offset] as u8 - b'0';
        }
        (i + 9, digits)
    } else {
        let sep = match chars.get(i + 3) {
            Some(&c) if matches!(c, ' ' | '.' | '-') => c,
            _ => return None,
        };
        let first_end = parse_fixed_digits(chars, i, 3)?;
        if chars.get(first_end) != Some(&sep) {
            return None;
        }
        let second_end = parse_fixed_digits(chars, first_end + 1, 3)?;
        if chars.get(second_end) != Some(&sep) {
            return None;
        }
        let third_end = parse_fixed_digits(chars, second_end + 1, 3)?;
        let mut digits = [0u8; 9];
        let mut count = 0usize;
        for &c in &chars[i..third_end] {
            if is_ascii_digit(c) {
                if count >= digits.len() {
                    return None;
                }
                digits[count] = c as u8 - b'0';
                count += 1;
            }
        }
        if count != 9 {
            return None;
        }
        (third_end, digits)
    };

    let first_eight: [u8; 8] = [
        digits[0], digits[1], digits[2], digits[3], digits[4], digits[5], digits[6], digits[7],
    ];
    let valid = nif_prefix_ok(&digits) && digits[8] == nif_check_digit(&first_eight);
    Some((end, valid))
}

/// Whether `text` is a Portuguese NIF with a valid prefix and check digit.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one valid NIF (plain or consistently grouped).
pub fn is_valid_nif(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if let Some((end, valid)) = parse_nif_at(&chars, 0) {
        end == chars.len() && valid
    } else {
        false
    }
}

/// Whether `start..end` overlaps a `+351`/`(+351)` phone-number candidate.
///
/// NIF runs in the earlier `NationalId` phase and eligible spaces mean a
/// grouped NIF can look like the 3-3-3 national part of a Portuguese phone
/// number (`+351 212 345 678`). Deferring those spans keeps phone scrubbing
/// intact.
fn overlaps_pt_phone(chars: &[char], start: usize, end: usize) -> bool {
    for p in 0..=start.min(chars.len()) {
        if let Some((phone_end, _)) = match_phone(chars, p) {
            if p < end && phone_end > start {
                return true;
            }
        }
    }
    false
}

fn match_nif(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if prev_char(chars, i).is_some_and(|c| is_word_char(c) || c == '.' || c == '+') {
        return None;
    }
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    if has_label_before(chars, i, CC_LABELS) {
        return None;
    }
    let (end, valid) = parse_nif_at(chars, i)?;
    if !trailing_boundary_ok(chars, end) {
        return None;
    }
    if overlaps_pt_phone(chars, i, end) {
        return None;
    }
    Some((end, valid))
}

/// Portuguese NIF rule (modulo-11 validated, plain or grouped).
#[derive(Debug, Clone, Copy, Default)]
pub struct NifRule;

impl PiiRule for NifRule {
    fn name(&self) -> &'static str {
        "nif"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[NIF_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["nif"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_nif(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: NIF_TAG,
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

const CC_LABELS: &[&str] = &["cc", "cartão de cidadão", "cartao de cidadao"];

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

/// Parse the raw Cartão de Cidadão layout starting at char index `i`:
/// 8 digits + 1 check digit + 2 letters + 1 final digit, with an optional
/// single space/tab/hyphen between components.
fn parse_cc_raw(chars: &[char], i: usize) -> Option<usize> {
    let mut pos = parse_fixed_digits(chars, i, 8)?;
    if matches!(chars.get(pos), Some(&' ' | &'\t' | &'-')) {
        pos += 1;
    }
    pos = parse_fixed_digits(chars, pos, 1)?;
    if matches!(chars.get(pos), Some(&' ' | &'\t' | &'-')) {
        pos += 1;
    }
    let letters_end = pos.checked_add(2)?;
    if letters_end > chars.len() || !chars[pos..letters_end].iter().all(|&c| is_ascii_letter(c)) {
        return None;
    }
    pos = letters_end;
    if matches!(chars.get(pos), Some(&' ' | &'\t' | &'-')) {
        pos += 1;
    }
    parse_fixed_digits(chars, pos, 1)
}

/// Whether `text` has the structural layout of a Portuguese Cartão de Cidadão
/// number (8 digits, check digit, 2 letters, final digit, optionally grouped).
///
/// This checks format only; it does **not** verify the CC check digits.
pub fn is_cc_format(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    parse_cc_raw(&chars, 0).is_some_and(|end| end == chars.len())
}

fn match_cc(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    if !has_label_before(chars, i, CC_LABELS) {
        return None;
    }
    let end = parse_cc_raw(chars, i)?;
    if !trailing_boundary_ok(chars, end) {
        return None;
    }
    Some((end, true))
}

/// Portuguese Cartão de Cidadão rule (structure-validated, context-gated).
#[derive(Debug, Clone, Copy, Default)]
pub struct CcRule;

impl PiiRule for CcRule {
    fn name(&self) -> &'static str {
        "cc"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CC_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        CC_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_cc(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: CC_TAG,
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
        && chars.get(i + 2) == Some(&'3')
        && chars.get(i + 3) == Some(&'5')
        && chars.get(i + 4) == Some(&'1')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'3')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'1')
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
    let accepted = matches!(first, '2' | '3' | '9') && !trailing_digit;
    Some((end, accepted))
}

/// Portuguese phone rule: `+351` / `(+351)` followed by exactly 9 national
/// digits.
///
/// Landlines start with `2` or `3`; mobile numbers start with `9`. Separators
/// (spaces, tabs, dots, dashes, parentheses) are allowed between digits but
/// newlines are not.
#[derive(Debug, Clone, Copy, Default)]
pub struct PortugalPhoneRule;

impl PiiRule for PortugalPhoneRule {
    fn name(&self) -> &'static str {
        "portugal_phone"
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

/// The Portuguese rule pack: NIF, CC, then Portuguese phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(NifRule),
        Box::new(CcRule),
        Box::new(PortugalPhoneRule),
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
    fn independent_check_digit(first_eight: &str) -> char {
        let sum: u32 = first_eight
            .chars()
            .zip([9u32, 8, 7, 6, 5, 4, 3, 2])
            .map(|(c, w)| c.to_digit(10).unwrap() * w)
            .sum();
        let rem = sum % 11;
        if rem < 2 {
            '0'
        } else {
            char::from_digit(11 - rem, 10).unwrap()
        }
    }

    #[test]
    fn nif_check_digit_and_hardcoded_vectors() {
        assert_eq!(nif_check_digit(&[1, 2, 3, 4, 5, 6, 7, 8]), 9);
        assert_eq!(nif_check_digit(&[2, 9, 1, 6, 4, 3, 8, 0]), 9);
        assert_eq!(nif_check_digit(&[5, 0, 1, 4, 4, 2, 6, 0]), 0);
        assert_eq!(nif_check_digit(&[0, 0, 0, 0, 0, 0, 0, 0]), 0);

        for valid in [
            "123456789",
            "291643809",
            "501442600",
            "234567899",
            "700000003",
            "999999990",
            "111111110",
            "123 456 789",
            "123.456.789",
            "123-456-789",
            "450000001", // starts with 45 (non-resident individual range)
        ] {
            assert!(is_valid_nif(valid), "valid={valid}");
        }
        assert!(is_valid_nif("  123 456 789  "));

        for invalid in [
            "123456780",
            "123456781",
            "291643801",
            "501442601",
            "123 456 780",
            "000000000",
            "012345679", // leading 0 is never valid even with a correct check digit
            "400000000",
            "411111116", // 4 only valid with 45 prefix
            "12345678",
            "1234567890",
            "123456789x",
        ] {
            assert!(!is_valid_nif(invalid), "invalid={invalid}");
        }
    }

    #[test]
    fn nif_generated_vectors_and_prefix_rules() {
        for base in [
            "12345678", "29164380", "50144260", "23456789", "70000000", "80000000", "99999999",
            "45000000",
        ] {
            let check = independent_check_digit(base);
            let plain = format!("{base}{check}");
            assert!(is_valid_nif(&plain), "plain={plain}");
            let grouped = format!("{} {} {}", &plain[0..3], &plain[3..6], &plain[6..9]);
            let dotted = format!("{}.{}.{}", &plain[0..3], &plain[3..6], &plain[6..9]);
            assert!(is_valid_nif(&grouped), "grouped={grouped}");
            assert!(is_valid_nif(&dotted), "dotted={dotted}");
            let (out, counts) = scrub(&format!("NIF: {plain}."));
            assert_eq!(out, "NIF: <NIF>.", "plain={plain}");
            assert_eq!(counts["NIF"], 1);
            assert_eq!(counts["CC"], 0);
            // Flip the check digit.
            let bad_digit = if check == '0' { '1' } else { '0' };
            let bad = format!("{base}{bad_digit}");
            assert!(!is_valid_nif(&bad), "bad={bad}");
        }
        for prefix in ["0", "40", "41", "44", "46", "49"] {
            let filler = &"1234567"[..8 - prefix.len()];
            let base = format!("{prefix}{filler}");
            let check = independent_check_digit(&base);
            let plain = format!("{base}{check}");
            assert!(!is_valid_nif(&plain), "plain={plain}");
            assert_eq!(scrub(&format!("NIF {plain}")).0, format!("NIF {plain}"));
        }
    }

    #[test]
    fn nif_scanning_and_boundaries() {
        let text = "NIF 123 456 789, outro 291.643.809.";
        let (out, counts) = scrub(text);
        assert_eq!(out, "NIF <NIF>, outro <NIF>.");
        assert_eq!(counts["NIF"], 2);

        for blocked in [
            "x123456789",
            "123456789x",
            "1123456789",
            "1234567890",
            "123456789-0",
            "123456789.5",
            ".123456789",
            "1.123.456.789",
            "123.456.789.0",
            "123 456 7890",
            "123.456.789x",
            "NIF 123 456 789-0",
            "123 45678",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["NIF"], 0, "blocked={blocked}");
        }
    }

    #[test]
    fn cc_context_gated_positives() {
        let cases = [
            ("CC 12345678 9 ZZ4", "CC <CC>"),
            ("cc: 12345678 9 ZZ4", "cc: <CC>"),
            ("CC:123456789ZZ4", "CC:<CC>"),
            (
                "Cartão de Cidadão nº 12345678 9 ZZ4",
                "Cartão de Cidadão nº <CC>",
            ),
            ("Cartao de Cidadao: 123456789ZZ4", "Cartao de Cidadao: <CC>"),
            (
                "CARTÃO DE CIDADÃO Nº 12345678-9-ZZ-4",
                "CARTÃO DE CIDADÃO Nº <CC>",
            ),
            ("CC # 12345678 9ZZ4.", "CC # <CC>."),
            ("cc 12345678-9-ZZ4", "cc <CC>"),
        ];
        for (raw, expected) in cases {
            let (out, counts) = scrub(raw);
            assert_eq!(out, expected, "raw={raw}");
            assert_eq!(counts["CC"], 1, "raw={raw}");
            assert_eq!(counts["NIF"], 0, "raw={raw}");
        }
        assert!(is_cc_format("12345678 9 ZZ4"));
        assert!(is_cc_format("123456789ZZ4"));
        assert!(is_cc_format("12345678-9-ZZ-4"));
    }

    #[test]
    fn cc_negatives_and_boundaries() {
        for no_label in [
            "12345678 9 ZZ4",
            "123456789ZZ4",
            "Número 12345678 9 ZZ4",
            "Documento 12345678 9 ZZ4",
            "CCX 12345678 9 ZZ4",
            "XCC 12345678 9 ZZ4",
            "OCC: 12345678 9 ZZ4",
        ] {
            let (out, counts) = scrub(no_label);
            assert_eq!(out, no_label, "no_label={no_label}");
            assert_eq!(counts["CC"], 0, "no_label={no_label}");
        }
        for bad in [
            "CC 1234567 9 ZZ4",
            "CC 123456789 9 ZZ4",
            "CC 12345678 9 ZZ",
            "CC 12345678 9 ZZ45",
            "CC 12345678 9 Z4",
            "CC 12345678 99 ZZ4",
            "CC 12345678\n9 ZZ4",
            "CC 12345678 9 ZZ4x",
            "CC 12345678 9 ZZ4.5",
        ] {
            let (out, counts) = scrub(bad);
            assert_eq!(out, bad, "bad={bad}");
            assert_eq!(counts["CC"], 0, "bad={bad}");
        }
        assert!(!is_cc_format("1234567 9 ZZ4"));
        assert!(!is_cc_format("12345678 9 ZZ"));
    }

    #[test]
    fn phone_valid_formats_landline_and_mobile() {
        for phone in [
            "+351 912 345 678",
            "+351 212 345 678",
            "+351 312 345 678",
            "+351912345678",
            "(+351) 912 345 678",
            "+351 (212) 345-678",
            "+351-912-345-678",
            "+351.212.345.678",
            "+351\t912\t345\t678",
            "(+351)912345678",
        ] {
            let text = format!("Ligue para {} agora.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Ligue para <PHONE> agora.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
            assert_eq!(counts["NIF"], 0);
            assert_eq!(counts["CC"], 0);
        }
        let (out, counts) = scrub("Telefone: +351 912 345 678. Obrigado.");
        assert_eq!(out, "Telefone: <PHONE>. Obrigado.");
        assert_eq!(counts["PHONE"], 1);
        let (out, counts) = scrub("Maputo: +351 212 345 678, obrigado.");
        assert_eq!(out, "Maputo: <PHONE>, obrigado.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+351 112 345 678",
            "+351 412 345 678",
            "+351 512 345 678",
            "+351 612 345 678",
            "+351 712 345 678",
            "+351 812 345 678",
            "+351 912 345 67",
            "+351 912 345 6789",
            "+351 912 345 678 9",
            "+351 912 345 678-9",
            "+351 912 345 678.9",
            "+351 912\n345 678",
            "+351\n912 345 678",
            "+34 612 345 678",
            "+1 415 555 0100",
            "912 345 678",
        ] {
            let text = format!("Número: {}.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, text, "phone={phone}");
            assert_eq!(counts["PHONE"], 0, "phone={phone}");
        }
        for blocked in [
            "tel+351 912 345 678",
            "++351 912 345 678",
            "x+351 912 345 678",
            "a(+351) 912 345 678",
            "+(+351) 912 345 678",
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
        assert_eq!(names, vec!["nif", "cc", "portugal_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[NIF_TAG]);
        assert_eq!(pack[1].tags(), &[CC_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(NIF_TAG, "NIF");
        assert_eq!(CC_TAG, "CC");
        assert_eq!(PHONE_TAG, "PHONE");
        assert_eq!(pack[1].context_labels(), CC_LABELS);

        let counts = full_scrubber().scrub("sem pii aqui").counts;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["NIF"], 0);
        assert_eq!(counts["CC"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
        let keys: Vec<&str> = counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CC", "EMAIL", "IP", "NIF", "PHONE"]);
    }

    #[test]
    fn full_pipeline_with_core_rules_and_idempotency() {
        let text = "E-mail ana@exemplo.pt, NIF 123 456 789, \
                    CC 12345678 9 ZZ4, telefone +351 912 345 678, \
                    IP 192.168.0.20.";
        let (out, counts) = scrub(text);
        assert_eq!(
            out,
            "E-mail <EMAIL>, NIF <NIF>, CC <CC>, \
             telefone <PHONE>, IP <IP>."
        );
        assert_eq!(counts["EMAIL"], 1);
        assert_eq!(counts["NIF"], 1);
        assert_eq!(counts["CC"], 1);
        assert_eq!(counts["PHONE"], 1);
        assert_eq!(counts["IP"], 1);

        let second = scrub(&out);
        assert_eq!(second.0, out);
        for tag in ["EMAIL", "NIF", "CC", "PHONE", "IP"] {
            assert_eq!(second.1[tag], 0, "tag={tag}");
        }

        let (out, counts) = scrub("123456789 CC 12345678 9 ZZ4 +351912345678");
        assert_eq!(out, "<NIF> CC <CC> <PHONE>");
        assert_eq!(counts["NIF"], 1);
        assert_eq!(counts["CC"], 1);
        assert_eq!(counts["PHONE"], 1);
    }
}
