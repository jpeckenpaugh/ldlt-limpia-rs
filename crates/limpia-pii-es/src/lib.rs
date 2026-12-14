//! Spanish PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`DniRule`] / [`dni_check_letter`] / [`is_valid_dni`]: Spanish DNI
//!   (8 digits + the official modulo-23 check letter from
//!   `TRWAGMYFPDXBNJZSQVHLCKE`), plain, dot-grouped or with a single `-`/space
//!   before the letter.
//! - [`NieRule`] / [`nie_check_letter`] / [`is_valid_nie`]: Spanish NIE
//!   (`X`/`Y`/`Z` + 7 digits + modulo-23 check letter after mapping
//!   `X=0, Y=1, Z=2`), plain or with single `-`/space separators.
//! - [`CifRule`] / [`cif_control_digit`] / [`cif_control_letter`] /
//!   [`is_valid_cif`]: Spanish CIF for legal entities (entity key + 7 digits +
//!   control digit/letter using the official AEAT modulo-10 algorithm).
//! - [`SpainPhoneRule`]: `+34` / `(+34)` followed by exactly 9 national digits
//!   whose first digit is `6`, `7`, `8` or `9`.
//!
//! All rules are case-insensitive for check letters and reject word-adjacent
//! or longer numeric continuations. [`rules`] returns the Spanish rule pack;
//! the core engine orders it by [`limpia_pii_core::RulePhase`].
//!
//! # Scope and assumptions
//!
//! - DNI/NIE parsing only accepts the standard 8-digit DNI and 7-digit NIE
//!   forms (the legacy NIE form with a leading zero, e.g. `X01234567L`, is not
//!   matched).
//! - CIF keys are the 17 legal-entity keys `A-H, J, N, P-S, U-W`. Natural-person
//!   prefixes `K`, `L`, `M` (which use a DNI-style letter) and `X`, `Y`, `Z`
//!   are intentionally not treated as CIFs. Following the AEAT control rule,
//!   keys `A B C D E F G H J U V` require a numeric control character and keys
//!   `N P Q R S W` require a letter from `JABCDEFGHI`.
//! - Phone numbers require an explicit `+34` / `(+34)` prefix; national-only
//!   numbers are not matched.

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_ascii_letter,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Spanish DNI numbers.
pub const DNI_TAG: &str = "DNI";
/// Tag emitted for scrubbed Spanish NIE numbers.
pub const NIE_TAG: &str = "NIE";
/// Tag emitted for scrubbed Spanish CIF numbers.
pub const CIF_TAG: &str = "CIF";
/// Tag emitted for scrubbed Spanish phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// Official DNI/NIE check-letter alphabet indexed by `number % 23`.
const DNI_LETTERS: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";
/// CIF control-letter alphabet indexed by the control digit (`0 -> J`).
const CIF_LETTERS: &[u8; 10] = b"JABCDEFGHI";

/// DNI check letter for a numeric body (`number % 23`).
pub fn dni_check_letter(number: u64) -> char {
    DNI_LETTERS[(number % 23) as usize] as char
}

/// NIE check letter for an `X`/`Y`/`Z` prefix and its 7 numeric digits.
///
/// The prefix is mapped to `X=0`, `Y=1`, `Z=2`; the 7 digits are appended and
/// the resulting number is reduced modulo 23. Returns `None` for an invalid
/// prefix or when `digits` is larger than 7 decimal digits.
pub fn nie_check_letter(prefix: char, digits: u32) -> Option<char> {
    let mapped = match prefix.to_ascii_uppercase() {
        'X' => 0u64,
        'Y' => 1u64,
        'Z' => 2u64,
        _ => return None,
    };
    if digits > 9_999_999 {
        return None;
    }
    let number = mapped * 10_000_000 + u64::from(digits);
    Some(dni_check_letter(number))
}

/// CIF control digit (0-9) for the seven body digits.
pub fn cif_control_digit(digits: &[u8; 7]) -> u8 {
    let mut sum = 0u32;
    for (index, &digit) in digits.iter().enumerate() {
        let mut value = u32::from(digit);
        if index % 2 == 0 {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
    }
    ((10 - (sum % 10)) % 10) as u8
}

/// CIF control letter (`JABCDEFGHI`) corresponding to the control digit.
pub fn cif_control_letter(digits: &[u8; 7]) -> char {
    CIF_LETTERS[cif_control_digit(digits) as usize] as char
}

fn parse_dni_at(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let dotted_end = parse_fixed_digits(chars, i, 2).and_then(|p| {
        if chars.get(p) != Some(&'.') {
            return None;
        }
        let p = parse_fixed_digits(chars, p + 1, 3)?;
        if chars.get(p) != Some(&'.') {
            return None;
        }
        parse_fixed_digits(chars, p + 1, 3)
    });
    let digits_end = match dotted_end {
        Some(end) => end,
        None => parse_fixed_digits(chars, i, 8)?,
    };
    let mut pos = digits_end;
    if matches!(chars.get(pos), Some(&'-') | Some(&' ')) {
        pos += 1;
    }
    let check = *chars.get(pos)?;
    if !is_ascii_letter(check) {
        return None;
    }
    let end = pos + 1;
    let body_string: String = chars[i..digits_end].iter().filter(|&&c| c != '.').collect();
    let body: u64 = body_string.parse().ok()?;
    let valid = check.to_ascii_uppercase() == dni_check_letter(body);
    Some((end, valid))
}

fn parse_nie_at(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let prefix = *chars.get(i)?;
    let mapped = match prefix.to_ascii_uppercase() {
        'X' => 0u64,
        'Y' => 1u64,
        'Z' => 2u64,
        _ => return None,
    };
    let mut pos = i + 1;
    if matches!(chars.get(pos), Some(&'-') | Some(&' ')) {
        pos += 1;
    }
    let digits_start = pos;
    let digits_end = parse_fixed_digits(chars, pos, 7)?;
    let mut digits = 0u64;
    for &c in &chars[digits_start..digits_end] {
        digits = digits * 10 + u64::from(c as u8 - b'0');
    }
    pos = digits_end;
    if matches!(chars.get(pos), Some(&'-') | Some(&' ')) {
        pos += 1;
    }
    let check = *chars.get(pos)?;
    if !is_ascii_letter(check) {
        return None;
    }
    let end = pos + 1;
    let full = mapped * 10_000_000 + digits;
    let valid = check.to_ascii_uppercase() == dni_check_letter(full);
    Some((end, valid))
}

fn cif_key(c: char) -> Option<char> {
    let upper = c.to_ascii_uppercase();
    if "ABCDEFGHJNPQRSUVW".contains(upper) {
        Some(upper)
    } else {
        None
    }
}

fn parse_cif_at(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let key = cif_key(*chars.get(i)?)?;
    let mut pos = i + 1;
    if matches!(chars.get(pos), Some(&'-') | Some(&' ')) {
        pos += 1;
    }
    let digits_start = pos;
    let digits_end = parse_fixed_digits(chars, pos, 7)?;
    let mut digits = [0u8; 7];
    for (offset, slot) in digits.iter_mut().enumerate() {
        *slot = chars[digits_start + offset] as u8 - b'0';
    }
    pos = digits_end;
    if matches!(chars.get(pos), Some(&'-') | Some(&' ')) {
        pos += 1;
    }
    let control = *chars.get(pos)?;
    if !(is_ascii_digit(control) || is_ascii_letter(control)) {
        return None;
    }
    let end = pos + 1;
    let expected_digit = cif_control_digit(&digits);
    let expected_letter = CIF_LETTERS[expected_digit as usize] as char;
    let valid = match key {
        'A' | 'B' | 'C' | 'D' | 'E' | 'F' | 'G' | 'H' | 'J' | 'U' | 'V' => {
            is_ascii_digit(control) && (control as u8 - b'0') == expected_digit
        }
        'N' | 'P' | 'Q' | 'R' | 'S' | 'W' => {
            is_ascii_letter(control) && control.to_ascii_uppercase() == expected_letter
        }
        _ => false,
    };
    Some((end, valid))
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

fn prev_boundary_blocks(chars: &[char], i: usize) -> bool {
    prev_char(chars, i).is_some_and(|c| is_word_char(c) || c == '.')
}

fn match_dni(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if prev_boundary_blocks(chars, i) || i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let (end, valid) = parse_dni_at(chars, i)?;
    if !trailing_boundary_ok(chars, end) {
        return None;
    }
    Some((end, valid))
}

fn match_nie(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if prev_boundary_blocks(chars, i) {
        return None;
    }
    match chars.get(i).map(|c| c.to_ascii_uppercase()) {
        Some('X' | 'Y' | 'Z') => {}
        _ => return None,
    }
    let (end, valid) = parse_nie_at(chars, i)?;
    if !trailing_boundary_ok(chars, end) {
        return None;
    }
    Some((end, valid))
}

fn match_cif(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if prev_boundary_blocks(chars, i) || i >= chars.len() || !is_ascii_letter(chars[i]) {
        return None;
    }
    let (end, valid) = parse_cif_at(chars, i)?;
    if !trailing_boundary_ok(chars, end) {
        return None;
    }
    Some((end, valid))
}

/// Whether `text` is a DNI with a correct check letter.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one valid DNI (plain, dot-grouped, or with a single `-`/space separator).
pub fn is_valid_dni(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if let Some((end, valid)) = parse_dni_at(&chars, 0) {
        end == chars.len() && valid
    } else {
        false
    }
}

/// Whether `text` is an NIE with a correct check letter.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one valid NIE.
pub fn is_valid_nie(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if let Some((end, valid)) = parse_nie_at(&chars, 0) {
        end == chars.len() && valid
    } else {
        false
    }
}

/// Whether `text` is a CIF with a valid entity key, control type and control
/// character.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one valid CIF.
pub fn is_valid_cif(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if let Some((end, valid)) = parse_cif_at(&chars, 0) {
        end == chars.len() && valid
    } else {
        false
    }
}

/// Spanish DNI rule (modulo-23 check letter, formatted or plain).
#[derive(Debug, Clone, Copy, Default)]
pub struct DniRule;

impl PiiRule for DniRule {
    fn name(&self) -> &'static str {
        "dni"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[DNI_TAG]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_dni(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: DNI_TAG,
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

/// Spanish NIE rule (modulo-23 check letter, formatted or plain).
#[derive(Debug, Clone, Copy, Default)]
pub struct NieRule;

impl PiiRule for NieRule {
    fn name(&self) -> &'static str {
        "nie"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[NIE_TAG]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_nie(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: NIE_TAG,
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

/// Spanish CIF rule (AEAT control digit/letter, strict control type per key).
#[derive(Debug, Clone, Copy, Default)]
pub struct CifRule;

impl PiiRule for CifRule {
    fn name(&self) -> &'static str {
        "cif"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CIF_TAG]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_cif(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: CIF_TAG,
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
        && chars.get(i + 3) == Some(&'4')
        && chars.get(i + 4) == Some(&')')
    {
        5
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'3')
        && chars.get(i + 2) == Some(&'4')
    {
        3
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
    let accepted = matches!(first, '6' | '7' | '8' | '9') && !trailing_digit;
    Some((end, accepted))
}

/// Spanish phone rule: `+34` / `(+34)` followed by exactly 9 national digits.
///
/// Mobile numbers start with `6` or `7`; landlines start with `8` or `9`.
/// Separators (spaces, tabs, dots, dashes, parentheses) are allowed between
/// digits but newlines are not.
#[derive(Debug, Clone, Copy, Default)]
pub struct SpainPhoneRule;

impl PiiRule for SpainPhoneRule {
    fn name(&self) -> &'static str {
        "spain_phone"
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

/// The Spanish rule pack: DNI, NIE, CIF, then Spanish phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(DniRule),
        Box::new(NieRule),
        Box::new(CifRule),
        Box::new(SpainPhoneRule),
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

    /// Independent DNI letter calculation used to build a few test vectors.
    fn independent_dni_letter(body: u32) -> char {
        let table = [
            'T', 'R', 'W', 'A', 'G', 'M', 'Y', 'F', 'P', 'D', 'X', 'B', 'N', 'J', 'Z', 'S', 'Q',
            'V', 'H', 'L', 'C', 'K', 'E',
        ];
        table[(body % 23) as usize]
    }

    #[test]
    fn dni_letter_and_validator_vectors() {
        assert_eq!(dni_check_letter(0), 'T');
        assert_eq!(dni_check_letter(1), 'R');
        assert_eq!(dni_check_letter(12_345_678), 'Z');
        assert_eq!(
            dni_check_letter(12_345_671),
            independent_dni_letter(12_345_671)
        );

        for valid in [
            "12345678Z",
            "00000000T",
            "01234567L",
            "12345678-Z",
            "12345678 Z",
            "12.345.678-Z",
            "12.345.678 Z",
            "12.345.678Z",
            "12345678z",
            "12.345.678-z",
        ] {
            assert!(is_valid_dni(valid), "valid={valid}");
        }
        assert!(is_valid_dni("  12345678Z  "));

        for invalid in [
            "12345678A",
            "12345678I",
            "12345678O",
            "12345678U",
            "1234567Z",
            "123456789Z",
            "12345678",
            "12345678ZZ",
            "12.345.678-9",
            "12.345.67-Z",
            "1.2345678Z",
        ] {
            assert!(!is_valid_dni(invalid), "invalid={invalid}");
        }
    }

    #[test]
    fn dni_formatted_plain_and_boundaries() {
        for raw in [
            "12345678Z",
            "12345678-Z",
            "12.345.678-Z",
            "12.345.678 Z",
            "12.345.678Z",
        ] {
            let text = format!("DNI: {raw} fin.");
            let (out, counts) = scrub(&text);
            assert_eq!(out, "DNI: <DNI> fin.", "raw={raw}");
            assert_eq!(counts["DNI"], 1, "raw={raw}");
            assert_eq!(counts["NIE"], 0);
            assert_eq!(counts["CIF"], 0);
        }
        // Multiple DNIs and sentence punctuation.
        let (out, counts) = scrub("(12345678Z), y 00000000T.");
        assert_eq!(out, "(<DNI>), y <DNI>.");
        assert_eq!(counts["DNI"], 2);

        for blocked in [
            "x12345678Z",
            "12345678Zx",
            "12345678Z0",
            "112345678Z",
            "12345678Z-6",
            ".12345678Z",
            "12345678Z.5",
            "1.12.345.678-Z",
            "12.345.678-Zx",
            "12.345.678-Z0",
            "12.345.678-Z-6",
            "12345678-A",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["DNI"], 0, "blocked={blocked}");
        }
    }

    #[test]
    fn nie_letter_and_validator_vectors() {
        assert_eq!(nie_check_letter('X', 1_234_567), Some('L'));
        assert_eq!(nie_check_letter('Y', 1_234_567), Some('X'));
        assert_eq!(nie_check_letter('Z', 1_234_567), Some('R'));
        assert_eq!(nie_check_letter('x', 0), Some('T'));
        assert_eq!(nie_check_letter('A', 1_234_567), None);
        assert_eq!(nie_check_letter('X', 10_000_000), None);

        for valid in [
            "X1234567L",
            "Y1234567X",
            "Z1234567R",
            "X0000000T",
            "x1234567l",
            "X-1234567-L",
            "X 1234567 L",
            "y-1234567-x",
        ] {
            assert!(is_valid_nie(valid), "valid={valid}");
        }
        assert!(is_valid_nie("  X-1234567-L  "));

        for invalid in [
            "Y1234567L",
            "X1234567X",
            "X1234567",
            "X123456L",
            "X12345678L",
            "X01234567L",
            "X-1234567-LL",
            "A1234567L",
        ] {
            assert!(!is_valid_nie(invalid), "invalid={invalid}");
        }
    }

    #[test]
    fn nie_formatted_plain_and_boundaries() {
        for raw in [
            "X1234567L",
            "X-1234567-L",
            "X 1234567 L",
            "Y-1234567-X",
            "Z1234567R",
        ] {
            let text = format!("NIE {raw}, fin.");
            let (out, counts) = scrub(&text);
            assert_eq!(out, "NIE <NIE>, fin.", "raw={raw}");
            assert_eq!(counts["NIE"], 1, "raw={raw}");
            assert_eq!(counts["DNI"], 0);
            assert_eq!(counts["CIF"], 0);
        }
        for blocked in [
            "xX1234567L",
            "XX1234567L",
            "X1234567Lx",
            "X1234567L0",
            "XX1234567LL",
            "X-1234567-L-6",
            ".X1234567L",
            "X1234567L.5",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["NIE"], 0, "blocked={blocked}");
        }
    }

    #[test]
    fn cif_algorithm_and_hardcoded_vectors() {
        // Body 2801586: odd positions doubled -> 4+0+1+3 = 8, even -> 8+1+8 = 17,
        // total 25 -> control digit 5 -> letter E.
        assert_eq!(cif_control_digit(&[2, 8, 0, 1, 5, 8, 6]), 5);
        assert_eq!(cif_control_letter(&[2, 8, 0, 1, 5, 8, 6]), 'E');
        // Body 1234567 -> total 26 -> control digit 4 -> letter D.
        assert_eq!(cif_control_digit(&[1, 2, 3, 4, 5, 6, 7]), 4);
        assert_eq!(cif_control_letter(&[1, 2, 3, 4, 5, 6, 7]), 'D');
        // Body 0000001 -> total 2 -> control digit 8 -> letter H.
        assert_eq!(cif_control_letter(&[0, 0, 0, 0, 0, 0, 1]), 'H');
        // Body 1234560 -> total 39 -> control digit 9 -> letter I.
        assert_eq!(cif_control_letter(&[1, 2, 3, 4, 5, 6, 0]), 'I');

        for valid in [
            "A28015865",
            "B12345674",
            "A46103834",
            "P2807900B",
            "Q2826000H",
            "N1234567D",
            "W1234567D",
            "N0000001H",
            "C12345674",
            "G12345674",
            "a28015865",
            "p2807900b",
            "A-2801586-5",
            "A 2801586 5",
            "P-2807900-B",
        ] {
            assert!(is_valid_cif(valid), "valid={valid}");
        }
        assert!(is_valid_cif("  B12345674  "));

        for invalid in [
            "A28015866",
            "A2801586E", // A requires a numeric control
            "B1234567D", // B requires a numeric control
            "P28079002", // P requires a letter control
            "Q2826000I",
            "N1234567F",
            "N0000001I",
            "C1234567D", // C requires a numeric control (strict AEAT rule)
            "G1234567D",
            "K1234567L", // natural-person prefix, not a CIF key
            "L1234567L",
            "M1234567L",
            "X1234567L",
            "A2801586",
            "A280158655",
        ] {
            assert!(!is_valid_cif(invalid), "invalid={invalid}");
        }
    }

    #[test]
    fn cif_scanning_and_boundaries() {
        for raw in ["A28015865", "P2807900B", "N-1234567-D", "B 12345674"] {
            let text = format!("CIF {raw}.");
            let (out, counts) = scrub(&text);
            assert_eq!(out, "CIF <CIF>.", "raw={raw}");
            assert_eq!(counts["CIF"], 1, "raw={raw}");
            assert_eq!(counts["DNI"], 0);
            assert_eq!(counts["NIE"], 0);
        }
        let (out, counts) = scrub("(A28015865), y P2807900B.");
        assert_eq!(out, "(<CIF>), y <CIF>.");
        assert_eq!(counts["CIF"], 2);

        for blocked in [
            "xA28015865",
            "A28015865x",
            "A280158652",
            "A28015865-6",
            ".A28015865",
            "A28015865.5",
            "ESA28015865",
            "A-2801586-5x",
            "A28015866",
            "P28079002",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["CIF"], 0, "blocked={blocked}");
        }
    }

    #[test]
    fn phone_valid_formats_mobile_and_landline() {
        for phone in [
            "+34 612 345 678",
            "+34 712 345 678",
            "+34 812 345 678",
            "+34 912 345 678",
            "+34612345678",
            "(+34) 612 345 678",
            "+34 (912) 345-678",
            "+34-612-345-678",
            "+34.912.345.678",
            "+34\t612\t345\t678",
            "(+34)912345678",
        ] {
            let text = format!("Llame al {} hoy.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Llame al <PHONE> hoy.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
            assert_eq!(counts["DNI"], 0);
            assert_eq!(counts["NIE"], 0);
            assert_eq!(counts["CIF"], 0);
        }
        let (out, counts) = scrub("Teléfono: +34 612 345 678. 2 operadores.");
        assert_eq!(out, "Teléfono: <PHONE>. 2 operadores.");
        assert_eq!(counts["PHONE"], 1);
        let (out, counts) = scrub("ñandú +34 912 345 678, gracias.");
        assert_eq!(out, "ñandú <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+34 112 345 678",
            "+34 512 345 678",
            "+34 012 345 678",
            "+34 612 345 67",
            "+34 612 345 6789",
            "+34 612 345 678 9",
            "+34 612 345 678-9",
            "+34 612 345 678.9",
            "+34 612\n345 678",
            "+34\n612 345 678",
            "+351 912 345 678",
            "+1 415 555 0100",
            "612 345 678",
            "+33 612 345 678",
        ] {
            let text = format!("Número: {}.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, text, "phone={phone}");
            assert_eq!(counts["PHONE"], 0, "phone={phone}");
        }
        for blocked in [
            "tel+34 612 345 678",
            "++34 612 345 678",
            "x+34 612 345 678",
            "a(+34) 612 345 678",
            "+(+34) 612 345 678",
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
        assert_eq!(names, vec!["dni", "nie", "cif", "spain_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::NationalId);
        assert_eq!(pack[3].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[DNI_TAG]);
        assert_eq!(pack[1].tags(), &[NIE_TAG]);
        assert_eq!(pack[2].tags(), &[CIF_TAG]);
        assert_eq!(pack[3].tags(), &[PHONE_TAG]);
        assert_eq!(DNI_TAG, "DNI");
        assert_eq!(NIE_TAG, "NIE");
        assert_eq!(CIF_TAG, "CIF");
        assert_eq!(PHONE_TAG, "PHONE");

        let counts = full_scrubber().scrub("sin pii aquí").counts;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["DNI"], 0);
        assert_eq!(counts["NIE"], 0);
        assert_eq!(counts["CIF"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
        let keys: Vec<&str> = counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CIF", "DNI", "EMAIL", "IP", "NIE", "PHONE"]);
    }

    #[test]
    fn full_pipeline_with_core_rules_and_idempotency() {
        let text = "E-mail ana@ejemplo.es, DNI 12.345.678-Z, NIE X-1234567-L, \
                    CIF A28015865, teléfono +34 612 345 678, IP 192.168.0.10.";
        let (out, counts) = scrub(text);
        assert_eq!(
            out,
            "E-mail <EMAIL>, DNI <DNI>, NIE <NIE>, \
             CIF <CIF>, teléfono <PHONE>, IP <IP>."
        );
        assert_eq!(counts["EMAIL"], 1);
        assert_eq!(counts["DNI"], 1);
        assert_eq!(counts["NIE"], 1);
        assert_eq!(counts["CIF"], 1);
        assert_eq!(counts["PHONE"], 1);
        assert_eq!(counts["IP"], 1);

        let second = scrub(&out);
        assert_eq!(second.0, out);
        for tag in ["EMAIL", "DNI", "NIE", "CIF", "PHONE", "IP"] {
            assert_eq!(second.1[tag], 0, "tag={tag}");
        }

        // Plain identifiers coexist without interfering with each other.
        let (out, counts) = scrub("12345678Z X1234567L B12345674 +34912345678");
        assert_eq!(out, "<DNI> <NIE> <CIF> <PHONE>");
        assert_eq!(counts["DNI"], 1);
        assert_eq!(counts["NIE"], 1);
        assert_eq!(counts["CIF"], 1);
        assert_eq!(counts["PHONE"], 1);
    }
}
