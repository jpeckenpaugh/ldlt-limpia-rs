//! Salvadoran PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`ElSalvadorDuiRule`] / [`dui_check_digit`] / [`is_valid_dui`]: the
//!   9-digit Documento Único de Identidad (`12345678-4` or `123456784`),
//!   validated with the RNPN modulo-10 check digit (weights `9..2` over the
//!   first eight digits).
//! - [`ElSalvadorNitRule`] / [`nit_check_digit`] / [`is_valid_nit`]: the
//!   14-digit Número de Identificación Tributaria (`0614-050707-104-8` or
//!   `06140507071048`), validated with the DGII modulo-11 check digit. The
//!   algorithm has two branches selected by the three-digit correlative
//!   (positions 11–13): `<= 100` uses descending weights `14..2` and
//!   `remainder % 11 % 10`; `> 100` uses the repeating weights
//!   `[2, 7, 6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2]` and `(-sum % 11) % 10`.
//!   The first digit must be `0`, `1` or `9`.
//! - [`ElSalvadorPhoneRule`]: `+503` / `(+503)` followed by exactly 8 national
//!   digits whose first digit is `2`–`7`.
//!
//! [`rules`] returns the pack in registration order (DUI, NIT, phone); the
//! core engine still sorts rules stably by [`limpia_pii_core::RulePhase`].
//!
//! # Scope and limitations
//!
//! DUI and NIT check digits are validated, so they are matched without
//! requiring a context label. The checksum formulas are widely documented
//! open-source implementations (python-stdnum / DGII DTE guides); they verify
//! mathematical consistency only, not whether an identifier was actually
//! issued. A 9-digit DUI used as a natural-person NIT is emitted as `DUI`.
//! Phones require the `+503` country code; national-only 8-digit numbers are
//! intentionally not matched.

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char,
    parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Salvadoran DUIs.
pub const DUI_TAG: &str = "DUI";
/// Tag emitted for scrubbed Salvadoran NITs.
pub const NIT_TAG: &str = "NIT";
/// Tag emitted for scrubbed Salvadoran phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// RNPN modulo-10 check digit for the first eight DUI digits.
///
/// The eight digits are multiplied left-to-right by weights `9, 8, 7, 6, 5,
/// 4, 3, 2`; the check digit is `(10 - (sum % 10)) % 10`.
pub fn dui_check_digit(digits: &[u8; 8]) -> u8 {
    const WEIGHTS: [u32; 8] = [9, 8, 7, 6, 5, 4, 3, 2];
    let sum: u32 = digits
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(&digit, &weight)| u32::from(digit % 10) * weight)
        .sum();
    ((10 - (sum % 10)) % 10) as u8
}

/// DGII modulo-11 check digit for the first thirteen NIT digits.
///
/// `digits` holds the first 13 of the 14 NIT digits (indices 0..13). The
/// check digit branch is chosen from digits 10..13 (the three-digit
/// correlative, positions 11–13 in the formatted number).
pub fn nit_check_digit(digits: &[u8; 13]) -> u8 {
    const OLD_WEIGHTS: [u32; 13] = [14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2];
    const NEW_WEIGHTS: [u32; 13] = [2, 7, 6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2];

    let sequence = u32::from(digits[10] % 10) * 100
        + u32::from(digits[11] % 10) * 10
        + u32::from(digits[12] % 10);
    if sequence <= 100 {
        let sum: u32 = digits
            .iter()
            .zip(OLD_WEIGHTS.iter())
            .map(|(&digit, &weight)| u32::from(digit % 10) * weight)
            .sum();
        ((sum % 11) % 10) as u8
    } else {
        let sum: u32 = digits
            .iter()
            .zip(NEW_WEIGHTS.iter())
            .map(|(&digit, &weight)| u32::from(digit % 10) * weight)
            .sum();
        (((11 - (sum % 11)) % 11) % 10) as u8
    }
}

fn digit_at(chars: &[char], index: usize) -> Option<u8> {
    chars
        .get(index)
        .filter(|c| is_ascii_digit(**c))
        .map(|c| *c as u8 - b'0')
}

fn all_equal(digits: &[u8]) -> bool {
    digits.windows(2).all(|pair| pair[0] == pair[1])
}

fn dui_digits_valid(digits: &[u8; 9]) -> bool {
    if all_equal(&digits[..8]) && digits[0] == 0 {
        return false;
    }
    let mut body = [0u8; 8];
    body.copy_from_slice(&digits[..8]);
    dui_check_digit(&body) == digits[8]
}

fn nit_digits_valid(digits: &[u8; 14]) -> bool {
    if !matches!(digits[0], 0 | 1 | 9) {
        return false;
    }
    if all_equal(digits) {
        return false;
    }
    let mut body = [0u8; 13];
    body.copy_from_slice(&digits[..13]);
    nit_check_digit(&body) == digits[13]
}

/// Parse a plain (`123456784`) or hyphenated (`12345678-4`) DUI at char index
/// `i`. Returns `(end_char_index, accepted)`.
fn parse_dui_candidate(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let mut digits = [0u8; 9];
    if let Some(body_end) = parse_fixed_digits(chars, i, 8) {
        if chars.get(body_end) == Some(&'-') {
            let check_end = parse_fixed_digits(chars, body_end + 1, 1)?;
            for (slot, &c) in digits.iter_mut().take(8).zip(chars[i..body_end].iter()) {
                *slot = c as u8 - b'0';
            }
            digits[8] = digit_at(chars, body_end + 1)?;
            return Some((check_end, dui_digits_valid(&digits)));
        }
    }
    let end = parse_fixed_digits(chars, i, 9)?;
    for (slot, &c) in digits.iter_mut().zip(chars[i..end].iter()) {
        *slot = c as u8 - b'0';
    }
    Some((end, dui_digits_valid(&digits)))
}

/// Parse a plain (`06140507071048`) or grouped (`0614-050707-104-8`) NIT at
/// char index `i`. Returns `(end_char_index, accepted)`.
fn parse_nit_candidate(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let mut digits = [0u8; 14];
    if let Some(p4) = parse_fixed_digits(chars, i, 4) {
        if chars.get(p4) == Some(&'-') {
            if let Some(p6) = parse_fixed_digits(chars, p4 + 1, 6) {
                if chars.get(p6) == Some(&'-') {
                    if let Some(p3) = parse_fixed_digits(chars, p6 + 1, 3) {
                        if chars.get(p3) == Some(&'-') {
                            if let Some(end) = parse_fixed_digits(chars, p3 + 1, 1) {
                                let mut idx = 0usize;
                                for &c in chars[i..p4]
                                    .iter()
                                    .chain(chars[p4 + 1..p6].iter())
                                    .chain(chars[p6 + 1..p3].iter())
                                    .chain(chars[p3 + 1..end].iter())
                                {
                                    digits[idx] = c as u8 - b'0';
                                    idx += 1;
                                }
                                return Some((end, nit_digits_valid(&digits)));
                            }
                        }
                    }
                }
            }
        }
    }
    let end = parse_fixed_digits(chars, i, 14)?;
    for (slot, &c) in digits.iter_mut().zip(chars[i..end].iter()) {
        *slot = c as u8 - b'0';
    }
    Some((end, nit_digits_valid(&digits)))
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

/// Whether `text` (e.g. `12345678-4` or `123456784`) is a DUI with a valid
/// check digit. Leading/trailing whitespace is ignored; the whole remaining
/// string must be one DUI.
pub fn is_valid_dui(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 9 {
        return false;
    }
    parse_dui_candidate(&chars, 0).is_some_and(|(end, valid)| end == chars.len() && valid)
}

/// Whether `text` (e.g. `0614-050707-104-8` or `06140507071048`) is a NIT with
/// a valid check digit and allowed leading digit (`0`, `1`, or `9`).
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one NIT.
pub fn is_valid_nit(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 14 {
        return false;
    }
    parse_nit_candidate(&chars, 0).is_some_and(|(end, valid)| end == chars.len() && valid)
}

/// Salvadoran DUI rule (mod-10 validated, formatted or plain).
#[derive(Debug, Clone, Copy, Default)]
pub struct ElSalvadorDuiRule;

/// Alias for [`ElSalvadorDuiRule`].
pub type DuiRule = ElSalvadorDuiRule;

impl PiiRule for ElSalvadorDuiRule {
    fn name(&self) -> &'static str {
        "dui"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[DUI_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["dui"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) {
                if let Some((end, accepted)) = parse_dui_candidate(&chars, i) {
                    if accepted && boundaries_ok(&chars, i, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: DUI_TAG,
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

/// Salvadoran NIT rule (mod-11 validated, formatted or plain).
#[derive(Debug, Clone, Copy, Default)]
pub struct ElSalvadorNitRule;

/// Alias for [`ElSalvadorNitRule`].
pub type NitRule = ElSalvadorNitRule;

impl PiiRule for ElSalvadorNitRule {
    fn name(&self) -> &'static str {
        "nit"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[NIT_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["nit"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) {
                if let Some((end, accepted)) = parse_nit_candidate(&chars, i) {
                    if accepted && boundaries_ok(&chars, i, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: NIT_TAG,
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
        && chars.get(i + 4) == Some(&'3')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'0')
        && chars.get(i + 3) == Some(&'3')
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
        // Never fall back to the bare `+503` branch inside a rejected `(+503)`.
        if chars.get(i) == Some(&'+') && prev == '(' {
            return None;
        }
    }
    let prefix_len = phone_prefix_len(chars, i)?;
    let digits_start = i + prefix_len;

    let end = consume_separated_ascii_digits(chars, digits_start, 8, is_phone_sep)?;
    let digits: Vec<char> = chars[digits_start..end]
        .iter()
        .copied()
        .filter(|&c| is_ascii_digit(c))
        .collect();
    if digits.len() != 8 || !matches!(digits[0], '2'..='7') {
        return None;
    }

    if chars.get(end).is_some_and(|&c| is_word_char(c)) {
        return None;
    }
    // Reject a further digit after optional trailing separators and a single
    // potential sentence-ending period. A period followed by a digit counts as
    // a decimal continuation of the number.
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

/// Salvadoran phone rule: `+503` / `(+503)` plus 8 national digits whose first
/// digit is `2`–`7`.
///
/// Separators (space, tab, dot, dash, parentheses) are allowed between digits
/// but newlines are not. Numbers attached to a preceding word character or
/// another `+`, numbers with a trailing extra digit or decimal continuation,
/// and national-only numbers without `+503` are intentionally not matched.
#[derive(Debug, Clone, Copy, Default)]
pub struct ElSalvadorPhoneRule;

/// Alias for [`ElSalvadorPhoneRule`].
pub type SvPhoneRule = ElSalvadorPhoneRule;

impl PiiRule for ElSalvadorPhoneRule {
    fn name(&self) -> &'static str {
        "el_salvador_phone"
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

/// The Salvadoran rule pack: DUI, NIT, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(ElSalvadorDuiRule),
        Box::new(ElSalvadorNitRule),
        Box::new(ElSalvadorPhoneRule),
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

    fn dui_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(ElSalvadorDuiRule)])
            .scrub(text)
            .text
    }

    fn nit_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(ElSalvadorNitRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(ElSalvadorPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn dui_check_digit_reference_vectors() {
        let body = |digits: [u8; 8]| digits;
        assert_eq!(dui_check_digit(&body([1, 2, 3, 4, 5, 6, 7, 8])), 4);
        assert_eq!(dui_check_digit(&body([0, 1, 2, 3, 4, 5, 6, 7])), 8);
        assert_eq!(dui_check_digit(&body([0, 5, 1, 2, 3, 4, 5, 6])), 3);
        // Sum divisible by 10 yields 0, not 10.
        assert_eq!(dui_check_digit(&body([0, 0, 0, 0, 0, 0, 0, 0])), 0);
        assert_eq!(dui_check_digit(&body([1, 1, 1, 1, 1, 1, 1, 4])), 0);
    }

    #[test]
    fn dui_valid_formatted_and_plain() {
        for valid in ["12345678-4", "123456784", "01234567-8", "05123456-3"] {
            assert!(is_valid_dui(valid), "valid={valid}");
            let text = format!("DUI: {}.", valid);
            assert_eq!(dui_scrub(&text), "DUI: <DUI>.", "valid={valid}");
        }
        assert_eq!(dui_scrub("12345678-4"), "<DUI>");
        assert_eq!(scrub("Número 12345678-4.").count(DUI_TAG), 1);
    }

    #[test]
    fn dui_invalid_checksums_and_placeholders() {
        for bad in [
            "12345678-5", // wrong check digit
            "1234567840",
            "01234567-0",
            "00000000-0", // all-zero placeholder
            "1234567-4",
            "123456789-4",
            "12345678-44",
        ] {
            assert!(!is_valid_dui(bad), "bad={bad}");
            let text = format!("DUI: {}.", bad);
            assert_eq!(dui_scrub(&text), text, "bad={bad}");
        }
    }

    #[test]
    fn dui_boundaries() {
        for blocked in [
            "x12345678-4",
            "12345678-4x",
            "12345678-4-5",
            "112345678-4",
            "012345678-4",
            ".12345678-4",
            "-12345678-4",
            "12345678-4.5",
        ] {
            assert_eq!(dui_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(dui_scrub("(12345678-4), fin."), "(<DUI>), fin.");
        assert_eq!(dui_scrub("ñandú 12345678-4."), "ñandú <DUI>.");
    }

    #[test]
    fn nit_check_digit_reference_vectors() {
        let body = |s: &str| -> [u8; 13] {
            let mut out = [0u8; 13];
            for (slot, b) in out.iter_mut().zip(s.bytes()) {
                *slot = b - b'0';
            }
            out
        };
        // New-series correlative > 100.
        assert_eq!(nit_check_digit(&body("0614050707104")), 8);
        assert_eq!(nit_check_digit(&body("0209200875101")), 2);
        // Old-series correlative <= 100 (weights 14..2, remainder mod 10).
        assert_eq!(nit_check_digit(&body("0210141158001")), 6);
        assert_eq!(nit_check_digit(&body("0404131259001")), 1);
        // First digit 9 (foreigners) uses the same checksum.
        assert_eq!(nit_check_digit(&body("9450270760001")), 1);
    }

    #[test]
    fn nit_valid_formatted_and_plain() {
        for valid in [
            "0614-050707-104-8",
            "06140507071048",
            "0614-050707-101-3",
            "0614-050707-001-1",
            "0209-200875-101-2",
            "02092008751012",
            "0210-191171-001-6",
            "02101411580016",
            "0404-131259-001-1",
            "9450-270760-001-1",
            "94833011640013",
        ] {
            assert!(is_valid_nit(valid), "valid={valid}");
            let text = format!("NIT: {}.", valid);
            assert_eq!(nit_scrub(&text), "NIT: <NIT>.", "valid={valid}");
        }
        assert_eq!(nit_scrub("0614-050707-104-8"), "<NIT>");
        assert_eq!(scrub("NIT 06140507071048.").count(NIT_TAG), 1);
    }

    #[test]
    fn nit_invalid_checksums_prefixes_and_forms() {
        for bad in [
            "0614-050707-104-0", // wrong checksum
            "06140507071040",
            "0614-050707-101-0",
            "0210-191171-001-0",
            "52345678901234", // invalid leading digit
            "82345678901234",
            "12345",
            "VV345678901234",
            "11111111111111",
            "0614-050707-1048",
            "0614-050707-104-88",
            "061-4050707-104-8",
        ] {
            assert!(!is_valid_nit(bad), "bad={bad}");
            let text = format!("NIT: {}.", bad);
            assert_eq!(nit_scrub(&text), text, "bad={bad}");
        }
    }

    #[test]
    fn nit_boundaries() {
        for blocked in [
            "x06140507071048",
            "06140507071048x",
            "061405070710480",
            "106140507071048",
            ".0614-050707-104-8",
            "-0614-050707-104-8",
            "0614-050707-104-8-1",
            "06140507071048.5",
        ] {
            assert_eq!(nit_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(
            nit_scrub("(NIT 0614-050707-104-8), fin."),
            "(NIT <NIT>), fin."
        );
        assert_eq!(
            nit_scrub("ñandú 06140507071048, gracias."),
            "ñandú <NIT>, gracias."
        );
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+503 2222 3333",
            "+50322223333",
            "(+503) 2222 3333",
            "+503-2222-3333",
            "+503.2222.3333",
            "+503 (2) 222 3333",
            "+503\t2222\t3333",
            "+503 7123 4567",
            "+503 6222 3333",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> de lunes a viernes.",
                "phone={phone}"
            );
        }
        assert_eq!(phone_scrub("Tel: +503 2222 3333."), "Tel: <PHONE>.");
        assert_eq!(
            phone_scrub("Tel: (+503) 2222 3333, anexo 2."),
            "Tel: <PHONE>, anexo 2."
        );
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+503 1222 3333",   // first national digit must be 2-7
            "+503 8222 3333",   // first national digit must be 2-7
            "+503 2222 333",    // 7 digits
            "+503 2222 33333",  // 9 digits
            "+503 2222 3333 4", // trailing digit after separator
            "+503 2222 3333.5", // decimal continuation
            "+503 2222\n3333",  // newline join
            "+504 2222 3333",   // other country code
            "+506 2222 3333",
            "2222 3333",       // no country code
            "+503 2222 3333x", // trailing word char
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+503 2222 3333",
            "++503 2222 3333",
            "x(+503) 2222 3333",
            "+(+503) 2222 3333",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
        // Sentence-ending period followed by another number is accepted.
        assert_eq!(
            phone_scrub("Llame al +503 2222 3333. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
    }

    #[test]
    fn phone_with_multibyte_prefix_keeps_byte_spans() {
        let r = scrub("ñandú: (+503) 7123 4567, gracias.");
        assert_eq!(r.text, "ñandú: <PHONE>, gracias.");
        assert_eq!(r.count(PHONE_TAG), 1);
    }

    #[test]
    fn rules_pack_metadata_and_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["dui", "nit", "el_salvador_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[DUI_TAG]);
        assert_eq!(pack[1].tags(), &[NIT_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(DUI_TAG, "DUI");
        assert_eq!(NIT_TAG, "NIT");
        assert_eq!(PHONE_TAG, "PHONE");

        let no_pii = scrub("sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["DUI", "EMAIL", "IP", "NIT", "PHONE"]);
        for tag in [EMAIL_TAG, DUI_TAG, NIT_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Contacto: ana@ejemplo.com, ",
            "DUI 12345678-4, NIT 0614-050707-104-8, ",
            "teléfono +503 7123 4567, IP 192.168.0.1."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, ",
            "DUI <DUI>, NIT <NIT>, ",
            "teléfono <PHONE>, IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(DUI_TAG), 1);
        assert_eq!(first.count(NIT_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 1);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, DUI_TAG, NIT_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec!["email", "dui", "nit", "el_salvador_phone", "ipv4"]
        );
    }
}
