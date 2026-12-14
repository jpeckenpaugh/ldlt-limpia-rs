//! Colombian PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`ColombiaNitRule`]: Colombian NIT with a DIAN modulo-11 check digit in
//!   dotted (`900.123.456-8`) or plain (`9001234568`) form. The rule covers
//!   the modern 10-digit NIT (9-digit base plus check digit); legacy 8-digit
//!   bases (9 digits including check) are intentionally out of scope.
//! - [`ColombiaCcRule`]: Colombian cédula (CC) of 8 to 10 digits, optionally
//!   dot-grouped (`1.020.304.050`, `12.345.678`), only when immediately
//!   preceded by an explicit label such as `CC`, `C.C.`, `Cédula`, or
//!   `Cédula de Ciudadanía`.
//! - [`ColombiaPhoneRule`]: `+57` / `(+57)` followed by exactly 10 national
//!   digits whose first digit is `3` (mobile) or `6` (fixed line starting
//!   with area code 6).
//!
//! [`rules`] returns the country pack in the intended order (NIT, CC, phone);
//! the core engine still orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Colombian NITs.
pub const NIT_TAG: &str = "NIT";
/// Tag emitted for scrubbed Colombian cédulas.
pub const CC_TAG: &str = "CC";
/// Tag emitted for scrubbed Colombian phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// Right-to-left DIAN weights for NIT check-digit validation.
///
/// The first weight applies to the rightmost base digit, the second to the
/// next digit to its left, and so on.
pub const NIT_WEIGHTS: [u32; 9] = [3, 7, 13, 17, 19, 23, 29, 37, 41];

/// Compute the Colombian NIT check digit for a base digit slice.
///
/// `base_digits` is most-significant digit first and must contain 1 to 9
/// decimal digits (the rule itself always passes exactly 9). Weights in
/// [`NIT_WEIGHTS`] are applied from right to left:
///
/// ```text
/// sum = Σ base[right_index] * weight[right_index]
/// remainder = sum mod 11
/// check = remainder          if remainder < 2
///        11 - remainder      otherwise
/// ```
///
/// Returns `None` for an empty slice, more than 9 digits, or a value > 9.
pub fn nit_check_digit(base_digits: &[u8]) -> Option<u8> {
    if base_digits.is_empty() || base_digits.len() > NIT_WEIGHTS.len() {
        return None;
    }
    let mut sum: u32 = 0;
    for (idx, &digit) in base_digits.iter().rev().enumerate() {
        if digit > 9 {
            return None;
        }
        sum += u32::from(digit) * NIT_WEIGHTS[idx];
    }
    let remainder = sum % 11;
    Some(if remainder < 2 {
        remainder as u8
    } else {
        (11 - remainder) as u8
    })
}

/// Whether `text` (e.g. `900.123.456-8` or `9001234568`) is one valid modern
/// 10-digit NIT with a correct DIAN check digit.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one accepted NIT candidate.
pub fn is_valid_nit(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() {
        return false;
    }
    matches!(
        match_nit_candidate(&chars, 0),
        Some((end, true)) if end == chars.len()
    )
}

fn digits_from_chars(chars: &[char]) -> Vec<u8> {
    chars
        .iter()
        .filter(|&&c| is_ascii_digit(c))
        .map(|&c| (c as u8) - b'0')
        .collect()
}

/// Parse an NIT candidate starting at char index `i`. Returns `(end_char_index,
/// check_digit_valid)`, where `end_char_index` is exclusive.
fn match_nit_candidate(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let run = count_ascii_digits(chars, i);

    let (end, base_and_check) = if run == 10 {
        // Plain form: 9 base digits followed by the check digit.
        let end = i + 10;
        let digits = digits_from_chars(&chars[i..end]);
        (end, digits)
    } else if run == 3 && chars.get(i + 3) == Some(&'.') {
        // Dotted form: \d{3}\.\d{3}\.\d{3}-\d
        let mut pos = i + 4;
        let g2_end = parse_fixed_digits(chars, pos, 3)?;
        pos = g2_end;
        if chars.get(pos) != Some(&'.') {
            return None;
        }
        pos += 1;
        let g3_end = parse_fixed_digits(chars, pos, 3)?;
        pos = g3_end;
        if chars.get(pos) != Some(&'-') {
            return None;
        }
        pos += 1;
        if !chars.get(pos).is_some_and(|c| is_ascii_digit(*c)) {
            return None;
        }
        let end = pos + 1;
        // Base digits span `i..pos-1` and skip the two dots.
        let digits = digits_from_chars(&chars[i..end]);
        (end, digits)
    } else {
        return None;
    };

    if base_and_check.len() != 10 {
        return None;
    }
    let base = &base_and_check[..9];
    let check = base_and_check[9];
    // Reject nonsensical all-zero and all-identical bases (000000000,
    // 111111111, ...).
    if base.iter().all(|&d| d == base[0]) {
        return Some((end, false));
    }
    let valid = nit_check_digit(base) == Some(check);
    Some((end, valid))
}

fn match_nit(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w.])
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' {
            return None;
        }
    }
    let (end, accepted) = match_nit_candidate(chars, i)?;
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) || next == '-' {
            return None;
        }
        // Allow a sentence-ending period, but reject a decimal continuation.
        if next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return None;
        }
    }
    Some((end, accepted))
}

/// Colombian NIT rule (DIAN mod-11 validated).
#[derive(Debug, Clone, Copy, Default)]
pub struct ColombiaNitRule;

impl PiiRule for ColombiaNitRule {
    fn name(&self) -> &'static str {
        "colombia_nit"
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
            if let Some((end, accepted)) = match_nit(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: NIT_TAG,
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

const CC_LABELS: &[&str] = &[
    "cédula de ciudadanía",
    "cedula de ciudadania",
    "cédula",
    "cedula",
    "c.c.",
    "c.c",
    "cc",
];

/// Whether an explicit cédula label immediately precedes char index `i`,
/// allowing whitespace, `:`, `#`, `N°`, and `Nº` in the gap.
fn has_cc_label(chars: &[char], i: usize) -> bool {
    const WINDOW: usize = 64;
    let start = i.saturating_sub(WINDOW);
    let lower: Vec<char> = chars[start..i]
        .iter()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let mut end = lower.len();

    // Trim gap tokens (whitespace, ':', '#', optional 'N' before '°'/'º').
    loop {
        while end > 0 && lower[end - 1].is_whitespace() {
            end -= 1;
        }
        match lower.get(end.wrapping_sub(1)).copied() {
            Some(':') | Some('#') if end > 0 => {
                end -= 1;
            }
            Some('°') | Some('º') if end > 0 => {
                end -= 1;
                if end > 0 && lower[end - 1] == 'n' {
                    end -= 1;
                }
            }
            _ => break,
        }
    }

    for label in CC_LABELS {
        let label_chars: Vec<char> = label.chars().collect();
        if end < label_chars.len() {
            continue;
        }
        let label_start = end - label_chars.len();
        if lower[label_start..end] != label_chars[..] {
            continue;
        }
        let boundary_ok = if label_start > 0 {
            let prev = lower[label_start - 1];
            !is_word_char(prev) && prev != '.'
        } else if start == 0 {
            true
        } else {
            let prev = chars[start - 1];
            !is_word_char(prev) && prev != '.'
        };
        if boundary_ok {
            return true;
        }
    }
    false
}

/// Parse a cédula candidate starting at char index `i`: either 8-10 plain
/// ASCII digits, or dot-grouped with a 1-3 digit first group followed by
/// 3-digit groups, totaling 8-10 digits.
fn parse_cc_candidate(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let run = count_ascii_digits(chars, i);
    if (8..=10).contains(&run) {
        return Some(i + run);
    }
    if !(1..=3).contains(&run) || chars.get(i + run) != Some(&'.') {
        return None;
    }
    let mut pos = i + run;
    let mut total = run;
    let mut groups = 0usize;
    while chars.get(pos) == Some(&'.') {
        let group_start = pos + 1;
        // A period not followed by a digit is sentence punctuation, not a
        // continuation of the dot-grouped number.
        if !chars.get(group_start).is_some_and(|c| is_ascii_digit(*c)) {
            break;
        }
        let group_end = parse_fixed_digits(chars, group_start, 3)?;
        if chars.get(group_end).is_some_and(|c| is_ascii_digit(*c)) {
            return None;
        }
        pos = group_end;
        total += 3;
        groups += 1;
        if total > 10 {
            return None;
        }
    }
    if groups >= 1 && (8..=10).contains(&total) {
        Some(pos)
    } else {
        None
    }
}

fn match_cc(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' || prev == '-' {
            return None;
        }
    }
    let end = parse_cc_candidate(chars, i)?;
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) {
            return None;
        }
        if matches!(next, '.' | '-') && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return None;
        }
    }
    if has_cc_label(chars, i) {
        Some(end)
    } else {
        None
    }
}

/// Colombian cédula (CC) rule, gated on an explicit preceding label.
#[derive(Debug, Clone, Copy, Default)]
pub struct ColombiaCcRule;

impl PiiRule for ColombiaCcRule {
    fn name(&self) -> &'static str {
        "colombia_cc"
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
            if let Some(end) = match_cc(&chars, i) {
                if end > i {
                    out.push(PiiMatch {
                        start: offsets[i],
                        end: offsets[end],
                        tag: CC_TAG,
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

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w+]); also block a '+57' branch whose '(' belongs to a word,
    // e.g. "x(+57) ..." must not partially match inside the parentheses.
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        if prev == '(' && i >= 2 && is_word_char(chars[i - 2]) {
            return None;
        }
    }
    // (?:\(\+57\)|\+57)
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'7')
        && chars.get(i + 4) == Some(&')')
    {
        5
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'7')
    {
        3
    } else {
        return None;
    };

    let start_digits = i + prefix_len;
    let pos = consume_separated_ascii_digits(chars, start_digits, 10, is_phone_sep)?;

    // (?![ \t\-()]*\.?\d)
    let mut k = pos;
    while k < chars.len() && is_phone_trailing_sep(chars[k]) {
        k += 1;
    }
    if k < chars.len() && chars[k] == '.' {
        k += 1;
    }
    if k < chars.len() && is_ascii_digit(chars[k]) {
        return None;
    }

    let digits: Vec<char> = chars[i..pos]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    // "57" + 10 national digits; national first digit must be 3 or 6.
    let accepted = digits.len() == 12 && matches!(digits.get(2), Some('3' | '6'));
    Some((pos, accepted))
}

/// Colombian phone number rule (`+57` / `(+57)` followed by 10 national
/// digits starting with `3` or `6`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ColombiaPhoneRule;

impl PiiRule for ColombiaPhoneRule {
    fn name(&self) -> &'static str {
        "colombia_phone"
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

/// The Colombian rule pack: NIT, cédula (CC), and phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(ColombiaNitRule),
        Box::new(ColombiaCcRule),
        Box::new(ColombiaPhoneRule),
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
    fn nit_check_digit_vectors() {
        // Vectors independently computed with the DIAN right-to-left weights
        // [3,7,13,17,19,23,29,37,41], remainder = sum % 11,
        // check = remainder if remainder < 2 else 11 - remainder.
        let vectors: &[(&str, u8)] = &[
            ("900123456", 8),
            ("899999068", 1),
            ("800197268", 4),
            ("830114470", 1),
            ("123456789", 6),
            ("100000000", 3),
            ("100000001", 0), // remainder 0 branch
            ("100000008", 1), // remainder 10 -> 1 branch
            ("999999999", 4),
            ("900000001", 2),
            ("900000002", 1),
            ("900000003", 7),
            ("900000004", 4),
            ("800123456", 5),
            ("901234567", 7),
            ("811111111", 8),
            ("555555555", 1),
        ];
        for &(base, expected) in vectors {
            let digits: Vec<u8> = base.bytes().map(|b| b - b'0').collect();
            assert_eq!(nit_check_digit(&digits), Some(expected), "base={base}");
        }
        assert_eq!(nit_check_digit(&[]), None);
        assert_eq!(nit_check_digit(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 0]), None);
        assert_eq!(nit_check_digit(&[10]), None);
    }

    #[test]
    fn nit_valid_formatted_and_plain() {
        for valid in [
            "900.123.456-8",
            "9001234568",
            "899.999.068-1",
            "8999990681",
            "800.197.268-4",
            "100.000.000-3",
            "100.000.001-0",
            "100.000.008-1",
            "9012345677",
        ] {
            let text = format!("NIT del proveedor: {valid}, vigente.");
            let (out, counts) = scrub(&text);
            assert_eq!(out, "NIT del proveedor: <NIT>, vigente.", "valid={valid}");
            assert_eq!(counts["NIT"], 1);
            assert!(is_valid_nit(valid), "valid={valid}");
        }
        // Sentence-ending period is preserved.
        assert_eq!(scrub("NIT 900.123.456-8.").0, "NIT <NIT>.");
        assert_eq!(scrub("NIT 9001234568.").0, "NIT <NIT>.");
    }

    #[test]
    fn nit_invalid_vectors_and_shapes() {
        for invalid in [
            // Wrong check digits, including the illustrative 900.123.456-7.
            "900.123.456-7",
            "9001234567",
            "899.999.068-2",
            "8999990680",
            "100.000.000-1",
            "100.000.001-1",
            "100.000.008-2",
            // Nonsensical all-zero / all-identical bases.
            "000.000.000-0",
            "0000000000",
            "111.111.111-1",
            "1111111119",
            // Wrong shapes / lengths.
            "900.123.45-8",
            "90.123.456-8",
            "900.123.456",
            "900123456-8",
            "90012345678",
            "900.123.456-80",
            "900.123.456-8-1",
            "900.123.456-8x",
            "x900.123.456-8",
            "NIT9001234568",
            ".900.123.456-8",
            "9001234568.5",
            "900.123.456-8.5",
        ] {
            let text = format!("folio {invalid} fin");
            let (out, counts) = scrub(&text);
            assert_eq!(out, text, "invalid={invalid}");
            assert_eq!(counts["NIT"], 0, "invalid={invalid}");
            assert!(!is_valid_nit(invalid), "invalid={invalid}");
        }
    }

    #[test]
    fn cc_labelled_positives() {
        for (text, expected) in [
            ("CC 12.345.678", "CC <CC>"),
            ("CC 12345678", "CC <CC>"),
            ("C.C. 1.020.304.050", "C.C. <CC>"),
            ("C.C 1.020.304.050", "C.C <CC>"),
            ("C.C. 1020304050", "C.C. <CC>"),
            ("c.c. 12.345.678", "c.c. <CC>"),
            ("Cédula 1.020.304.050", "Cédula <CC>"),
            ("Cedula 12.345.678", "Cedula <CC>"),
            ("CÉDULA: 1.020.304.050", "CÉDULA: <CC>"),
            (
                "Cédula de Ciudadanía N° 1.020.304.050",
                "Cédula de Ciudadanía N° <CC>",
            ),
            (
                "Cedula de Ciudadania Nº 12.345.678",
                "Cedula de Ciudadania Nº <CC>",
            ),
            (
                "Cedula de Ciudadania # 12.345.678",
                "Cedula de Ciudadania # <CC>",
            ),
            ("C.C. #1020304050", "C.C. #<CC>"),
            ("cedula:123456789", "cedula:<CC>"),
            ("datos: CC 12.345.678.", "datos: CC <CC>."),
            ("CC 12.345.678. Luego", "CC <CC>. Luego"),
            // 9-digit cédula plain and dotted.
            ("CC 123456789", "CC <CC>"),
            ("CC 123.456.789", "CC <CC>"),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["CC"], 1, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        let (out, counts) = scrub("Presentó cédula: 12.345.678, fin.");
        assert_eq!(out, "Presentó cédula: <CC>, fin.");
        assert_eq!(counts["CC"], 1);
    }

    #[test]
    fn cc_unlabelled_negatives_and_boundaries() {
        for text in [
            "12.345.678",
            "1.020.304.050",
            "12345678",
            "1020304050",
            "El número 12.345.678 no es cédula.",
            "mi cédula1234567890x", // trailing word char
            "CC 12.345.6789",       // wrong grouping (4 digits in last group)
            "CC 12.345.678.9",      // malformed trailing group
            "CC 12.345.678-9",      // hyphen continuation
            "CC 1234567",           // 7 digits
            "CC 12345678901",       // 11 digits
            "CC 1.234.567",         // only 7 grouped digits
            "CC 1.020.304.050.1",   // decimal/dotted continuation
            "xCC 12.345.678",       // label boundary broken inside word
            "CC12.345.678x",        // trailing word char
            "C.C.C 12.345.678",     // broken label boundary
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["CC"], 0, "text={text}");
        }
    }

    #[test]
    fn colombian_phone_valid_variants() {
        for phone in [
            "+57 300 123 4567",
            "+573001234567",
            "+57-300-123-4567",
            "+57 (300) 123.4567",
            "+57\t300\t123\t4567",
            "(+57) 300 123 4567",
            "(+57) 601 234 5678",
            "+57 601 234 5678",
            "+576012345678",
            "+57 (601) 234-5678",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Llámenos al <PHONE> hoy.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
        }
        assert_eq!(scrub("Teléfono: +57 300 123 4567.").0, "Teléfono: <PHONE>.");
        let (out, counts) = scrub("Llámanos: (+57) 300 123 4567, gracias.");
        assert_eq!(out, "Llámanos: <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn colombian_phone_negatives() {
        for phone in [
            "+57 100 123 4567",  // first national digit 1
            "+57 200 123 4567",  // 2
            "+57 400 123 4567",  // 4
            "+57 500 123 4567",  // 5
            "+57 700 123 4567",  // 7
            "+57 800 123 4567",  // 8
            "+57 900 123 4567",  // 9
            "+57 300 123 456",   // 9 national digits
            "+57 300 123 45678", // 11 national digits
            "+57 300 123 4567 8",
            "+57 300 123 4567.8",
            "+57 300 1234\n5678", // newline split inside number
            "+57\n300 123 4567",  // newline after country code
            "+58 300 123 4567",   // other country code
            "+56 9 8765 4321",    // other country code
            "+1 415 555 0100",    // other country code
            "300 123 4567",       // no country code
        ] {
            let text = format!("Número: {}.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, text, "phone={phone}");
            assert_eq!(counts["PHONE"], 0, "phone={phone}");
        }
        for blocked in [
            "tel+57 300 123 4567",
            "++57 300 123 4567",
            "x(+57) 300 123 4567",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["PHONE"], 0, "blocked={blocked}");
        }
    }

    #[test]
    fn full_pipeline_idempotency_and_counts() {
        let text = "Contacto: ana@ejemplo.co, NIT 900.123.456-8, \
                    CC 1.020.304.050, cel +57 300 123 4567, IP 192.168.0.1.";
        let scrubber = full_scrubber();
        let first = scrubber.scrub(text);
        assert_eq!(
            first.text,
            "Contacto: <EMAIL>, NIT <NIT>, CC <CC>, cel <PHONE>, IP <IP>."
        );
        assert_eq!(first.count("EMAIL"), 1);
        assert_eq!(first.count("NIT"), 1);
        assert_eq!(first.count("CC"), 1);
        assert_eq!(first.count("PHONE"), 1);
        assert_eq!(first.count("IP"), 1);
        let keys: Vec<&str> = first.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CC", "EMAIL", "IP", "NIT", "PHONE"]);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in ["CC", "EMAIL", "IP", "NIT", "PHONE"] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["colombia_nit", "colombia_cc", "colombia_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &["NIT"]);
        assert_eq!(pack[1].tags(), &["CC"]);
        assert_eq!(pack[2].tags(), &["PHONE"]);

        let counts = scrub("sin pii").1;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["NIT"], 0);
        assert_eq!(counts["CC"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
    }
}
