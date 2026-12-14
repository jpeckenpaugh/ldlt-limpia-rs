//! Uruguayan PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`UruguayCiRule`] / [`ci_check_digit`] / [`is_valid_ci`]: Uruguayan
//!   Cédula de Identidad (CI), 7 or 8 digits including the check digit, in
//!   plain (`12345672`, `1234561`) or grouped (`1.234.567-2`, `123.456-1`)
//!   form. The check digit is verified with the standard Uruguayan mod-10
//!   algorithm (weights `2,9,8,7,6,3,4` over the zero-padded 7-digit body).
//!   Because CI numbers are short and common, the rule only accepts numbers
//!   immediately preceded by an explicit label such as `CI`, `C.I.`, `Cédula`
//!   or `Cédula de Identidad` (case-insensitive, optional whitespace / `:` /
//!   `#` / `N°` / `Nº` gap).
//! - [`UruguayRutRule`] / [`rut_check_digit`] / [`is_valid_rut`]: Uruguayan
//!   RUT, 12 digits with the standard DGI structure (`01`–`22` prefix,
//!   non-zero 6-digit sequence, `001` suffix, mod-11 check digit). Plain
//!   (`211003420017`) and reasonable hyphen/dot groupings
//!   (`21-100342-001-7`, `21-100342-0017`, `21.100342.001.7`) are accepted.
//!   The rule is checksum-validated and does not require a context label.
//! - [`UruguayPhoneRule`]: `+598` / `(+598)` followed by exactly 8 national
//!   digits whose first digit is `2`–`9` (mobile `9...` and landline
//!   `2...` included), with spaces/tabs/dots/dashes/parentheses allowed
//!   between digits.
//!
//! [`rules`] returns the country pack in the intended order (CI, RUT, phone);
//! the core engine still orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Uruguayan Cédulas de Identidad.
pub const CI_TAG: &str = "CI";
/// Tag emitted for scrubbed Uruguayan RUTs.
pub const RUT_TAG: &str = "RUT";
/// Tag emitted for scrubbed Uruguayan phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// Uruguayan CI check digit (modulo 10 with weights `2,9,8,7,6,3,4`).
///
/// `body_digits` is the numeric body without the check digit, most-significant
/// digit first. It may contain 1 to 7 decimal digits; shorter bodies are
/// left-padded with zeros to seven digits (so a 6-digit legacy body uses the
/// weights `9,8,7,6,3,4` effectively). The check digit is
/// `(10 - sum % 10) % 10`.
///
/// Returns `None` for an empty slice, more than 7 digits, or a value > 9.
pub fn ci_check_digit(body_digits: &[u8]) -> Option<u8> {
    const WEIGHTS: [u32; 7] = [2, 9, 8, 7, 6, 3, 4];
    if body_digits.is_empty() || body_digits.len() > WEIGHTS.len() {
        return None;
    }
    let pad = WEIGHTS.len() - body_digits.len();
    let mut sum: u32 = 0;
    for (idx, &digit) in body_digits.iter().enumerate() {
        if digit > 9 {
            return None;
        }
        sum += u32::from(digit) * WEIGHTS[pad + idx];
    }
    Some(((10 - (sum % 10)) % 10) as u8)
}

/// Parse a CI candidate starting at char index `i`.
///
/// Returns `(end_char_index, digits, digit_count)` where `digits[..digit_count]`
/// holds the body followed by the check digit. Accepts:
/// - plain 7 or 8 ASCII digits;
/// - dotted form `D.DDD.DDD-C` (7 body digits) or `DDD.DDD-C` (6 body digits).
fn parse_ci_candidate(chars: &[char], i: usize) -> Option<(usize, [u8; 8], usize)> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let mut digits = [0u8; 8];
    let run = count_ascii_digits(chars, i);
    if run == 7 || run == 8 {
        for (slot, &c) in digits.iter_mut().take(run).zip(chars[i..i + run].iter()) {
            *slot = (c as u8) - b'0';
        }
        return Some((i + run, digits, run));
    }

    // Grouped dotted form: 1-3 leading digits, then 3-digit dot groups,
    // followed by '-' and a single check digit. The body must total 6 or 7
    // digits, so only [1, 3, 3] and [3, 3] groupings are possible.
    if run == 0 || run > 3 || chars.get(i + run) != Some(&'.') {
        return None;
    }
    for (slot, &c) in digits.iter_mut().take(run).zip(chars[i..i + run].iter()) {
        *slot = (c as u8) - b'0';
    }
    let mut count = run;
    let mut pos = i + run;
    while chars.get(pos) == Some(&'.') {
        let group_start = pos + 1;
        let group_end = parse_fixed_digits(chars, group_start, 3)?;
        if count + 3 > 7 {
            return None;
        }
        for (slot, &c) in digits[count..count + 3]
            .iter_mut()
            .zip(chars[group_start..group_end].iter())
        {
            *slot = (c as u8) - b'0';
        }
        count += 3;
        pos = group_end;
    }
    if count != 6 && count != 7 {
        return None;
    }
    if chars.get(pos) != Some(&'-') {
        return None;
    }
    let check = *chars.get(pos + 1)?;
    if !is_ascii_digit(check) {
        return None;
    }
    digits[count] = (check as u8) - b'0';
    count += 1;
    Some((pos + 2, digits, count))
}

fn ci_digits_valid(digits: &[u8], count: usize) -> bool {
    if count != 7 && count != 8 {
        return false;
    }
    let body = &digits[..count - 1];
    let check = digits[count - 1];
    ci_check_digit(body) == Some(check)
}

fn ci_boundaries_ok(chars: &[char], start: usize, end: usize) -> bool {
    if let Some(prev) = prev_char(chars, start) {
        if is_word_char(prev) || prev == '.' || prev == '-' {
            return false;
        }
    }
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) || next == '-' {
            return false;
        }
        // Allow a sentence-ending period, but reject a decimal continuation.
        if next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return false;
        }
    }
    true
}

/// Whether `text` (e.g. `1.234.567-2` or `12345672`) is one valid Uruguayan
/// CI with a correct check digit.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one accepted CI candidate.
pub fn is_valid_ci(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() {
        return false;
    }
    match parse_ci_candidate(&chars, 0) {
        Some((end, digits, count)) => end == chars.len() && ci_digits_valid(&digits, count),
        None => false,
    }
}

const CI_LABELS: &[&str] = &[
    "cédula de identidad",
    "cedula de identidad",
    "cédula",
    "cedula",
    "c.i.",
    "c.i",
    "ci",
];

/// Whether an explicit CI label immediately precedes char index `i`,
/// allowing whitespace, `:`, `#`, `N°`, and `Nº` in the gap.
fn has_ci_label(chars: &[char], i: usize) -> bool {
    const WINDOW: usize = 64;
    let start = i.saturating_sub(WINDOW);
    let lower: Vec<char> = chars[start..i]
        .iter()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let mut end = lower.len();

    loop {
        while end > 0 && lower[end - 1].is_whitespace() {
            end -= 1;
        }
        if end == 0 {
            break;
        }
        match lower[end - 1] {
            ':' | '#' => {
                end -= 1;
            }
            '°' | 'º' => {
                end -= 1;
                if end > 0 && lower[end - 1] == 'n' {
                    end -= 1;
                }
            }
            _ => break,
        }
    }

    for label in CI_LABELS {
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

fn match_ci(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' || prev == '-' {
            return None;
        }
    }
    let (end, digits, count) = parse_ci_candidate(chars, i)?;
    if !ci_boundaries_ok(chars, i, end) {
        return None;
    }
    if ci_digits_valid(&digits, count) && has_ci_label(chars, i) {
        Some(end)
    } else {
        None
    }
}

/// Uruguayan Cédula de Identidad (CI) rule.
///
/// Matches 7 or 8 digits including the check digit, either plain
/// (`12345672`, `1234561`) or grouped (`1.234.567-2`, `123.456-1`), with a
/// valid Uruguayan mod-10 check digit only when immediately preceded by an
/// explicit case-insensitive label: `CI`, `C.I.`, `C.I`, `Cédula`, `Cedula`,
/// `Cédula de Identidad`, or `Cedula de Identidad`. Between label and number,
/// whitespace, `:`, `#`, and `N°` / `Nº` are allowed. Unlabelled numbers,
/// wrong check digits, longer digit runs, word-attached numbers, hyphens, and
/// decimal continuations are rejected; a sentence-ending period is allowed.
#[derive(Debug, Clone, Copy, Default)]
pub struct UruguayCiRule;

impl PiiRule for UruguayCiRule {
    fn name(&self) -> &'static str {
        "uruguay_ci"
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
            if is_ascii_digit(chars[i]) {
                if let Some(end) = match_ci(&chars, i) {
                    if end > i {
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

/// Right-to-left DGI weights for the Uruguayan RUT check digit.
pub const RUT_WEIGHTS: [u32; 11] = [4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];

/// Compute the Uruguayan RUT check digit for the first 11 digits.
///
/// `digits` is most-significant digit first and must contain exactly 11
/// decimal digits (the prefix, 6-digit sequence, and `001` suffix). The
/// weights in [`RUT_WEIGHTS`] are applied left to right and the check digit is
/// `(-sum) mod 11`.
///
/// Returns `None` when the slice does not contain exactly 11 digits, contains
/// a value > 9, or when the resulting check value is `10` (which cannot be
/// represented by a single decimal digit and therefore yields no valid RUT).
pub fn rut_check_digit(digits: &[u8; 11]) -> Option<u8> {
    let mut sum: u32 = 0;
    for (&digit, &weight) in digits.iter().zip(RUT_WEIGHTS.iter()) {
        if digit > 9 {
            return None;
        }
        sum += u32::from(digit) * weight;
    }
    let check = (11 - (sum % 11)) % 11;
    if check == 10 {
        None
    } else {
        Some(check as u8)
    }
}

/// Parse a RUT candidate starting at char index `i`.
///
/// Accepts 12 plain ASCII digits or grouped layouts `2-6-3-1` / `2-6-4`
/// separated by `-` or `.`. Returns `(end_char_index, 12_digits)`.
fn parse_rut_candidate(chars: &[char], i: usize) -> Option<(usize, [u8; 12])> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let mut digits = [0u8; 12];
    if parse_fixed_digits(chars, i, 12).is_some() {
        for (slot, &c) in digits.iter_mut().zip(chars[i..i + 12].iter()) {
            *slot = (c as u8) - b'0';
        }
        return Some((i + 12, digits));
    }

    for groups in [&[2usize, 6, 3, 1][..], &[2usize, 6, 4][..]] {
        let mut pos = i;
        let mut out_idx = 0usize;
        let mut ok = true;
        for (group_idx, &len) in groups.iter().enumerate() {
            if group_idx > 0 {
                if matches!(chars.get(pos), Some('-' | '.')) {
                    pos += 1;
                } else {
                    ok = false;
                    break;
                }
            }
            if parse_fixed_digits(chars, pos, len).is_none() {
                ok = false;
                break;
            }
            for (slot, &c) in digits[out_idx..out_idx + len]
                .iter_mut()
                .zip(chars[pos..pos + len].iter())
            {
                *slot = (c as u8) - b'0';
            }
            out_idx += len;
            pos += len;
        }
        if ok && out_idx == 12 {
            return Some((pos, digits));
        }
    }
    None
}

/// Whether 12 parsed RUT digits satisfy the DGI structure and check digit:
/// - first two digits (prefix) are `01`–`22`;
/// - digits 3–8 are not all zero;
/// - digits 9–11 are `001`;
/// - the final digit matches the mod-11 check digit.
pub fn rut_digits_valid(digits: &[u8; 12]) -> bool {
    let prefix = u16::from(digits[0]) * 10 + u16::from(digits[1]);
    if !(1..=22).contains(&prefix) {
        return false;
    }
    if digits[2..8].iter().all(|&d| d == 0) {
        return false;
    }
    if digits[8] != 0 || digits[9] != 0 || digits[10] != 1 {
        return false;
    }
    let mut body = [0u8; 11];
    body.copy_from_slice(&digits[..11]);
    rut_check_digit(&body) == Some(digits[11])
}

/// Whether `text` (e.g. `21-100342-001-7`, `21-100342-0017`, or
/// `211003420017`) is one valid Uruguayan RUT.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one accepted RUT candidate with the standard structure and check digit.
pub fn is_valid_rut(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() {
        return false;
    }
    match parse_rut_candidate(&chars, 0) {
        Some((end, digits)) => end == chars.len() && rut_digits_valid(&digits),
        None => false,
    }
}

fn match_rut(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' {
            return None;
        }
    }
    let (end, digits) = parse_rut_candidate(chars, i)?;
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) || next == '-' {
            return None;
        }
        // Allow a sentence-ending period, but reject a decimal continuation.
        if next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return None;
        }
    }
    if rut_digits_valid(&digits) {
        Some(end)
    } else {
        None
    }
}

/// Uruguayan RUT rule (12 digits, DGI structure and mod-11 validated).
///
/// Accepted forms are 12 plain digits (`211003420017`) and grouped forms with
/// `-` or `.` separators in the shapes `2-6-3-1` (`21-100342-001-7`) or
/// `2-6-4` (`21-100342-0017`, matching the common `21-123456-0012` visual
/// grouping). Numbers with an invalid structure or check digit, longer digit
/// runs, word-attached numbers, trailing hyphens, and decimal continuations
/// are rejected; a sentence-ending period is allowed.
#[derive(Debug, Clone, Copy, Default)]
pub struct UruguayRutRule;

impl PiiRule for UruguayRutRule {
    fn name(&self) -> &'static str {
        "uruguay_rut"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[RUT_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["rut"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) {
                if let Some(end) = match_rut(&chars, i) {
                    if end > i {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: RUT_TAG,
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

fn match_phone(chars: &[char], i: usize) -> Option<usize> {
    // (?<![\w+]); also prevent a '+' inside "x(+598)" from matching after the
    // parenthesized branch was rejected because the '(' touches a word.
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        if prev == '(' && chars.get(i) == Some(&'+') {
            return None;
        }
    }
    // (?:\(\+598\)|\+598)
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'9')
        && chars.get(i + 4) == Some(&'8')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'9')
        && chars.get(i + 3) == Some(&'8')
    {
        4
    } else {
        return None;
    };

    let digits_start = i + prefix_len;
    let end = consume_separated_ascii_digits(chars, digits_start, 8, is_phone_sep)?;
    let digits: Vec<char> = chars[digits_start..end]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    // National number: exactly 8 digits whose first digit is 2-9.
    if digits.len() != 8 || !matches!(digits[0], '2'..='9') {
        return None;
    }

    // Reject a word character attached directly to the final digit.
    if chars.get(end).is_some_and(|&c| is_word_char(c)) {
        return None;
    }
    // (?![ \t\-()]*\.?\d): allow a sentence-ending period, but reject a
    // trailing digit even after separators or an optional decimal point.
    let mut k = end;
    while k < chars.len() && matches!(chars[k], ' ' | '\t' | '-' | '(' | ')') {
        k += 1;
    }
    if k < chars.len() && chars[k] == '.' {
        k += 1;
    }
    if k < chars.len() && is_ascii_digit(chars[k]) {
        return None;
    }
    Some(end)
}

/// Uruguayan phone rule (`+598` / `(+598)` followed by 8 national digits).
///
/// Supports mobile (`+598 9X XXX XXX`, where `X` is any digit) and landline
/// (`+598 2 XXX XXXX`, and other national first digits `2`–`9`) forms, plain or with spaces, tabs,
/// dots, dashes, and parentheses between digits. The match span starts at
/// `+598` or `(+598)`. Newline-separated digits, other country codes,
/// national-only numbers, numbers with a first national digit outside `2`–`9`,
/// wrong national digit counts, trailing digits after separators or a decimal
/// point, numbers attached to a preceding word character or another `+`, and
/// numbers directly followed by a letter are rejected. A sentence-ending
/// period is allowed.
#[derive(Debug, Clone, Copy, Default)]
pub struct UruguayPhoneRule;

impl PiiRule for UruguayPhoneRule {
    fn name(&self) -> &'static str {
        "uruguay_phone"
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

/// The Uruguayan rule pack: CI, RUT, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(UruguayCiRule),
        Box::new(UruguayRutRule),
        Box::new(UruguayPhoneRule),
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
        Scrubber::new(vec![Box::new(UruguayCiRule)])
            .scrub(text)
            .text
    }

    fn rut_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(UruguayRutRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(UruguayPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn ci_check_digit_reference_vectors() {
        // Standard Uruguayan CI: left-pad body to 7 digits, weights
        // [2,9,8,7,6,3,4], check digit = (10 - sum % 10) % 10.
        assert_eq!(ci_check_digit(&[1, 2, 3, 4, 5, 6, 7]), Some(2));
        assert_eq!(ci_check_digit(&[9, 9, 9, 9, 9, 9, 9]), Some(9));
        assert_eq!(ci_check_digit(&[1, 1, 1, 1, 1, 1, 1]), Some(1));
        assert_eq!(ci_check_digit(&[4, 5, 6, 7, 8, 9, 0]), Some(5));
        // Legacy 6-digit body (left-padded with a zero).
        assert_eq!(ci_check_digit(&[1, 2, 3, 4, 5, 6]), Some(1));
        assert_eq!(ci_check_digit(&[0, 0, 0, 0, 0, 0, 0]), Some(0));
        assert_eq!(ci_check_digit(&[]), None);
        assert_eq!(ci_check_digit(&[1, 2, 3, 4, 5, 6, 7, 8]), None);
        assert_eq!(ci_check_digit(&[10]), None);
    }

    #[test]
    fn ci_validator_known_values() {
        for valid in [
            "1.234.567-2",
            "12345672",
            "9.999.999-9",
            "4.567.890-5",
            "123.456-1",
            "1234561",
            "  1.234.567-2  ",
        ] {
            assert!(is_valid_ci(valid), "valid={valid}");
        }
        for invalid in [
            "1.234.567-3",
            "12345673",
            "1.234.567",
            "1234567",
            "12.345.67-2",
            "123.4567-1",
            "1.234.567-2.5",
            "x12345672",
            "12345672x",
            "123456789",
            "",
        ] {
            assert!(!is_valid_ci(invalid), "invalid={invalid}");
        }
    }

    #[test]
    fn ci_labelled_positives() {
        for (text, expected) in [
            ("CI 1.234.567-2", "CI <CI>"),
            ("CI 12345672", "CI <CI>"),
            ("C.I. 1.234.567-2", "C.I. <CI>"),
            ("C.I 12345672", "C.I <CI>"),
            ("c.i. 9.999.999-9", "c.i. <CI>"),
            ("Cédula 4.567.890-5", "Cédula <CI>"),
            ("Cedula 45678905", "Cedula <CI>"),
            (
                "Cédula de Identidad 9.999.999-9",
                "Cédula de Identidad <CI>",
            ),
            ("Cedula de Identidad: 99999999", "Cedula de Identidad: <CI>"),
            (
                "CÉDULA DE IDENTIDAD N° 1.234.567-2",
                "CÉDULA DE IDENTIDAD N° <CI>",
            ),
            (
                "CEDULA DE IDENTIDAD Nº 1.234.567-2",
                "CEDULA DE IDENTIDAD Nº <CI>",
            ),
            ("Cédula # 1.234.567-2", "Cédula # <CI>"),
            ("CI#12345672", "CI#<CI>"),
            ("C.I.: 1.234.567-2", "C.I.: <CI>"),
            ("cédula:12345672", "cédula:<CI>"),
            ("CI N° 1.234.567-2", "CI N° <CI>"),
            ("CI Nº 1.234.567-2", "CI Nº <CI>"),
            ("CI\t1.234.567-2", "CI\t<CI>"),
            // Legacy 7-digit CI (6-digit body + check).
            ("CI 123.456-1", "CI <CI>"),
            ("CI 1234561", "CI <CI>"),
            // Sentence-ending period is preserved.
            ("CI 1.234.567-2.", "CI <CI>."),
            ("datos: CI 12345672. Luego", "datos: CI <CI>. Luego"),
            // Multiple labelled CIs.
            ("CI 12345672 y CI 1.234.567-2.", "CI <CI> y CI <CI>."),
        ] {
            assert_eq!(ci_scrub(text), expected, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        assert_eq!(
            ci_scrub("Presentó cédula: 1.234.567-2, fin."),
            "Presentó cédula: <CI>, fin."
        );
    }

    #[test]
    fn ci_unlabelled_and_boundary_negatives() {
        for text in [
            // Unlabelled numbers are never scrubbed.
            "1.234.567-2",
            "12345672",
            "9.999.999-9",
            "123.456-1",
            "El número 1.234.567-2 no es cédula.",
            // Check digit is verified even with a label.
            "CI 1.234.567-3",
            "CI 12345673",
            "Cédula 123.456-2",
            // Longer digit runs / malformed shapes.
            "CI 1.234.567-2x",
            "CI 1.234.567-2.5",
            "CI 1.234.567-2-3",
            "CI 1.234.567",
            "CI 1234567",
            "CI 123456789",
            "CI 1.234.567-89",
            "CI 12.345.67-2",
            "CI 12.345.678-9",
            "CI 1.234.5678-2",
            // Broken/absent label boundaries and gaps.
            "xCI 1.234.567-2",
            "XCI 12345672",
            "C.I.C 1.234.567-2",
            "C.I.1.234.567-2",
            "CI-1.234.567-2",
            "IDENTIDAD 1.234.567-2",
            "DNI 1.234.567-2",
        ] {
            assert_eq!(ci_scrub(text), text, "text={text}");
        }
    }

    #[test]
    fn rut_check_digit_reference_vectors() {
        let body = |s: &str| -> [u8; 11] {
            let mut out = [0u8; 11];
            for (slot, b) in out.iter_mut().zip(s.bytes()) {
                *slot = b - b'0';
            }
            out
        };
        // Independently verified reference vectors (python-stdnum uy.rut and
        // the GeneXus DGI algorithm published by PuntoExe):
        // weights [4,3,2,9,8,7,6,5,4,3,2], check = -sum mod 11.
        assert_eq!(rut_check_digit(&body("21100342001")), Some(7));
        assert_eq!(rut_check_digit(&body("21140634001")), Some(1));
        assert_eq!(rut_check_digit(&body("21030367001")), Some(0));
        assert_eq!(rut_check_digit(&body("21123456001")), Some(9));
        assert_eq!(rut_check_digit(&body("22000001001")), Some(1));
        assert_eq!(rut_check_digit(&body("01000001001")), Some(1));
        assert_eq!(rut_check_digit(&body("21111111001")), Some(5));
        // Check value 10 has no single-digit representation.
        assert_eq!(rut_check_digit(&body("21000090001")), None);
        assert_eq!(rut_check_digit(&body("21000160001")), None);
        assert_eq!(rut_check_digit(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10]), None);
    }

    #[test]
    fn rut_validator_known_values_and_shapes() {
        for valid in [
            "21-100342-001-7",
            "211003420017",
            "21-140634-001-1",
            "211406340011",
            "21-100342-0017",  // 2-6-4 visual grouping
            "21.100342.001.7", // dotted 2-6-3-1
            "21.100342.0017",  // dotted 2-6-4
            "21-123456-0019",
            "220000010011", // prefix 22 accepted
            "010000010011", // prefix 01 accepted
            "211111110015",
            "  21-100342-001-7  ",
        ] {
            assert!(is_valid_rut(valid), "valid={valid}");
        }
        for invalid in [
            // Wrong check digit (stdnum InvalidChecksum example 210303670014).
            "210303670014",
            "21-100342-001-8",
            "211003420018",
            // Structural errors even where the checksum matches.
            "001003420017", // prefix 00
            "230000010019", // prefix 23
            "200000000011", // six zeros in positions 3-8
            "211003420025", // suffix 002, not 001
            "211003421013", // suffix 101, not 001
            "211003420009", // suffix 000, not 001
            // Check digit would be 10, so no valid 12-digit value exists.
            "210000900010",
            // Wrong lengths / grouping.
            "21100342001",
            "2110034200170",
            "21-100342-001",
            "21-100342-001-78",
            "21--100342-001-7",
            "21-10034-001-7",
            "2 1-100342-001-7",
            "21-100342-001-7-1",
            "21-100342-001-7.5",
            "x211003420017",
            "211003420017x",
            "",
        ] {
            assert!(!is_valid_rut(invalid), "invalid={invalid}");
        }
    }

    #[test]
    fn rut_scrub_valid_and_boundaries() {
        for (text, expected) in [
            ("RUT: 21-100342-001-7.", "RUT: <RUT>."),
            ("RUT 211003420017", "RUT <RUT>"),
            ("RUT 21-100342-001-7", "RUT <RUT>"),
            ("RUT 21-100342-0017", "RUT <RUT>"),
            ("RUT 21.100342.001.7", "RUT <RUT>"),
            (
                "Contribuyente 21-140634-001-1 registrado.",
                "Contribuyente <RUT> registrado.",
            ),
            ("RUT 21-123456-0019", "RUT <RUT>"),
            ("a 211003420017 y b 211406340011.", "a <RUT> y b <RUT>."),
        ] {
            assert_eq!(rut_scrub(text), expected, "text={text}");
        }
        assert_eq!(
            rut_scrub("ñandú 211003420017, gracias"),
            "ñandú <RUT>, gracias"
        );
        for blocked in [
            "x211003420017",
            "211003420017x",
            "1211003420017",
            "2110034200170",
            "211003420017-1",
            "211003420017.5",
            ".211003420017",
            "21-100342-001-78",
            "21-100342-001-7-1",
            "21--100342-001-7",
            "21-10034-001-7",
            "2 1-100342-001-7",
            "210303670014",
            "200000000011",
            "230000010019",
            "001003420017",
        ] {
            assert_eq!(rut_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn phone_valid_mobile_and_landline_variants() {
        for phone in [
            "+598 99 123 456",
            "+59899123456",
            "(+598) 99 123 456",
            "(+598)99 123 456",
            "+598-99-123-456",
            "+598.99.123.456",
            "+598 (99) 123 456",
            "+598\t99\t123\t456",
            "+598 2 123 4567",
            "+598 2 123-4567",
            "+598 4 123 4567",
            "+598 8 123 4567",
            "(+598) 2 123 4567",
            "+59821234567",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> de lunes a viernes.",
                "phone={phone}"
            );
        }
        assert_eq!(
            phone_scrub("Celular: +598 99 123 456."),
            "Celular: <PHONE>."
        );
        assert_eq!(
            phone_scrub("Fijo: (+598) 2 123 4567, anexo 2."),
            "Fijo: <PHONE>, anexo 2."
        );
        assert_eq!(
            phone_scrub("Llame al +598 99 123 456. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
        // Multibyte prefix keeps byte spans correct.
        assert_eq!(
            phone_scrub("Teléfono: ñandú +598 99 123 456, fin."),
            "Teléfono: ñandú <PHONE>, fin."
        );
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+598 0 123 4567",   // first national digit 0
            "+598 1 123 4567",   // first national digit 1
            "+598 9 123 456",    // 7 national digits
            "+598 9 123 45678",  // 9 national digits
            "+598 99 123 456 7", // trailing digit after space
            "+598 99 123 456-7", // trailing digit after dash
            "+598 99 123 456.7", // decimal continuation
            "+598 99 123\n456",  // newline join inside number
            "+598\n99 123 456",  // newline after country code
            "+598 99 123 456x",  // word attached to final digit
            "+597 99 123 456",   // other country code
            "+5981 99 123 456",  // extra country-code digit before national
            "99 123 456",        // no country code
            "2 123 4567",        // no country code
            "+1 415 555 0100",
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+598 99 123 456",
            "++598 99 123 456",
            "x(+598) 99 123 456",
            "+(+598) 99 123 456",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(
            phone_scrub("Llame al +598 99 123 456. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["uruguay_ci", "uruguay_rut", "uruguay_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CI_TAG]);
        assert_eq!(pack[1].tags(), &[RUT_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert!(pack[0].context_labels().contains(&"ci"));
        assert!(pack[0].context_labels().contains(&"cédula"));
        assert!(pack[0].context_labels().contains(&"cedula de identidad"));
        assert_eq!(pack[1].context_labels(), &["rut"]);
        assert!(pack[2].context_labels().is_empty());

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "EMAIL", "IP", "PHONE", "RUT"]);
        for tag in [CI_TAG, EMAIL_TAG, IP_TAG, PHONE_TAG, RUT_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Correo: contacto@ejemplo.uy, ",
            "CI 1.234.567-2, RUT 21-100342-001-7, ",
            "cel +598 99 123 456, fijo (+598) 2 123 4567, ",
            "IP 192.168.0.10."
        );
        let expected = concat!(
            "Correo: <EMAIL>, ",
            "CI <CI>, RUT <RUT>, ",
            "cel <PHONE>, fijo <PHONE>, ",
            "IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(CI_TAG), 1);
        assert_eq!(first.count(RUT_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 2);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, CI_TAG, RUT_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        // Effective order: email, CI, RUT, phone, IP.
        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "uruguay_ci",
                "uruguay_rut",
                "uruguay_phone",
                "ipv4"
            ]
        );

        // Digits inside an earlier-phase replacement are invisible to later
        // phases (email containing a RUT-like local part is scrubbed as EMAIL).
        let r = scrub("Escríbeme a rut211003420017@ejemplo.uy, RUT 211003420017.");
        assert_eq!(r.text, "Escríbeme a <EMAIL>, RUT <RUT>.");
        assert_eq!(r.count(RUT_TAG), 1);
    }
}
