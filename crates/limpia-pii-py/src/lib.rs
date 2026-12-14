//! Paraguayan PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`ParaguayRucRule`] / [`ruc_check_digit`] / [`is_valid_ruc`]: Paraguayan
//!   RUC validated with the DNIT modulo-11 check digit (weights 2 through 11
//!   from the right, restarting at 2 after 11). Supported bases are 6 to 8
//!   digits, giving 7 to 9 total digits including the check digit. Both the
//!   hyphenated `BASE-DV` form (`80012345-0`) and the plain form
//!   (`800123450`) are accepted; all-identical bases (for example
//!   `000000-0` or `111111-6`) are rejected.
//! - [`ParaguayCiRule`]: 7-8 digit Paraguayan Cédula de Identidad, plain
//!   (`1234567`, `12345678`) or dot-grouped (`1.234.567`, `12.345.678`),
//!   **only** when immediately preceded by an explicit label (`CI`, `C.I.`,
//!   `C.I`, `Cédula`, `Cedula`, `Cédula de Identidad`,
//!   `Cedula de Identidad`) with an optional whitespace / `:` / `#` / `N°` /
//!   `Nº` gap.
//! - [`ParaguayPhoneRule`]: `+595` or `(+595)` followed by either 9 national
//!   mobile digits starting with `9`, or 8 national landline digits starting
//!   with `2`-`7`.
//!
//! [`rules`] returns the pack in the intended order (CI, RUC, phone); the core
//! engine still orders rules by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Paraguayan Cédula de Identidad numbers.
pub const CI_TAG: &str = "CI";
/// Tag emitted for scrubbed Paraguayan RUCs.
pub const RUC_TAG: &str = "RUC";
/// Tag emitted for scrubbed Paraguayan phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// Compute the Paraguayan DNIT modulo-11 check digit for a RUC base.
///
/// `base_digits` is most-significant digit first. Weights start at `2` on the
/// rightmost base digit and increase by one up to `11`, then wrap back to `2`.
/// Let `r = sum % 11`; the check digit is `11 - r` when `r > 1`, otherwise `0`
/// (so both remainder `0` and remainder `1` yield `0`).
///
/// Returns `None` for an empty slice, more than 8 digits, or a digit > 9.
pub fn ruc_check_digit(base_digits: &[u8]) -> Option<u8> {
    if base_digits.is_empty() || base_digits.len() > 8 {
        return None;
    }
    let mut total: u32 = 0;
    let mut weight: u32 = 2;
    for &digit in base_digits.iter().rev() {
        if digit > 9 {
            return None;
        }
        total += u32::from(digit) * weight;
        weight = if weight == 11 { 2 } else { weight + 1 };
    }
    let remainder = total % 11;
    Some(if remainder > 1 {
        (11 - remainder) as u8
    } else {
        0
    })
}

fn digits_from_chars(chars: &[char]) -> Vec<u8> {
    chars
        .iter()
        .filter(|&&c| is_ascii_digit(c))
        .map(|&c| (c as u8) - b'0')
        .collect()
}

/// Parse a RUC candidate at char index `i`.
///
/// Accepted shapes:
/// - hyphenated `BASE-DV` where `BASE` is 6-8 plain digits and `DV` is one
///   digit (7-9 digits total);
/// - plain `BASE_DV` with 7-9 digits total (the last digit is the check digit).
///
/// Returns `(end_char_index, all_digits_including_check)`.
fn parse_ruc_candidate(chars: &[char], i: usize) -> Option<(usize, Vec<u8>)> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let run = count_ascii_digits(chars, i);

    // Hyphenated: 6-8 base digits, '-', exactly one check digit.
    if (6..=8).contains(&run)
        && chars.get(i + run) == Some(&'-')
        && chars.get(i + run + 1).is_some_and(|c| is_ascii_digit(*c))
    {
        let end = i + run + 2;
        let mut digits = digits_from_chars(&chars[i..i + run]);
        digits.push((chars[i + run + 1] as u8) - b'0');
        return Some((end, digits));
    }

    // Plain: 7-9 digits including the trailing check digit.
    if (7..=9).contains(&run) {
        let end = i + run;
        return Some((end, digits_from_chars(&chars[i..end])));
    }

    None
}

fn ruc_boundaries_ok(chars: &[char], start: usize, end: usize) -> bool {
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

/// Evaluate a RUC candidate at char index `i`, returning `(end, valid)` when
/// the shape and surrounding boundaries match.
fn match_ruc(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let (end, digits) = parse_ruc_candidate(chars, i)?;
    if !ruc_boundaries_ok(chars, i, end) {
        return None;
    }
    let (base, check) = digits.split_at(digits.len() - 1);
    // Reject nonsensical all-identical bases (000000, 111111, ...).
    if base.iter().all(|&d| d == base[0]) {
        return Some((end, false));
    }
    let valid = ruc_check_digit(base) == Some(check[0]);
    Some((end, valid))
}

/// Whether `text` (e.g. `80012345-0`, `800123450`, `3535123-3`) is one valid
/// Paraguayan RUC with a correct DNIT check digit.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one accepted 7-9 digit RUC candidate.
pub fn is_valid_ruc(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() {
        return false;
    }
    matches!(
        match_ruc(&chars, 0),
        Some((end, true)) if end == chars.len()
    )
}

/// Paraguayan RUC rule (DNIT modulo-11 validated).
///
/// Accepted forms are `BASE-DV` (6-8 base digits, hyphen, one check digit)
/// and plain 7-9 digits (the last digit is the check digit). Boundaries reject
/// attachment to word characters or hyphens, and decimal continuations such as
/// `.5`; a sentence-ending period is preserved. All-identical bases are
/// rejected.
#[derive(Debug, Clone, Copy, Default)]
pub struct ParaguayRucRule;

impl PiiRule for ParaguayRucRule {
    fn name(&self) -> &'static str {
        "paraguay_ruc"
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
                if let Some((end, accepted)) = match_ruc(&chars, i) {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: RUC_TAG,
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

const CI_LABELS: &[&str] = &[
    "cédula de identidad",
    "cedula de identidad",
    "cédula",
    "cedula",
    "c.i.",
    "c.i",
    "ci",
];

/// Skip the permitted separator gap between a CI label and its number:
/// whitespace, `:`, `#`, and `N°` / `Nº` tokens.
fn skip_ci_gap_backwards(chars: &[char], start: usize) -> usize {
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

fn has_ci_label(chars: &[char], digit_start: usize) -> bool {
    const WINDOW: usize = 64;
    let start = digit_start.saturating_sub(WINDOW);
    let lower: Vec<char> = chars[start..digit_start]
        .iter()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let end = skip_ci_gap_backwards(&lower, lower.len());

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

/// Parse a CI candidate at char index `i`: 7-8 plain digits or dot-grouped
/// `d.ddd.ddd` / `dd.ddd.ddd`. Returns the end char index.
fn parse_ci_candidate(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let run = count_ascii_digits(chars, i);
    if run == 7 || run == 8 {
        return Some(i + run);
    }
    if (run == 1 || run == 2) && chars.get(i + run) == Some(&'.') {
        let g1_start = i + run + 1;
        let g1_end = parse_fixed_digits(chars, g1_start, 3)?;
        if chars.get(g1_end) != Some(&'.') {
            return None;
        }
        let g2_start = g1_end + 1;
        let g2_end = parse_fixed_digits(chars, g2_start, 3)?;
        return Some(g2_end);
    }
    None
}

fn ci_boundary_after_ok(chars: &[char], end: usize) -> bool {
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) {
            return false;
        }
        if matches!(next, '.' | '-') && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return false;
        }
    }
    true
}

/// Paraguayan Cédula de Identidad (CI) rule, gated on an explicit preceding
/// label.
///
/// Matches 7-8 plain digits (`1234567`, `12345678`) or dot-grouped
/// `d.ddd.ddd` / `dd.ddd.ddd` (`1.234.567`, `12.345.678`) only when
/// immediately preceded by a case-insensitive label: `CI`, `C.I.`, `C.I`,
/// `Cédula`, `Cedula`, `Cédula de Identidad`, or `Cedula de Identidad`.
/// Between label and number only whitespace, `:`, `#`, and an optional `N°` /
/// `Nº` token are allowed. Unlabelled numbers are never scrubbed.
#[derive(Debug, Clone, Copy, Default)]
pub struct ParaguayCiRule;

impl PiiRule for ParaguayCiRule {
    fn name(&self) -> &'static str {
        "paraguay_ci"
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
                if let Some(end) = parse_ci_candidate(&chars, i) {
                    if ci_boundary_after_ok(&chars, end) && has_ci_label(&chars, i) {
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

/// Match a Paraguayan phone number at char index `i`; returns end char index.
fn match_phone(chars: &[char], i: usize) -> Option<usize> {
    // (?<![\w+]); also prevent matching the bare '+595' inside a parenthesized
    // form that was rejected because the '(' was attached to a word or '+'.
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        if prev == '(' && chars.get(i) == Some(&'+') {
            return None;
        }
    }
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'9')
        && chars.get(i + 4) == Some(&'5')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'9')
        && chars.get(i + 3) == Some(&'5')
    {
        4
    } else {
        return None;
    };

    let digits_start = i + prefix_len;

    // Mobile: 9 national digits starting with 9.
    if let Some(end) = consume_separated_ascii_digits(chars, digits_start, 9, is_phone_sep) {
        let digits = digits_from_chars(&chars[digits_start..end]);
        if digits.len() == 9 && digits[0] == 9 && phone_lookahead_ok(chars, end) {
            return Some(end);
        }
    }

    // Landline: 8 national digits starting with 2-7.
    if let Some(end) = consume_separated_ascii_digits(chars, digits_start, 8, is_phone_sep) {
        let digits = digits_from_chars(&chars[digits_start..end]);
        if digits.len() == 8 && matches!(digits[0], 2..=7) && phone_lookahead_ok(chars, end) {
            return Some(end);
        }
    }

    None
}

/// Paraguayan phone rule (`+595` / `(+595)` with mobile or landline).
///
/// Supports:
/// - mobile: `+595` + 9 national digits starting with `9`
///   (e.g. `+595 981 123 456`);
/// - landline: `+595` + 8 national digits starting with `2`-`7`
///   (e.g. `+595 21 234 5678` or `+595 71 234 567`).
///
/// The prefix may be `+595` or `(+595)`. Between the prefix and digits, and
/// between digits, only spaces, tabs, dots, dashes and parentheses are allowed
/// (no newlines). A sentence-ending period is allowed after the number.
/// Numbers attached to a preceding word character or another `+`, numbers
/// with an extra trailing digit (even after separators or a decimal point),
/// other country codes, and national-only numbers without `+595` are not
/// matched.
#[derive(Debug, Clone, Copy, Default)]
pub struct ParaguayPhoneRule;

impl PiiRule for ParaguayPhoneRule {
    fn name(&self) -> &'static str {
        "paraguay_phone"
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

/// The Paraguayan rule pack: CI, RUC, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(ParaguayCiRule),
        Box::new(ParaguayRucRule),
        Box::new(ParaguayPhoneRule),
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
        Scrubber::new(vec![Box::new(ParaguayCiRule)])
            .scrub(text)
            .text
    }

    fn ruc_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(ParaguayRucRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(ParaguayPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn ruc_check_digit_reference_vectors() {
        // Independently computed with the DNIT modulo-11 formula: weights 2..11
        // from the right, dv = remainder > 1 ? 11 - remainder : 0.
        let vectors: &[(&str, u8)] = &[
            ("80009735", 1),
            ("80012345", 0), // remainder 1 -> 0
            ("80028061", 0), // remainder 0 or 1 edge branch
            ("80137559", 2),
            ("44444401", 7),
            ("3535123", 3),
            ("3967140", 2),
            ("1946520", 3),
            ("1234567", 9),
            ("12345678", 9),
            ("123456", 0), // remainder 0 -> 0
            ("654321", 9),
            ("800001", 8),
            ("99999999", 0),
            ("111111", 6), // checksum-valid but rejected by the rule as all-identical
        ];
        for &(base, expected) in vectors {
            let digits: Vec<u8> = base.bytes().map(|b| b - b'0').collect();
            assert_eq!(ruc_check_digit(&digits), Some(expected), "base={base}");
        }
        assert_eq!(ruc_check_digit(&[]), None);
        assert_eq!(ruc_check_digit(&[1, 2, 3, 4, 5, 6, 7, 8, 9]), None);
        assert_eq!(ruc_check_digit(&[10]), None);
    }

    #[test]
    fn ruc_valid_formatted_and_plain() {
        for valid in [
            "80009735-1",
            "80012345-0",
            "80137559-2",
            "44444401-7",
            "3535123-3",
            "3967140-2",
            "1946520-3",
            "123456-0",
            "654321-9",
            // Plain forms (7, 8 and 9 total digits).
            "800097351",
            "800123450",
            "80012345",
            "801375592",
            "444444017",
            "35351233",
            "39671402",
            "19465203",
            "1234560",
            "6543219",
        ] {
            let text = format!("RUC: {valid}.",);
            assert_eq!(ruc_scrub(&text), "RUC: <RUC>.", "valid={valid}");
            assert!(is_valid_ruc(valid), "valid={valid}");
            assert!(is_valid_ruc(&format!("  {valid}  ")), "valid={valid}");
        }
        // Sentence-ending period is preserved; comma/colon contexts work.
        assert_eq!(
            ruc_scrub("Contribuyente 80012345-0, vigente."),
            "Contribuyente <RUC>, vigente."
        );
        assert_eq!(ruc_scrub("800123450."), "<RUC>.");
        // Multibyte prefix keeps byte spans correct.
        assert_eq!(
            ruc_scrub("ñandú 80009735-1, gracias"),
            "ñandú <RUC>, gracias"
        );
    }

    #[test]
    fn ruc_invalid_vectors_and_shapes() {
        for invalid in [
            // Wrong check digits.
            "80009735-2",
            "80012345-1",
            "80137559-3",
            "44444401-8",
            "3535123-4",
            "3967140-3",
            "123456-1",
            "800097352",
            "800123451",
            "801375593",
            "444444018",
            // All-identical bases are rejected even when the checksum matches.
            "000000-0",
            "0000000",
            "111111-6",
            "1111116",
            "999999-0",
            "9999990",
            // Wrong lengths / shapes.
            "12345-4",
            "1234567-9-1",
            "80012345-",
            "8001234567",
            "80012345678",
            "800123456790",
            "800.123.45-0",
            "80012345-0-1",
            "80012345-0x",
            "x80012345-0",
            "80012345-0.5",
            "-80012345-0",
        ] {
            let text = format!("folio {invalid} fin");
            assert_eq!(ruc_scrub(&text), text, "invalid={invalid}");
            assert!(!is_valid_ruc(invalid), "invalid={invalid}");
        }
        // Plain candidate inside a longer digit run is not scrubbed.
        assert_eq!(ruc_scrub("x8001234500y"), "x8001234500y");
        assert_eq!(ruc_scrub("8001234500"), "8001234500");
    }

    #[test]
    fn ci_labelled_positives() {
        for (text, expected) in [
            ("CI 1234567", "CI <CI>"),
            ("CI 12345678", "CI <CI>"),
            ("CI: 12.345.678", "CI: <CI>"),
            ("CI:12345678", "CI:<CI>"),
            ("ci 1.234.567", "ci <CI>"),
            ("Ci 12.345.678", "Ci <CI>"),
            ("C.I. 12.345.678", "C.I. <CI>"),
            ("C.I 12.345.678", "C.I <CI>"),
            ("c.i. 1.234.567", "c.i. <CI>"),
            ("C.I.: 12.345.678", "C.I.: <CI>"),
            ("Cédula 12.345.678", "Cédula <CI>"),
            ("Cedula 12345678", "Cedula <CI>"),
            ("CÉDULA: 1.234.567", "CÉDULA: <CI>"),
            ("Cédula de Identidad 12.345.678", "Cédula de Identidad <CI>"),
            (
                "Cedula de Identidad N° 1.234.567",
                "Cedula de Identidad N° <CI>",
            ),
            (
                "CÉDULA DE IDENTIDAD Nº 12345678",
                "CÉDULA DE IDENTIDAD Nº <CI>",
            ),
            (
                "Cedula de Identidad # 12.345.678",
                "Cedula de Identidad # <CI>",
            ),
            ("CI N° 12345678", "CI N° <CI>"),
            ("CI Nº 12.345.678", "CI Nº <CI>"),
            ("CI #12345678", "CI #<CI>"),
            ("CI\t12345678", "CI\t<CI>"),
            ("datos: CI 12.345.678.", "datos: CI <CI>."),
            ("CI 12.345.678. Luego", "CI <CI>. Luego"),
            ("CI 1234567 y CI 1.234.567.", "CI <CI> y CI <CI>."),
            // 7-digit dotted and 8-digit plain are both supported.
            ("CI 1.234.567", "CI <CI>"),
        ] {
            assert_eq!(ci_scrub(text), expected, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        assert_eq!(
            ci_scrub("Presentó cédula: 12.345.678, fin."),
            "Presentó cédula: <CI>, fin."
        );
    }

    #[test]
    fn ci_unlabelled_negatives_and_boundaries() {
        for text in [
            "1234567",
            "12345678",
            "12.345.678",
            "1.234.567",
            "Código 12345678",
            "DNI 12345678",
            "Número de documento 12.345.678",
            "CI 123456",
            "CI 123456789",
            "CI 1234567890",
            "CI123456789",
            "CI 12345678x",
            "CI 12.345.6789",
            "CI 12.345.678.9",
            "CI 12.345.678.1",
            "CI 123.456.78",
            "CI 1.23.4567",
            "CI 1.234.5678",
            "CI 12.345.678-9",
            "xDni 12345678",
            "xCI 12345678",
            "p.C.I. 12345678",
            "CIVIL 12345678",
            "CI: 12345678.5",
            // Label-like prefixes inside longer words or with broken labels.
            "Cédulas 12345678",
            "C.I.C 12345678",
            "C.C. 12345678",
            // Unlabelled dotted number in a sentence.
            "folio 12.345.678 fin",
        ] {
            assert_eq!(ci_scrub(text), text, "text={text}");
        }
        // Malformed grouping is not partially scrubbed.
        assert_eq!(ci_scrub("CI 123.4567"), "CI 123.4567");
        assert_eq!(ci_scrub("CI 12.3456.78"), "CI 12.3456.78");
    }

    #[test]
    fn phone_valid_mobile_and_landline_variants() {
        for phone in [
            "+595 981 123 456",
            "+595981123456",
            "(+595) 981 123 456",
            "+595-981-123-456",
            "+595.981.123.456",
            "+595 (981) 123 456",
            "+595\t981\t123\t456",
            "+595 21 234 567",
            "+59521234567",
            "(+595) 21 234 567",
            "+595 (21) 234-567",
            "+595-21-234-567",
            "+595.21.234.567",
            "+595 71 234 567",
            "+595 61 234 567",
            "+595 31 234 567",
            "+595 41 234 567",
            "+595 51 234 567",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> de lunes a viernes.",
                "phone={phone}"
            );
        }
        assert_eq!(
            phone_scrub("Celular: +595 981 123 456."),
            "Celular: <PHONE>."
        );
        assert_eq!(
            phone_scrub("Fijo: (+595) 21 234 567, anexo 2."),
            "Fijo: <PHONE>, anexo 2."
        );
        assert_eq!(
            phone_scrub("Llámanos: (+595) 981 123 456, gracias."),
            "Llámanos: <PHONE>, gracias."
        );
        // Sentence-ending period followed by another number is accepted.
        assert_eq!(
            phone_scrub("Llame al +595 981 123 456. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+595 981 123 45",    // 8 mobile digits
            "+595 981 123 4567",  // 10 mobile digits
            "+595 981 123 45 67", // extra digit after separator
            "+595 2 234 567",     // 7 landline digits
            "+595 21 234 56789",  // 10 digits starting with 2
            "+595 2112345678",    // 10 landline digits
            "+595 8 7654 3210",   // landline cannot start with 8
            "+595 9 7654 321",    // 8 digits starting with 9 (mobile needs 9)
            "+595 1 234 5678",    // landline cannot start with 1
            "+595 0 234 5678",    // landline cannot start with 0
            "+595 981 123\n456",  // newline join
            "+595\n981 123 456",  // newline after prefix
            "+595 981 123 456 9", // trailing digit after separator
            "+595 981 123 456-9",
            "+595 981 123 456.5",
            "+594 981 123 456",  // other country code
            "+598 981 123 456",  // other country code
            "+56 9 8765 4321",   // other country code
            "981 123 456",       // no country code
            "21 234 5678",       // no country code
            "+595 981 123 456x", // trailing word char
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+595 981 123 456",
            "++595 981 123 456",
            "x(+595) 981 123 456",
            "+(+595) 981 123 456",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
        // Rejected longer number is left whole; a subsequent valid phone is
        // still scrubbed.
        let mixed = "fax +595 21 234 567 9 y celular +595 981 123 456.";
        assert_eq!(
            phone_scrub(mixed),
            "fax +595 21 234 567 9 y celular <PHONE>."
        );
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["paraguay_ci", "paraguay_ruc", "paraguay_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CI_TAG]);
        assert_eq!(pack[1].tags(), &[RUC_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(pack[0].context_labels(), CI_LABELS);
        assert_eq!(pack[1].context_labels(), &["ruc"]);
        assert_eq!(pack[2].context_labels(), &[] as &[&str]);
        assert_eq!(CI_TAG, "CI");
        assert_eq!(RUC_TAG, "RUC");
        assert_eq!(PHONE_TAG, "PHONE");

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "EMAIL", "IP", "PHONE", "RUC"]);
        for tag in ["EMAIL", "CI", "RUC", "PHONE", "IP"] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Correo: ana.ruc800123450@ejemplo.py, ",
            "CI 12.345.678, RUC 80012345-0, ",
            "tel +595 981 123 456, IP 192.168.1.10, ",
            "fijo (+595) 21 234 567."
        );
        let expected = concat!(
            "Correo: <EMAIL>, ",
            "CI <CI>, RUC <RUC>, ",
            "tel <PHONE>, IP <IP>, ",
            "fijo <PHONE>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(CI_TAG), 1);
        assert_eq!(first.count(RUC_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 2);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, CI_TAG, RUC_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        // Effective order in the pipeline: email, CI, RUC, phone, IP.
        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "paraguay_ci",
                "paraguay_ruc",
                "paraguay_phone",
                "ipv4"
            ]
        );
    }

    #[test]
    fn ci_and_ruc_same_phase_overlap_resolution() {
        // A plain 7-digit CI (`3535123`) can also look like a valid 7-digit
        // RUC (`3` base `535123`? no) -- use a value that is a valid RUC
        // plain form as well to verify context-label disambiguation.
        // Base 123456 -> DV 0, so plain RUC 1234560 is 7 digits; it is also a
        // valid CI shape. With `CI` label it must be tagged CI.
        let r = scrub("CI 1234560");
        assert_eq!(r.text, "CI <CI>");
        assert_eq!(r.count(CI_TAG), 1);
        assert_eq!(r.count(RUC_TAG), 0);

        // With `RUC` label the same digits are tagged RUC.
        let r = scrub("RUC 1234560");
        assert_eq!(r.text, "RUC <RUC>");
        assert_eq!(r.count(RUC_TAG), 1);
        assert_eq!(r.count(CI_TAG), 0);
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: Cédula 12.345.678, tel (+595) 981 123 456, RUC 80009735-1.");
        assert_eq!(r.text, "ñandú: Cédula <CI>, tel <PHONE>, RUC <RUC>.");
        assert_eq!(r.count(CI_TAG), 1);
        assert_eq!(r.count(PHONE_TAG), 1);
        assert_eq!(r.count(RUC_TAG), 1);
    }
}
