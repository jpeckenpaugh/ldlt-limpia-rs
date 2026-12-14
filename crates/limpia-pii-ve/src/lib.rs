//! Venezuelan PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`VenezuelaCiRule`]: Venezuelan Cédula de Identidad with a `V`/`E`
//!   prefix (formatted or plain, 6–9 digits) or, when unprefixed, only after an
//!   explicit label such as `C.I.`, `CI`, `Cédula` or `Cédula de Identidad`.
//! - [`VenezuelaRifRule`]: Venezuelan RIF (tax identifier) with letter from
//!   `{J, V, E, P, G}`, 8 base digits and a modulo-11 check digit.
//! - [`VenezuelaPhoneRule`]: `+58` / `(+58)` phones with 10 national digits
//!   starting with `2` (landline) or `4` (mobile).
//!
//! [`rules`] returns the pack in registration order; the core engine still
//! sorts the rules stably by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Venezuelan cédula numbers.
pub const CI_TAG: &str = "CI";
/// Tag emitted for scrubbed Venezuelan RIF numbers.
pub const RIF_TAG: &str = "RIF";
/// Tag emitted for scrubbed Venezuelan phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const CI_LABELS: &[&str] = &[
    "ci",
    "c.i.",
    "c.i",
    "cedula",
    "cédula",
    "cedula de identidad",
    "cédula de identidad",
];

// ---------------------------------------------------------------------------
// RIF validation
// ---------------------------------------------------------------------------

/// Numeric value assigned to the leading RIF classification letter.
///
/// `V` = 4, `E` = 8, `J` = 12, `P` = 16, `G` = 20. This is the SENIAT
/// convention equivalent to multiplying the letter index (V=1, E=2, J=3,
/// P=4, G=5) by 4. Case-insensitive.
pub fn rif_letter_value(letter: char) -> Option<u32> {
    match letter.to_ascii_uppercase() {
        'V' => Some(4),
        'E' => Some(8),
        'J' => Some(12),
        'P' => Some(16),
        'G' => Some(20),
        _ => None,
    }
}

fn compute_rif_check_digit(letter_value: u32, digits: &[u8; 8]) -> u8 {
    const WEIGHTS: [u32; 8] = [3, 2, 7, 6, 5, 4, 3, 2];
    let mut sum = letter_value;
    for (&digit, &weight) in digits.iter().zip(WEIGHTS.iter()) {
        sum += u32::from(digit) * weight;
    }
    match sum % 11 {
        0 | 1 => 0,
        remainder => (11 - remainder) as u8,
    }
}

/// Venezuelan RIF modulo-11 check digit.
///
/// `letter` is the classification letter (`J`, `V`, `E`, `P` or `G`,
/// case-insensitive) and `digits` are the eight base digits (0–9 each).
/// Returns `None` for an invalid letter or non-decimal digit.
///
/// Formula:
/// 1. `S = letter_value + sum(digit[i] * weight[i])` for `i = 0..8`, with
///    weights `[3, 2, 7, 6, 5, 4, 3, 2]` and letter values
///    `V=4, E=8, J=12, P=16, G=20`.
/// 2. Let `r = S % 11`.
/// 3. The check digit is `0` when `r` is `0` or `1` (because `11 - r` is
///    `11` or `10`, not a single decimal digit), otherwise `11 - r`.
///
/// Example: `J` + `30468971` gives `S = 12 + 172 = 184`, `184 % 11 = 8`,
/// check digit `11 - 8 = 3` (`J-30468971-3`).
pub fn rif_check_digit(letter: char, digits: &[u8; 8]) -> Option<u8> {
    let value = rif_letter_value(letter)?;
    if digits.iter().any(|&digit| digit > 9) {
        return None;
    }
    Some(compute_rif_check_digit(value, digits))
}

fn is_rif_sep(c: char) -> bool {
    matches!(c, '-' | '.' | ' ')
}

/// Parse a RIF candidate starting at char index `i`.
/// Returns `(end_char_index, check_digit_valid)` when the shape is
/// `letter + optional separators + 9 digits`.
fn parse_rif_candidate(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let letter_value = rif_letter_value(*chars.get(i)?)?;
    let mut pos = i + 1;
    let mut digits = [0u8; 9];
    for slot in digits.iter_mut() {
        if pos < chars.len() && is_rif_sep(chars[pos]) {
            pos += 1;
        }
        let &c = chars.get(pos)?;
        if !is_ascii_digit(c) {
            return None;
        }
        *slot = (c as u8) - b'0';
        pos += 1;
    }
    let base: [u8; 8] = digits[..8].try_into().expect("slice is eight bytes");
    let expected = compute_rif_check_digit(letter_value, &base);
    Some((pos, expected == digits[8]))
}

fn rif_boundaries_ok(chars: &[char], start: usize, end: usize) -> bool {
    if let Some(prev) = prev_char(chars, start) {
        if is_word_char(prev) || prev == '.' {
            return false;
        }
    }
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

fn rif_valid_end(chars: &[char], i: usize) -> Option<usize> {
    let (end, valid) = parse_rif_candidate(chars, i)?;
    if valid && rif_boundaries_ok(chars, i, end) {
        Some(end)
    } else {
        None
    }
}

/// Whether `text` (e.g. `J-30468971-3` or `J304689713`) is a single valid
/// Venezuelan RIF. Leading/trailing whitespace is ignored; lowercase letters
/// are accepted; separators `-`, `.` and space are allowed between the letter
/// and digits and between digits.
pub fn is_valid_rif(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(
        parse_rif_candidate(&chars, 0),
        Some((end, true)) if end == chars.len()
    )
}

// ---------------------------------------------------------------------------
// Cédula de Identidad
// ---------------------------------------------------------------------------

/// Skip the permitted separator gap between a CI label and its number:
/// whitespace, `:`, `#`, and `N°` / `Nº` tokens.
fn skip_label_gap_backwards(chars: &[char], start: usize) -> usize {
    let mut j = start;
    loop {
        let before = j;
        while j > 0 && chars[j - 1].is_whitespace() {
            j -= 1;
        }
        if j > 0 && matches!(chars[j - 1], ':' | '#') {
            j -= 1;
            continue;
        }
        if j > 0 && matches!(chars[j - 1], '°' | 'º') {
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

fn has_ci_label_before(chars: &[char], start: usize) -> bool {
    let j = skip_label_gap_backwards(chars, start);
    for label in CI_LABELS {
        let label_chars: Vec<char> = label.chars().collect();
        if j < label_chars.len() {
            continue;
        }
        let label_start = j - label_chars.len();
        let segment: String = chars[label_start..j].iter().collect();
        if segment.to_lowercase() != label.to_lowercase() {
            continue;
        }
        if let Some(prev) = prev_char(chars, label_start) {
            if is_word_char(prev) || prev == '.' {
                continue;
            }
        }
        return true;
    }
    false
}

/// Parse a 6–9 digit CI number (plain or dot-grouped thousands) starting at
/// char index `start`. Returns `(end_char_index, digit_count)`.
fn parse_ci_number(chars: &[char], start: usize) -> Option<(usize, usize)> {
    let run = count_ascii_digits(chars, start);
    if run == 0 {
        return None;
    }
    let next_is_dot_digit = chars.get(start + run) == Some(&'.')
        && chars
            .get(start + run + 1)
            .is_some_and(|c| is_ascii_digit(*c));
    if next_is_dot_digit {
        if run > 3 {
            return None;
        }
        let mut total = run;
        let mut pos = start + run;
        while chars.get(pos) == Some(&'.')
            && chars.get(pos + 1).is_some_and(|c| is_ascii_digit(*c))
        {
            let group_end = parse_fixed_digits(chars, pos + 1, 3)?;
            if chars.get(group_end).is_some_and(|c| is_ascii_digit(*c)) {
                return None;
            }
            total += 3;
            pos = group_end;
        }
        (6..=9).contains(&total).then_some((pos, total))
    } else {
        (6..=9).contains(&run).then_some((start + run, run))
    }
}

fn ci_boundary_after(chars: &[char], end: usize) -> bool {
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

/// Venezuelan Cédula de Identidad rule.
///
/// Accepted forms:
/// - Prefixed `V`/`E` (case-insensitive), followed by an optional single
///   `.`, `-` or space and 6–9 digits, plain (`V12345678`) or dot-grouped
///   (`V-12.345.678`, `E-1.234.567`).
/// - Unprefixed 6–9 digit numbers (plain or dot-grouped) only when immediately
///   preceded by a context label: `CI`, `C.I.`, `C.I`, `Cédula`, `Cedula`,
///   `Cédula de Identidad` or `Cedula de Identidad` (case-insensitive, with
///   optional whitespace, `:`, `#`, `N°`/`Nº` between label and number).
///
/// A prefixed candidate that is actually a valid RIF (for example
/// `V123456781`) is left to [`VenezuelaRifRule`] unless the CI label is
/// present, avoiding same-phase ambiguity for overlapping `V`/`E` forms.
#[derive(Debug, Clone, Copy, Default)]
pub struct VenezuelaCiRule;

impl PiiRule for VenezuelaCiRule {
    fn name(&self) -> &'static str {
        "venezuela_ci"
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
            let c = chars[i];
            let is_prefix = matches!(c.to_ascii_uppercase(), 'V' | 'E');
            if is_prefix {
                let prev_ok = prev_char(&chars, i).is_none_or(|prev| !is_word_char(prev));
                if prev_ok {
                    let mut num_start = i + 1;
                    if chars
                        .get(num_start)
                        .is_some_and(|&sep| matches!(sep, '.' | '-' | ' '))
                    {
                        num_start += 1;
                    }
                    if let Some((end, _)) = parse_ci_number(&chars, num_start) {
                        let labelled = has_ci_label_before(&chars, i);
                        let overlaps_valid_rif = rif_valid_end(&chars, i).is_some();
                        if ci_boundary_after(&chars, end)
                            && (!overlaps_valid_rif || labelled)
                        {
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
            } else if is_ascii_digit(c) && has_ci_label_before(&chars, i) {
                if let Some((end, _)) = parse_ci_number(&chars, i) {
                    if ci_boundary_after(&chars, end) {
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

// ---------------------------------------------------------------------------
// RIF rule
// ---------------------------------------------------------------------------

/// Venezuelan RIF rule (`J`/`V`/`E`/`P`/`G` + 8 digits + modulo-11 check
/// digit, case-insensitive letter, plain or formatted with optional `-`, `.`
/// or space separators).
#[derive(Debug, Clone, Copy, Default)]
pub struct VenezuelaRifRule;

impl PiiRule for VenezuelaRifRule {
    fn name(&self) -> &'static str {
        "venezuela_rif"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[RIF_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["rif"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some(end) = rif_valid_end(&chars, i) {
                out.push(PiiMatch {
                    start: offsets[i],
                    end: offsets[end],
                    tag: RIF_TAG,
                });
                i = end;
                continue;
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

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        // Do not match "+58" inside a rejected "(+58)" whose "(" was attached
        // to a word character.
        if prev == '(' && chars.get(i) == Some(&'+') {
            return None;
        }
    }
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'8')
        && chars.get(i + 4) == Some(&')')
    {
        5
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'8')
    {
        3
    } else {
        return None;
    };

    let digits_start = i + prefix_len;
    let after_digits = consume_separated_ascii_digits(chars, digits_start, 10, is_phone_sep)?;
    let digits: Vec<char> = chars[digits_start..after_digits]
        .iter()
        .copied()
        .filter(|&c| is_ascii_digit(c))
        .collect();
    if digits.len() != 10 || !matches!(digits[0], '2' | '4') {
        return None;
    }

    // Reject a further word char or any extra digit after optional trailing
    // separators and a single sentence-ending period.
    if chars
        .get(after_digits)
        .is_some_and(|&next| is_word_char(next))
    {
        return Some((after_digits, false));
    }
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

/// Venezuelan phone rule (`+58` / `(+58)` plus 10 national digits).
///
/// The first national digit must be `2` (landline, `2xx` + 7 digits) or `4`
/// (mobile, `4xx` + 7 digits). Spaces, tabs, dots, dashes and parentheses are
/// allowed between prefix and digits and between digits (no newlines).
/// Numbers attached to a preceding word character or another `+`, numbers
/// with other country codes, and numbers with a trailing extra digit (even
/// after separators or a decimal point) are rejected.
#[derive(Debug, Clone, Copy, Default)]
pub struct VenezuelaPhoneRule;

impl PiiRule for VenezuelaPhoneRule {
    fn name(&self) -> &'static str {
        "venezuela_phone"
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

/// The Venezuelan rule pack: CI, RIF, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(VenezuelaCiRule),
        Box::new(VenezuelaRifRule),
        Box::new(VenezuelaPhoneRule),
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
        Scrubber::new(vec![Box::new(VenezuelaCiRule)])
            .scrub(text)
            .text
    }

    fn rif_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(VenezuelaRifRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(VenezuelaPhoneRule)])
            .scrub(text)
            .text
    }

    fn body_bytes(s: &str) -> [u8; 8] {
        let mut out = [0u8; 8];
        for (slot, b) in out.iter_mut().zip(s.bytes()) {
            *slot = b - b'0';
        }
        out
    }

    #[test]
    fn rif_check_digit_reference_vectors() {
        // Independently computed from the SENIAT modulo-11 formula documented
        // on `rif_check_digit`.
        assert_eq!(rif_check_digit('V', &body_bytes("05892464")), Some(0));
        assert_eq!(rif_check_digit('E', &body_bytes("12345678")), Some(8));
        assert_eq!(rif_check_digit('J', &body_bytes("07013380")), Some(5));
        assert_eq!(rif_check_digit('J', &body_bytes("30468971")), Some(3));
        assert_eq!(rif_check_digit('P', &body_bytes("01234567")), Some(0));
        assert_eq!(rif_check_digit('G', &body_bytes("20000041")), Some(4));
        assert_eq!(rif_check_digit('V', &body_bytes("12345678")), Some(1));
        assert_eq!(rif_check_digit('J', &body_bytes("12345678")), Some(4));
        assert_eq!(rif_check_digit('E', &body_bytes("00000000")), Some(3));
        assert_eq!(rif_check_digit('P', &body_bytes("99999999")), Some(4));
        // Case-insensitive letter.
        assert_eq!(rif_check_digit('j', &body_bytes("30468971")), Some(3));
        assert_eq!(rif_check_digit('p', &body_bytes("01234567")), Some(0));
        // Remainders 0 and 1 both map to check digit 0.
        assert_eq!(rif_check_digit('V', &body_bytes("00000009")), Some(0));
        assert_eq!(rif_check_digit('V', &body_bytes("00000004")), Some(0));
        assert_eq!(rif_check_digit('E', &body_bytes("00000007")), Some(0));
        assert_eq!(rif_check_digit('E', &body_bytes("00000002")), Some(0));
        assert_eq!(rif_check_digit('J', &body_bytes("00000005")), Some(0));
        assert_eq!(rif_check_digit('J', &body_bytes("00000000")), Some(0));
        assert_eq!(rif_check_digit('P', &body_bytes("00000003")), Some(0));
        assert_eq!(rif_check_digit('P', &body_bytes("00000009")), Some(0));
        assert_eq!(rif_check_digit('G', &body_bytes("00000001")), Some(0));
        assert_eq!(rif_check_digit('G', &body_bytes("00000007")), Some(0));
        // Invalid letter or non-decimal digit.
        assert_eq!(rif_check_digit('C', &body_bytes("12345678")), None);
        assert_eq!(rif_check_digit('X', &body_bytes("12345678")), None);
        let mut bad = body_bytes("12345678");
        bad[3] = 10;
        assert_eq!(rif_check_digit('J', &bad), None);
    }

    #[test]
    fn rif_valid_vectors_all_letters_formatted_and_plain() {
        for rif in [
            "V-05892464-0",
            "E-12345678-8",
            "J-07013380-5",
            "J-30468971-3",
            "P-01234567-0",
            "G-20000041-4",
            "V-12345678-1",
            "J-12345678-4",
            "J-00000005-0",
            "V-00000004-0",
            "P-00000003-0",
            "G-00000007-0",
        ] {
            let text = format!("RIF: {rif}, fin.");
            assert_eq!(rif_scrub(&text), "RIF: <RIF>, fin.", "rif={rif}");
            assert!(is_valid_rif(rif), "rif={rif}");
            let plain = rif.replace('-', "");
            assert_eq!(rif_scrub(&plain), "<RIF>", "plain={plain}");
            assert!(is_valid_rif(&plain), "plain={plain}");
        }
        // Plain, lowercase letter, dotted/space groupings.
        for rif in [
            "j304689713",
            "J304689713",
            "J-30.468.971-3",
            "J.30.468.971.3",
            "J 30468971 3",
            "j-12345678-4",
            "V 05892464 0",
            "E.12345678.8",
            "g-20000041-4",
        ] {
            assert_eq!(rif_scrub(rif), "<RIF>", "rif={rif}");
            assert!(is_valid_rif(rif), "rif={rif}");
        }
        assert_eq!(
            rif_scrub("RIF de la empresa: J-07013380-5."),
            "RIF de la empresa: <RIF>."
        );
        // Sentence-ending period is allowed, decimal continuation is not.
        assert_eq!(
            rif_scrub("Código J304689713, gracias."),
            "Código <RIF>, gracias."
        );
    }

    #[test]
    fn rif_invalid_checksums_letters_and_boundaries() {
        for invalid in [
            "J-30468971-4",
            "J-30468971-9",
            "J304689714",
            "V-05892464-1",
            "E-12345678-9",
            "P-01234567-1",
            "G-20000041-0",
            "J-12345678-3",
            "V-00000004-1",
            "C-30468971-3", // invalid letter C for this rule
            "I-30468971-3",
            "X-12345678-4",
            "J-3046897-3",   // 7 base digits
            "J-304689713-0", // extra group
            "J--30468971-3",
            "J-30468971-", // missing check digit
            "J304689713x",
            "xJ304689713",
            "1J304689713",
            "J304689713.5",
            "J304689713-1",
            "JJ304689713",
        ] {
            let text = format!("RIF: {invalid} fin");
            assert_eq!(rif_scrub(&text), text, "invalid={invalid}");
            assert!(!is_valid_rif(invalid), "invalid={invalid}");
        }
        assert!(is_valid_rif("  J-30468971-3  "));
        assert!(!is_valid_rif("J-30468971-3 x"));
        assert!(!is_valid_rif(""));
        assert_eq!(rif_scrub("ñandú J-30468971-3."), "ñandú <RIF>.");
    }

    #[test]
    fn ci_prefixed_valid_forms() {
        for ci in [
            "V-12.345.678",
            "E-12.345.678",
            "V12345678",
            "E12345678",
            "V-123456",
            "E-1.234.567",
            "V-123.456",
            "V12.345.678",
            "V 12.345.678",
            "V.12.345.678",
            "v-12.345.678",
            "e-12.345.678",
            "v12345678",
            "V123456789",
            "V-123.456.789",
        ] {
            let text = format!("Cédula: {ci}, fin.");
            let out = ci_scrub(&text);
            assert_eq!(out, "Cédula: <CI>, fin.", "ci={ci}");
        }
        assert_eq!(ci_scrub("(V-12.345.678)"), "(<CI>)");
        assert_eq!(ci_scrub("E-12.345.678."), "<CI>.");
        assert_eq!(
            ci_scrub("Titular V-12.345.678 y suplente E-9.876.543."),
            "Titular <CI> y suplente <CI>."
        );
    }

    #[test]
    fn ci_context_labelled_valid_forms() {
        for (text, expected) in [
            ("CI 12345678", "CI <CI>"),
            ("CI: 12.345.678", "CI: <CI>"),
            ("C.I. 12.345.678", "C.I. <CI>"),
            ("C.I 12345678", "C.I <CI>"),
            ("c.i.: 12.345.678", "c.i.: <CI>"),
            ("C.I.12345678", "C.I.<CI>"),
            ("Cédula 12.345.678", "Cédula <CI>"),
            ("Cedula 12345678", "Cedula <CI>"),
            ("CÉDULA: 1.234.567", "CÉDULA: <CI>"),
            ("Cédula de Identidad 12.345.678", "Cédula de Identidad <CI>"),
            (
                "Cedula de Identidad N° 12345678",
                "Cedula de Identidad N° <CI>",
            ),
            (
                "CÉDULA DE IDENTIDAD Nº: 12.345.678",
                "CÉDULA DE IDENTIDAD Nº: <CI>",
            ),
            ("CI N° 1234567", "CI N° <CI>"),
            ("CI #123456789", "CI #<CI>"),
            ("CI\t12345678", "CI\t<CI>"),
            ("CI: N° 12.345.678", "CI: N° <CI>"),
            ("Su cédula es CI 12.345.678.", "Su cédula es CI <CI>."),
            ("CI: 12345678, gracias.", "CI: <CI>, gracias."),
        ] {
            assert_eq!(ci_scrub(text), expected, "text={text}");
        }
        assert_eq!(
            ci_scrub("CI 12345678 y CI 12.345.678."),
            "CI <CI> y CI <CI>."
        );
    }

    #[test]
    fn ci_unlabelled_and_invalid_negatives() {
        for bad in [
            "12345678",
            "12.345.678",
            "1.234.567",
            "123456",
            "El número 12.345.678 no es una cédula.",
            "folio 12345678",
            "precio 12345678",
            "precio 12.345.678",
            "C.I.X 12345678",
            "C.I: 12.34.567",
            "C.I: 12.345.678.9",
            "CI 12345",
            "CI 1234567890",
            "CI 12345678.9",
            "CI 12345678x",
            "CI 12345678-9",
            "CI 1234.5678",
            "CI 123.456.78",
            "CI 12345678.9",
            "ADNI 12345678",
            "C.I 12.345.678.9",
            "C.I 12.345.6780",
            "CI 1.23.456",
            "xCI 12345678",
        ] {
            assert_eq!(ci_scrub(bad), bad, "bad={bad}");
        }
        // Prefixed CI boundaries: attached to a word, trailing word char,
        // decimal continuation, trailing hyphen.
        for blocked in [
            "xV-12.345.678",
            "V-12.345.678x",
            "V-12.345.6780",
            "1V-12.345.678",
            "V-12.345.678.9",
            "V-12.345.678-9",
            "V-12345",
            "V-1234567890",
            "V12.34.567",
            "V--12.345.678",
            "VE12.345.678",
        ] {
            assert_eq!(ci_scrub(blocked), blocked, "blocked={blocked}");
        }
        assert_eq!(
            ci_scrub("folio 12.345.678 fin"),
            "folio 12.345.678 fin"
        );
    }

    #[test]
    fn ci_and_rif_overlap_resolved() {
        // V123456781 is both a 9-digit prefixed CI shape and a valid RIF
        // (V-12345678-1). Without a CI label the RIF rule wins cleanly.
        assert_eq!(rif_scrub("RIF V123456781"), "RIF <RIF>");
        assert_eq!(scrub("RIF V123456781").text, "RIF <RIF>");
        assert_eq!(scrub("RIF V123456781").count(RIF_TAG), 1);
        assert_eq!(scrub("RIF V123456781").count(CI_TAG), 0);

        // Formatted RIF with V prefix must not leak a CI match.
        assert_eq!(scrub("V-12345678-1").text, "<RIF>");
        assert_eq!(scrub("V-12345678-1").count(CI_TAG), 0);
        assert_eq!(scrub("V 12.345.678 1").text, "<RIF>");
        assert_eq!(scrub("V 12.345.678 1").count(CI_TAG), 0);

        // With an explicit CI label, the same string is disambiguated to CI
        // by the core context-label resolver.
        let labelled = scrub("C.I. V123456781");
        assert_eq!(labelled.text, "C.I. <CI>");
        assert_eq!(labelled.count(CI_TAG), 1);
        assert_eq!(labelled.count(RIF_TAG), 0);
    }

    #[test]
    fn phone_valid_landline_and_mobile_variants() {
        for phone in [
            "+58 212 123 4567",
            "+58 212-123-4567",
            "+58 2121234567",
            "+582121234567",
            "+58 (212) 123.4567",
            "+58-212-1234567",
            "+58\t212\t1234567",
            "(+58) 212 1234567",
            "(+58) 412 123 4567",
            "+58 412-1234567",
            "+584121234567",
            "+58 (416) 123-4567",
            "+58 426 123 4567",
            "+58 241 123 4567",
            "+58 271 123 4567",
            "+58 424.123.4567",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            let out = phone_scrub(&text);
            assert_eq!(out, "Llámenos al <PHONE> hoy.", "phone={phone}");
        }
        assert_eq!(
            phone_scrub("Celular: +58 412 123 4567."),
            "Celular: <PHONE>."
        );
        assert_eq!(
            phone_scrub("Fijo: (+58) 212 123 4567, anexo 2."),
            "Fijo: <PHONE>, anexo 2."
        );
        // Sentence-ending period followed by another number is fine.
        assert_eq!(
            phone_scrub("Llame al +58 212 123 4567. 2 operadores."),
            "Llame al <PHONE>. 2 operadores."
        );
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+58 212 123 456",    // 9 digits
            "+58 212 123 45678",  // 11 digits
            "+58 112 123 4567",   // first digit must be 2 or 4
            "+58 312 123 4567",
            "+58 512 123 4567",
            "+58 612 123 4567",
            "+58 212 123\n4567",  // newline join
            "+58 212 123 4567 8", // trailing digit after separator
            "+58 212 123 4567-8",
            "+58 212 123 4567.5", // decimal continuation
            "+57 212 123 4567",   // other country code
            "+54 11 1234 5678",
            "+1 415 555 0100",
            "212 123 4567",       // no country code
            "+58 212 123 4567x",
        ] {
            let text = format!("Número: {phone}.");
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+58 212 123 4567",
            "++58 212 123 4567",
            "x(+58) 212 123 4567",
            "+(+58) 212 123 4567",
            "x+58 412 123 4567",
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
            vec!["venezuela_ci", "venezuela_rif", "venezuela_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CI_TAG]);
        assert_eq!(pack[1].tags(), &[RIF_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(
            pack[0].context_labels(),
            &[
                "ci",
                "c.i.",
                "c.i",
                "cedula",
                "cédula",
                "cedula de identidad",
                "cédula de identidad"
            ]
        );
        assert_eq!(pack[1].context_labels(), &["rif"]);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "EMAIL", "IP", "PHONE", "RIF"]);
        for tag in [CI_TAG, RIF_TAG, PHONE_TAG, EMAIL_TAG, IP_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Contacto: ana@ejemplo.com, RIF J-07013380-5, ",
            "CI V-12.345.678, C.I. 1.234.567, ",
            "teléfono +58 212 123 4567, celular (+58) 412 123 4567, ",
            "IP 192.168.0.1 y RIF V123456781."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, RIF <RIF>, ",
            "CI <CI>, C.I. <CI>, ",
            "teléfono <PHONE>, celular <PHONE>, ",
            "IP <IP> y RIF <RIF>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(CI_TAG), 2);
        assert_eq!(first.count(RIF_TAG), 2);
        assert_eq!(first.count(PHONE_TAG), 2);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, CI_TAG, RIF_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "venezuela_ci",
                "venezuela_rif",
                "venezuela_phone",
                "ipv4"
            ]
        );
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: Cédula V-12.345.678, RIF J-30468971-3, tel (+58) 412 123 4567.");
        assert_eq!(r.text, "ñandú: Cédula <CI>, RIF <RIF>, tel <PHONE>.");
        assert_eq!(r.count(CI_TAG), 1);
        assert_eq!(r.count(RIF_TAG), 1);
        assert_eq!(r.count(PHONE_TAG), 1);
    }
}
