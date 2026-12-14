//! Dominican Republic PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`DominicanCedulaRule`] / [`is_valid_cedula`]: 11-digit Dominican cédula
//!   in formatted (`001-1234567-3`) or plain (`00112345673`) form, validated
//!   with the standard Luhn (mod-10) check digit. All-identical digit strings
//!   are rejected as placeholders.
//! - [`DominicanRncRule`] / [`is_valid_rnc`] / [`rnc_check_digit`]: 9-digit
//!   RNC in formatted (`1-01-12345-6`) or plain (`101123456`) form, validated
//!   with the DGII modulo-11 check digit over weights
//!   `[7, 9, 8, 6, 5, 4, 3, 2]` and the documented remainder-0/1 special cases.
//! - [`DominicanPhoneRule`]: `+1` / `(+1)` followed by 10 NANP digits whose
//!   area code is `809`, `829` or `849`; arbitrary `+1` numbers are rejected.
//!
//! A small number of genuine historic cédulas/RNCs are documented exceptions
//! to their checksums; those are deliberately left untouched (false
//! negatives over false positives). [`rules`] returns the pack in the intended
//! order (cédula, RNC, phone); the core engine sorts rules stably by
//! [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_luhn_valid, is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Dominican cédulas.
pub const CEDULA_TAG: &str = "CEDULA";
/// Tag emitted for scrubbed Dominican RNCs.
pub const RNC_TAG: &str = "RNC";
/// Tag emitted for scrubbed Dominican phone numbers.
pub const PHONE_TAG: &str = "PHONE";

fn all_equal_digits(digits: &[u8]) -> bool {
    digits.windows(2).all(|pair| pair[0] == pair[1])
}

fn digits_from_chars(chars: &[char]) -> Vec<u8> {
    chars
        .iter()
        .filter(|&&c| is_ascii_digit(c))
        .map(|&c| (c as u8) - b'0')
        .collect()
}

/// Parse formatted cédula `XXX-XXXXXXX-X` at char index `i`.
fn parse_cedula_formatted(chars: &[char], i: usize) -> Option<usize> {
    let mut pos = parse_fixed_digits(chars, i, 3)?;
    if chars.get(pos) != Some(&'-') {
        return None;
    }
    pos = parse_fixed_digits(chars, pos + 1, 7)?;
    if chars.get(pos) != Some(&'-') {
        return None;
    }
    parse_fixed_digits(chars, pos + 1, 1)
}

fn cedula_valid(digits: &[u8]) -> bool {
    digits.len() == 11 && !all_equal_digits(digits) && is_luhn_valid(digits)
}

/// Parse a cédula candidate at char index `i` (formatted or plain).
/// Returns `(end_char_index, checksum_valid)`.
fn match_cedula_candidate(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if let Some(end) = parse_cedula_formatted(chars, i) {
        let digits = digits_from_chars(&chars[i..end]);
        return Some((end, cedula_valid(&digits)));
    }
    let run = count_ascii_digits(chars, i);
    if run != 11 {
        return None;
    }
    let end = i + run;
    let digits = digits_from_chars(&chars[i..end]);
    Some((end, cedula_valid(&digits)))
}

/// Whether `text` (e.g. `402-2057991-2` or `40220579912`) is a Luhn-valid
/// 11-digit Dominican cédula.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one formatted or plain cédula. All-identical digit placeholders are
/// rejected.
pub fn is_valid_cedula(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(
        match_cedula_candidate(&chars, 0),
        Some((end, true)) if end == chars.len()
    )
}

fn boundary_before_ok(chars: &[char], i: usize) -> bool {
    match prev_char(chars, i) {
        Some(prev) => !is_word_char(prev) && prev != '.' && prev != '-',
        None => true,
    }
}

fn boundary_after_ok(chars: &[char], end: usize) -> bool {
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

/// Dominican cédula rule (Luhn mod-10 validated, formatted or plain).
#[derive(Debug, Clone, Copy, Default)]
pub struct DominicanCedulaRule;

impl PiiRule for DominicanCedulaRule {
    fn name(&self) -> &'static str {
        "dominican_cedula"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CEDULA_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &[
            "cédula",
            "cedula",
            "cédula de identidad",
            "cedula de identidad",
        ]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) && boundary_before_ok(&chars, i) {
                if let Some((end, accepted)) = match_cedula_candidate(&chars, i) {
                    if end > i && boundary_after_ok(&chars, end) {
                        if accepted {
                            out.push(PiiMatch {
                                start: offsets[i],
                                end: offsets[end],
                                tag: CEDULA_TAG,
                            });
                        }
                        i = end;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
}

const RNC_WEIGHTS: [u32; 8] = [7, 9, 8, 6, 5, 4, 3, 2];

/// DGII RNC check digit for the first eight digits.
///
/// Weights `[7, 9, 8, 6, 5, 4, 3, 2]` are applied left to right; let
/// `r = sum % 11`. The check digit is `2` when `r == 0`, `1` when `r == 1`,
/// and `11 - r` otherwise.
pub fn rnc_check_digit(digits: &[u8; 8]) -> u8 {
    let sum: u32 = digits
        .iter()
        .zip(RNC_WEIGHTS.iter())
        .map(|(&digit, &weight)| u32::from(digit) * weight)
        .sum();
    match sum % 11 {
        0 => 2,
        1 => 1,
        remainder => (11 - remainder) as u8,
    }
}

fn rnc_valid(digits: &[u8]) -> bool {
    if digits.len() != 9 {
        return false;
    }
    let mut body = [0u8; 8];
    body.copy_from_slice(&digits[..8]);
    if all_equal_digits(&body) {
        return false;
    }
    rnc_check_digit(&body) == digits[8]
}

/// Parse formatted RNC `X-XX-XXXXX-X` at char index `i`.
fn parse_rnc_formatted(chars: &[char], i: usize) -> Option<usize> {
    let mut pos = parse_fixed_digits(chars, i, 1)?;
    if chars.get(pos) != Some(&'-') {
        return None;
    }
    pos = parse_fixed_digits(chars, pos + 1, 2)?;
    if chars.get(pos) != Some(&'-') {
        return None;
    }
    pos = parse_fixed_digits(chars, pos + 1, 5)?;
    if chars.get(pos) != Some(&'-') {
        return None;
    }
    parse_fixed_digits(chars, pos + 1, 1)
}

/// Parse an RNC candidate at char index `i` (formatted or plain).
/// Returns `(end_char_index, checksum_valid)`.
fn match_rnc_candidate(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if let Some(end) = parse_rnc_formatted(chars, i) {
        let digits = digits_from_chars(&chars[i..end]);
        return Some((end, rnc_valid(&digits)));
    }
    let run = count_ascii_digits(chars, i);
    if run != 9 {
        return None;
    }
    let end = i + run;
    let digits = digits_from_chars(&chars[i..end]);
    Some((end, rnc_valid(&digits)))
}

/// Whether `text` (e.g. `1-01-85014-2` or `101850142`) is a valid 9-digit
/// Dominican RNC with a correct DGII check digit.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one formatted (`X-XX-XXXXX-X`) or plain RNC.
pub fn is_valid_rnc(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(
        match_rnc_candidate(&chars, 0),
        Some((end, true)) if end == chars.len()
    )
}

/// Dominican RNC rule (DGII mod-11 validated, formatted or plain).
#[derive(Debug, Clone, Copy, Default)]
pub struct DominicanRncRule;

impl PiiRule for DominicanRncRule {
    fn name(&self) -> &'static str {
        "dominican_rnc"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[RNC_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        &["rnc"]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) && boundary_before_ok(&chars, i) {
                if let Some((end, accepted)) = match_rnc_candidate(&chars, i) {
                    if end > i && boundary_after_ok(&chars, end) {
                        if accepted {
                            out.push(PiiMatch {
                                start: offsets[i],
                                end: offsets[end],
                                tag: RNC_TAG,
                            });
                        }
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

fn is_dr_area_code(digits: &[char]) -> bool {
    digits.len() >= 3
        && matches!(
            (digits[0], digits[1], digits[2]),
            ('8', '0', '9') | ('8', '2', '9') | ('8', '4', '9')
        )
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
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
        && chars.get(i + 2) == Some(&'1')
        && chars.get(i + 3) == Some(&')')
    {
        4
    } else if chars.get(i) == Some(&'+') && chars.get(i + 1) == Some(&'1') {
        2
    } else {
        return None;
    };

    let start = i + prefix_len;
    let end = consume_separated_ascii_digits(chars, start, 10, is_phone_sep)?;
    if chars.get(end).is_some_and(|&c| is_word_char(c)) {
        return Some((end, false));
    }

    let mut look = end;
    while look < chars.len() && is_phone_trailing_sep(chars[look]) {
        look += 1;
    }
    if chars.get(look) == Some(&'.') {
        look += 1;
    }
    if chars.get(look).is_some_and(|c| is_ascii_digit(*c)) {
        return Some((end, false));
    }

    let digits: Vec<char> = chars[start..end]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    let accepted = digits.len() == 10 && is_dr_area_code(&digits);
    Some((end, accepted))
}

/// Dominican phone rule (`+1` / `(+1)` plus a 10-digit NANP number whose area
/// code is `809`, `829` or `849`).
///
/// Separators are limited to spaces, tabs, dots, dashes and parentheses;
/// newlines are not allowed, and trailing digits/decimal continuations reject
/// the candidate. Arbitrary `+1` numbers with other area codes are not
/// matched.
#[derive(Debug, Clone, Copy, Default)]
pub struct DominicanPhoneRule;

impl PiiRule for DominicanPhoneRule {
    fn name(&self) -> &'static str {
        "dominican_phone"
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

/// The Dominican Republic rule pack: cédula, RNC, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(DominicanCedulaRule),
        Box::new(DominicanRncRule),
        Box::new(DominicanPhoneRule),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use limpia_pii_core::{EmailRule, Ipv4Rule, Scrubber};

    fn full_scrubber() -> Scrubber {
        let mut all: Vec<Box<dyn PiiRule>> = vec![Box::new(EmailRule)];
        all.extend(rules());
        all.push(Box::new(Ipv4Rule));
        Scrubber::new(all)
    }

    fn scrub(text: &str) -> limpia_pii_core::ScrubResult {
        full_scrubber().scrub(text)
    }

    fn cedula_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(DominicanCedulaRule)])
            .scrub(text)
            .text
    }

    fn rnc_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(DominicanRncRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(DominicanPhoneRule)])
            .scrub(text)
            .text
    }

    fn digits8(s: &str) -> [u8; 8] {
        let mut out = [0u8; 8];
        for (slot, b) in out.iter_mut().zip(s.bytes()) {
            *slot = b - b'0';
        }
        out
    }

    #[test]
    fn rnc_check_digit_hardcoded_vectors() {
        // Independently documented DGII vectors, including both special cases.
        assert_eq!(rnc_check_digit(&digits8("40150625")), 4);
        assert_eq!(rnc_check_digit(&digits8("13109819")), 3);
        assert_eq!(rnc_check_digit(&digits8("10000002")), 2); // remainder 0
        assert_eq!(rnc_check_digit(&digits8("10000008")), 1); // remainder 1
        assert_eq!(rnc_check_digit(&digits8("13050029")), 2); // remainder 0
        assert_eq!(rnc_check_digit(&digits8("10185014")), 2);
        assert_eq!(rnc_check_digit(&digits8("00000000")), 2);
    }

    #[test]
    fn cedula_valid_hardcoded_vectors() {
        for valid in [
            "402-2057991-2",
            "40220579912",
            "402-2028973-6",
            "40220289736",
            "001-1391820-5",
            "00113918205",
            "001-1234567-3",
            "00112345673",
        ] {
            assert!(is_valid_cedula(valid), "valid={valid}");
            let text = format!("Cédula: {valid}.");
            let result = scrub(&text);
            assert_eq!(result.text, "Cédula: <CEDULA>.", "valid={valid}");
            assert_eq!(result.count(CEDULA_TAG), 1, "valid={valid}");
            assert_eq!(result.count(RNC_TAG), 0, "valid={valid}");
        }
    }

    #[test]
    fn cedula_invalid_checksums_and_placeholders() {
        for invalid in [
            "402-2057991-3",
            "40220579913",
            "402-2028973-5",
            "001-1391820-6",
            "001-1234567-8", // illustrative format example, wrong check digit
            "00112345678",
            "000-0000000-0",
            "00000000000",
            "11111111111",
            "99999999999",
        ] {
            assert!(!is_valid_cedula(invalid), "invalid={invalid}");
            let text = format!("Cédula: {invalid}.");
            assert_eq!(cedula_scrub(&text), text, "invalid={invalid}");
        }
        // Wrong shapes / lengths / boundaries.
        for bad in [
            "402-205799-12",
            "402-20579911",
            "4022057991",
            "402205799123",
            "40220579912.5",
            "x40220579912",
            "40220579912x",
            "40220579912-3",
            "402.2057991.2",
            "402 2057991 2",
        ] {
            assert_eq!(cedula_scrub(bad), bad, "bad={bad}");
        }
        assert_eq!(cedula_scrub("(402-2057991-2), fin."), "(<CEDULA>), fin.");
    }

    #[test]
    fn rnc_valid_formatted_and_plain() {
        for valid in [
            "4-01-50625-4",
            "401506254",
            "1-31-09819-3",
            "131098193",
            "1-00-00002-2",
            "100000022",
            "1-00-00008-1",
            "100000081",
            "1-30-50029-2",
            "130500292",
            "1-01-85014-2",
            "101850142",
        ] {
            assert!(is_valid_rnc(valid), "valid={valid}");
            let text = format!("RNC: {valid}.");
            let result = scrub(&text);
            assert_eq!(result.text, "RNC: <RNC>.", "valid={valid}");
            assert_eq!(result.count(RNC_TAG), 1, "valid={valid}");
            assert_eq!(result.count(CEDULA_TAG), 0, "valid={valid}");
        }
    }

    #[test]
    fn rnc_invalid_checksums_and_shapes() {
        for invalid in [
            "4-01-50625-3",
            "401506253",
            "1-31-09819-2",
            "1-00-00002-3",
            "1-00-00008-2",
            "1-30-50029-3",
            "1-01-85014-1",
            "101850141",
            "1-01-8501-42",
            "10185014",
            "1018501420",
            "101850142.5",
            "x101850142",
            "101850142x",
            "101850142-1",
            "1-01-85014-2-1",
        ] {
            assert!(!is_valid_rnc(invalid), "invalid={invalid}");
            let text = format!("RNC: {invalid}.");
            assert_eq!(rnc_scrub(&text), text, "invalid={invalid}");
        }
        assert_eq!(rnc_scrub("(1-01-85014-2), fin."), "(<RNC>), fin.");
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+1 809 555 0100",
            "+18095550100",
            "+1-809-555-0100",
            "+1.809.555.0100",
            "+1 (809) 555-0100",
            "(+1) 809 555 0100",
            "(+1) 829 555 0100",
            "+1 849 555 0100",
            "+18495550100",
            "+1\t809\t555\t0100",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            let result = scrub(&text);
            assert_eq!(result.text, "Llámenos al <PHONE> hoy.", "phone={phone}");
            assert_eq!(result.count("PHONE"), 1, "phone={phone}");
        }
        assert_eq!(
            phone_scrub("Llame al +1 809 555 0100. 2 operadores."),
            "Llame al <PHONE>. 2 operadores."
        );
        let result = scrub("Llámanos: (+1) 809 555 0100, gracias.");
        assert_eq!(result.text, "Llámanos: <PHONE>, gracias.");
        assert_eq!(result.count("PHONE"), 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+1 212 555 0100",   // not a DR area code
            "+1 305 555 0100",   // not a DR area code
            "+1 808 555 0100",   // area code 808 not 809
            "+1 809 555 010",    // 9 national digits
            "+1 809 555 01000",  // 11 national digits
            "+1 809 555 0100 1", // trailing digit after separator
            "+1 809 555 0100.5", // decimal continuation
            "+1 809 555\n0100",  // newline join
            "+1\n809 555 0100",  // newline after country code
            "+53 7 123 4567",    // other country code
            "+507 200-1234",     // other country code
            "809 555 0100",      // no country code
            "1 809 555 0100",    // no plus/country prefix
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+1 809 555 0100",
            "++1 809 555 0100",
            "x(+1) 809 555 0100",
            "+(+1) 809 555 0100",
            "+11 809 555 0100",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            vec!["dominican_cedula", "dominican_rnc", "dominican_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &["CEDULA"]);
        assert_eq!(pack[1].tags(), &["RNC"]);
        assert_eq!(pack[2].tags(), &["PHONE"]);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CEDULA", "EMAIL", "IP", "PHONE", "RNC"]);
        for tag in ["CEDULA", "RNC", "PHONE", "EMAIL", "IP"] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Contacto: ana@ejemplo.do, Cédula 402-2057991-2, ",
            "RNC 1-01-85014-2, teléfono +1 809 555 0100, ",
            "móvil (+1) 829 555 0101, IP 192.168.0.1."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, Cédula <CEDULA>, ",
            "RNC <RNC>, teléfono <PHONE>, ",
            "móvil <PHONE>, IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count("EMAIL"), 1);
        assert_eq!(first.count("CEDULA"), 1);
        assert_eq!(first.count("RNC"), 1);
        assert_eq!(first.count("PHONE"), 2);
        assert_eq!(first.count("IP"), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in ["EMAIL", "CEDULA", "RNC", "PHONE", "IP"] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }
        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "dominican_cedula",
                "dominican_rnc",
                "dominican_phone",
                "ipv4"
            ]
        );
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: Cédula 001-1391820-5, RNC: 130500292, tel (+1) 849 555 0100.");
        assert_eq!(r.text, "ñandú: Cédula <CEDULA>, RNC: <RNC>, tel <PHONE>.");
        assert_eq!(r.count("CEDULA"), 1);
        assert_eq!(r.count("RNC"), 1);
        assert_eq!(r.count("PHONE"), 1);
    }
}
