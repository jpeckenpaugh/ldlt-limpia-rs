//! Ecuadorian PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`EcuadorCedulaRule`] / [`cedula_check_digit`] / [`is_valid_cedula`]:
//!   Ecuadorian natural-person cédula (10 digits) validated with the official
//!   mod-10 algorithm (coefficients `[2, 1, 2, 1, 2, 1, 2, 1, 2]`, products
//!   `>= 10` reduced by 9, check digit `(10 - sum % 10) % 10`). The first two
//!   digits must be a province code in `01..=24` and the third digit must be
//!   `0..=5` (natural persons). Accepted forms are plain `1710034065` and the
//!   conservative hyphenated form `171003406-5` (hyphen only before the check
//!   digit). No dotted grouping is accepted.
//! - [`EcuadorRucRule`]: conservative 13-digit natural-person RUC only: the
//!   first 10 digits must be a valid Ecuadorian cédula (same province, third
//!   digit and check-digit validation) and the last 3 digits are the
//!   establishment suffix, which must not be `000`. Company/public RUCs with
//!   other prefixes/check-digit schemes are intentionally not matched.
//! - [`EcuadorPhoneRule`]: `+593` or `(+593)` followed by 9 national mobile
//!   digits starting with `9`, or 8 national landline digits starting with
//!   `2`–`7` (area code + 7 local digits).
//!
//! [`rules`] returns the pack in registration order (cédula, RUC, phone); the
//! core engine orders rules stably by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char,
    parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Ecuadorian cédulas.
pub const CEDULA_TAG: &str = "CEDULA";
/// Tag emitted for scrubbed Ecuadorian RUCs.
pub const RUC_TAG: &str = "RUC";
/// Tag emitted for scrubbed Ecuadorian phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const CEDULA_COEFFICIENTS: [u8; 9] = [2, 1, 2, 1, 2, 1, 2, 1, 2];

/// Ecuadorian cédula check digit for the first nine digits.
///
/// Each payload digit is multiplied by the corresponding coefficient in
/// `[2, 1, 2, 1, 2, 1, 2, 1, 2]`; products `>= 10` have 9 subtracted. The
/// check digit is `(10 - sum % 10) % 10`.
pub fn cedula_check_digit(digits: &[u8; 9]) -> u8 {
    let mut sum = 0u32;
    for (&digit, &coefficient) in digits.iter().zip(CEDULA_COEFFICIENTS.iter()) {
        let mut product = u32::from(digit) * u32::from(coefficient);
        if product >= 10 {
            product -= 9;
        }
        sum += product;
    }
    ((10 - (sum % 10)) % 10) as u8
}

fn cedula_digits_valid(digits: &[u8; 10]) -> bool {
    let province = u32::from(digits[0]) * 10 + u32::from(digits[1]);
    if !(1..=24).contains(&province) {
        return false;
    }
    if digits[2] > 5 {
        return false;
    }
    let mut payload = [0u8; 9];
    payload.copy_from_slice(&digits[..9]);
    cedula_check_digit(&payload) == digits[9]
}

/// Whether `text`, after trimming surrounding whitespace, is exactly one valid
/// Ecuadorian cédula in plain (`1710034065`) or hyphenated
/// (`171003406-5`) form.
pub fn is_valid_cedula(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let parse_digits = |chars: &[char]| -> Option<[u8; 10]> {
        if chars.len() == 10 {
            let mut digits = [0u8; 10];
            for (slot, &c) in digits.iter_mut().zip(chars.iter()) {
                if !is_ascii_digit(c) {
                    return None;
                }
                *slot = (c as u8) - b'0';
            }
            Some(digits)
        } else if chars.len() == 11 && chars[9] == '-' {
            let mut digits = [0u8; 10];
            for (slot, &c) in digits.iter_mut().zip(chars[..9].iter()) {
                if !is_ascii_digit(c) {
                    return None;
                }
                *slot = (c as u8) - b'0';
            }
            let check = chars[10];
            if !is_ascii_digit(check) {
                return None;
            }
            digits[9] = (check as u8) - b'0';
            Some(digits)
        } else {
            None
        }
    };
    parse_digits(&chars).is_some_and(|digits| cedula_digits_valid(&digits))
}

/// Parse a cédula candidate starting at char index `i`.
/// Returns `(end_char_index, digits)` for plain or `DDDDDDDDD-D` form.
fn parse_cedula_candidate(chars: &[char], i: usize) -> Option<(usize, [u8; 10])> {
    let mut digits = [0u8; 10];
    let end = if let Some(end) = parse_fixed_digits(chars, i, 10) {
        for (slot, &c) in digits.iter_mut().zip(chars[i..end].iter()) {
            *slot = (c as u8) - b'0';
        }
        end
    } else {
        let body_end = parse_fixed_digits(chars, i, 9)?;
        if chars.get(body_end) != Some(&'-') {
            return None;
        }
        let check_end = parse_fixed_digits(chars, body_end + 1, 1)?;
        for (slot, &c) in digits.iter_mut().zip(chars[i..body_end].iter()) {
            *slot = (c as u8) - b'0';
        }
        digits[9] = (chars[body_end + 1] as u8) - b'0';
        check_end
    };
    Some((end, digits))
}

/// Boundaries shared by national identifiers: reject attachment to a word
/// character, a preceding dot/hyphen, a trailing hyphen, or a decimal
/// continuation such as `.5`.
fn national_id_boundaries_ok(chars: &[char], start: usize, end: usize) -> bool {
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

/// Ecuadorian cédula rule (10 digits, province/third-digit/mod-10 validated).
///
/// Accepted forms are plain 10 digits (`1710034065`) and the conservative
/// hyphenated form `171003406-5`. Matches attached to a word character, a
/// preceding dot or hyphen, a trailing hyphen, extra digits, or a decimal
/// continuation such as `.5` are rejected; a sentence-ending period is fine.
#[derive(Debug, Clone, Copy, Default)]
pub struct EcuadorCedulaRule;

impl PiiRule for EcuadorCedulaRule {
    fn name(&self) -> &'static str {
        "ecuador_cedula"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CEDULA_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        // Cédula labels are shared with Colombia's CC rule; declaring them
        // makes multi-country overlaps precision-first (left untouched) rather
        // than mislabeled as CC in `--pii-countries all`.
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
            if is_ascii_digit(chars[i]) {
                if let Some((end, digits)) = parse_cedula_candidate(&chars, i) {
                    if national_id_boundaries_ok(&chars, i, end) && cedula_digits_valid(&digits) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: CEDULA_TAG,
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

/// Ecuadorian RUC rule (natural-person RUC only).
///
/// Matches plain 13 digits where the first 10 digits are a valid Ecuadorian
/// cédula and the final 3-digit establishment suffix is not `000` (for
/// example `1710034065001`). This deliberately conservative scope avoids
/// misclassifying arbitrary 13-digit numbers as company RUCs; company and
/// public-sector RUCs with different check-digit schemes are not matched.
#[derive(Debug, Clone, Copy, Default)]
pub struct EcuadorRucRule;

impl PiiRule for EcuadorRucRule {
    fn name(&self) -> &'static str {
        "ecuador_ruc"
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
                if let Some(end) = parse_fixed_digits(&chars, i, 13) {
                    if national_id_boundaries_ok(&chars, i, end) {
                        let mut digits = [0u8; 10];
                        for (slot, &c) in digits.iter_mut().zip(chars[i..i + 10].iter()) {
                            *slot = (c as u8) - b'0';
                        }
                        let establishment = &chars[i + 10..end];
                        let establishment_not_zero = establishment.iter().any(|&c| c != '0');
                        if establishment_not_zero && cedula_digits_valid(&digits) {
                            out.push(PiiMatch {
                                start: offsets[i],
                                end: offsets[end],
                                tag: RUC_TAG,
                            });
                            i = end;
                            continue;
                        }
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

fn first_national_digit(chars: &[char], start: usize) -> Option<char> {
    let mut pos = start;
    while pos < chars.len() && is_phone_sep(chars[pos]) {
        pos += 1;
    }
    chars.get(pos).copied().filter(|c| is_ascii_digit(*c))
}

/// Match an Ecuadorian phone number at char index `i`.
/// Returns the end char index through the final national digit.
fn match_phone(chars: &[char], i: usize) -> Option<usize> {
    // (?<![\w+]) and never re-enter a '(+593)' candidate from its '+'.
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
        && chars.get(i + 4) == Some(&'3')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'9')
        && chars.get(i + 3) == Some(&'3')
    {
        4
    } else {
        return None;
    };

    let digits_start = i + prefix_len;
    let first = first_national_digit(chars, digits_start)?;
    let required_digits = if first == '9' {
        // Mobile: 9 national digits starting with 9.
        9
    } else if matches!(first, '2'..='7') {
        // Landline: area code 2-7 plus 7 local digits.
        8
    } else {
        return None;
    };
    let end = consume_separated_ascii_digits(chars, digits_start, required_digits, is_phone_sep)?;

    // Reject a word character immediately after the number, an extra digit
    // after optional trailing separators, and a decimal continuation (`.5`).
    if chars.get(end).is_some_and(|&c| is_word_char(c)) {
        return None;
    }
    let mut look = end;
    while look < chars.len() && is_phone_trailing_sep(chars[look]) {
        look += 1;
    }
    if chars.get(look) == Some(&'.') {
        look += 1;
    }
    if chars.get(look).is_some_and(|c| is_ascii_digit(*c)) {
        return None;
    }
    Some(end)
}

/// Ecuadorian phone number rule (`+593` / `(+593)` plus mobile or landline).
///
/// Supports:
/// - mobile `+593` + 9 national digits starting with `9`
///   (e.g. `+593 99 123 4567`), and
/// - landline `+593` + 8 national digits starting with `2`–`7`
///   (area code plus 7 local digits, e.g. `+593 2 234 5678`).
///
/// Prefix may be `+593` or `(+593)`. Between the prefix and digits, and between
/// digits, only spaces, tabs, dots, dashes and parentheses are allowed (never
/// newlines). The match span starts at `+593` / `(+593)`. A sentence-ending
/// period is allowed; extra trailing digits, decimal continuations, word
/// attachment, a preceding `+`, and other country codes are rejected.
#[derive(Debug, Clone, Copy, Default)]
pub struct EcuadorPhoneRule;

impl PiiRule for EcuadorPhoneRule {
    fn name(&self) -> &'static str {
        "ecuador_phone"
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

/// The Ecuadorian rule pack: cédula, RUC, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(EcuadorCedulaRule),
        Box::new(EcuadorRucRule),
        Box::new(EcuadorPhoneRule),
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

    fn cedula_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(EcuadorCedulaRule)])
            .scrub(text)
            .text
    }

    fn ruc_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(EcuadorRucRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(EcuadorPhoneRule)])
            .scrub(text)
            .text
    }

    /// Independent cédula check-digit implementation derived from the
    /// official rule (used only to cross-check the production function).
    fn reference_check_digit(nine: &str) -> char {
        assert_eq!(nine.len(), 9);
        let coefficients = [2u32, 1, 2, 1, 2, 1, 2, 1, 2];
        let mut sum = 0u32;
        for (c, coefficient) in nine.chars().zip(coefficients) {
            let mut product = c.to_digit(10).unwrap() * coefficient;
            if product >= 10 {
                product -= 9;
            }
            sum += product;
        }
        char::from_digit((10 - sum % 10) % 10, 10).unwrap()
    }

    #[test]
    fn cedula_check_digit_reference_vectors() {
        let payload = |s: &str| -> [u8; 9] {
            let mut out = [0u8; 9];
            for (slot, b) in out.iter_mut().zip(s.bytes()) {
                *slot = b - b'0';
            }
            out
        };
        assert_eq!(cedula_check_digit(&payload("171003406")), 5);
        assert_eq!(cedula_check_digit(&payload("010203040")), 0);
        assert_eq!(cedula_check_digit(&payload("092345678")), 4);
        assert_eq!(cedula_check_digit(&payload("241234567")), 6);
        assert_eq!(cedula_check_digit(&payload("170000000")), 1);
        for sample in ["171003406", "010203040", "092345678", "241234567"] {
            assert_eq!(
                cedula_check_digit(&payload(sample)),
                reference_check_digit(sample).to_digit(10).unwrap() as u8,
                "sample={sample}"
            );
        }
    }

    #[test]
    fn cedula_valid_hardcoded_and_generated_vectors() {
        let valid = [
            "1710034065",
            "0102030400",
            "0923456784",
            "2412345676",
            "1700000001",
        ];
        for raw in valid {
            assert!(is_valid_cedula(raw), "raw={raw}");
            assert_eq!(
                reference_check_digit(&raw[..9]),
                raw.chars().nth(9).unwrap(),
                "reference mismatch raw={raw}"
            );
            let text = format!("Cédula: {} fin.", raw);
            assert_eq!(cedula_scrub(&text), "Cédula: <CEDULA> fin.", "raw={raw}");
        }
        // Independently generated valid cédulas across provinces and third digits.
        for province in [1u32, 9, 17, 22, 24] {
            for third in 0..=5u32 {
                let nine = format!("{province:02}{third}456789");
                assert_eq!(nine.len(), 9);
                let check = reference_check_digit(&nine);
                let raw = format!("{nine}{check}");
                assert!(is_valid_cedula(&raw), "raw={raw}");
                assert_eq!(cedula_scrub(&raw), "<CEDULA>", "raw={raw}");
            }
        }
        // Hyphen only before the check digit.
        assert!(is_valid_cedula("171003406-5"));
        assert_eq!(cedula_scrub("Cédula 171003406-5."), "Cédula <CEDULA>.");
        assert_eq!(
            cedula_scrub("Cédula 171003406-5 y 010203040-0."),
            "Cédula <CEDULA> y <CEDULA>."
        );
    }

    #[test]
    fn cedula_invalid_province_third_digit_and_checksum() {
        for bad in [
            "1710034064", // wrong check digit
            "1710034066",
            "2510034065",   // province 25 invalid
            "0010034064",   // province 00 invalid
            "9910034061",   // province 99 invalid
            "1760034064",   // third digit 6 invalid (checksum itself matches)
            "1790034060",   // third digit 9 invalid
            "171003406",    // 9 digits
            "17100340650",  // 11 digits
            "17100340-65",  // hyphen in wrong position
            "171-003406-5", // extra hyphen
            "17.100.340-5", // dotted grouping not supported
            "171003406-4",  // formatted wrong check digit
        ] {
            assert!(!is_valid_cedula(bad), "bad={bad}");
            let text = format!("Cédula: {} fin.", bad);
            assert_eq!(cedula_scrub(&text), text, "bad={bad}");
        }
        // Invalid province/third digit with an independently matching checksum.
        assert_eq!(reference_check_digit("251003406"), '5');
        assert_eq!(reference_check_digit("176003406"), '4');
    }

    #[test]
    fn cedula_boundaries_and_decimals() {
        for blocked in [
            "x1710034065",
            "1710034065x",
            "11710034065",
            "17100340651",
            "1710034065-5",
            "-1710034065",
            ".1710034065",
            "1710034065.5",
            "x171003406-5",
            "171003406-5x",
            "1171003406-5",
            "171003406-5-1",
            "171003406-5.5",
        ] {
            assert_eq!(cedula_scrub(blocked), blocked, "blocked={blocked}");
        }
        // Sentence-ending period and surrounding punctuation are allowed.
        assert_eq!(cedula_scrub("(1710034065), fin."), "(<CEDULA>), fin.");
        assert_eq!(cedula_scrub("Cédula: 1710034065."), "Cédula: <CEDULA>.");
        assert_eq!(
            cedula_scrub("ñandú 1710034065, gracias"),
            "ñandú <CEDULA>, gracias"
        );
    }

    #[test]
    fn ruc_valid_natural_person_and_suffixes() {
        for ruc in [
            "1710034065001",
            "1710034065002",
            "0102030400001",
            "0923456784001",
            "2412345676100",
        ] {
            let text = format!("RUC: {ruc}.");
            let result = scrub(&text);
            assert_eq!(result.text, "RUC: <RUC>.", "ruc={ruc}");
            assert_eq!(result.count(RUC_TAG), 1);
            assert_eq!(result.count(CEDULA_TAG), 0, "ruc={ruc}");
        }
        assert_eq!(ruc_scrub("1710034065001"), "<RUC>");
    }

    #[test]
    fn ruc_invalid_and_boundaries() {
        for bad in [
            "1710034065000",  // suffix 000 rejected
            "1710034064001",  // invalid cédula check digit
            "2510034065001",  // invalid province
            "1760034064001",  // invalid third digit
            "171003406500",   // 12 digits
            "17100340650011", // 14 digits
            "1710034065001x",
            "x1710034065001",
            "11710034065001",
            "-1710034065001",
            ".1710034065001",
            "1710034065001.5",
            "1710034065001-1",
            "171003406-5001",
        ] {
            let text = format!("RUC: {bad} fin.");
            assert_eq!(ruc_scrub(&text), text, "bad={bad}");
        }
        // A 13-digit RUC is not partially scrubbed as an embedded cédula.
        assert_eq!(
            ruc_scrub("a 1710034065001 y b 0102030400001."),
            "a <RUC> y b <RUC>."
        );
        assert_eq!(
            scrub("ñandú RUC 1710034065001, gracias.").text,
            "ñandú RUC <RUC>, gracias."
        );
    }

    #[test]
    fn phone_valid_mobile_and_landline_variants() {
        for phone in [
            "+593 99 123 4567",
            "+593991234567",
            "(+593) 99 123 4567",
            "(+593)991234567",
            "+593-99-123-4567",
            "+593.99.123.4567",
            "+593 (99) 123 4567",
            "+593\t99\t123\t4567",
            "+593 2 234 5678",
            "+59322345678",
            "(+593) 2 234-5678",
            "+593 7 123 4567",
            "+593-4-123-4567",
            "+593 (6) 123 4567",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            let result = scrub(&text);
            assert_eq!(
                result.text, "Llámenos al <PHONE> de lunes a viernes.",
                "phone={phone}"
            );
            assert_eq!(result.count(PHONE_TAG), 1, "phone={phone}");
        }
        assert_eq!(
            phone_scrub("Celular: +593 99 123 4567."),
            "Celular: <PHONE>."
        );
        assert_eq!(
            phone_scrub("Fijo: (+593) 2 234 5678, anexo 2."),
            "Fijo: <PHONE>, anexo 2."
        );
        assert_eq!(
            phone_scrub("Llame al +593 99 123 4567. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
    }

    #[test]
    fn phone_negatives_and_boundaries() {
        for phone in [
            "+593 99 123 456",    // 8 mobile digits
            "+593 99 123 45678",  // 10 mobile digits
            "+593 2 234 567",     // 7 landline digits
            "+593 2 234 56789",   // 9 landline digits
            "+593 1 234 5678",    // landline must start 2-7
            "+593 8 234 5678",    // invalid national first digit
            "+593 9 234 5678",    // starts 9 but only 8 digits
            "+593 99 123\n4567",  // newline join
            "+593 99 123 4567 8", // trailing digit after separator
            "+593 99 123 4567-8",
            "+593 99 123 4567.8", // decimal continuation
            "+593 99 123 4567x",
            "+51 9 8765 4321", // other country codes
            "+57 300 123 4567",
            "+1 415 555 0100",
            "+56 9 8765 4321",
            "593 99 123 4567", // missing '+'
            "99 123 4567",
            "2 234 5678",
            "099 123 4567",
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+593 99 123 4567",
            "++593 99 123 4567",
            "x+593 99 123 4567",
            "x(+593) 99 123 4567",
            "+(+593) 99 123 4567",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn phone_span_starts_at_prefix_and_multibyte_offsets() {
        let text = "ñandú: (+593) 99 123 4567, gracias.";
        let result = Scrubber::new(vec![Box::new(EcuadorPhoneRule)]).scrub(text);
        assert_eq!(result.text, "ñandú: <PHONE>, gracias.");
        assert_eq!(result.count(PHONE_TAG), 1);

        // Span starts at '+593' / '(+593)', including the parentheses.
        let s = Scrubber::new(vec![Box::new(EcuadorPhoneRule)]);
        let raw = s.scrub("(+593) 2 234 5678");
        assert_eq!(raw.text, "<PHONE>");
        let mut out = Vec::new();
        EcuadorPhoneRule.find("(+593) 2 234 5678", &mut out);
        assert_eq!(
            out,
            vec![PiiMatch {
                start: 0,
                end: 17,
                tag: PHONE_TAG
            }]
        );
    }

    #[test]
    fn rules_pack_metadata_and_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            vec!["ecuador_cedula", "ecuador_ruc", "ecuador_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CEDULA_TAG]);
        assert_eq!(pack[1].tags(), &[RUC_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(
            pack[0].context_labels(),
            &[
                "cédula",
                "cedula",
                "cédula de identidad",
                "cedula de identidad"
            ]
        );
        assert_eq!(pack[1].context_labels(), &["ruc"]);
        assert_eq!(pack[2].context_labels(), &[] as &[&str]);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CEDULA", "EMAIL", "IP", "PHONE", "RUC"]);
        for tag in [EMAIL_TAG, CEDULA_TAG, RUC_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Correo: cedula1710034065@example.com, ",
            "Cédula 1710034065, RUC 1710034065001, ",
            "cel +593 99 123 4567, fijo (+593) 2 234 5678, ",
            "IP 192.168.0.1."
        );
        let expected = concat!(
            "Correo: <EMAIL>, ",
            "Cédula <CEDULA>, RUC <RUC>, ",
            "cel <PHONE>, fijo <PHONE>, ",
            "IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(CEDULA_TAG), 1);
        assert_eq!(first.count(RUC_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 2);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, CEDULA_TAG, RUC_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        // Effective pipeline order: email, cédula, RUC, phone, IP.
        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "ecuador_cedula",
                "ecuador_ruc",
                "ecuador_phone",
                "ipv4"
            ]
        );
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: ced 171003406-5, RUC 1710034065001, tel (+593) 99 123 4567.");
        assert_eq!(r.text, "ñandú: ced <CEDULA>, RUC <RUC>, tel <PHONE>.");
        assert_eq!(r.count(CEDULA_TAG), 1);
        assert_eq!(r.count(RUC_TAG), 1);
        assert_eq!(r.count(PHONE_TAG), 1);
    }
}
