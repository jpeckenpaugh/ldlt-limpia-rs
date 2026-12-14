//! Guatemalan PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`GuatemalaDpiRule`] / [`cui_check_digit`] / [`is_valid_cui`]:
//!   Guatemalan DPI/CUI (13 digits = 8-digit correlative + check digit +
//!   2-digit department `01`–`22` + 2-digit municipality). The check digit is
//!   the widely used RENAP community modulo-11 algorithm (weights 2..9 over
//!   the 8-digit correlative; remainder 10 has no valid check digit). RENAP
//!   does not publish a verifier algorithm officially, so this is documented
//!   as a community-standard checksum rather than an official one. Plain and
//!   `4-5-4` space/hyphen-grouped forms are accepted.
//! - [`GuatemalaNitRule`] / [`nit_check_char`] / [`is_valid_nit`]:
//!   Guatemalan NIT with the SAT modulo-11 check character (`0`–`9` or `K`),
//!   plain or with an optional hyphen before the check character. To stay
//!   precision-first, the rule matches bodies of 7–10 digits (covers classic
//!   7–8 digit NITs and post-2023 9-digit CUI-prefix NITs); the official FEL
//!   format also permits shorter legacy bodies, which are not matched.
//! - [`GuatemalaPhoneRule`]: `+502` / `(+502)` phone numbers with exactly 8
//!   national digits whose first digit is `2`–`7`.
//!
//! [`rules`] returns the country pack in registration order; the core engine
//! still sorts rules stably by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Guatemalan DPI/CUI numbers.
pub const DPI_TAG: &str = "DPI";
/// Tag emitted for scrubbed Guatemalan NITs.
pub const NIT_TAG: &str = "NIT";
/// Tag emitted for scrubbed Guatemalan phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const DPI_LABELS: &[&str] = &[
    "dpi",
    "cui",
    "cédula",
    "cedula",
    "cédula de identidad",
    "cedula de identidad",
    "documento personal de identificación",
    "documento personal de identificacion",
];
const NIT_LABELS: &[&str] = &[
    "nit",
    "número de identificación tributaria",
    "numero de identificacion tributaria",
];

const NIT_BODY_MIN: usize = 7;
const NIT_BODY_MAX: usize = 10;

// ---------------------------------------------------------------------------
// DPI / CUI
// ---------------------------------------------------------------------------

/// Compute the 9th (check) digit of a Guatemalan CUI from its 8-digit
/// correlative.
///
/// Uses the RENAP community modulo-11 rule: multiply the eight digits
/// left-to-right by weights 2..9, sum them, and take the sum modulo 11.
/// A remainder of 10 has no single-digit representation and returns `None`;
/// `None` is also returned for inputs that are not exactly 8 ASCII digits.
pub fn cui_check_digit(serial: &str) -> Option<u8> {
    let chars: Vec<char> = serial.chars().collect();
    if chars.len() != 8 || !chars.iter().all(|c| is_ascii_digit(*c)) {
        return None;
    }
    let sum: u32 = chars
        .iter()
        .enumerate()
        .map(|(i, c)| c.to_digit(10).unwrap_or(0) * (i as u32 + 2))
        .sum();
    let remainder = sum % 11;
    (remainder != 10).then_some(remainder as u8)
}

fn validate_cui_digits(digits: &[char; 13]) -> bool {
    let serial: String = digits[..8].iter().collect();
    let Some(expected) = cui_check_digit(&serial) else {
        return false;
    };
    let Some(check) = digits[8].to_digit(10) else {
        return false;
    };
    if expected as u32 != check {
        return false;
    }
    let Some(dept) = digits[9]
        .to_digit(10)
        .and_then(|tens| digits[10].to_digit(10).map(|units| tens * 10 + units))
    else {
        return false;
    };
    let Some(muni) = digits[11]
        .to_digit(10)
        .and_then(|tens| digits[12].to_digit(10).map(|units| tens * 10 + units))
    else {
        return false;
    };
    (1..=22).contains(&dept) && muni != 0
}

fn parse_cui_at(chars: &[char], start: usize) -> Option<usize> {
    // Plain 13-digit form.
    if let Some(end) = start.checked_add(13) {
        if end <= chars.len() && chars[start..end].iter().all(|c| is_ascii_digit(*c)) {
            let mut digits = ['0'; 13];
            for (slot, &c) in digits.iter_mut().zip(chars[start..end].iter()) {
                *slot = c;
            }
            if validate_cui_digits(&digits) {
                return Some(end);
            }
        }
    }

    // Formatted DPI/CUI: 4-5-4 groups with a single space or hyphen separator.
    let mut pos = start;
    let mut digits = ['0'; 13];
    let mut index = 0usize;
    for (group_index, group_len) in [4usize, 5, 4].into_iter().enumerate() {
        if group_index > 0 {
            match chars.get(pos) {
                Some(' ' | '-') => pos += 1,
                _ => return None,
            }
        }
        for _ in 0..group_len {
            let c = *chars.get(pos)?;
            if !is_ascii_digit(c) {
                return None;
            }
            digits[index] = c;
            index += 1;
            pos += 1;
        }
    }
    validate_cui_digits(&digits).then_some(pos)
}

/// Whether `text` (with optional surrounding whitespace) is a valid
/// Guatemala DPI/CUI in plain or `4-5-4` grouped form, with a valid check
/// digit and department code `01`–`22`.
pub fn is_valid_cui(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(parse_cui_at(&chars, 0), Some(end) if end == chars.len())
}

fn dpi_boundary_before(chars: &[char], i: usize) -> bool {
    prev_char(chars, i).is_none_or(|c| !is_word_char(c) && c != '-' && c != '.')
}

fn dpi_boundary_after(chars: &[char], end: usize) -> bool {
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

/// Guatemalan DPI/CUI rule (13 digits + community modulo-11 check digit).
#[derive(Debug, Clone, Copy, Default)]
pub struct GuatemalaDpiRule;

impl PiiRule for GuatemalaDpiRule {
    fn name(&self) -> &'static str {
        "guatemala_dpi"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[DPI_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        DPI_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        if text.len() < 13 {
            return;
        }
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) && dpi_boundary_before(&chars, i) {
                if let Some(end) = parse_cui_at(&chars, i) {
                    if dpi_boundary_after(&chars, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: DPI_TAG,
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
// NIT
// ---------------------------------------------------------------------------

/// Compute the Guatemala NIT check character for `body` (the digits before
/// the check character).
///
/// Weights 2, 3, 4, ... are applied from the rightmost body digit; the check
/// value is `(11 - sum % 11) % 11`, with `10` represented as `K`. Returns
/// `None` for an empty body or non-digit characters.
pub fn nit_check_char(body: &str) -> Option<char> {
    let bytes = body.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sum: u32 = bytes
        .iter()
        .rev()
        .enumerate()
        .map(|(index, b)| u32::from(*b - b'0') * (index as u32 + 2))
        .sum();
    let check = (11 - (sum % 11)) % 11;
    if check == 10 {
        Some('K')
    } else {
        char::from_digit(check, 10)
    }
}

fn nit_check_matches(body: &[char], given: char) -> bool {
    let body_text: String = body.iter().collect();
    nit_check_char(&body_text).is_some_and(|expected| given.to_ascii_uppercase() == expected)
}

fn parse_nit_at(chars: &[char], start: usize) -> Option<usize> {
    let run = count_ascii_digits(chars, start);
    if run < NIT_BODY_MIN {
        return None;
    }
    let after_run = start + run;

    // Body followed by a hyphen and a single check character.
    if chars.get(after_run) == Some(&'-') {
        if run > NIT_BODY_MAX {
            return None;
        }
        let check = *chars.get(after_run + 1)?;
        if !(is_ascii_digit(check) || check == 'K' || check == 'k') {
            return None;
        }
        return nit_check_matches(&chars[start..after_run], check).then_some(after_run + 2);
    }

    // Plain body followed directly by the letter K.
    if run <= NIT_BODY_MAX {
        if let Some(&check) = chars.get(after_run) {
            if (check == 'K' || check == 'k') && nit_check_matches(&chars[start..after_run], check)
            {
                return Some(after_run + 1);
            }
        }
    }

    // Plain all-digit form: the last digit of an 8..=11 digit run is the check
    // digit and the preceding 7..=10 digits are the body.
    if (NIT_BODY_MIN + 1..=NIT_BODY_MAX + 1).contains(&run) {
        let body_len = run - 1;
        let check = chars[start + run - 1];
        if nit_check_matches(&chars[start..start + body_len], check) {
            return Some(after_run);
        }
    }
    None
}

/// Whether `text` (with optional surrounding whitespace) is a Guatemala NIT
/// with a body of 7–10 digits and a valid check character. Plain (`12345679`)
/// and hyphenated (`1234567-9`) forms are accepted, as is a lowercase `k`.
pub fn is_valid_nit(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(parse_nit_at(&chars, 0), Some(end) if end == chars.len())
}

fn nit_boundary_before(chars: &[char], i: usize) -> bool {
    prev_char(chars, i).is_none_or(|c| !is_word_char(c) && c != '-' && c != '.')
}

fn nit_boundary_after(chars: &[char], end: usize) -> bool {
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

/// Guatemala NIT rule (modulo-11 check character validated).
#[derive(Debug, Clone, Copy, Default)]
pub struct GuatemalaNitRule;

impl PiiRule for GuatemalaNitRule {
    fn name(&self) -> &'static str {
        "guatemala_nit"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[NIT_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        NIT_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        if text.len() < NIT_BODY_MIN + 1 {
            return;
        }
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) && nit_boundary_before(&chars, i) {
                if let Some(end) = parse_nit_at(&chars, i) {
                    if nit_boundary_after(&chars, end) {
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

// ---------------------------------------------------------------------------
// Phone
// ---------------------------------------------------------------------------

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
        && chars.get(i + 4) == Some(&'2')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'0')
        && chars.get(i + 3) == Some(&'2')
    {
        Some(4)
    } else {
        None
    }
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' || prev == '(' {
            return None;
        }
    }
    let prefix_len = phone_prefix_len(chars, i)?;
    let start = i + prefix_len;
    let after = consume_separated_ascii_digits(chars, start, 8, is_phone_sep)?;
    let digits: Vec<char> = chars[i..after]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    if digits.len() != 11 || !matches!(digits[3], '2'..='7') {
        return Some((after, false));
    }
    if chars.get(after).is_some_and(|&next| is_word_char(next)) {
        return Some((after, false));
    }
    let mut look = after;
    while look < chars.len() && is_phone_trailing_sep(chars[look]) {
        look += 1;
    }
    if chars.get(look) == Some(&'.') {
        look += 1;
    }
    if chars.get(look).is_some_and(|c| is_ascii_digit(*c)) {
        return Some((after, false));
    }
    Some((after, true))
}

/// Guatemala phone rule (`+502` / `(+502)` plus 8 national digits).
///
/// The first national digit must be `2`–`7`. Spaces, tabs, dots, dashes and
/// parentheses are allowed as separators (never newlines).
#[derive(Debug, Clone, Copy, Default)]
pub struct GuatemalaPhoneRule;

impl PiiRule for GuatemalaPhoneRule {
    fn name(&self) -> &'static str {
        "guatemala_phone"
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

/// The Guatemalan rule pack: DPI/CUI, NIT, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(GuatemalaDpiRule),
        Box::new(GuatemalaNitRule),
        Box::new(GuatemalaPhoneRule),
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

    fn dpi_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(GuatemalaDpiRule)])
            .scrub(text)
            .text
    }

    fn nit_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(GuatemalaNitRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(GuatemalaPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn cui_check_digit_reference_vectors() {
        // Hardcoded from independent RENAP mod-11 calculations.
        assert_eq!(cui_check_digit("12345678"), Some(9));
        assert_eq!(cui_check_digit("19241185"), Some(3));
        assert_eq!(cui_check_digit("87654321"), Some(2));
        assert_eq!(cui_check_digit("10293847"), Some(4));
        assert_eq!(cui_check_digit("76543210"), Some(2));
        assert_eq!(cui_check_digit("10000001"), Some(0));
        assert_eq!(cui_check_digit("99999999"), Some(0));
        // Remainder 10 has no valid single-digit check value.
        assert_eq!(cui_check_digit("10000007"), None);
        assert_eq!(cui_check_digit("1234567"), None);
        assert_eq!(cui_check_digit("1234567a"), None);
        assert_eq!(cui_check_digit(""), None);
    }

    #[test]
    fn cui_valid_vectors_plain_and_formatted() {
        for cui in [
            "1234567890101",
            "1924118530114",
            "8765432122217",
            "1029384741305",
            "7654321020924",
            "1000000100101",
        ] {
            assert!(is_valid_cui(cui), "cui={cui}");
            let text = format!("DPI: {cui}, fin.");
            assert_eq!(dpi_scrub(&text), "DPI: <DPI>, fin.", "cui={cui}");
            assert_eq!(dpi_scrub(cui), "<DPI>", "cui={cui}");
        }
        for grouped in [
            "1234 56789 0101",
            "1234-56789-0101",
            "8765 43212 2217",
            "1924 11853 0114",
            "1000 00010 0101",
        ] {
            assert!(is_valid_cui(grouped), "grouped={grouped}");
            let text = format!("DPI: {grouped}, fin.");
            assert_eq!(dpi_scrub(&text), "DPI: <DPI>, fin.", "grouped={grouped}");
        }
        assert_eq!(
            dpi_scrub("Titular 1234 56789 0101 y suplente 1924118530114."),
            "Titular <DPI> y suplente <DPI>."
        );
        assert!(is_valid_cui("  1234 56789 0101  "));
    }

    #[test]
    fn cui_invalid_and_boundaries() {
        for invalid in [
            "1234567880101",  // wrong check digit
            "5486270650101",  // wrong check digit (known invalid example)
            "1000000700101",  // remainder-10 serial has no valid check digit
            "1234567892301",  // department 23 does not exist
            "1234567890001",  // department 00
            "1234567890100",  // municipality 00
            "123456789010",   // 12 digits
            "12345678901012", // 14 digits
            "1234 5678 90101",
            "1234 567890101",
            "1234--56789-0101",
            "1234 56789 0101x",
            "x1234567890101",
            "11234567890101",
        ] {
            assert!(!is_valid_cui(invalid), "invalid={invalid}");
            let text = format!("DPI: {invalid} fin");
            assert_eq!(dpi_scrub(&text), text, "invalid={invalid}");
        }
        assert_eq!(dpi_scrub("Ver 1234567890101.5"), "Ver 1234567890101.5");
        assert_eq!(dpi_scrub("(1234 56789 0101)."), "(<DPI>).");
        assert_eq!(dpi_scrub("x1234 56789 0101"), "x1234 56789 0101");
        assert_eq!(dpi_scrub("1234 56789 0101x"), "1234 56789 0101x");
    }

    #[test]
    fn nit_check_char_reference_vectors() {
        assert_eq!(nit_check_char("3602978"), Some('5'));
        assert_eq!(nit_check_char("1234567"), Some('9'));
        assert_eq!(nit_check_char("10021019"), Some('8'));
        assert_eq!(nit_check_char("123456789"), Some('K'));
        assert_eq!(nit_check_char("1234567890"), Some('9'));
        assert_eq!(nit_check_char("9876543210"), Some('K'));
        assert_eq!(nit_check_char("1000000000"), Some('0'));
        assert_eq!(nit_check_char("123465"), Some('K'));
        assert_eq!(nit_check_char(""), None);
        assert_eq!(nit_check_char("12345a"), None);
        assert_eq!(nit_check_char(" 1234567"), None);
    }

    #[test]
    fn nit_valid_vectors_plain_hyphenated_and_lowercase() {
        for nit in [
            "1234567-9",
            "12345679",
            "3602978-5",
            "36029785",
            "10021019-8",
            "100210198",
            "123456789-K",
            "123456789K",
            "1234567890-9",
            "12345678909",
            "9876543210-K",
            "9876543210K",
            "1000000000-0",
            "10000000000",
            "100210198-0",
            "1002101980",
        ] {
            assert!(is_valid_nit(nit), "nit={nit}");
            let text = format!("NIT: {nit}, fin.");
            assert_eq!(nit_scrub(&text), "NIT: <NIT>, fin.", "nit={nit}");
            assert_eq!(nit_scrub(nit), "<NIT>", "nit={nit}");
        }
        assert!(is_valid_nit("123456789-k"));
        assert_eq!(nit_scrub("123456789-k"), "<NIT>");
        assert_eq!(
            nit_scrub("Empresa NIT: 3602978-5 y socio 10021019-8."),
            "Empresa NIT: <NIT> y socio <NIT>."
        );
        assert_eq!(nit_scrub("NIT 100210198."), "NIT <NIT>.");
    }

    #[test]
    fn nit_invalid_and_boundaries() {
        for invalid in [
            "3602978-6",     // wrong check digit
            "10021019-9",    // wrong check digit
            "1234567-8",     // wrong check digit
            "8977112-0",     // standard checksum failure vector
            "123456789-1",   // wrong K check
            "9876543210-0",  // wrong K check
            "123465-K",      // 6-digit legacy body excluded for precision
            "1234567",       // missing check character
            "12345678901-1", // 11-digit body
            "123456789012",  // 12-digit run
            "1234567-KK",
            "1234567--9",
            "x10021019-8",
            "10021019-8x",
            "10021019-8-1",
            "10021019-8.5",
            "1002101981", // 10-digit run: body 9 -> check expected differs
        ] {
            assert!(!is_valid_nit(invalid), "invalid={invalid}");
            let text = format!("NIT: {invalid} fin");
            assert_eq!(nit_scrub(&text), text, "invalid={invalid}");
        }
        // A 13-digit CUI must not be picked up as a NIT.
        assert_eq!(nit_scrub("1234567890101"), "1234567890101");
        assert_eq!(nit_scrub("NIT 10021019-8."), "NIT <NIT>.");
        assert_eq!(nit_scrub("NIT 10021019-8.5"), "NIT 10021019-8.5");
    }

    #[test]
    fn phone_valid_formats() {
        for phone in [
            "+502 2345 6789",
            "+50223456789",
            "(+502) 2345 6789",
            "+502-2345-6789",
            "+502.2345.6789",
            "+502\t2345\t6789",
            "+502 5123 4567",
            "+502 7123 4567",
            "+502 3333 4444",
            "(+502) 7123 4567",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> hoy.",
                "phone={phone}"
            );
        }
        assert_eq!(phone_scrub("Tel: +502 2345 6789."), "Tel: <PHONE>.");
        assert_eq!(
            phone_scrub("Llame al +502 2345 6789. 2 operadores."),
            "Llame al <PHONE>. 2 operadores."
        );
        assert_eq!(
            phone_scrub("Fijo (+502) 2345 6789, anexo 2."),
            "Fijo <PHONE>, anexo 2."
        );
    }

    #[test]
    fn phone_negatives_and_boundaries() {
        for phone in [
            "+502 1234 5678",  // first national digit 1
            "+502 8123 4567",  // first national digit 8
            "+502 9123 4567",  // first national digit 9
            "+502 0123 4567",  // first national digit 0
            "+502 2345 678",   // 7 national digits
            "+502 2345 67890", // 9 national digits
            "+502 2345\n6789", // newline join
            "+502 2345 6789 0",
            "+502 2345 6789-0",
            "+502 2345 6789.5",
            "+502 2345 6789x",
            "+503 2345 6789", // other country code
            "+501 2345 6789",
            "+1 415 555 0100",
            "2345 6789", // no country code
        ] {
            let text = format!("Número: {phone}.");
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+502 2345 6789",
            "++502 2345 6789",
            "x(+502) 2345 6789",
            "+(+502) 2345 6789",
            "x+502 2345 6789",
            "((+502) 2345 6789",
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
            vec!["guatemala_dpi", "guatemala_nit", "guatemala_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[DPI_TAG]);
        assert_eq!(pack[1].tags(), &[NIT_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(pack[0].context_labels(), DPI_LABELS);
        assert_eq!(pack[1].context_labels(), NIT_LABELS);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["DPI", "EMAIL", "IP", "NIT", "PHONE"]);
        for tag in [DPI_TAG, NIT_TAG, PHONE_TAG, EMAIL_TAG, IP_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Contacto: ana@ejemplo.gt, DPI 1234 56789 0101, ",
            "NIT 3602978-5, tel (+502) 2345 6789, ",
            "IP 192.168.0.1 y DPI inválido 5486270650101."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, DPI <DPI>, ",
            "NIT <NIT>, tel <PHONE>, ",
            "IP <IP> y DPI inválido 5486270650101."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(DPI_TAG), 1);
        assert_eq!(first.count(NIT_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 1);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, DPI_TAG, NIT_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "guatemala_dpi",
                "guatemala_nit",
                "guatemala_phone",
                "ipv4"
            ]
        );
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: DPI 1234 56789 0101, NIT 10021019-8, tel +502 5123 4567.");
        assert_eq!(r.text, "ñandú: DPI <DPI>, NIT <NIT>, tel <PHONE>.");
        assert_eq!(r.count(DPI_TAG), 1);
        assert_eq!(r.count(NIT_TAG), 1);
        assert_eq!(r.count(PHONE_TAG), 1);
    }
}
