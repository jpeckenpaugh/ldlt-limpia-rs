//! Chilean PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`RutRule`] / [`rut_check_digit`] / [`is_valid_rut`]: Chilean RUT with
//!   modulo-11 check digit, in dotted (`12.345.678-5`) or plain (`12345678-5`)
//!   form. Invalid check digits are left untouched.
//! - [`ChilePhoneRule`]: `+56` / `(+56)` phone numbers with 9 digits after the
//!   country code, separators allowed, and exact existing boundary guards.
//!
//! [`rules`] returns the country pack in the intended order (RUT then phone);
//! the core engine still orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Chilean RUTs.
pub const RUT_TAG: &str = "RUT";
/// Tag emitted for scrubbed Chilean phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// Chilean RUT check digit (modulo 11 with weights 2..7 from the right).
///
/// `body` is the numeric part without formatting dots or the verifier digit.
/// Returns `'0'`..`'9'` or `'K'`.
pub fn rut_check_digit(body: u64) -> char {
    let mut body = body;
    let mut total: u64 = 0;
    let mut weight: u64 = 2;
    while body > 0 {
        total += (body % 10) * weight;
        body /= 10;
        weight = if weight == 7 { 2 } else { weight + 1 };
    }
    let remainder = 11 - total % 11;
    match remainder {
        11 => '0',
        10 => 'K',
        n => char::from_digit(n as u32, 10).unwrap_or('0'),
    }
}

/// Attempt to parse a RUT body plus verifier at char index `i`.
/// Returns `(end_char_index, check_digit_valid)`.
fn try_rut_at(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // Dotted form: \d{1,2}\.\d{3}\.\d{3}
    let mut dotted_end = None;
    let digit_run = count_ascii_digits(chars, i);
    let lead_len = if digit_run >= 2 && chars.get(i + 2) == Some(&'.') {
        2
    } else if digit_run >= 1 && chars.get(i + 1) == Some(&'.') {
        1
    } else {
        0
    };
    if lead_len > 0 {
        let mut pos = i + lead_len + 1;
        if let Some(p) = parse_fixed_digits(chars, pos, 3) {
            pos = p;
            if chars.get(pos) == Some(&'.') {
                pos += 1;
                if let Some(p) = parse_fixed_digits(chars, pos, 3) {
                    dotted_end = Some(p);
                }
            }
        }
    }

    let (body_end, body_start) = if let Some(end) = dotted_end {
        (end, i)
    } else {
        // Plain form: \d{7,8}
        let run = count_ascii_digits(chars, i);
        if run < 7 || run > 8 {
            return None;
        }
        let end = i + run;
        if chars.get(end) != Some(&'-') {
            return None;
        }
        (end, i)
    };

    if chars.get(body_end) != Some(&'-') {
        return None;
    }
    let dv = *chars.get(body_end + 1)?;
    let dv_is_valid_char = is_ascii_digit(dv) || dv == 'k' || dv == 'K';
    if !dv_is_valid_char {
        return None;
    }
    let end = body_end + 2;
    if end < chars.len() {
        let next = chars[end];
        if is_word_char(next) || next == '-' {
            return None;
        }
    }
    let body_digits: String = chars[body_start..body_end]
        .iter()
        .filter(|&&c| c != '.')
        .collect();
    let body: u64 = body_digits.parse().ok()?;
    let valid = rut_check_digit(body) == dv.to_ascii_uppercase();
    Some((end, valid))
}

/// Whether `text` (e.g. `12.345.678-5`) is a RUT with a correct check digit.
///
/// Leading/trailing whitespace is ignored; the whole remaining string must be
/// one valid RUT.
pub fn is_valid_rut(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if let Some((end, valid)) = try_rut_at(&chars, 0) {
        end == chars.len() && valid
    } else {
        false
    }
}

fn match_rut(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w.])
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' {
            return None;
        }
    }
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    try_rut_at(chars, i)
}

/// Chilean RUT rule (mod-11 validated).
#[derive(Debug, Clone, Copy, Default)]
pub struct RutRule;

impl PiiRule for RutRule {
    fn name(&self) -> &'static str {
        "rut"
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
        // A valid RUT always requires the trailing '-' separator.
        if !text.contains('-') {
            return;
        }
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some((end, accepted)) = match_rut(&chars, i) {
                if end > i {
                    if accepted {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: RUT_TAG,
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

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w+])
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
    }
    // (?:\(\+56\)|\+56)
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'6')
        && chars.get(i + 4) == Some(&')')
    {
        5
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'6')
    {
        3
    } else {
        return None;
    };

    let mut pos = i + prefix_len;
    // Nine digits after the country code, separators allowed before each digit.
    let after_digits = consume_separated_ascii_digits(chars, pos, 9, is_phone_sep)?;
    pos = after_digits;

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

    // Accept: digits without country code must be 9 and start 2-9.
    let digits: Vec<char> = chars[i..pos]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    let accepted = digits.len() == 11 && digits.len() >= 3 && matches!(digits[2], '2'..='9');
    Some((pos, accepted))
}

/// Chilean phone number rule (`+56` / `(+56)` followed by 9 digits).
#[derive(Debug, Clone, Copy, Default)]
pub struct ChilePhoneRule;

impl PiiRule for ChilePhoneRule {
    fn name(&self) -> &'static str {
        "chile_phone"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::Phone
    }

    fn tags(&self) -> &'static [&'static str] {
        &[PHONE_TAG]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        // Phone numbers always start with '+56' or '(+56)'.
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

/// The Chilean rule pack: RUT followed by Chilean phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![Box::new(RutRule), Box::new(ChilePhoneRule)]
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

    fn counts_map(counts: &BTreeMap<String, usize>) -> BTreeMap<String, usize> {
        counts.clone()
    }

    #[test]
    fn check_digit_known_values() {
        assert_eq!(rut_check_digit(11_111_111), '1');
        assert_eq!(rut_check_digit(12_345_678), '5');
    }

    #[test]
    fn known_ruts() {
        assert!(is_valid_rut("11.111.111-1"));
        assert!(is_valid_rut("12.345.678-5"));
        assert!(is_valid_rut("12345678-5"));
        assert!(!is_valid_rut("12.345.678-9"));
        assert!(!is_valid_rut("12.345.678"));
        let k_body = (10_000_000u64..10_000_100)
            .find(|&b| rut_check_digit(b) == 'K')
            .unwrap();
        assert!(is_valid_rut(&format!("{}-k", k_body)));
        assert!(is_valid_rut(&format!("{}-K", k_body)));
    }

    #[test]
    fn rut_boundaries_and_plain_forms() {
        let text =
            "El contribuyente con RUT 12.345.678-5 declaró; el folio 12.345.678-9 no corresponde.";
        let (out, counts) = scrub(text);
        assert_eq!(
            out,
            "El contribuyente con RUT <RUT> declaró; el folio 12.345.678-9 no corresponde."
        );
        assert_eq!(counts["RUT"], 1);
        assert_eq!(counts["EMAIL"], 0);

        // Plain 7/8-digit form and lowercase k.
        let k_body = (10_000_000u64..10_000_100)
            .find(|&b| rut_check_digit(b) == 'K')
            .unwrap();
        let plain = format!("rut {}-k fin", k_body);
        assert_eq!(scrub(&plain).0, "rut <RUT> fin");

        // Word/dot lookbehind and word/hyphen lookahead block matches.
        for blocked in [
            "rut12345678-5",
            "x11.111.111-1",
            ".12.345.678-5",
            "12.345.678-5x",
            "12.345.678-5-6",
            "X11.111.111-1",
        ] {
            let (out, _) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
        }
        // Only 7-8 plain digits; dotted requires two 3-digit groups.
        for bad_form in [
            "123456-5",
            "123456789-5",
            "1.23.456-7",
            "123.456.789-0",
            "12.345.678",
        ] {
            let (out, _) = scrub(bad_form);
            assert_eq!(out, bad_form, "bad_form={bad_form}");
        }
    }

    #[test]
    fn chilean_phone_formats() {
        for phone in [
            "+56 9 8765 4321",
            "+56987654321",
            "+56 2 2345 6789",
            "+56-32-123-4567",
            "(+56) 9 1234 5678",
            "+56 (2) 2345 6789",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(
                out, "Llámenos al <PHONE> de lunes a viernes.",
                "phone={}",
                phone
            );
            assert_eq!(counts["PHONE"], 1);
        }
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+56 1 2345 6789",
            "+56 9 1234 567",
            "+56 9 1234 56789",
            "+1 415 555 0100",
            "9 8765 4321",
            "+56 9 1234 5678 9",
            "+56 2 2345 6789 0",
            "+56 9 1234-5678-9",
            "+56 9 1234\n5678",
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(scrub(&text).0, text, "phone={}", phone);
        }
        // Lookbehind blocks a phone attached to a word or another '+'.
        for blocked in ["tel+56 9 8765 4321", "++56 9 8765 4321"] {
            let (out, _) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
        }
        // Exact legacy behavior: a '+' preceded by '(' is not blocked, so the
        // +56 branch matches inside "(+56)" after the '(' remains.
        assert_eq!(scrub("x(+56) 9 8765 4321").0, "x(<PHONE>");
    }

    #[test]
    fn longer_number_after_prefix_left_whole() {
        let text = "fax +56 2 2345 6789 0 y celular +56 9 8765 4321.";
        assert_eq!(scrub(text).0, "fax +56 2 2345 6789 0 y celular <PHONE>.");
        assert_eq!(
            scrub("Llame al +56 9 8765 4321. 2 operadores atienden.").0,
            "Llame al <PHONE>. 2 operadores atienden."
        );
        assert_eq!(
            scrub("Código +56 9 8765 4321.5 no es un teléfono.").0,
            "Código +56 9 8765 4321.5 no es un teléfono."
        );
    }

    #[test]
    fn phone_with_multibyte_prefix_keeps_byte_spans() {
        let (out, counts) = scrub("Llámanos: (+56) 9 1234 5678, gracias.");
        assert_eq!(out, "Llámanos: <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn rules_pack_has_expected_metadata_order() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["rut", "chile_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &["RUT"]);
        assert_eq!(pack[1].tags(), &["PHONE"]);
        let counts = counts_map(&full_scrubber().scrub("sin pii").counts);
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["RUT"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
    }
}
