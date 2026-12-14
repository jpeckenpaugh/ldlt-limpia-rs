//! Mexican PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`CurpRule`] / [`curp_check_digit`] / [`is_valid_curp`]: Mexican CURP
//!   (18 characters) validated for structure (initials, birth date, sex,
//!   state code, internal consonants, homoclave/century marker) and the
//!   documented modulo-10 check digit.
//! - [`MexicoRfcRule`] / [`rfc_check_digit`] / [`is_valid_rfc`]: Mexican RFC
//!   tax identifiers (13 characters for individuals, 12 for legal entities)
//!   in plain or grouped (`XXXX ###### XXX` / `XXX ###### XXX`, hyphens or
//!   spaces) form, validated for structure, calendar date and the documented
//!   SAT modulo-11 check digit. The two SAT generic RFCs
//!   (`XAXX010101000`, `XEXX010101000`) are explicitly recognized.
//! - [`MexicoPhoneRule`]: `+52` / `(+52)` phone numbers with exactly 10
//!   national digits whose first digit is `2`–`9`.
//!
//! [`rules`] returns the country pack in registration order; the core engine
//! still sorts rules stably by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Mexican CURPs.
pub const CURP_TAG: &str = "CURP";
/// Tag emitted for scrubbed Mexican RFCs.
pub const RFC_TAG: &str = "RFC";
/// Tag emitted for scrubbed Mexican phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const CURP_ALPHABET: &str = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ";
const CURP_STATES: &[&str] = &[
    "AS", "BC", "BS", "CC", "CL", "CM", "CS", "CH", "DF", "DG", "GT", "GR", "HG", "JC", "MC", "MN",
    "MS", "NT", "NL", "OC", "PL", "QT", "QR", "SP", "SL", "SR", "TC", "TS", "TL", "VZ", "YN", "ZS",
    "NE",
];
const CURP_LABELS: &[&str] = &[
    "curp",
    "clave única de registro de población",
    "clave unica de registro de poblacion",
];

// SAT's 39-symbol RFC alphabet: digits, A-N, &, O-Z, space, Ñ.
const RFC_ALPHABET: &str = "0123456789ABCDEFGHIJKLMN&OPQRSTUVWXYZ Ñ";
const GENERIC_RFCS: &[&str] = &["XAXX010101000", "XEXX010101000"];
const RFC_LABELS: &[&str] = &["rfc", "registro federal de contribuyentes"];

fn is_leap_year(year: u32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn valid_date(year: u32, month: u32, day: u32) -> bool {
    if year == 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return false,
    };
    day <= max_day
}

fn digits_value(chars: &[char]) -> Option<u32> {
    if chars.is_empty() || !chars.iter().all(|c| is_ascii_digit(*c)) {
        return None;
    }
    let mut value = 0u32;
    for c in chars {
        value = value * 10 + c.to_digit(10)?;
    }
    Some(value)
}

fn valid_yymmdd(chars: &[char]) -> bool {
    if chars.len() != 6 {
        return false;
    }
    let Some(yy) = digits_value(&chars[0..2]) else {
        return false;
    };
    let Some(month) = digits_value(&chars[2..4]) else {
        return false;
    };
    let Some(day) = digits_value(&chars[4..6]) else {
        return false;
    };
    // The century is not encoded in an RFC; using 2000 keeps 29 Feb possible.
    valid_date(2000 + yy, month, day)
}

// ---------------------------------------------------------------------------
// CURP
// ---------------------------------------------------------------------------

fn curp_value(c: char) -> Option<u32> {
    let upper = c.to_ascii_uppercase();
    CURP_ALPHABET
        .chars()
        .position(|symbol| symbol == upper)
        .map(|idx| idx as u32)
}

/// Compute the CURP check digit from its first 17 characters.
///
/// Uses the RENAP dictionary `0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ`,
/// weights 18 down to 2, and `(10 - sum % 10) % 10`. Returns `None` when the
/// input is not 17 valid CURP characters.
pub fn curp_check_digit(prefix17: &str) -> Option<u8> {
    let chars: Vec<char> = prefix17.chars().collect();
    if chars.len() != 17 {
        return None;
    }
    let mut sum = 0u32;
    for (i, &c) in chars.iter().enumerate() {
        let value = curp_value(c)?;
        sum += value * (18 - i as u32);
    }
    Some(((10 - (sum % 10)) % 10) as u8)
}

fn is_curp_consonant(c: char) -> bool {
    c.is_ascii_uppercase() && !matches!(c, 'A' | 'E' | 'I' | 'O' | 'U')
}

fn parse_curp_at(chars: &[char], start: usize) -> Option<usize> {
    let end = start.checked_add(18)?;
    if end > chars.len() {
        return None;
    }
    let mut norm = ['\0'; 18];
    for (offset, &c) in chars[start..end].iter().enumerate() {
        if !c.is_ascii() {
            return None;
        }
        norm[offset] = c.to_ascii_uppercase();
    }
    if !norm[0].is_ascii_uppercase()
        || !norm[2].is_ascii_uppercase()
        || !norm[3].is_ascii_uppercase()
    {
        return None;
    }
    if !matches!(norm[1], 'A' | 'E' | 'I' | 'O' | 'U' | 'X') {
        return None;
    }
    if !norm[4..10].iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !matches!(norm[10], 'H' | 'M' | 'X') {
        return None;
    }
    let state: String = norm[11..13].iter().collect();
    if !CURP_STATES.contains(&state.as_str()) {
        return None;
    }
    if !norm[13..16].iter().copied().all(is_curp_consonant) {
        return None;
    }
    if !norm[16].is_ascii_alphanumeric() || !norm[17].is_ascii_digit() {
        return None;
    }
    let yy = digits_value(&norm[4..6])?;
    let month = digits_value(&norm[6..8])?;
    let day = digits_value(&norm[8..10])?;
    // Position 17 (index 16): digit for people born before 2000, letter for
    // people born in 2000 or later.
    let year = if norm[16].is_ascii_digit() {
        1900 + yy
    } else {
        2000 + yy
    };
    if !valid_date(year, month, day) {
        return None;
    }
    let prefix: String = norm[..17].iter().collect();
    let expected = curp_check_digit(&prefix)?;
    let given = norm[17].to_digit(10)? as u8;
    (expected == given).then_some(end)
}

/// Whether `text` (with optional surrounding whitespace) is a structurally
/// valid CURP with a correct check digit. Case-insensitive.
pub fn is_valid_curp(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(parse_curp_at(&chars, 0), Some(end) if end == chars.len())
}

/// Mexican CURP rule (structure + birth date + state + check digit).
#[derive(Debug, Clone, Copy, Default)]
pub struct CurpRule;

impl PiiRule for CurpRule {
    fn name(&self) -> &'static str {
        "mexico_curp"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[CURP_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        CURP_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        if text.len() < 18 {
            return;
        }
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            let prev_ok = prev_char(&chars, i).is_none_or(|c| !is_word_char(c));
            if prev_ok && chars[i].is_ascii_alphabetic() {
                if let Some(end) = parse_curp_at(&chars, i) {
                    let next_ok = chars.get(end).is_none_or(|c| !is_word_char(*c));
                    if next_ok {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: CURP_TAG,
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
// RFC
// ---------------------------------------------------------------------------

fn rfc_value(c: char) -> Option<u32> {
    let mapped = if c == 'ñ' || c == 'Ñ' {
        'Ñ'
    } else {
        c.to_ascii_uppercase()
    };
    RFC_ALPHABET
        .chars()
        .position(|symbol| symbol == mapped)
        .map(|idx| idx as u32)
}

/// Compute the SAT RFC check digit from the RFC without its final check
/// character (`base` is 12 characters for an individual or 11 for a legal
/// entity; legal-entity bases are padded with a leading space).
pub fn rfc_check_digit(base: &str) -> Option<char> {
    let chars: Vec<char> = base.chars().collect();
    let padding = match chars.len() {
        11 => 1,
        12 => 0,
        _ => return None,
    };
    let mut sum = 0u32;
    let mut position = 0u32;
    for _ in 0..padding {
        let value = rfc_value(' ')?;
        sum += value * (13 - position);
        position += 1;
    }
    for c in chars {
        let value = rfc_value(c)?;
        sum += value * (13 - position);
        position += 1;
    }
    match sum % 11 {
        0 => Some('0'),
        1 => Some('A'),
        remainder => char::from_digit(11 - remainder, 10),
    }
}

fn rfc_letter_upper(c: char) -> Option<char> {
    if c == 'ñ' || c == 'Ñ' {
        Some('Ñ')
    } else if c == '&' {
        Some('&')
    } else if c.is_ascii_alphabetic() {
        Some(c.to_ascii_uppercase())
    } else {
        None
    }
}

fn rfc_alnum_upper(c: char) -> Option<char> {
    c.is_ascii_alphanumeric().then(|| c.to_ascii_uppercase())
}

fn consume_rfc_sep(chars: &[char], pos: usize) -> Option<usize> {
    match chars.get(pos) {
        Some('-' | ' ' | '\t') => Some(pos + 1),
        _ => None,
    }
}

fn parse_rfc_layout(
    chars: &[char],
    start: usize,
    letters_n: usize,
    separated: bool,
) -> Option<usize> {
    let mut pos = start;
    let mut letters = Vec::with_capacity(letters_n);
    for _ in 0..letters_n {
        let c = *chars.get(pos)?;
        letters.push(rfc_letter_upper(c)?);
        pos += 1;
    }
    if separated {
        pos = consume_rfc_sep(chars, pos)?;
    }
    let mut date = Vec::with_capacity(6);
    for _ in 0..6 {
        let c = *chars.get(pos)?;
        if !is_ascii_digit(c) {
            return None;
        }
        date.push(c);
        pos += 1;
    }
    if separated {
        pos = consume_rfc_sep(chars, pos)?;
    }
    let mut tail = Vec::with_capacity(3);
    for idx in 0..3 {
        let c = *chars.get(pos)?;
        let up = if idx < 2 {
            rfc_alnum_upper(c)?
        } else {
            let up = c.to_ascii_uppercase();
            if !(up.is_ascii_digit() || up == 'A') {
                return None;
            }
            up
        };
        tail.push(up);
        pos += 1;
    }
    if !valid_yymmdd(&date) {
        return None;
    }
    let mut base = String::with_capacity(letters_n + 8);
    base.extend(letters.iter());
    base.extend(date.iter());
    base.extend(tail[..2].iter());
    let full = format!("{}{}", base, tail[2]);
    if !GENERIC_RFCS.contains(&full.as_str()) && rfc_check_digit(&base) != Some(tail[2]) {
        return None;
    }
    Some(pos)
}

fn parse_rfc_at(chars: &[char], start: usize) -> Option<usize> {
    parse_rfc_layout(chars, start, 4, false)
        .or_else(|| parse_rfc_layout(chars, start, 3, false))
        .or_else(|| parse_rfc_layout(chars, start, 4, true))
        .or_else(|| parse_rfc_layout(chars, start, 3, true))
}

/// Whether `text` (with optional surrounding whitespace) is a structurally
/// valid RFC with a correct check digit (or one of the two SAT generic RFCs).
/// Plain and grouped (`XXXX ###### XXX` / `XXX-######-XXX`) forms and
/// lowercase input are accepted.
pub fn is_valid_rfc(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    matches!(parse_rfc_at(&chars, 0), Some(end) if end == chars.len())
}

fn is_rfc_word_char(c: char) -> bool {
    is_word_char(c) || c == '&'
}

fn rfc_boundary_before(chars: &[char], i: usize) -> bool {
    prev_char(chars, i).is_none_or(|c| !is_rfc_word_char(c) && c != '-' && c != '.')
}

fn rfc_boundary_after(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        None => true,
        Some(&next) => {
            if is_rfc_word_char(next) || next == '-' {
                return false;
            }
            if next == '.' && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
                return false;
            }
            true
        }
    }
}

/// Mexican RFC rule (structure + date + SAT modulo-11 check digit).
#[derive(Debug, Clone, Copy, Default)]
pub struct MexicoRfcRule;

impl PiiRule for MexicoRfcRule {
    fn name(&self) -> &'static str {
        "mexico_rfc"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[RFC_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        RFC_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        if text.len() < 12 {
            return;
        }
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if rfc_letter_upper(chars[i]).is_some() && rfc_boundary_before(&chars, i) {
                if let Some(end) = parse_rfc_at(&chars, i) {
                    if rfc_boundary_after(&chars, end) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: RFC_TAG,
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
        && chars.get(i + 3) == Some(&'2')
        && chars.get(i + 4) == Some(&')')
    {
        Some(5)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'2')
    {
        Some(3)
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
    let after = consume_separated_ascii_digits(chars, start, 10, is_phone_sep)?;
    let digits: Vec<char> = chars[i..after]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    if digits.len() != 12 || !matches!(digits[2], '2'..='9') {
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

/// Mexican phone rule (`+52` / `(+52)` plus 10 national digits).
///
/// The first national digit must be `2`–`9`. Spaces, tabs, dots, dashes and
/// parentheses are allowed as separators (never newlines).
#[derive(Debug, Clone, Copy, Default)]
pub struct MexicoPhoneRule;

impl PiiRule for MexicoPhoneRule {
    fn name(&self) -> &'static str {
        "mexico_phone"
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

/// The Mexican rule pack: CURP, RFC, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(CurpRule),
        Box::new(MexicoRfcRule),
        Box::new(MexicoPhoneRule),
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

    fn curp_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(CurpRule)]).scrub(text).text
    }

    fn rfc_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(MexicoRfcRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(MexicoPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn curp_check_digit_reference_vectors() {
        // Hardcoded from independent RENAP modulo-10 calculations.
        assert_eq!(curp_check_digit("BOXW310820HNERXN0"), Some(9));
        assert_eq!(curp_check_digit("PEGJ900512HJCRRS0"), Some(4));
        assert_eq!(curp_check_digit("PEMJ800101HDFRRN0"), Some(7));
        assert_eq!(curp_check_digit("LORX350217HNEPDV0"), Some(8));
        assert_eq!(curp_check_digit("SABC560626MDFLRN0"), Some(1));
        assert_eq!(curp_check_digit("AABC000229HDFBCDB"), Some(0));
        assert_eq!(curp_check_digit("AABC050101HDFBCDA"), Some(0));
        // Invalid input shapes/characters.
        assert_eq!(curp_check_digit("SHORT"), None);
        assert_eq!(curp_check_digit("BOXW310820HNERXN0&"), None);
        assert_eq!(curp_check_digit("BOXW310820HNERXN0Ñ"), None);
    }

    #[test]
    fn curp_valid_vectors_plain_and_lowercase() {
        for curp in [
            "BOXW310820HNERXN09",
            "PEGJ900512HJCRRS04",
            "PEMJ800101HDFRRN07",
            "LORX350217HNEPDV08",
            "SABC560626MDFLRN01",
            "AABC000229HDFBCDB0",
            "AABC050101HDFBCDA0",
        ] {
            assert!(is_valid_curp(curp), "curp={curp}");
            let text = format!("CURP: {curp}, fin.");
            assert_eq!(curp_scrub(&text), "CURP: <CURP>, fin.", "curp={curp}");
            let lower = curp.to_lowercase();
            assert!(is_valid_curp(&lower), "lower={lower}");
            assert_eq!(curp_scrub(&lower), "<CURP>", "lower={lower}");
        }
        assert_eq!(
            curp_scrub("Titular BOXW310820HNERXN09 y suplente PEGJ900512HJCRRS04."),
            "Titular <CURP> y suplente <CURP>."
        );
        assert!(is_valid_curp("  BOXW310820HNERXN09  "));
        assert!(!is_valid_curp("BOXW310820HNERXN09 extra"));
    }

    #[test]
    fn curp_invalid_and_boundaries() {
        for invalid in [
            "BOXW310820HNERXN08",  // wrong check digit
            "GODE561231HDFRRN09",  // RFC-like example with invalid CURP check digit
            "BOXW310820XXERXN09",  // invalid state code
            "BOXW310820HNERX009",  // vowel in internal consonant slot
            "PEMJ801332HDFRRN07",  // month 13 (also wrong check)
            "AABC000229HDFBCDB9",  // check digit mismatch for leap-day vector
            "AABC000229HDFBCD00",  // 29 Feb 1900 is not a leap day
            "BOXW310820HNERXN9",   // 17 chars
            "BOXW310820HNERXN099", // 19 chars
            "BOXW310820HNERXN0",   // 16 chars
            "BOXW310820ZNERXN09",  // invalid sex
        ] {
            assert!(!is_valid_curp(invalid), "invalid={invalid}");
            let text = format!("CURP: {invalid} fin");
            assert_eq!(curp_scrub(&text), text, "invalid={invalid}");
        }
        // Word, digit and underscore boundaries block a valid CURP.
        for blocked in [
            "xBOXW310820HNERXN09",
            "BOXW310820HNERXN09x",
            "1BOXW310820HNERXN09",
            "BOXW310820HNERXN09x",
            "BOXW310820HNERXN09",
        ] {
            let wrapped = format!("token_{blocked}_end");
            assert_eq!(curp_scrub(&wrapped), wrapped, "blocked={wrapped}");
        }
        assert_eq!(curp_scrub("(BOXW310820HNERXN09)."), "(<CURP>).");
    }

    #[test]
    fn rfc_check_digit_reference_vectors() {
        assert_eq!(rfc_check_digit("GODE561231GR"), Some('8'));
        assert_eq!(rfc_check_digit("MAB9307148T"), Some('4'));
        assert_eq!(rfc_check_digit("SAT970701NN"), Some('3'));
        assert_eq!(rfc_check_digit("ABCD010203XX"), Some('0'));
        assert_eq!(rfc_check_digit("ABCD010101A6"), Some('A'));
        assert_eq!(rfc_check_digit("PEÑA010101AB"), Some('6'));
        assert_eq!(rfc_check_digit("A&B010101AB"), Some('0'));
        assert_eq!(rfc_check_digit("BAD"), None);
        assert_eq!(rfc_check_digit("GODE561231G-"), None);
    }

    #[test]
    fn rfc_valid_vectors_plain_grouped_and_lowercase() {
        for rfc in [
            "GODE561231GR8",
            "MAB9307148T4",
            "SAT970701NN3",
            "EKU9003173C9",
            "ABCD010203XX0",
            "ABCD010101A6A",
            "PEÑA010101AB6",
            "A&B010101AB0",
            "XAXX010101000",
            "XEXX010101000",
        ] {
            assert!(is_valid_rfc(rfc), "rfc={rfc}");
            let text = format!("RFC: {rfc}, fin.");
            assert_eq!(rfc_scrub(&text), "RFC: <RFC>, fin.", "rfc={rfc}");
            assert_eq!(rfc_scrub(rfc), "<RFC>", "rfc={rfc}");
            assert!(is_valid_rfc(&rfc.to_lowercase()), "lower={rfc}");
        }
        for grouped in [
            "GODE 561231 GR8",
            "GODE-561231-GR8",
            "GODE-561231 GR8",
            "MAB 930714 8T4",
            "MAB-930714-8T4",
            "SAT 970701 NN3",
            "EKU-900317-3C9",
            "PEÑA 010101 AB6",
            "A&B 010101 AB0",
        ] {
            assert!(is_valid_rfc(grouped), "grouped={grouped}");
            let text = format!("RFC: {grouped}, fin.");
            assert_eq!(rfc_scrub(&text), "RFC: <RFC>, fin.", "grouped={grouped}");
        }
        assert_eq!(rfc_scrub("gode-561231-gr8"), "<RFC>");
        assert_eq!(
            rfc_scrub("Empresa RFC: MAB9307148T4 y socio GODE561231GR8."),
            "Empresa RFC: <RFC> y socio <RFC>."
        );
    }

    #[test]
    fn rfc_invalid_and_boundaries() {
        for invalid in [
            "GODE561231GR9",   // wrong check digit
            "MAB9307148T5",    // wrong check digit
            "SAT970701NN4",    // wrong check digit
            "VACE-460910-SX6", // known checksum mismatch
            "GODE561332GR8",   // invalid month
            "GODE561231GR",    // missing check digit (valid shape rejected)
            "GODE561231GR8X",  // trailing word char
            "GODE561231GR8-1", // trailing hyphen group
            "GODE561231GR8.5", // decimal continuation
            "XGODE561231GR8",
            "1GODE561231GR8",
            "GODE--561231-GR8",
            "GODE 561231 GR81",
            ".GODE561231GR8",
        ] {
            assert!(!is_valid_rfc(invalid), "invalid={invalid}");
            let text = format!("RFC: {invalid} fin");
            assert_eq!(rfc_scrub(&text), text, "invalid={invalid}");
        }
        assert_eq!(
            rfc_scrub("Código GODE561231GR8, gracias."),
            "Código <RFC>, gracias."
        );
        assert_eq!(rfc_scrub("Ver GODE561231GR8."), "Ver <RFC>.");
        assert_eq!(rfc_scrub("RFC: GODE561231GR8.5"), "RFC: GODE561231GR8.5");
    }

    #[test]
    fn phone_valid_formats() {
        for phone in [
            "+52 55 1234 5678",
            "+525512345678",
            "+52 (55) 1234 5678",
            "(+52) 55 1234 5678",
            "+52-55-1234-5678",
            "+52.55.1234.5678",
            "+52\t55\t1234\t5678",
            "+52 81 1234 5678",
            "+52 33 1234 5678",
            "+52 999 123 4567",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> hoy.",
                "phone={phone}"
            );
        }
        assert_eq!(phone_scrub("Tel: +52 55 1234 5678."), "Tel: <PHONE>.");
        assert_eq!(
            phone_scrub("Llame al +52 55 1234 5678. 2 operadores."),
            "Llame al <PHONE>. 2 operadores."
        );
        assert_eq!(
            phone_scrub("Fijo (+52) 55 1234 5678, anexo 2."),
            "Fijo <PHONE>, anexo 2."
        );
    }

    #[test]
    fn phone_negatives_and_boundaries() {
        for phone in [
            "+52 15 1234 5678",  // first national digit 1
            "+52 05 1234 5678",  // first national digit 0
            "+52 55 1234 567",   // 9 national digits
            "+52 55 1234 56789", // 11 national digits
            "+52 55 1234\n5678", // newline join
            "+52 55 1234 5678 9",
            "+52 55 1234 5678-9",
            "+52 55 1234 5678.5",
            "+52 55 1234 5678x",
            "+53 55 1234 5678", // other country code
            "+1 415 555 0100",
            "55 1234 5678", // no country code
        ] {
            let text = format!("Número: {phone}.");
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+52 55 1234 5678",
            "++52 55 1234 5678",
            "x(+52) 55 1234 5678",
            "+(+52) 55 1234 5678",
            "x+52 55 1234 5678",
            "((+52) 55 1234 5678",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_counts() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["mexico_curp", "mexico_rfc", "mexico_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CURP_TAG]);
        assert_eq!(pack[1].tags(), &[RFC_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(pack[0].context_labels(), CURP_LABELS);
        assert_eq!(pack[1].context_labels(), RFC_LABELS);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CURP", "EMAIL", "IP", "PHONE", "RFC"]);
        for tag in [CURP_TAG, RFC_TAG, PHONE_TAG, EMAIL_TAG, IP_TAG] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Contacto: ana@ejemplo.mx, CURP BOXW310820HNERXN09, ",
            "RFC GODE 561231 GR8, tel +52 55 1234 5678, ",
            "IP 192.168.0.1, RFC genérico XAXX010101000 y ",
            "CURP inválida BOXW310820HNERXN08."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, CURP <CURP>, ",
            "RFC <RFC>, tel <PHONE>, ",
            "IP <IP>, RFC genérico <RFC> y ",
            "CURP inválida BOXW310820HNERXN08."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(CURP_TAG), 1);
        assert_eq!(first.count(RFC_TAG), 2);
        assert_eq!(first.count(PHONE_TAG), 1);
        assert_eq!(first.count(IP_TAG), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, CURP_TAG, RFC_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec!["email", "mexico_curp", "mexico_rfc", "mexico_phone", "ipv4"]
        );
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: CURP BOXW310820HNERXN09, RFC GODE561231GR8, tel (+52) 55 1234 5678.");
        assert_eq!(r.text, "ñandú: CURP <CURP>, RFC <RFC>, tel <PHONE>.");
        assert_eq!(r.count(CURP_TAG), 1);
        assert_eq!(r.count(RFC_TAG), 1);
        assert_eq!(r.count(PHONE_TAG), 1);
    }
}
