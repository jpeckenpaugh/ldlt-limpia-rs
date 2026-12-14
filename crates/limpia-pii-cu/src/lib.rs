//! Cuban PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`CubaCiRule`] / [`is_valid_ci`]: Cuban Carné de Identidad (11 digits,
//!   `YYMMDD` birth date + century code + 2-digit serial + sex digit + control
//!   digit). The encoded birth date and century code are validated as a real
//!   calendar date. No public checksum algorithm is documented for the final
//!   control digit, so it is not validated; candidates are additionally gated
//!   on an explicit label such as `CI`, `Carné de Identidad` or `Cédula`.
//! - [`CubaPhoneRule`]: `+53` / `(+53)` followed by exactly 8 national digits
//!   whose first digit is `2`–`7`.
//!
//! A Cuban NIT rule is intentionally omitted: the available public format
//! documentation is not strong enough to validate it reliably without
//! inventing a checksum. [`rules`] returns the pack in the intended order
//! (CI, phone); the core engine sorts rules stably by
//! [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Cuban cédulas / carnés de identidad.
pub const CI_TAG: &str = "CI";
/// Tag emitted for scrubbed Cuban phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const CI_LABELS: &[&str] = &[
    "carné de identidad",
    "carnet de identidad",
    "cédula de identidad",
    "cedula de identidad",
    "carné",
    "carnet",
    "cédula",
    "cedula",
    "c.i.",
    "c.i",
    "ci",
];

/// Whether one of `labels` immediately precedes char index `i`, allowing only
/// whitespace, `:`, `#`, and an optional `N°` / `Nº` token in the gap.
fn has_label_before(chars: &[char], i: usize, labels: &[&str]) -> bool {
    const WINDOW: usize = 64;
    let window_start = i.saturating_sub(WINDOW);
    let lower: Vec<char> = chars[window_start..i]
        .iter()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let mut end = lower.len();
    loop {
        while end > 0 && lower[end - 1].is_whitespace() {
            end -= 1;
        }
        match lower.get(end.wrapping_sub(1)).copied() {
            Some(':') | Some('#') if end > 0 => end -= 1,
            Some('°') | Some('º') if end > 0 => {
                end -= 1;
                if end > 0 && lower[end - 1] == 'n' {
                    end -= 1;
                }
            }
            _ => break,
        }
    }
    for label in labels {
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
        } else if window_start == 0 {
            true
        } else {
            let prev = chars[window_start - 1];
            !is_word_char(prev) && prev != '.'
        };
        if boundary_ok {
            return true;
        }
    }
    false
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn validate_ci_date(bytes: &[u8]) -> bool {
    if bytes.len() != 11 || !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let two = |a: u8, b: u8| u32::from(a - b'0') * 10 + u32::from(b - b'0');
    let yy = two(bytes[0], bytes[1]);
    let month = two(bytes[2], bytes[3]);
    let day = two(bytes[4], bytes[5]);
    // 7th digit: 9 = 18xx, 0-5 = 19xx, 6-8 = 20xx.
    let century = bytes[6] - b'0';
    let year = match century {
        9 => 1800 + yy,
        0..=5 => 1900 + yy,
        6..=8 => 2000 + yy,
        _ => return false,
    };
    if !(1..=12).contains(&month) {
        return false;
    }
    day >= 1 && day <= days_in_month(year, month)
}

/// Whether `text` is a structurally valid Cuban Carné de Identidad: exactly 11
/// ASCII digits with a real calendar birth date and valid century code.
///
/// The final control digit is **not** checked because its algorithm is not
/// publicly documented. Leading/trailing whitespace is ignored.
pub fn is_valid_ci(text: &str) -> bool {
    validate_ci_date(text.trim().as_bytes())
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

fn match_ci(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' || prev == '-' {
            return None;
        }
    }
    let run = count_ascii_digits(chars, i);
    if run != 11 {
        return None;
    }
    let end = i + run;
    if !boundary_after_ok(chars, end) {
        return None;
    }
    if !has_label_before(chars, i, CI_LABELS) {
        return None;
    }
    let mut bytes = [0u8; 11];
    for (slot, &c) in bytes.iter_mut().zip(chars[i..end].iter()) {
        *slot = c as u8;
    }
    validate_ci_date(&bytes).then_some(end)
}

/// Cuban Carné de Identidad rule (11 digits, date-validated, context-gated).
#[derive(Debug, Clone, Copy, Default)]
pub struct CubaCiRule;

impl PiiRule for CubaCiRule {
    fn name(&self) -> &'static str {
        "cuba_ci"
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
                    out.push(PiiMatch {
                        start: offsets[i],
                        end: offsets[end],
                        tag: CI_TAG,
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
        && chars.get(i + 3) == Some(&'3')
        && chars.get(i + 4) == Some(&')')
    {
        5
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'3')
    {
        3
    } else {
        return None;
    };

    let start = i + prefix_len;
    let end = consume_separated_ascii_digits(chars, start, 8, is_phone_sep)?;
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
    let accepted = digits.len() == 8 && matches!(digits[0], '2'..='7');
    Some((end, accepted))
}

/// Cuban phone number rule (`+53` / `(+53)` plus exactly 8 national digits).
///
/// The eight national digits must start with `2`–`7` (Cuban fixed and mobile
/// numbering). Separators are limited to spaces, tabs, dots, dashes and
/// parentheses; newlines are not allowed, and trailing digits/decimal
/// continuations reject the candidate.
#[derive(Debug, Clone, Copy, Default)]
pub struct CubaPhoneRule;

impl PiiRule for CubaPhoneRule {
    fn name(&self) -> &'static str {
        "cuba_phone"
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

/// The Cuban rule pack: CI, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![Box::new(CubaCiRule), Box::new(CubaPhoneRule)]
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

    fn ci_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(CubaCiRule)]).scrub(text).text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(CubaPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn ci_valid_dates_and_century_codes() {
        // Independently documented examples / synthetic structure vectors.
        for valid in [
            "91021027775", // 1991-02-10, century 0
            "72062506561", // 1972-06-25, century 0
            "85020291531", // 1885-02-02, century 9 = 18xx
            "00022962345", // 2000-02-29, century 6 = 20xx leap year
            "99010152345", // 1999-01-01, century 5 = 19xx
            "00010182345", // 2000-01-01, century 8 = 20xx
        ] {
            assert!(is_valid_ci(valid), "valid={valid}");
            let text = format!("CI: {valid}.");
            assert_eq!(ci_scrub(&text), "CI: <CI>.", "valid={valid}");
        }
    }

    #[test]
    fn ci_check_digit_is_not_invented_and_invalid_dates_rejected() {
        // The control digit algorithm is not public: changing only the final
        // digit keeps the number structurally valid.
        assert!(is_valid_ci("91021027770"));
        assert!(is_valid_ci("91021027779"));
        for invalid in [
            "02023061531",  // 2002-02-30
            "90130112345",  // month 13
            "90229012345",  // 1990-02-29 (not leap)
            "85022991531",  // 1885-02-29 (not leap)
            "91000127775",  // day 00
            "91020027775",  // month 00
            "9102102777",   // 10 digits
            "910210277750", // 12 digits
            "9102102777A",  // non-digit
        ] {
            assert!(!is_valid_ci(invalid), "invalid={invalid}");
            let text = format!("CI: {invalid}.");
            assert_eq!(ci_scrub(&text), text, "invalid={invalid}");
        }
    }

    #[test]
    fn ci_labelled_positives() {
        for (text, expected) in [
            ("CI 91021027775", "CI <CI>"),
            ("CI: 91021027775", "CI: <CI>"),
            ("C.I. 91021027775", "C.I. <CI>"),
            ("C.I 91021027775", "C.I <CI>"),
            ("c.i.: 91021027775", "c.i.: <CI>"),
            ("Carné de Identidad 91021027775", "Carné de Identidad <CI>"),
            (
                "Carné de Identidad N° 91021027775",
                "Carné de Identidad N° <CI>",
            ),
            (
                "carnet de identidad Nº: 91021027775",
                "carnet de identidad Nº: <CI>",
            ),
            ("Cédula 91021027775", "Cédula <CI>"),
            ("CÉDULA: 91021027775", "CÉDULA: <CI>"),
            ("Carné #91021027775", "Carné #<CI>"),
            ("Su CI: 91021027775.", "Su CI: <CI>."),
        ] {
            assert_eq!(ci_scrub(text), expected, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        let r = scrub("ñandú: Cédula 91021027775, fin.");
        assert_eq!(r.text, "ñandú: Cédula <CI>, fin.");
        assert_eq!(r.count("CI"), 1);
    }

    #[test]
    fn ci_unlabelled_and_boundary_negatives() {
        for bad in [
            "91021027775",
            "El número 91021027775 no es un CI.",
            "Carné de conducir 91021027775",
            "xCI 91021027775",
            "CI91021027775",
            "CI 91021027775x",
            "CI 91021027775.5",
            "CI 910210277750",
            "CI 9102102777",
            "CI 9102102777A",
            "CI 91021027775-6",
            ".CI 91021027775",
        ] {
            assert_eq!(ci_scrub(bad), bad, "bad={bad}");
        }
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+53 7 123 4567",
            "+5371234567",
            "(+53) 5 123 4567",
            "+53-7-123-4567",
            "+53.7.123.4567",
            "+53 (7) 123 4567",
            "+53\t2\t123\t4567",
            "+53 3 123 4567",
            "+53 4 123 4567",
            "+53 6 123 4567",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            let result = scrub(&text);
            assert_eq!(result.text, "Llámenos al <PHONE> hoy.", "phone={phone}");
            assert_eq!(result.count("PHONE"), 1, "phone={phone}");
        }
        assert_eq!(
            phone_scrub("Llame al +53 7 123 4567. 2 operadores."),
            "Llame al <PHONE>. 2 operadores."
        );
        let result = scrub("Llámanos: (+53) 5 123 4567, gracias.");
        assert_eq!(result.text, "Llámanos: <PHONE>, gracias.");
        assert_eq!(result.count("PHONE"), 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+53 1 123 4567",   // first national digit 1
            "+53 8 123 4567",   // first national digit 8
            "+53 9 123 4567",   // first national digit 9
            "+53 0 123 4567",   // first national digit 0
            "+53 7 123 456",    // 7 national digits
            "+53 7 123 45678",  // 9 national digits
            "+53 7 123 4567 8", // trailing digit after separator
            "+53 7 123 4567.8", // decimal continuation
            "+53 7 123\n4567",  // newline join
            "+53\n7 123 4567",  // newline after country code
            "+54 7 123 4567",   // other country code
            "+1 809 555 0100",  // other country code
            "7 123 4567",       // no country code
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+53 7 123 4567",
            "++53 7 123 4567",
            "x(+53) 7 123 4567",
            "+(+53) 7 123 4567",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["cuba_ci", "cuba_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &["CI"]);
        assert_eq!(pack[1].tags(), &["PHONE"]);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "EMAIL", "IP", "PHONE"]);
        for tag in ["CI", "PHONE", "EMAIL", "IP"] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Contacto: ana@ejemplo.cu, Carné de Identidad 91021027775, ",
            "teléfono +53 7 123 4567, móvil (+53) 5 123 4567, ",
            "IP 192.168.0.1."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, Carné de Identidad <CI>, ",
            "teléfono <PHONE>, móvil <PHONE>, ",
            "IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count("EMAIL"), 1);
        assert_eq!(first.count("CI"), 1);
        assert_eq!(first.count("PHONE"), 2);
        assert_eq!(first.count("IP"), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in ["EMAIL", "CI", "PHONE", "IP"] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }
        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(effective, vec!["email", "cuba_ci", "cuba_phone", "ipv4"]);
    }
}
