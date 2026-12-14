//! Bolivian PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`BoliviaCiRule`]: Bolivian Cédula de Identidad (CI) of 7 or 8 digits,
//!   plain (`12345678`) or dot-grouped (`12.345.678`, `1.234.567`), **only**
//!   when immediately preceded by an explicit label such as `CI`, `C.I.`,
//!   `C.I`, `Cédula`, `Cedula`, `Cédula de Identidad`, or
//!   `Cedula de Identidad`. No checksum is applied; unlabelled numbers are
//!   never scrubbed.
//! - [`BoliviaNitRule`]: Bolivian NIT of 7 to 10 plain digits, **only** when
//!   immediately preceded by an explicit `NIT` label. No check digit or
//!   hyphenated/grouped form is assumed because Bolivian NIT validation is
//!   not uniform across issuers.
//! - [`BoliviaPhoneRule`]: `+591` / `(+591)` followed by exactly 8 national
//!   digits whose first digit is `2`, `3`, or `4` (landline) or `6`/`7`
//!   (mobile).
//!
//! [`rules`] returns the country pack in the intended order (CI, NIT, phone);
//! the core engine still orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Bolivian Cédula de Identidad numbers.
pub const CI_TAG: &str = "CI";
/// Tag emitted for scrubbed Bolivian NITs.
pub const NIT_TAG: &str = "NIT";
/// Tag emitted for scrubbed Bolivian phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const CI_LABELS: &[&str] = &[
    "cédula de identidad",
    "cedula de identidad",
    "cédula",
    "cedula",
    "c.i.",
    "c.i",
    "ci",
];

/// Whether an explicit CI label immediately precedes char index `i`, allowing
/// whitespace, `:`, `#`, `N°`, and `Nº` in the gap.
fn has_ci_label(chars: &[char], i: usize) -> bool {
    const WINDOW: usize = 64;
    let start = i.saturating_sub(WINDOW);
    let lower: Vec<char> = chars[start..i]
        .iter()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let mut end = lower.len();

    // Trim gap tokens (whitespace, ':', '#', optional 'N' before '°'/'º').
    loop {
        let before = end;
        while end > 0 && lower[end - 1].is_whitespace() {
            end -= 1;
        }
        if end > 0 && matches!(lower[end - 1], ':' | '#') {
            end -= 1;
        } else if end > 0 && matches!(lower[end - 1], '°' | 'º') {
            end -= 1;
            if end > 0 && lower[end - 1] == 'n' {
                end -= 1;
            }
        }
        if end == before {
            break;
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

/// Parse a CI candidate at char index `i`: 7-8 plain digits, or dot-grouped
/// with a 1-2 digit first group followed by two 3-digit groups (`1.234.567`
/// / `12.345.678`), totaling 7 or 8 digits. Returns the end char index.
fn parse_ci_candidate(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let run = count_ascii_digits(chars, i);
    if (7..=8).contains(&run) {
        return Some(i + run);
    }
    if !(1..=2).contains(&run) || chars.get(i + run) != Some(&'.') {
        return None;
    }
    let mut pos = i + run;
    let mut total = run;
    let mut groups = 0usize;
    while chars.get(pos) == Some(&'.') {
        let group_start = pos + 1;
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
        if total > 8 {
            return None;
        }
    }
    if groups == 2 && (7..=8).contains(&total) {
        Some(pos)
    } else {
        None
    }
}

fn match_ci(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' || prev == '-' {
            return None;
        }
    }
    let end = parse_ci_candidate(chars, i)?;
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) {
            return None;
        }
        if matches!(next, '.' | '-') && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return None;
        }
    }
    if has_ci_label(chars, i) {
        Some(end)
    } else {
        None
    }
}

/// Bolivian Cédula de Identidad (CI) rule, gated on an explicit preceding
/// label.
///
/// Matches 7-8 plain digits or dot-grouped `D.DDD.DDD` / `DD.DDD.DDD`. No
/// checksum validation is performed. Unlabelled numbers are never scrubbed.
#[derive(Debug, Clone, Copy, Default)]
pub struct BoliviaCiRule;

impl PiiRule for BoliviaCiRule {
    fn name(&self) -> &'static str {
        "bolivia_ci"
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

const NIT_LABELS: &[&str] = &["nit"];

/// Whether an explicit `NIT` label immediately precedes char index `i`,
/// allowing whitespace, `:`, `#`, `N°`, and `Nº` in the gap.
fn has_nit_label(chars: &[char], i: usize) -> bool {
    const WINDOW: usize = 64;
    let start = i.saturating_sub(WINDOW);
    let lower: Vec<char> = chars[start..i]
        .iter()
        .flat_map(|c| c.to_lowercase())
        .collect();
    let mut end = lower.len();

    loop {
        let before = end;
        while end > 0 && lower[end - 1].is_whitespace() {
            end -= 1;
        }
        if end > 0 && matches!(lower[end - 1], ':' | '#') {
            end -= 1;
        } else if end > 0 && matches!(lower[end - 1], '°' | 'º') {
            end -= 1;
            if end > 0 && lower[end - 1] == 'n' {
                end -= 1;
            }
        }
        if end == before {
            break;
        }
    }

    for label in NIT_LABELS {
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

fn match_nit(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '.' || prev == '-' {
            return None;
        }
    }
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let run = count_ascii_digits(chars, i);
    if !(7..=10).contains(&run) {
        return None;
    }
    let end = i + run;
    if let Some(&next) = chars.get(end) {
        if is_word_char(next) {
            return None;
        }
        if matches!(next, '.' | '-') && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return None;
        }
    }
    if has_nit_label(chars, i) {
        Some(end)
    } else {
        None
    }
}

/// Bolivian NIT rule, gated on an explicit preceding `NIT` label.
///
/// Accepts 7 to 10 plain ASCII digits. No checksum is validated, and grouped
/// or hyphenated forms are intentionally out of scope; unlabelled numbers are
/// never scrubbed.
#[derive(Debug, Clone, Copy, Default)]
pub struct BoliviaNitRule;

impl PiiRule for BoliviaNitRule {
    fn name(&self) -> &'static str {
        "bolivia_nit"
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
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i]) {
                if let Some(end) = match_nit(&chars, i) {
                    if end > i {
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

fn is_phone_sep(c: char) -> bool {
    matches!(c, ' ' | '\t' | '.' | '-' | '(' | ')')
}

fn is_phone_trailing_sep(c: char) -> bool {
    matches!(c, ' ' | '\t' | '-' | '(' | ')')
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w+]); also avoid partially matching "+591" inside a rejected
    // "(+591)" prefix (for example "x(+591) ...").
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        if prev == '(' && chars.get(i) == Some(&'+') {
            return None;
        }
    }
    // (?:\(\+591\)|\+591)
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'9')
        && chars.get(i + 4) == Some(&'1')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'9')
        && chars.get(i + 3) == Some(&'1')
    {
        4
    } else {
        return None;
    };

    let start_digits = i + prefix_len;
    let pos = consume_separated_ascii_digits(chars, start_digits, 8, is_phone_sep)?;

    // Reject a word character directly after the number.
    if chars.get(pos).is_some_and(|&c| is_word_char(c)) {
        return None;
    }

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
    // "591" + 8 national digits; national first digit must be 2-4 or 6-7.
    let accepted = digits.len() == 11 && matches!(digits.get(3), Some('2'..='4' | '6' | '7'));
    Some((pos, accepted))
}

/// Bolivian phone rule (`+591` / `(+591)` followed by 8 national digits).
///
/// National first digit must be `2`, `3`, or `4` (landline) or `6`/`7`
/// (mobile). Spaces, tabs, dots, dashes, and parentheses are allowed between
/// digits (never newlines). A sentence-ending period is allowed; trailing
/// digits after separators or a decimal continuation are rejected, as are
/// numbers attached to a preceding word character or another `+`.
#[derive(Debug, Clone, Copy, Default)]
pub struct BoliviaPhoneRule;

impl PiiRule for BoliviaPhoneRule {
    fn name(&self) -> &'static str {
        "bolivia_phone"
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

/// The Bolivian rule pack: CI, NIT, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(BoliviaCiRule),
        Box::new(BoliviaNitRule),
        Box::new(BoliviaPhoneRule),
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
        Scrubber::new(vec![Box::new(BoliviaCiRule)])
            .scrub(text)
            .text
    }

    fn nit_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(BoliviaNitRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(BoliviaPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn ci_labelled_positives() {
        for (text, expected) in [
            ("CI 12345678", "CI <CI>"),
            ("CI 1234567", "CI <CI>"),
            ("CI: 12.345.678", "CI: <CI>"),
            ("CI:12.345.678", "CI:<CI>"),
            ("ci 1.234.567", "ci <CI>"),
            ("Ci 12.345.678", "Ci <CI>"),
            ("C.I. 12.345.678", "C.I. <CI>"),
            ("C.I. 12345678", "C.I. <CI>"),
            ("C.I 12.345.678", "C.I <CI>"),
            ("c.i. 1.234.567", "c.i. <CI>"),
            ("c.i: 12345678", "c.i: <CI>"),
            ("C.I.: 12.345.678", "C.I.: <CI>"),
            ("Cédula 1.234.567", "Cédula <CI>"),
            ("Cedula 12.345.678", "Cedula <CI>"),
            ("CÉDULA: 12.345.678", "CÉDULA: <CI>"),
            ("cédula: 12345678", "cédula: <CI>"),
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
            ("CI #12345678", "CI #<CI>"),
            ("CI\t12.345.678", "CI\t<CI>"),
            ("Dato: CI 12.345.678.", "Dato: CI <CI>."),
            ("CI 12345678. Luego", "CI <CI>. Luego"),
            ("CI 12345678, gracias", "CI <CI>, gracias"),
            // 7-digit plain and 8-digit dotted forms.
            ("CI 7654321", "CI <CI>"),
            ("CI 12.345.678", "CI <CI>"),
        ] {
            assert_eq!(ci_scrub(text), expected, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        assert_eq!(
            ci_scrub("Presentó CI 12.345.678, fin."),
            "Presentó CI <CI>, fin."
        );
        assert_eq!(
            ci_scrub("CI 12345678 y CI 1.234.567."),
            "CI <CI> y CI <CI>."
        );
    }

    #[test]
    fn ci_unlabelled_and_boundary_negatives() {
        for bad in [
            "12345678",
            "1234567",
            "12.345.678",
            "1.234.567",
            "El número 12.345.678 no es cédula.",
            "NIT 12345678",      // wrong label
            "DNI 12345678",      // wrong label
            "CI 123456",         // too short
            "CI 123456789",      // too long
            "CI 12.345.67",      // malformed dotted
            "CI 123.456.78",     // malformed dotted
            "CI 12.345.6789",    // trailing digit / malformed group
            "CI 12.345.678.9",   // dotted continuation
            "CI 12345678.9",     // decimal continuation
            "CI 12345678x",      // trailing word char
            "CI 12.345.678x",    // trailing word char
            "CI 12.345.678-9",   // hyphen continuation
            "xCI 12345678",      // label boundary inside word
            "ADNI 12345678",     // no matching label
            "micédula 12345678", // label boundary inside word
            "C.C.C 12345678",    // unknown label
            "C.I 12345678x",
            "CI12345678", // no separator between label and digits
            "Cédula12345678",
            "12.345.678 CI", // label after the number does not count
        ] {
            assert_eq!(ci_scrub(bad), bad, "text={bad}");
        }
        // Unlabelled dotted number left alone.
        assert_eq!(ci_scrub("folio 12.345.678 fin"), "folio 12.345.678 fin");
    }

    #[test]
    fn nit_labelled_positives() {
        for (text, expected) in [
            ("NIT 1234567", "NIT <NIT>"),
            ("NIT 12345678", "NIT <NIT>"),
            ("NIT 123456789", "NIT <NIT>"),
            ("NIT 1234567890", "NIT <NIT>"),
            ("NIT: 1234567890", "NIT: <NIT>"),
            ("NIT:12345678", "NIT:<NIT>"),
            ("nit 123456789", "nit <NIT>"),
            ("Nit 1234567", "Nit <NIT>"),
            ("NIT N° 1234567890", "NIT N° <NIT>"),
            ("NIT Nº 12345678", "NIT Nº <NIT>"),
            ("NIT # 123456789", "NIT # <NIT>"),
            ("NIT #12345678", "NIT #<NIT>"),
            ("NIT\t12345678", "NIT\t<NIT>"),
            ("NIT 1234567890.", "NIT <NIT>."),
            ("NIT 12345678. Luego", "NIT <NIT>. Luego"),
            ("NIT 12345678, gracias", "NIT <NIT>, gracias"),
            (
                "El NIT 1234567890 está vigente.",
                "El NIT <NIT> está vigente.",
            ),
        ] {
            assert_eq!(nit_scrub(text), expected, "text={text}");
        }
        assert_eq!(
            nit_scrub("Presentó NIT: 1234567890, fin."),
            "Presentó NIT: <NIT>, fin."
        );
        assert_eq!(
            nit_scrub("NIT 1234567 y NIT 1234567890."),
            "NIT <NIT> y NIT <NIT>."
        );
    }

    #[test]
    fn nit_unlabelled_and_boundary_negatives() {
        for bad in [
            "1234567",
            "1234567890",
            "CI 12345678",
            "NIT 123456",       // too short
            "NIT 12345678901",  // too long
            "NIT 12345678x",    // trailing word char
            "NIT 12345678.9",   // decimal continuation
            "NIT 12345678-9",   // hyphen continuation (out of scope)
            "xNIT 12345678",    // label boundary inside word
            "NITx 12345678",    // label followed by word char
            "NIT12345678x",     // trailing word char
            "NIT 1234.5678",    // grouped form out of scope
            "NIT 123-456-7890", // grouped form out of scope
            "NIT 12.345.678",   // dotted form out of scope
            "12.345.678",       // unlabelled dotted
        ] {
            assert_eq!(nit_scrub(bad), bad, "text={bad}");
        }
        assert_eq!(nit_scrub("folio 1234567890 fin"), "folio 1234567890 fin");
    }

    #[test]
    fn phone_valid_landline_and_mobile_variants() {
        for phone in [
            "+591 2 234 5678",
            "+591 3 234 5678",
            "+591 4 234 5678",
            "+591 6 123 4567",
            "+591 7 123 4567",
            "+59171234567",
            "+59122345678",
            "(+591) 7 123 4567",
            "(+591) 2 234 5678",
            "+591-7-123-4567",
            "+591.7.123.4567",
            "+591 (7) 123 4567",
            "+591\t7\t123\t4567",
            "+591-2-234-5678",
            "+591 7 (123) 4567",
            "+591 (223) 45678",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            assert_eq!(
                phone_scrub(&text),
                "Llámenos al <PHONE> de lunes a viernes.",
                "phone={phone}"
            );
        }
        assert_eq!(
            phone_scrub("Celular: +591 7 123 4567."),
            "Celular: <PHONE>."
        );
        assert_eq!(
            phone_scrub("Fijo: (+591) 2 234 5678, anexo 2."),
            "Fijo: <PHONE>, anexo 2."
        );
        assert_eq!(
            phone_scrub("Llame al +591 7 123 4567. 2 operadores atienden."),
            "Llame al <PHONE>. 2 operadores atienden."
        );
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+591 5 123 4567",   // 5 rejected
            "+591 8 123 4567",   // 8 rejected
            "+591 9 123 4567",   // 9 rejected
            "+591 0 123 4567",   // 0 rejected
            "+591 1 123 4567",   // 1 rejected
            "+591 7 123 456",    // 7 national digits
            "+591 7 123 45678",  // 9 national digits
            "+591 7 123 4567 8", // trailing digit after separator
            "+591 7 123 4567-8", // trailing digit after dash
            "+591 7 123 4567.8", // decimal continuation
            "+591 7 123 4567x",  // attached word char
            "+591 7 1234\n567",  // newline join
            "+591\n7 123 4567",  // newline after prefix
            "+590 7 123 4567",   // other country code
            "+52 7 123 4567",    // other country code
            "+56 9 8765 4321",   // other country code
            "7 123 4567",        // no country code
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+591 7 123 4567",
            "++591 7 123 4567",
            "x(+591) 7 123 4567",
            "+(+591) 7 123 4567",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn full_pipeline_idempotency_and_counts() {
        let input = concat!(
            "Contacto: ana@ejemplo.bo, CI 12.345.678, ",
            "NIT 1234567890, cel +591 7 123 4567, ",
            "fijo (+591) 2 234 5678, IP 192.168.1.10."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, CI <CI>, ",
            "NIT <NIT>, cel <PHONE>, ",
            "fijo <PHONE>, IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count(EMAIL_TAG), 1);
        assert_eq!(first.count(CI_TAG), 1);
        assert_eq!(first.count(NIT_TAG), 1);
        assert_eq!(first.count(PHONE_TAG), 2);
        assert_eq!(first.count(IP_TAG), 1);
        let keys: Vec<&str> = first.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "EMAIL", "IP", "NIT", "PHONE"]);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in [EMAIL_TAG, CI_TAG, NIT_TAG, PHONE_TAG, IP_TAG] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }

        // Email containing digits is scrubbed before national/phone rules see
        // the text, and labels inside <EMAIL> do not trigger later rules.
        let email_only = scrub("CI12345678@example.bo");
        assert_eq!(email_only.text, "<EMAIL>");
        assert_eq!(email_only.count(CI_TAG), 0);

        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec![
                "email",
                "bolivia_ci",
                "bolivia_nit",
                "bolivia_phone",
                "ipv4"
            ]
        );
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["bolivia_ci", "bolivia_nit", "bolivia_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[CI_TAG]);
        assert_eq!(pack[1].tags(), &[NIT_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(pack[0].context_labels(), CI_LABELS);
        assert_eq!(pack[1].context_labels(), &["nit"]);
        assert_eq!(pack[2].context_labels(), &[] as &[&str]);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "EMAIL", "IP", "NIT", "PHONE"]);
        for tag in ["CI", "EMAIL", "IP", "NIT", "PHONE"] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: CI 12.345.678, NIT 1234567890, tel (+591) 7 123 4567.");
        assert_eq!(r.text, "ñandú: CI <CI>, NIT <NIT>, tel <PHONE>.");
        assert_eq!(r.count(CI_TAG), 1);
        assert_eq!(r.count(NIT_TAG), 1);
        assert_eq!(r.count(PHONE_TAG), 1);
    }
}
