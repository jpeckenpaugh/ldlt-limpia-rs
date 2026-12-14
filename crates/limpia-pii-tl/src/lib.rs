//! Timor-Leste PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`TimorLesteBiRule`]: Timor-Leste Bilhete de Identidade numbers, only when
//!   immediately preceded by an explicit label such as `BI`, `B.I.`, or
//!   `Bilhete de Identidade`. Decree-Law 2/2004 states the BI number is a
//!   sequential numeric range followed by control digits without publishing a
//!   fixed length; public reference datasets describe 12-digit card numbers.
//!   The rule conservatively accepts 9 to 12 ASCII digits under an explicit
//!   label and does not validate the (unpublished) control digits.
//! - [`TimorLesteNifRule`]: Timor-Leste NIF (Número de Identificação Fiscal),
//!   7 or 8 digits (an official ATTL debt certificate shows a 7-digit NIF,
//!   e.g. `4999227`, and public TIN references describe identifiers of up to
//!   8 digits), only when immediately preceded by an explicit `NIF` / `TIN` /
//!   `Número de Identificação Fiscal` label. No checksum is validated because
//!   no independently confirmed public algorithm was available.
//! - [`TimorLestePhoneRule`]: `+670` / `(+670)` followed by exactly 8 national
//!   digits (Timor-Leste's mobile format, e.g. `+670 7721 2345`). The 7-digit
//!   fixed-line format is intentionally out of scope to keep the phone rule
//!   length-strict.
//!
//! [`rules`] returns the country pack in the intended order (BI, NIF, phone);
//! the core engine still orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Timor-Leste identity-card numbers.
pub const BI_TAG: &str = "BI";
/// Tag emitted for scrubbed Timor-Leste NIFs.
pub const NIF_TAG: &str = "NIF";
/// Tag emitted for scrubbed Timor-Leste phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const BI_LABELS: &[&str] = &["bi", "b.i.", "bilhete de identidade"];

const NIF_LABELS: &[&str] = &[
    "nif",
    "tin",
    "número de identificação fiscal",
    "numero de identificacao fiscal",
    "numeru identifikasaun fiskal",
];

/// Whether a label in `labels` immediately precedes char index `i`, allowing
/// whitespace and common label separators (`:`, `#`, `N°`, `Nº`) in the gap.
fn has_label(chars: &[char], i: usize, labels: &[&str]) -> bool {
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
        match lower.get(end.wrapping_sub(1)).copied() {
            Some(':') | Some('#') if end > 0 => {
                end -= 1;
            }
            Some('°') | Some('º') if end > 0 => {
                end -= 1;
                if end > 0 && lower[end - 1] == 'n' {
                    end -= 1;
                } else if end > 1 && lower[end - 1] == '.' && lower[end - 2] == 'n' {
                    end -= 2;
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

fn start_boundary_ok(chars: &[char], i: usize) -> bool {
    match prev_char(chars, i) {
        None => true,
        Some(prev) => !is_word_char(prev) && prev != '.',
    }
}

fn trailing_boundary_ok(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        None => true,
        Some(&next) => {
            if is_word_char(next) {
                return false;
            }
            // Allow sentence-ending punctuation, but reject decimal/dash
            // continuations such as `123456789.5` or `123456789-01`.
            if matches!(next, '.' | '-') && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
                return false;
            }
            true
        }
    }
}

fn parse_bi_candidate(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let run = count_ascii_digits(chars, i);
    if (9..=12).contains(&run) {
        Some(i + run)
    } else {
        None
    }
}

fn match_bi(chars: &[char], i: usize) -> Option<usize> {
    if !start_boundary_ok(chars, i) {
        return None;
    }
    let end = parse_bi_candidate(chars, i)?;
    if !trailing_boundary_ok(chars, end) {
        return None;
    }
    Some(end)
}

/// Whether `text` has the shape of a Timor-Leste BI number (9 to 12 ASCII
/// digits). Format-only check; no checksum is validated and no context label
/// is required.
pub fn is_valid_bi(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    !chars.is_empty() && match_bi(&chars, 0) == Some(chars.len())
}

fn parse_nif_candidate(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let run = count_ascii_digits(chars, i);
    if run == 7 || run == 8 {
        Some(i + run)
    } else {
        None
    }
}

fn match_nif(chars: &[char], i: usize) -> Option<usize> {
    if !start_boundary_ok(chars, i) {
        return None;
    }
    let end = parse_nif_candidate(chars, i)?;
    if !trailing_boundary_ok(chars, end) {
        return None;
    }
    Some(end)
}

/// Whether `text` has the shape of a Timor-Leste NIF (7 or 8 ASCII digits).
/// Format-only check; no checksum is validated and no context label is
/// required.
pub fn is_valid_nif(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    !chars.is_empty() && match_nif(&chars, 0) == Some(chars.len())
}

/// Timor-Leste BI rule, gated on an explicit preceding label.
#[derive(Debug, Clone, Copy, Default)]
pub struct TimorLesteBiRule;

impl PiiRule for TimorLesteBiRule {
    fn name(&self) -> &'static str {
        "timor_leste_bi"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[BI_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        BI_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some(end) = match_bi(&chars, i) {
                if end > i {
                    if has_label(&chars, i, BI_LABELS) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: BI_TAG,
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

/// Timor-Leste NIF rule, gated on an explicit preceding label.
#[derive(Debug, Clone, Copy, Default)]
pub struct TimorLesteNifRule;

impl PiiRule for TimorLesteNifRule {
    fn name(&self) -> &'static str {
        "timor_leste_nif"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[NIF_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        NIF_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if let Some(end) = match_nif(&chars, i) {
                if end > i {
                    if has_label(&chars, i, NIF_LABELS) {
                        out.push(PiiMatch {
                            start: offsets[i],
                            end: offsets[end],
                            tag: NIF_TAG,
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

fn match_phone(chars: &[char], i: usize) -> Option<usize> {
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        // Never start the bare `+670` branch inside `(+670)`.
        if chars.get(i) == Some(&'+') && prev == '(' {
            return None;
        }
        if prev == '(' && i >= 2 && is_word_char(chars[i - 2]) {
            return None;
        }
    }
    // (?:\(\+670\)|\+670)
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'6')
        && chars.get(i + 3) == Some(&'7')
        && chars.get(i + 4) == Some(&'0')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'6')
        && chars.get(i + 2) == Some(&'7')
        && chars.get(i + 3) == Some(&'0')
    {
        4
    } else {
        return None;
    };

    // Exactly 8 national digits; separators allowed but never a newline.
    let pos = consume_separated_ascii_digits(chars, i + prefix_len, 8, is_phone_sep)?;

    // Reject a word character glued directly to the final digit, and reject
    // trailing digits after optional separators or a decimal point. A
    // sentence-ending period is allowed because it is not followed by a digit.
    if pos < chars.len() && is_word_char(chars[pos]) {
        return None;
    }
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
    Some(pos)
}

/// Whether `text` is a complete `+670` / `(+670)` phone number with 8 national
/// digits. Format-only check.
pub fn is_valid_phone(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    !chars.is_empty() && match_phone(&chars, 0) == Some(chars.len())
}

/// Timor-Leste phone number rule (`+670` / `(+670)` + 8 national digits).
#[derive(Debug, Clone, Copy, Default)]
pub struct TimorLestePhoneRule;

impl PiiRule for TimorLestePhoneRule {
    fn name(&self) -> &'static str {
        "timor_leste_phone"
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

/// The Timor-Leste rule pack: BI, NIF, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(TimorLesteBiRule),
        Box::new(TimorLesteNifRule),
        Box::new(TimorLestePhoneRule),
    ]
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

    #[test]
    fn bi_labelled_positives() {
        for (text, expected) in [
            ("BI 123456789012", "BI <BI>"),
            ("BI: 123456789", "BI: <BI>"),
            ("B.I. 987654321098", "B.I. <BI>"),
            (
                "Bilhete de Identidade n.º 123456789012",
                "Bilhete de Identidade n.º <BI>",
            ),
            (
                "Bilhete de Identidade: 12345678901",
                "Bilhete de Identidade: <BI>",
            ),
            ("bi # 123456789", "bi # <BI>"),
            ("BI 123456789012.", "BI <BI>."),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["BI"], 1, "text={text}");
        }
        let (out, counts) = scrub("Identificação: BI 123456789012, Díli.");
        assert_eq!(out, "Identificação: BI <BI>, Díli.");
        assert_eq!(counts["BI"], 1);
    }

    #[test]
    fn bi_unlabelled_and_boundary_negatives() {
        for text in [
            "123456789012",
            "123456789",
            "O número 123456789012 não é BI.",
            "xBI 123456789012",
            "BI 12345678",        // too short
            "BI 1234567890123",   // too long
            "BI 123456789012x",   // trailing word char
            "BI 123456789012.5",  // decimal continuation
            "BI 123456789012-01", // dash continuation
            "BI ABCD12345678",    // alphanumeric not assumed
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
    }

    #[test]
    fn nif_labelled_positives() {
        for (text, expected) in [
            ("NIF 4999227", "NIF <NIF>"),
            ("NIF: 4999227.", "NIF: <NIF>."),
            ("NIF 12345678", "NIF <NIF>"),
            (
                "Número de Identificação Fiscal 1234567",
                "Número de Identificação Fiscal <NIF>",
            ),
            (
                "Numero de Identificacao Fiscal N° 12345678",
                "Numero de Identificacao Fiscal N° <NIF>",
            ),
            ("TIN: 3241422", "TIN: <NIF>"),
            ("nif # 4999227", "nif # <NIF>"),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["NIF"], 1, "text={text}");
        }
        let (out, counts) = scrub("Contribuinte: NIF 4999227, Díli.");
        assert_eq!(out, "Contribuinte: NIF <NIF>, Díli.");
        assert_eq!(counts["NIF"], 1);
    }

    #[test]
    fn nif_unlabelled_and_boundary_negatives() {
        for text in [
            "4999227",
            "12345678",
            "O número 4999227 não é NIF.",
            "xNIF 4999227",
            "NIF 123456",    // 6 digits
            "NIF 123456789", // 9 digits
            "NIF 4999227x",  // trailing word char
            "NIF 4999227.5", // decimal continuation
            "NIF 4999227-1", // dash continuation
            "NIF 499 9227",  // grouping not supported
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["NIF"], 0, "text={text}");
        }
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+670 7721 2345",
            "+67077212345",
            "+670-7721-2345",
            "+670 (7721) 2345",
            "(+670) 7721 2345",
            "+670\t7721\t2345",
            "+670.7721.2345",
            "+670 (772) 12-345",
        ] {
            let text = format!("Ligue para {} agora.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Ligue para <PHONE> agora.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
        }
        assert_eq!(scrub("Contacto: +670 7721 2345.").0, "Contacto: <PHONE>.");
        assert_eq!(
            scrub("Contacto: +670 7721 2345, obrigado.").0,
            "Contacto: <PHONE>, obrigado."
        );
        let (out, counts) = scrub("Llámanos: (+670) 7721 2345, gracias.");
        assert_eq!(out, "Llámanos: <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+670 7721 234",    // 7 national digits (fixed line)
            "+670 7721 23456",  // 9 national digits
            "+670 7721 2345 6", // trailing digit after space
            "+670 7721 2345.6", // decimal continuation
            "+670 7721 2345-6", // dash continuation
            "+670 7721\n2345",  // newline inside number
            "+670\n7721 2345",  // newline after prefix
            "+671 7721 2345",   // other country code
            "+67077212345x",    // trailing word char
            "670 7721 2345",    // no country code
            "7721 2345",        // no country code
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(scrub(&text).0, text, "phone={phone}");
        }
        for blocked in ["tel+670 7721 2345", "++670 7721 2345", "x(+670) 7721 2345"] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["PHONE"], 0, "blocked={blocked}");
        }
        assert!(!is_valid_phone("+670 7721 2345.6"));
        assert!(is_valid_phone("+670 7721 2345"));
    }

    #[test]
    fn format_validators() {
        assert!(is_valid_bi("123456789012"));
        assert!(is_valid_bi("123456789"));
        assert!(!is_valid_bi("12345678"));
        assert!(is_valid_nif("4999227"));
        assert!(is_valid_nif("12345678"));
        assert!(!is_valid_nif("123456789"));
        assert!(is_valid_phone("(+670) 7721 2345"));
        assert!(!is_valid_phone("+670 7721 2345x"));
    }

    #[test]
    fn full_pipeline_idempotency_and_counts() {
        let text = "Contacto: ana@exemplo.tl, BI 123456789012, \
                    NIF 4999227, telefone +670 7721 2345, IP 192.168.0.1.";
        let scrubber = full_scrubber();
        let first = scrubber.scrub(text);
        assert_eq!(
            first.text,
            "Contacto: <EMAIL>, BI <BI>, NIF <NIF>, telefone <PHONE>, IP <IP>."
        );
        assert_eq!(first.count("EMAIL"), 1);
        assert_eq!(first.count("BI"), 1);
        assert_eq!(first.count("NIF"), 1);
        assert_eq!(first.count("PHONE"), 1);
        assert_eq!(first.count("IP"), 1);
        let keys: Vec<&str> = first.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["BI", "EMAIL", "IP", "NIF", "PHONE"]);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in ["BI", "EMAIL", "IP", "NIF", "PHONE"] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            vec!["timor_leste_bi", "timor_leste_nif", "timor_leste_phone"]
        );
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &[BI_TAG]);
        assert_eq!(pack[1].tags(), &[NIF_TAG]);
        assert_eq!(pack[2].tags(), &[PHONE_TAG]);
        assert_eq!(BI_TAG, "BI");
        assert_eq!(NIF_TAG, "NIF");
        assert_eq!(PHONE_TAG, "PHONE");

        let counts = scrub("sem pii aqui").1;
        assert_eq!(counts["EMAIL"], 0);
        assert_eq!(counts["BI"], 0);
        assert_eq!(counts["NIF"], 0);
        assert_eq!(counts["PHONE"], 0);
        assert_eq!(counts["IP"], 0);
    }
}
