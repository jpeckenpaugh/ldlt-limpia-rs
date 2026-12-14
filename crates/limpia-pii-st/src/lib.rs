//! São Tomé and Príncipe PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`SaoTomeBiRule`]: São Toméan Bilhete de Identidade numbers, only when
//!   immediately preceded by an explicit label such as `BI`, `B.I.`, or
//!   `Bilhete de Identidade`. Published examples show 5- and 6-digit values
//!   (e.g. official gazette references `09960` / `79812` and the electoral
//!   commission's `123456`); because no authoritative fixed length could be
//!   confirmed, the rule conservatively accepts 5 to 9 ASCII digits under an
//!   explicit label, with no checksum validation.
//! - [`SaoTomeNifRule`]: São Toméan NIF (Número de Identificação Fiscal),
//!   exactly 9 digits, only when immediately preceded by an explicit `NIF` /
//!   `Número de Identificação Fiscal` / `Número de contribuinte` label. No
//!   checksum is validated because no independently confirmed public algorithm
//!   was available.
//! - [`SaoTomePhoneRule`]: `+239` / `(+239)` followed by exactly 7 national
//!   digits (São Tomé and Príncipe uses a closed 7-digit numbering plan after
//!   the 2010 renumbering), with optional spaces, tabs, dots, dashes, and
//!   parentheses between digits.
//!
//! [`rules`] returns the country pack in the intended order (BI, NIF, phone);
//! the core engine still orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed São Toméan identity-card numbers.
pub const BI_TAG: &str = "BI";
/// Tag emitted for scrubbed São Toméan NIFs.
pub const NIF_TAG: &str = "NIF";
/// Tag emitted for scrubbed São Toméan phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const BI_LABELS: &[&str] = &["bi", "b.i.", "bilhete de identidade"];

const NIF_LABELS: &[&str] = &[
    "nif",
    "número de identificação fiscal",
    "numero de identificacao fiscal",
    "número de contribuinte",
    "numero de contribuinte",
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
    if (5..=9).contains(&run) {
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

/// Whether `text` has the shape of a São Toméan BI number (5 to 9 ASCII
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
    if count_ascii_digits(chars, i) == 9 {
        Some(i + 9)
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

/// Whether `text` has the shape of a São Toméan NIF (exactly 9 ASCII digits).
/// Format-only check; no checksum is validated and no context label is
/// required.
pub fn is_valid_nif(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    !chars.is_empty() && match_nif(&chars, 0) == Some(chars.len())
}

/// São Toméan BI rule, gated on an explicit preceding label.
#[derive(Debug, Clone, Copy, Default)]
pub struct SaoTomeBiRule;

impl PiiRule for SaoTomeBiRule {
    fn name(&self) -> &'static str {
        "sao_tome_bi"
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

/// São Toméan NIF rule, gated on an explicit preceding label.
#[derive(Debug, Clone, Copy, Default)]
pub struct SaoTomeNifRule;

impl PiiRule for SaoTomeNifRule {
    fn name(&self) -> &'static str {
        "sao_tome_nif"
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
        // Never start the bare `+239` branch inside `(+239)`.
        if chars.get(i) == Some(&'+') && prev == '(' {
            return None;
        }
        if prev == '(' && i >= 2 && is_word_char(chars[i - 2]) {
            return None;
        }
    }
    // (?:\(\+239\)|\+239)
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'2')
        && chars.get(i + 3) == Some(&'3')
        && chars.get(i + 4) == Some(&'9')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'2')
        && chars.get(i + 2) == Some(&'3')
        && chars.get(i + 3) == Some(&'9')
    {
        4
    } else {
        return None;
    };

    // Exactly 7 national digits; separators allowed but never a newline.
    let pos = consume_separated_ascii_digits(chars, i + prefix_len, 7, is_phone_sep)?;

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

/// Whether `text` is a complete `+239` / `(+239)` phone number with 7 national
/// digits. Format-only check.
pub fn is_valid_phone(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    !chars.is_empty() && match_phone(&chars, 0) == Some(chars.len())
}

/// São Toméan phone number rule (`+239` / `(+239)` + 7 national digits).
#[derive(Debug, Clone, Copy, Default)]
pub struct SaoTomePhoneRule;

impl PiiRule for SaoTomePhoneRule {
    fn name(&self) -> &'static str {
        "sao_tome_phone"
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

/// The São Toméan rule pack: BI, NIF, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(SaoTomeBiRule),
        Box::new(SaoTomeNifRule),
        Box::new(SaoTomePhoneRule),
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
            ("BI 123456", "BI <BI>"),
            ("BI: 09960", "BI: <BI>"),
            ("B.I. 79812", "B.I. <BI>"),
            (
                "Bilhete de Identidade n.º 123456",
                "Bilhete de Identidade n.º <BI>",
            ),
            (
                "Bilhete de Identidade: 123456789",
                "Bilhete de Identidade: <BI>",
            ),
            ("bi # 1234567", "bi # <BI>"),
            ("BI 123456.", "BI <BI>."),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["BI"], 1, "text={text}");
        }
        let (out, counts) = scrub("Identificação: BI 123456, fim.");
        assert_eq!(out, "Identificação: BI <BI>, fim.");
        assert_eq!(counts["BI"], 1);
    }

    #[test]
    fn bi_unlabelled_and_boundary_negatives() {
        for text in [
            "123456",
            "123456789",
            "O número 123456 não é BI.",
            "xBI 123456",
            "BI 1234",       // too short
            "BI 1234567890", // too long
            "BI 123456x",    // trailing word char
            "BI 123456.5",   // decimal continuation
            "BI 123456-01",  // dash continuation
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
    }

    #[test]
    fn nif_labelled_positives() {
        for (text, expected) in [
            ("NIF 123456789", "NIF <NIF>"),
            ("NIF: 123456789.", "NIF: <NIF>."),
            (
                "Número de Identificação Fiscal 123456789",
                "Número de Identificação Fiscal <NIF>",
            ),
            (
                "Numero de Identificacao Fiscal N° 123456789",
                "Numero de Identificacao Fiscal N° <NIF>",
            ),
            (
                "Número de contribuinte: 987654321",
                "Número de contribuinte: <NIF>",
            ),
            ("nif # 123456789", "nif # <NIF>"),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["NIF"], 1, "text={text}");
        }
        let (out, counts) = scrub("Contribuinte: NIF 123456789, São Tomé.");
        assert_eq!(out, "Contribuinte: NIF <NIF>, São Tomé.");
        assert_eq!(counts["NIF"], 1);
    }

    #[test]
    fn nif_unlabelled_and_boundary_negatives() {
        for text in [
            "123456789",
            "O número 123456789 não é NIF.",
            "xNIF 123456789",
            "NIF 12345678",    // 8 digits
            "NIF 1234567890",  // 10 digits
            "NIF 123456789x",  // trailing word char
            "NIF 123456789.5", // decimal continuation
            "NIF 123456789-0", // dash continuation
            "NIF 123 456 789", // grouping not supported
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["NIF"], 0, "text={text}");
        }
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+239 991 2345",
            "+2399912345",
            "+239-222-4500",
            "+239 (991) 2345",
            "(+239) 991 2345",
            "+239\t991\t2345",
            "+239.991.2345",
            "+239 (222) 45-00",
        ] {
            let text = format!("Ligue para {} agora.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Ligue para <PHONE> agora.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
        }
        assert_eq!(scrub("Contacto: +239 991 2345.").0, "Contacto: <PHONE>.");
        assert_eq!(
            scrub("Contacto: +239 991 2345, obrigado.").0,
            "Contacto: <PHONE>, obrigado."
        );
        let (out, counts) = scrub("Llámanos: (+239) 991 2345, gracias.");
        assert_eq!(out, "Llámanos: <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+239 991 234",    // 6 national digits
            "+239 991 23456",  // 8 national digits
            "+239 991 2345 6", // trailing digit after space
            "+239 991 2345.6", // decimal continuation
            "+239 991 2345-6", // dash continuation
            "+239 991\n2345",  // newline inside number
            "+239\n991 2345",  // newline after prefix
            "+238 991 2345",   // other country code
            "+2399912345x",    // trailing word char
            "239 991 2345",    // no country code
            "991 2345",        // no country code
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(scrub(&text).0, text, "phone={phone}");
        }
        for blocked in ["tel+239 991 2345", "++239 991 2345", "x(+239) 991 2345"] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["PHONE"], 0, "blocked={blocked}");
        }
        assert!(!is_valid_phone("+239 991 2345.6"));
        assert!(is_valid_phone("+239 991 2345"));
    }

    #[test]
    fn format_validators() {
        assert!(is_valid_bi("123456"));
        assert!(is_valid_bi("09960"));
        assert!(!is_valid_bi("1234"));
        assert!(is_valid_nif("123456789"));
        assert!(!is_valid_nif("12345678"));
        assert!(is_valid_phone("(+239) 991 2345"));
        assert!(!is_valid_phone("+239 991 2345x"));
    }

    #[test]
    fn full_pipeline_idempotency_and_counts() {
        let text = "Contacto: ana@exemplo.st, BI 123456, \
                    NIF 123456789, telefone +239 991 2345, IP 192.168.0.1.";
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
        assert_eq!(names, vec!["sao_tome_bi", "sao_tome_nif", "sao_tome_phone"]);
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
