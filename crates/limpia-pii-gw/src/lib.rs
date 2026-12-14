//! Guinea-Bissau PII rules for the limpia PII engine.
//!
//! Provides a deliberately conservative, structure-based pack with **no
//! invented check digits**:
//! - [`GuineaBissauBiRule`] / [`is_valid_bi`]: Guinea-Bissau Bilhete de
//!   Identidade (BI) with the documented 9-digit structure, gated on an
//!   explicit preceding label (`BI`, `B.I.`, `Bilhete de Identidade`). No
//!   checksum is validated.
//! - [`GuineaBissauNifRule`] / [`is_valid_nif`]: Guinea-Bissau NIF with a
//!   9-digit structure, gated on an explicit preceding label (`NIF`,
//!   `Número de Identificação Fiscal`). No checksum is validated.
//! - [`GuineaBissauPhoneRule`]: `+245` / `(+245)` followed by a national
//!   number. The current ITU/Wikipedia numbering plan uses 9-digit national
//!   numbers (landline starting `4`, mobile starting `9`); older references
//!   list legacy 7-digit numbers. Both exact lengths are accepted with strict
//!   prefix sets: 9 digits starting `4` or `9`, and 7 digits starting `3`,
//!   `4`, `5`, `6`, `7` or `9`. Separators (space, tab, dot, dash,
//!   parentheses) are allowed between digits but not newlines; trailing digits
//!   and decimal continuations are rejected while a sentence-ending period is
//!   preserved.
//!
//! [`rules`] returns the pack in the intended order: BI, NIF, phone. The core
//! engine orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, is_ascii_digit, is_word_char,
    parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Guinea-Bissau Bilhetes de Identidade.
pub const BI_TAG: &str = "BI";
/// Tag emitted for scrubbed Guinea-Bissau NIFs.
pub const NIF_TAG: &str = "NIF";
/// Tag emitted for scrubbed Guinea-Bissau phone numbers.
pub const PHONE_TAG: &str = "PHONE";

/// Explicit context labels accepted for Guinea-Bissau BI numbers.
pub const BI_LABELS: &[&str] = &["bilhete de identidade", "b.i.", "bi"];

/// Explicit context labels accepted for Guinea-Bissau NIF numbers.
pub const NIF_LABELS: &[&str] = &[
    "número de identificação fiscal",
    "numero de identificacao fiscal",
    "nif",
];

/// Case-insensitive label check immediately before char index `i`.
///
/// Allows only whitespace and the common label separators `:`, `#`, `N°` and
/// `Nº` between the label and the number, and requires the label to start on a
/// word boundary (not immediately after a word character or `.`).
fn label_before(chars: &[char], i: usize, labels: &[&str]) -> bool {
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
        if end == 0 {
            break;
        }
        match lower[end - 1] {
            ':' | '#' => end -= 1,
            '°' | 'º' => {
                end -= 1;
                if end > 0 && lower[end - 1] == 'n' {
                    end -= 1;
                }
            }
            _ => break,
        }
    }
    if end == 0 {
        return false;
    }
    for label in labels {
        let label_chars: Vec<char> = label.to_lowercase().chars().collect();
        if label_chars.is_empty() || end < label_chars.len() {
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

fn leading_id_boundary_ok(chars: &[char], i: usize) -> bool {
    match prev_char(chars, i) {
        None => true,
        Some(prev) => !is_word_char(prev) && prev != '.' && prev != '-',
    }
}

fn trailing_id_boundary_ok(chars: &[char], end: usize) -> bool {
    match chars.get(end) {
        None => true,
        Some(&next) => {
            if is_word_char(next) || next == '-' {
                return false;
            }
            if next == '.' && chars.get(end + 1).is_some_and(|c| is_word_char(*c)) {
                return false;
            }
            true
        }
    }
}

/// Whether `text` is a structurally valid Guinea-Bissau BI number
/// (exactly 9 ASCII digits).
///
/// Leading/trailing whitespace is ignored. No checksum is validated.
pub fn is_valid_bi(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    parse_fixed_digits(&chars, 0, 9).is_some_and(|end| end == chars.len())
}

/// Whether `text` is a structurally valid Guinea-Bissau NIF number
/// (exactly 9 ASCII digits).
///
/// Leading/trailing whitespace is ignored. No checksum is validated.
pub fn is_valid_nif(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    parse_fixed_digits(&chars, 0, 9).is_some_and(|end| end == chars.len())
}

fn match_nine_digit_id(chars: &[char], i: usize, labels: &[&str]) -> Option<usize> {
    if !leading_id_boundary_ok(chars, i) || !label_before(chars, i, labels) {
        return None;
    }
    let end = parse_fixed_digits(chars, i, 9)?;
    if !trailing_id_boundary_ok(chars, end) {
        return None;
    }
    Some(end)
}

/// Guinea-Bissau Bilhete de Identidade rule (9 digits, context-gated).
#[derive(Debug, Clone, Copy, Default)]
pub struct GuineaBissauBiRule;

impl PiiRule for GuineaBissauBiRule {
    fn name(&self) -> &'static str {
        "guinea_bissau_bi"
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
            if let Some(end) = match_nine_digit_id(&chars, i, BI_LABELS) {
                out.push(PiiMatch {
                    start: offsets[i],
                    end: offsets[end],
                    tag: BI_TAG,
                });
                i = end;
                continue;
            }
            i += 1;
        }
    }
}

/// Guinea-Bissau NIF rule (9 digits, context-gated).
#[derive(Debug, Clone, Copy, Default)]
pub struct GuineaBissauNifRule;

impl PiiRule for GuineaBissauNifRule {
    fn name(&self) -> &'static str {
        "guinea_bissau_nif"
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
            if let Some(end) = match_nine_digit_id(&chars, i, NIF_LABELS) {
                out.push(PiiMatch {
                    start: offsets[i],
                    end: offsets[end],
                    tag: NIF_TAG,
                });
                i = end;
                continue;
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

fn match_country_prefix(chars: &[char], i: usize) -> Option<usize> {
    if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'2')
        && chars.get(i + 3) == Some(&'4')
        && chars.get(i + 4) == Some(&'5')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'2')
        && chars.get(i + 2) == Some(&'4')
        && chars.get(i + 3) == Some(&'5')
    {
        Some(4)
    } else {
        None
    }
}

fn match_phone(chars: &[char], i: usize) -> Option<(usize, bool)> {
    // (?<![\w+]); reject a `+245` branch whose '(' belongs to a word, e.g.
    // `x(+245) ...` must not partially match inside the parentheses.
    if let Some(prev) = prev_char(chars, i) {
        if is_word_char(prev) || prev == '+' {
            return None;
        }
        if prev == '(' && i >= 2 && (is_word_char(chars[i - 2]) || chars[i - 2] == '+') {
            return None;
        }
    }
    let prefix_len = match_country_prefix(chars, i)?;
    let prefix_end = i + prefix_len;

    // Prefer the current 9-digit plan; fall back to the legacy 7-digit length.
    // A trailing-digit check below prevents a longer number from being cut
    // short to the fallback length.
    let (pos, expected_len) = if let Some(end) =
        consume_separated_ascii_digits(chars, prefix_end, 9, is_phone_sep)
    {
        (end, 9usize)
    } else if let Some(end) = consume_separated_ascii_digits(chars, prefix_end, 7, is_phone_sep) {
        (end, 7usize)
    } else {
        return None;
    };

    // Reject a following digit (including after optional separators) and a
    // decimal continuation; allow a sentence-ending period.
    let mut k = pos;
    while k < chars.len() && is_phone_trailing_sep(chars[k]) {
        k += 1;
    }
    if k < chars.len() && chars[k] == '.' {
        k += 1;
    }
    if k < chars.len() && is_ascii_digit(chars[k]) {
        return Some((pos, false));
    }
    if chars.get(pos).is_some_and(|&c| is_word_char(c)) {
        return Some((pos, false));
    }

    let digits: Vec<char> = chars[prefix_end..pos]
        .iter()
        .copied()
        .filter(|c| is_ascii_digit(*c))
        .collect();
    if digits.len() != expected_len {
        return Some((pos, false));
    }
    let accepted = match (expected_len, digits.first()) {
        (9, Some('4' | '9')) => true,
        (7, Some('3' | '4' | '5' | '6' | '7' | '9')) => true,
        _ => false,
    };
    Some((pos, accepted))
}

/// Guinea-Bissau phone number rule (`+245` / `(+245)` followed by a 9-digit
/// national number starting `4`/`9`, or a legacy 7-digit national number
/// starting `3`/`4`/`5`/`6`/`7`/`9`).
#[derive(Debug, Clone, Copy, Default)]
pub struct GuineaBissauPhoneRule;

impl PiiRule for GuineaBissauPhoneRule {
    fn name(&self) -> &'static str {
        "guinea_bissau_phone"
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

/// The Guinea-Bissau rule pack: BI, NIF, then Guinea-Bissau phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(GuineaBissauBiRule),
        Box::new(GuineaBissauNifRule),
        Box::new(GuineaBissauPhoneRule),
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
            ("BI 123456789", "BI <BI>"),
            (
                "Bilhete de Identidade: 123456789",
                "Bilhete de Identidade: <BI>",
            ),
            ("B.I. N° 987654321", "B.I. N° <BI>"),
            (
                "bilhete de identidade 555666777",
                "bilhete de identidade <BI>",
            ),
            ("BI: 123456789.", "BI: <BI>."),
            ("BI 123456789, fim", "BI <BI>, fim"),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["BI"], 1, "text={text}");
            assert_eq!(counts["NIF"], 0, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        let (out, counts) = scrub("Cidadão: BI 123456789, fim.");
        assert_eq!(out, "Cidadão: BI <BI>, fim.");
        assert_eq!(counts["BI"], 1);
    }

    #[test]
    fn bi_unlabelled_and_boundary_negatives() {
        for text in [
            "123456789",
            "El número 123456789 no es BI.",
            "BI 12345678",
            "BI 1234567890",
            "BI 123456789x",
            "BI 123456789.5",
            "BI 123456789-0",
            "xBI 123456789",
            "BIX 123456789",
            "BI: 12345678A",
            "BI1234567890",
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
        // A NIF-labelled number is tagged NIF, never BI.
        let (out, counts) = scrub("NIF 123456789");
        assert_eq!(out, "NIF <NIF>");
        assert_eq!(counts["BI"], 0);
        assert_eq!(counts["NIF"], 1);
    }

    #[test]
    fn nif_labelled_positives() {
        for (text, expected) in [
            ("NIF 112345678", "NIF <NIF>"),
            ("NIF: 512345678", "NIF: <NIF>"),
            (
                "Número de Identificação Fiscal 887654321",
                "Número de Identificação Fiscal <NIF>",
            ),
            (
                "numero de identificacao fiscal: 910000069",
                "numero de identificacao fiscal: <NIF>",
            ),
            ("NIF N° 123456789", "NIF N° <NIF>"),
            ("NIF: 112345678.", "NIF: <NIF>."),
            ("NIF 112345678, fin", "NIF <NIF>, fin"),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["NIF"], 1, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
    }

    #[test]
    fn nif_unlabelled_and_boundary_negatives() {
        for text in [
            "112345678",
            "El número 112345678 no es NIF.",
            "NIF 11234567",
            "NIF 1123456789",
            "NIF 112345678x",
            "NIF 112345678.5",
            "NIF 112345678-0",
            "xNIF 112345678",
            "NIFX 112345678",
            "NIF: 11234567A",
            "NIF1123456789",
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["NIF"], 0, "text={text}");
        }
        // A BI-labelled number is tagged BI, never NIF.
        let (out, counts) = scrub("BI 112345678");
        assert_eq!(out, "BI <BI>");
        assert_eq!(counts["NIF"], 0);
        assert_eq!(counts["BI"], 1);
    }

    #[test]
    fn phone_valid_variants_current_nine_digit_and_legacy_seven() {
        for phone in [
            "+245 955 123 456",
            "+245955123456",
            "+245 44 301 2345",
            "(+245) 955 123 456",
            "+245-955-123-456",
            "+245 (955) 123.456",
            "+245\t955\t123\t456",
            "+245 961 234 567",
            // Legacy 7-digit national numbers.
            "+245 955 1234",
            "+2459551234",
            "+245 512 3456",
            "+245 321 2345",
            "(+245) 966 1234",
            "+245-955-1234",
        ] {
            let text = format!("Ligue para {} hoje.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Ligue para <PHONE> hoje.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
            assert_eq!(counts["BI"], 0, "phone={phone}");
            assert_eq!(counts["NIF"], 0, "phone={phone}");
        }
        assert_eq!(scrub("Telefone: +245 955 123 456.").0, "Telefone: <PHONE>.");
        assert_eq!(scrub("Telefone: +245 955 1234.").0, "Telefone: <PHONE>.");
        let (out, counts) = scrub("Telefone: (+245) 955 123 456, obrigado.");
        assert_eq!(out, "Telefone: <PHONE>, obrigado.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+245 955 123 45",    // 8 digits
            "+245 955 123 4567",  // 10 digits
            "+245 955 1234 5",    // 8 digits
            "+245 955 123 456 7", // 10 digits
            "+245 512 345 678",   // 9 digits but first national digit 5
            "+245 855 123 456",   // 9 digits but first national digit 8
            "+245 855 1234",      // 7 digits but first national digit 8
            "+245 255 1234",      // 7 digits but first national digit 2
            "+245 055 1234",      // 7 digits but first national digit 0
            "+245 955 1234.5",
            "+245 955 123 456.7",
            "+245 955 123\n456",
            "+245\n955 123 456",
            "+245 955 123 456x",
            "+244 923 123 456",
            "+258 84 123 4567",
            "+225 07 123 456",
            "955 123 456",
            "955 1234",
        ] {
            let text = format!("Número: {}.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, text, "phone={phone}");
            assert_eq!(counts["PHONE"], 0, "phone={phone}");
        }
        for blocked in [
            "tel+245 955 123 456",
            "++245 955 123 456",
            "x(+245) 955 123 456",
            "+(+245) 955 123 456",
        ] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["PHONE"], 0, "blocked={blocked}");
        }
        assert_eq!(
            scrub("Ligue +245 955 123 456. 2 operadores atendem.").0,
            "Ligue <PHONE>. 2 operadores atendem."
        );
        assert_eq!(
            scrub("Código +245 955 123 456.5 não é telefone.").0,
            "Código +245 955 123 456.5 não é telefone."
        );
    }

    #[test]
    fn validators_are_structural_only() {
        assert!(is_valid_bi("123456789"));
        assert!(is_valid_bi("  987654321  "));
        assert!(!is_valid_bi("12345678"));
        assert!(!is_valid_bi("1234567890"));
        assert!(!is_valid_bi("12345678A"));
        assert!(is_valid_nif("112345678"));
        assert!(is_valid_nif("  910000069  "));
        assert!(!is_valid_nif("11234567"));
        assert!(!is_valid_nif("1123456789"));
        assert!(!is_valid_nif("11234567A"));
    }

    #[test]
    fn full_pipeline_idempotency_and_counts() {
        let text = "Email: ana@exemplo.gw, BI 123456789, \
                    NIF 112345678, tel +245 955 123 456, IP 192.168.0.1.";
        let scrubber = full_scrubber();
        let first = scrubber.scrub(text);
        assert_eq!(
            first.text,
            "Email: <EMAIL>, BI <BI>, NIF <NIF>, tel <PHONE>, IP <IP>."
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
            vec![
                "guinea_bissau_bi",
                "guinea_bissau_nif",
                "guinea_bissau_phone"
            ]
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
