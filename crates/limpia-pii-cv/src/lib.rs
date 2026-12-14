//! Cabo Verdean PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`CaboVerdeBiRule`]: Cabo Verdean Bilhete de Identidade / Cartão Nacional
//!   de Identificação, only when immediately preceded by an explicit label such
//!   as `BI`, `B.I.`, `Bilhete de Identidade`, `CNI`, or
//!   `Cartão Nacional de Identificação`. Two published shapes are accepted:
//!   the 13-character CNI form `YYYYMMDDSAAAC` (8 birth-date digits, sex letter
//!   `F`/`M`, 3 sequential digits and 1 check digit) and the legacy 9-digit BI
//!   form. No checksum is validated because no independently confirmed public
//!   algorithm was available; the rule is therefore label-gated.
//! - [`CaboVerdeNifRule`]: Cabo Verdean NIF (Número de Identificação Fiscal),
//!   exactly 9 digits, plain or grouped as `XXX XXX XXX`, only when immediately
//!   preceded by an explicit `NIF` / `Número de Identificação Fiscal` /
//!   `Número de contribuinte` label. The two trailing control digits are not
//!   validated: Cabo Verde's NIF check-digit algorithm could not be confirmed
//!   from an authoritative specification, so the rule stays precision-first
//!   and context-gated.
//! - [`CaboVerdePhoneRule`]: `+238` / `(+238)` followed by exactly 7 national
//!   digits (Cabo Verde uses a closed 7-digit numbering plan), with optional
//!   spaces, tabs, dots, dashes, and parentheses between digits.
//!
//! [`rules`] returns the country pack in the intended order (BI, NIF, phone);
//! the core engine still orders it by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, parse_fixed_digits, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Cabo Verdean identity-card numbers.
pub const BI_TAG: &str = "BI";
/// Tag emitted for scrubbed Cabo Verdean NIFs.
pub const NIF_TAG: &str = "NIF";
/// Tag emitted for scrubbed Cabo Verdean phone numbers.
pub const PHONE_TAG: &str = "PHONE";

const BI_LABELS: &[&str] = &[
    "bi",
    "b.i.",
    "bilhete de identidade",
    "cartão nacional de identificação",
    "cartao nacional de identificacao",
    "cni",
];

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

/// Try the 13-character CNI shape `YYYYMMDDSAAAC`: 8 digits, an `F`/`M` sex
/// marker, 3 sequential digits, and 1 check digit.
fn try_cni(chars: &[char], i: usize) -> Option<usize> {
    let p = parse_fixed_digits(chars, i, 8)?;
    let sex = *chars.get(p)?;
    if !matches!(sex, 'F' | 'M' | 'f' | 'm') {
        return None;
    }
    let p = parse_fixed_digits(chars, p + 1, 3)?;
    parse_fixed_digits(chars, p, 1)
}

fn parse_bi_candidate(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    if let Some(end) = try_cni(chars, i) {
        return Some(end);
    }
    if count_ascii_digits(chars, i) == 9 {
        Some(i + 9)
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

/// Whether `text` has the shape of a Cabo Verdean BI/CNI number (13-character
/// CNI form or legacy 9 digits). Format-only check; no checksum is validated
/// and no context label is required.
pub fn is_valid_bi(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    !chars.is_empty() && match_bi(&chars, 0) == Some(chars.len())
}

fn try_grouped_nif(chars: &[char], i: usize) -> Option<usize> {
    let p = parse_fixed_digits(chars, i, 3)?;
    if chars.get(p) != Some(&' ') {
        return None;
    }
    let p = parse_fixed_digits(chars, p + 1, 3)?;
    if chars.get(p) != Some(&' ') {
        return None;
    }
    let end = parse_fixed_digits(chars, p + 1, 3)?;
    // Reject a fourth 3-digit group glued on with a space.
    if chars.get(end) == Some(&' ') && chars.get(end + 1).is_some_and(|c| is_ascii_digit(*c)) {
        return None;
    }
    Some(end)
}

fn parse_nif_candidate(chars: &[char], i: usize) -> Option<usize> {
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    if let Some(end) = try_grouped_nif(chars, i) {
        return Some(end);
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

/// Whether `text` has the shape of a Cabo Verdean NIF (9 plain digits or
/// `XXX XXX XXX`). Format-only check; the control digits are not validated
/// and no context label is required.
pub fn is_valid_nif(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    !chars.is_empty() && match_nif(&chars, 0) == Some(chars.len())
}

/// Cabo Verdean BI/CNI rule, gated on an explicit preceding label.
#[derive(Debug, Clone, Copy, Default)]
pub struct CaboVerdeBiRule;

impl PiiRule for CaboVerdeBiRule {
    fn name(&self) -> &'static str {
        "cabo_verde_bi"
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
                        i = end;
                        continue;
                    }
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }
}

/// Cabo Verdean NIF rule, gated on an explicit preceding label.
#[derive(Debug, Clone, Copy, Default)]
pub struct CaboVerdeNifRule;

impl PiiRule for CaboVerdeNifRule {
    fn name(&self) -> &'static str {
        "cabo_verde_nif"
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
                        i = end;
                        continue;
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
        // Never start the bare `+238` branch inside `(+238)`.
        if chars.get(i) == Some(&'+') && prev == '(' {
            return None;
        }
        if prev == '(' && i >= 2 && is_word_char(chars[i - 2]) {
            return None;
        }
    }
    // (?:\(\+238\)|\+238)
    let prefix_len = if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'2')
        && chars.get(i + 3) == Some(&'3')
        && chars.get(i + 4) == Some(&'8')
        && chars.get(i + 5) == Some(&')')
    {
        6
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'2')
        && chars.get(i + 2) == Some(&'3')
        && chars.get(i + 3) == Some(&'8')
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

/// Whether `text` is a complete `+238` / `(+238)` phone number with 7 national
/// digits. Format-only check.
pub fn is_valid_phone(text: &str) -> bool {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    !chars.is_empty() && match_phone(&chars, 0) == Some(chars.len())
}

/// Cabo Verdean phone number rule (`+238` / `(+238)` + 7 national digits).
#[derive(Debug, Clone, Copy, Default)]
pub struct CaboVerdePhoneRule;

impl PiiRule for CaboVerdePhoneRule {
    fn name(&self) -> &'static str {
        "cabo_verde_phone"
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

/// The Cabo Verdean rule pack: BI/CNI, NIF, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(CaboVerdeBiRule),
        Box::new(CaboVerdeNifRule),
        Box::new(CaboVerdePhoneRule),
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
            ("BI 19900101M0014", "BI <BI>"),
            ("B.I. 19900101F0012", "B.I. <BI>"),
            (
                "Bilhete de Identidade n.º 19900101M0014",
                "Bilhete de Identidade n.º <BI>",
            ),
            (
                "Bilhete de Identidade: 123456789",
                "Bilhete de Identidade: <BI>",
            ),
            ("CNI 20001231F1230", "CNI <BI>"),
            (
                "Cartão Nacional de Identificação 19991231M9999",
                "Cartão Nacional de Identificação <BI>",
            ),
            (
                "Cartao Nacional de Identificacao N° 19800101F1234",
                "Cartao Nacional de Identificacao N° <BI>",
            ),
            ("BI: 123456789.", "BI: <BI>."),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["BI"], 1, "text={text}");
        }
        // Multibyte prefix keeps byte spans correct.
        let (out, counts) = scrub("Identificação: BI 19900101M0014, fim.");
        assert_eq!(out, "Identificação: BI <BI>, fim.");
        assert_eq!(counts["BI"], 1);
    }

    #[test]
    fn bi_unlabelled_and_boundary_negatives() {
        for text in [
            "19900101M0014",
            "123456789",
            "O número 19900101M0014 não é BI.",
            "xBI 123456789",
            "BI 19900101X0014",  // invalid sex marker
            "BI 19900101M00145", // trailing digit
            "BI 19900101M0014x", // trailing word char
            "BI 12345678",       // 8 digits
            "BI 1234567890",     // 10 digits
            "BI 123456789.5",    // decimal continuation
            "BI 123456789-01",   // dash continuation
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["BI"], 0, "text={text}");
        }
    }

    #[test]
    fn nif_labelled_positives() {
        for (text, expected) in [
            ("NIF 100123456", "NIF <NIF>"),
            ("NIF: 200123456.", "NIF: <NIF>."),
            ("NIF 100 123 456", "NIF <NIF>"),
            (
                "Número de Identificação Fiscal 100123456",
                "Número de Identificação Fiscal <NIF>",
            ),
            (
                "Numero de Identificacao Fiscal N° 100 123 456",
                "Numero de Identificacao Fiscal N° <NIF>",
            ),
            (
                "Número de contribuinte: 200123456",
                "Número de contribuinte: <NIF>",
            ),
            ("nif # 999999999", "nif # <NIF>"),
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, expected, "text={text}");
            assert_eq!(counts["NIF"], 1, "text={text}");
        }
        let (out, counts) = scrub("Contribuinte: NIF 100123456, Praia.");
        assert_eq!(out, "Contribuinte: NIF <NIF>, Praia.");
        assert_eq!(counts["NIF"], 1);
    }

    #[test]
    fn nif_unlabelled_and_boundary_negatives() {
        for text in [
            "100123456",
            "100 123 456",
            "O número 100123456 não é NIF.",
            "xNIF 100123456",
            "NIF 10012345",      // 8 digits
            "NIF 1001234567",    // 10 digits
            "NIF 100123456x",    // trailing word char
            "NIF 100123456.5",   // decimal continuation
            "NIF 100123456-7",   // dash continuation
            "NIF 100 123 456 7", // malformed grouping
            "NIF 100-123-456",   // unsupported separators
        ] {
            let (out, counts) = scrub(text);
            assert_eq!(out, text, "text={text}");
            assert_eq!(counts["NIF"], 0, "text={text}");
        }
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+238 991 12 34",
            "+2389911234",
            "+238-221-12-34",
            "+238 (221) 1234",
            "(+238) 991 12 34",
            "+238\t991\t12\t34",
            "+238.991.12.34",
            "+238 (991) 12-34",
        ] {
            let text = format!("Ligue para {} agora.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(out, "Ligue para <PHONE> agora.", "phone={phone}");
            assert_eq!(counts["PHONE"], 1, "phone={phone}");
        }
        assert_eq!(scrub("Contacto: +238 991 12 34.").0, "Contacto: <PHONE>.");
        assert_eq!(
            scrub("Contacto: +238 991 12 34, obrigado.").0,
            "Contacto: <PHONE>, obrigado."
        );
        let (out, counts) = scrub("Llámanos: (+238) 991 12 34, gracias.");
        assert_eq!(out, "Llámanos: <PHONE>, gracias.");
        assert_eq!(counts["PHONE"], 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+238 991 123",     // 6 national digits
            "+238 991 12 345",  // 8 national digits
            "+238 991 12 34 5", // trailing digit after space
            "+238 991 12 34.5", // decimal continuation
            "+238 991 12 34-5", // dash continuation
            "+238 991\n12 34",  // newline inside number
            "+238\n991 12 34",  // newline after prefix
            "+239 991 12 34",   // other country code
            "+2389911234x",     // trailing word char
            "238 991 12 34",    // no country code
            "991 12 34",        // no country code
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(scrub(&text).0, text, "phone={phone}");
        }
        for blocked in ["tel+238 991 12 34", "++238 991 12 34", "x(+238) 991 12 34"] {
            let (out, counts) = scrub(blocked);
            assert_eq!(out, blocked, "blocked={blocked}");
            assert_eq!(counts["PHONE"], 0, "blocked={blocked}");
        }
        // Validator and parse agree on malformed lookahead.
        assert!(!is_valid_phone("+238 991 12 34.5"));
        assert!(is_valid_phone("+238 991 12 34"));
    }

    #[test]
    fn format_validators() {
        assert!(is_valid_bi("19900101M0014"));
        assert!(is_valid_bi("123456789"));
        assert!(!is_valid_bi("19900101X0014"));
        assert!(is_valid_nif("100123456"));
        assert!(is_valid_nif("100 123 456"));
        assert!(!is_valid_nif("10012345"));
        assert!(is_valid_phone("(+238) 991 12 34"));
        assert!(!is_valid_phone("+238 991 12 34x"));
    }

    #[test]
    fn full_pipeline_idempotency_and_counts() {
        let text = "Contacto: ana@exemplo.cv, BI 19900101M0014, \
                    NIF 100123456, telefone +238 991 12 34, IP 192.168.0.1.";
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
            vec!["cabo_verde_bi", "cabo_verde_nif", "cabo_verde_phone"]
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
