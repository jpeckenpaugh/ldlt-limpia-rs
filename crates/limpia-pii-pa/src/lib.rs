//! Panamanian PII rules for the limpia PII engine.
//!
//! Provides:
//! - [`PanamaCiRule`]: Panamanian cédula (`CI`). The canonical hyphenated
//!   three-group form (`8-123-4567`, province 1–14, 7–10 digits total,
//!   groups of 1–4 digits) is accepted directly; a plain 7–10 digit number is
//!   accepted only when immediately preceded by an explicit label such as
//!   `Cédula`, `C.I.` or `CI`.
//! - [`PanamaRucRule`]: Panamanian RUC, always context-gated by an explicit
//!   `RUC` / `R.U.C.` label. Accepts plain 8–10 digit numbers and hyphenated
//!   3–4 group forms (`123456-1-2020`, `8-123-4567`). The official DGI
//!   two-digit verification algorithm is type-dependent (natural vs. legal
//!   person, legacy exceptions and letter prefixes), so no unverified checksum
//!   is invented here.
//! - [`PanamaPhoneRule`]: `+507` / `(+507)` followed by exactly 7 national
//!   digits (landline, first digit `2`–`9`) or exactly 8 national digits
//!   starting with `6` (mobile).
//!
//! [`rules`] returns the pack in the intended order (CI, RUC, phone); the core
//! engine still sorts rules stably by [`limpia_pii_core::RulePhase`].

#![forbid(unsafe_code)]

use limpia_pii_core::helpers::{
    chars_with_offsets, consume_separated_ascii_digits, count_ascii_digits, is_ascii_digit,
    is_word_char, prev_char,
};
use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed Panamanian cédulas.
pub const CI_TAG: &str = "CI";
/// Tag emitted for scrubbed Panamanian RUCs.
pub const RUC_TAG: &str = "RUC";
/// Tag emitted for scrubbed Panamanian phone numbers.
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

const RUC_LABELS: &[&str] = &["r.u.c.", "r.u.c", "ruc"];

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

fn next_boundary_ok(chars: &[char], end: usize) -> bool {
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

fn prev_boundary_ok(chars: &[char], start: usize) -> bool {
    match prev_char(chars, start) {
        Some(prev) => !is_word_char(prev) && prev != '.' && prev != '-',
        None => true,
    }
}

/// Parse the hyphenated cédula form `D-DD-DDDD` (1–2 digit province 1–14,
/// followed by two groups of 1–4 digits, 7–10 digits total). Returns the end
/// char index.
fn parse_ci_hyphenated(chars: &[char], i: usize) -> Option<usize> {
    let g1_len = count_ascii_digits(chars, i);
    if !(1..=2).contains(&g1_len) {
        return None;
    }
    if chars.get(i + g1_len) != Some(&'-') {
        return None;
    }
    let mut province = 0u32;
    for &c in &chars[i..i + g1_len] {
        province = province * 10 + (c as u32 - '0' as u32);
    }
    if !(1..=14).contains(&province) {
        return None;
    }
    let g2_start = i + g1_len + 1;
    let g2_len = count_ascii_digits(chars, g2_start);
    if !(1..=4).contains(&g2_len) {
        return None;
    }
    if chars.get(g2_start + g2_len) != Some(&'-') {
        return None;
    }
    let g3_start = g2_start + g2_len + 1;
    let g3_len = count_ascii_digits(chars, g3_start);
    if !(1..=4).contains(&g3_len) {
        return None;
    }
    let total = g1_len + g2_len + g3_len;
    if !(7..=10).contains(&total) {
        return None;
    }
    Some(g3_start + g3_len)
}

fn parse_ci(chars: &[char], i: usize) -> Option<(usize, bool)> {
    if !is_ascii_digit(chars.get(i).copied()?) {
        return None;
    }
    if let Some(end) = parse_ci_hyphenated(chars, i) {
        if !next_boundary_ok(chars, end) {
            return None;
        }
        // A preceding RUC label on the same hyphenated span is left for the
        // RUC rule; overlap resolution uses the context labels.
        let accepted = !has_label_before(chars, i, RUC_LABELS);
        return Some((end, accepted));
    }
    let run = count_ascii_digits(chars, i);
    if !(7..=10).contains(&run) {
        return None;
    }
    let end = i + run;
    if !next_boundary_ok(chars, end) {
        return None;
    }
    // Plain cédulas are only accepted with an explicit CI/Cédula label.
    Some((end, has_label_before(chars, i, CI_LABELS)))
}

/// Panamanian cédula (CI) rule.
///
/// Hyphenated three-group forms (`8-123-4567`, `13-45-678`) are accepted
/// directly (unless explicitly labelled `RUC`). Plain 7–10 digit numbers
/// require an immediate `Cédula` / `C.I.` / `CI` label. No checksum is
/// validated because the cédula itself carries no public check digit.
#[derive(Debug, Clone, Copy, Default)]
pub struct PanamaCiRule;

impl PiiRule for PanamaCiRule {
    fn name(&self) -> &'static str {
        "panama_ci"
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
            if is_ascii_digit(chars[i]) && prev_boundary_ok(&chars, i) {
                if let Some((end, accepted)) = parse_ci(&chars, i) {
                    if end > i {
                        if accepted {
                            out.push(PiiMatch {
                                start: offsets[i],
                                end: offsets[end],
                                tag: CI_TAG,
                            });
                        }
                        i = end;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
}

/// Parse a hyphenated numeric RUC with 3 or 4 groups (each 1–7 digits,
/// 8–15 digits total), e.g. `123456-1-2020`, `1654475-1-676282` or
/// `8-123-4567`.
fn parse_ruc_hyphenated(chars: &[char], i: usize) -> Option<usize> {
    let mut pos = i;
    let mut groups = 0usize;
    let mut total = 0usize;
    loop {
        let run = count_ascii_digits(chars, pos);
        if run == 0 || run > 7 {
            return None;
        }
        total += run;
        pos += run;
        groups += 1;
        if chars.get(pos) == Some(&'-') && chars.get(pos + 1).is_some_and(|c| is_ascii_digit(*c)) {
            if groups == 4 {
                return None;
            }
            pos += 1;
            continue;
        }
        break;
    }
    if (3..=4).contains(&groups) && (8..=15).contains(&total) {
        Some(pos)
    } else {
        None
    }
}

fn parse_ruc_plain(chars: &[char], i: usize) -> Option<usize> {
    let run = count_ascii_digits(chars, i);
    if (8..=10).contains(&run) {
        Some(i + run)
    } else {
        None
    }
}

/// Panamanian RUC rule, gated on an immediate `RUC` / `R.U.C.` label.
///
/// The official DGI verification digit is a two-pass, type-dependent
/// modulo-11 calculation over a 20-position table (different for natural and
/// legal persons, with legacy exceptions and letter-prefixed variants), so this
/// rule deliberately uses strict formatting plus explicit context labelling
/// instead of an incomplete checksum.
#[derive(Debug, Clone, Copy, Default)]
pub struct PanamaRucRule;

impl PiiRule for PanamaRucRule {
    fn name(&self) -> &'static str {
        "panama_ruc"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::NationalId
    }

    fn tags(&self) -> &'static [&'static str] {
        &[RUC_TAG]
    }

    fn context_labels(&self) -> &'static [&'static str] {
        RUC_LABELS
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        let (chars, offsets) = chars_with_offsets(text);
        let mut i = 0usize;
        while i < chars.len() {
            if is_ascii_digit(chars[i])
                && prev_boundary_ok(&chars, i)
                && has_label_before(&chars, i, RUC_LABELS)
            {
                let end = parse_ruc_hyphenated(&chars, i).or_else(|| parse_ruc_plain(&chars, i));
                if let Some(end) = end {
                    if end > i && next_boundary_ok(&chars, end) {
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

fn phone_prefix_len(chars: &[char], i: usize) -> Option<usize> {
    if chars.get(i) == Some(&'(')
        && chars.get(i + 1) == Some(&'+')
        && chars.get(i + 2) == Some(&'5')
        && chars.get(i + 3) == Some(&'0')
        && chars.get(i + 4) == Some(&'7')
        && chars.get(i + 5) == Some(&')')
    {
        Some(6)
    } else if chars.get(i) == Some(&'+')
        && chars.get(i + 1) == Some(&'5')
        && chars.get(i + 2) == Some(&'0')
        && chars.get(i + 3) == Some(&'7')
    {
        Some(4)
    } else {
        None
    }
}

fn first_national_digit(chars: &[char], start: usize) -> Option<char> {
    let mut pos = start;
    while pos < chars.len() && is_phone_sep(chars[pos]) {
        pos += 1;
    }
    chars.get(pos).copied().filter(|c| is_ascii_digit(*c))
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
    let prefix_len = phone_prefix_len(chars, i)?;
    let start = i + prefix_len;
    let first = first_national_digit(chars, start)?;
    let count = if first == '6' { 8 } else { 7 };
    let end = consume_separated_ascii_digits(chars, start, count, is_phone_sep)?;
    if chars.get(end).is_some_and(|&c| is_word_char(c)) {
        return Some((end, false));
    }

    // Reject a further digit after optional trailing separators and a single
    // sentence-ending period; `.5` is treated as a decimal continuation.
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
    let accepted = match digits.len() {
        8 => digits[0] == '6',
        7 => matches!(digits[0], '2'..='9'),
        _ => false,
    };
    Some((end, accepted))
}

/// Panamanian phone number rule (`+507` / `(+507)`).
///
/// Accepts exactly 7 national digits for landlines (first digit `2`–`9`) or
/// exactly 8 national digits starting with `6` for mobile numbers. Separators
/// are limited to spaces, tabs, dots, dashes and parentheses; newlines are not
/// allowed, and trailing digits/decimal continuations reject the candidate.
#[derive(Debug, Clone, Copy, Default)]
pub struct PanamaPhoneRule;

impl PiiRule for PanamaPhoneRule {
    fn name(&self) -> &'static str {
        "panama_phone"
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

/// The Panamanian rule pack: cédula (CI), RUC, then phone.
pub fn rules() -> Vec<Box<dyn PiiRule>> {
    vec![
        Box::new(PanamaCiRule),
        Box::new(PanamaRucRule),
        Box::new(PanamaPhoneRule),
    ]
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
        Scrubber::new(vec![Box::new(PanamaCiRule)]).scrub(text).text
    }

    fn ruc_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(PanamaRucRule)])
            .scrub(text)
            .text
    }

    fn phone_scrub(text: &str) -> String {
        Scrubber::new(vec![Box::new(PanamaPhoneRule)])
            .scrub(text)
            .text
    }

    #[test]
    fn ci_hyphenated_positives() {
        for (text, expected) in [
            ("Cédula: 8-123-4567.", "Cédula: <CI>."),
            ("CI 8-123-4567", "CI <CI>"),
            ("8-123-4567", "<CI>"),
            ("13-45-678", "<CI>"),
            ("2-1234-123", "<CI>"),
            ("14-1234-123", "<CI>"),
            ("Cédula 12-345-6789", "Cédula <CI>"),
        ] {
            let result = full_scrubber().scrub(text);
            assert_eq!(result.text, expected, "text={text}");
            assert_eq!(result.count(CI_TAG), 1, "text={text}");
            assert_eq!(result.count(RUC_TAG), 0, "text={text}");
        }
    }

    #[test]
    fn ci_plain_requires_label() {
        for (text, expected) in [
            ("Cédula 81234567", "Cédula <CI>"),
            ("CI: 8123456", "CI: <CI>"),
            ("C.I. 8123456789", "C.I. <CI>"),
            ("C.I 1234567", "C.I <CI>"),
            ("Cedula N° 81234567", "Cedula N° <CI>"),
            ("CÉDULA Nº: 81234567", "CÉDULA Nº: <CI>"),
            ("cédula de identidad 81234567", "cédula de identidad <CI>"),
            ("cedula de identidad #81234567", "cedula de identidad #<CI>"),
            ("Su cédula: 81234567.", "Su cédula: <CI>."),
        ] {
            assert_eq!(ci_scrub(text), expected, "text={text}");
        }
        for unlabelled in [
            "81234567",
            "8123456",
            "8123456789",
            "El número 81234567 no es cédula.",
            "documento 81234567",
            "C 81234567",
            "xCI 81234567",
            "Cédula 8123456x",
            "Cédula 81234567.5",
            "Cédula 81234567890", // 11 digits
        ] {
            assert_eq!(ci_scrub(unlabelled), unlabelled, "unlabelled={unlabelled}");
        }
    }

    #[test]
    fn ci_malformed_hyphenated_negatives() {
        for bad in [
            "8-123-45",     // 6 digits
            "8-123-456789", // serial group too long
            "0-123-4567",   // province 0
            "15-123-4567",  // province > 14
            "123-123-4567", // province group too long
            "8-12345-678",  // middle group too long
            "8-1234567",    // only two groups
            "8-123-4567-8", // four groups
            "8--123-4567",
            "x8-123-4567",
            "8-123-4567x",
            "8-123-4567-9",
            "8-123-4567.5",
            ".8-123-4567",
        ] {
            assert_eq!(ci_scrub(bad), bad, "bad={bad}");
        }
        // Sentence-ending period is preserved.
        assert_eq!(ci_scrub("(8-123-4567), fin."), "(<CI>), fin.");
    }

    #[test]
    fn ruc_labelled_positives() {
        for (text, expected) in [
            ("RUC 12345678", "RUC <RUC>"),
            ("RUC: 1234567890", "RUC: <RUC>"),
            ("R.U.C. 123456789", "R.U.C. <RUC>"),
            ("R.U.C 12345678", "R.U.C <RUC>"),
            ("ruc N° 12345678", "ruc N° <RUC>"),
            ("RUC Nº: 12345678", "RUC Nº: <RUC>"),
            ("RUC #12345678", "RUC #<RUC>"),
            ("RUC 123456-1-2020", "RUC <RUC>"),
            ("RUC 1654475-1-676282", "RUC <RUC>"),
            ("RUC 8-123-4567", "RUC <RUC>"),
            ("R.U.C.: 8-123-4567.", "R.U.C.: <RUC>."),
            ("RUC 1-01-12345-6", "RUC <RUC>"),
        ] {
            let result = full_scrubber().scrub(text);
            assert_eq!(result.text, expected, "text={text}");
            assert_eq!(result.count(RUC_TAG), 1, "text={text}");
            assert_eq!(result.count(CI_TAG), 0, "text={text}");
        }
    }

    #[test]
    fn ruc_unlabelled_and_malformed_negatives() {
        for bad in [
            "12345678",
            "1234567890",
            "123456-1-2020",
            "8-123-4567",
            "RUC 1234567",     // 7 digits plain
            "RUC 12345678901", // 11 digits plain
            "RUC 123456-1",    // 2 groups
        ] {
            assert_eq!(ruc_scrub(bad), bad, "bad={bad}");
        }
        // Three hyphenated groups totalling 10 digits are accepted.
        assert_eq!(ruc_scrub("RUC 12345-1-2020"), "RUC <RUC>");
        for blocked in [
            "xRUC 12345678",
            "RUCX 12345678",
            "x12345678",
            "RUC 12345678x",
            "RUC 12345678-1",
            "RUC 12345678.5",
            ".RUC 12345678",
            "RUC 123456-1-2020-1-1",
        ] {
            assert_eq!(ruc_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn ruc_and_ci_overlap_disambiguated_by_label() {
        // Same hyphenated span matches both shapes; labels decide the tag.
        let r = scrub("Cédula 8-123-4567 y RUC 8-123-4567.");
        assert_eq!(r.text, "Cédula <CI> y RUC <RUC>.");
        assert_eq!(r.count(CI_TAG), 1);
        assert_eq!(r.count(RUC_TAG), 1);
        // Unlabelled hyphenated form is a cédula.
        let r = scrub("folio 8-123-4567 fin");
        assert_eq!(r.text, "folio <CI> fin");
        assert_eq!(r.count(CI_TAG), 1);
        assert_eq!(r.count(RUC_TAG), 0);
        // Ambiguous label not immediately before does not gate RUC, so the
        // hyphenated span is read as CI.
        let r = scrub("RUC es 8-123-4567");
        assert_eq!(r.text, "RUC es <CI>");
    }

    #[test]
    fn phone_valid_variants() {
        for phone in [
            "+507 200-1234",
            "+5072001234",
            "+507 6123 4567",
            "+50761234567",
            "(+507) 200 1234",
            "(+507) 6123-4567",
            "+507-200-1234",
            "+507.6000.1234",
            "+507 (200) 1234",
            "+507\t6123\t4567",
            "+507-6000-1234",
        ] {
            let text = format!("Llámenos al {} hoy.", phone);
            let result = scrub(&text);
            assert_eq!(result.text, "Llámenos al <PHONE> hoy.", "phone={phone}");
            assert_eq!(result.count("PHONE"), 1, "phone={phone}");
        }
        assert_eq!(
            phone_scrub("Llame al +507 200-1234. 2 operadores."),
            "Llame al <PHONE>. 2 operadores."
        );
        let result = scrub("Llámanos: (+507) 6123 4567, gracias.");
        assert_eq!(result.text, "Llámanos: <PHONE>, gracias.");
        assert_eq!(result.count("PHONE"), 1);
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+507 100-1234",    // first landline digit 1
            "+507 012-3456",    // first landline digit 0
            "+507 612-3456",    // mobile must have 8 national digits
            "+507 200-123",     // 6 digits
            "+507 200-12345",   // 8 digits starting with 2
            "+507 6123-45678",  // 9 digits
            "+507 200 1234 5",  // trailing digit after separator
            "+507 200 1234.5",  // decimal continuation
            "+507 200-12345.6", // longer decimal
            "+507 200\n1234",   // newline join
            "+507\n200 1234",   // newline after country code
            "+506 200 1234",    // other country code
            "+1 809 555 0100",  // other country code
            "200 1234",         // no country code
            "6123 4567",        // no country code
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(phone_scrub(&text), text, "phone={phone}");
        }
        for blocked in [
            "tel+507 200-1234",
            "++507 200-1234",
            "x(+507) 200 1234",
            "+(+507) 200 1234",
        ] {
            assert_eq!(phone_scrub(blocked), blocked, "blocked={blocked}");
        }
    }

    #[test]
    fn rules_pack_metadata_and_zero_counters() {
        let pack = rules();
        let names: Vec<&str> = pack.iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["panama_ci", "panama_ruc", "panama_phone"]);
        assert_eq!(pack[0].phase(), RulePhase::NationalId);
        assert_eq!(pack[1].phase(), RulePhase::NationalId);
        assert_eq!(pack[2].phase(), RulePhase::Phone);
        assert_eq!(pack[0].tags(), &["CI"]);
        assert_eq!(pack[1].tags(), &["RUC"]);
        assert_eq!(pack[2].tags(), &["PHONE"]);

        let no_pii = scrub("sin pii");
        assert_eq!(no_pii.text, "sin pii");
        let keys: Vec<&str> = no_pii.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["CI", "EMAIL", "IP", "PHONE", "RUC"]);
        for tag in ["CI", "RUC", "PHONE", "EMAIL", "IP"] {
            assert_eq!(no_pii.count(tag), 0, "tag={tag}");
        }
    }

    #[test]
    fn combined_pipeline_idempotency_and_counters() {
        let input = concat!(
            "Contacto: ana@ejemplo.pa, Cédula 8-123-4567, ",
            "RUC 123456-1-2020, teléfono +507 6123 4567, ",
            "fijo (+507) 200-1234, IP 192.168.0.1."
        );
        let expected = concat!(
            "Contacto: <EMAIL>, Cédula <CI>, ",
            "RUC <RUC>, teléfono <PHONE>, ",
            "fijo <PHONE>, IP <IP>."
        );
        let scrubber = full_scrubber();
        let first = scrubber.scrub(input);
        assert_eq!(first.text, expected);
        assert_eq!(first.count("EMAIL"), 1);
        assert_eq!(first.count("CI"), 1);
        assert_eq!(first.count("RUC"), 1);
        assert_eq!(first.count("PHONE"), 2);
        assert_eq!(first.count("IP"), 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        for tag in ["EMAIL", "CI", "RUC", "PHONE", "IP"] {
            assert_eq!(second.count(tag), 0, "tag={tag}");
        }
        let effective: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(
            effective,
            vec!["email", "panama_ci", "panama_ruc", "panama_phone", "ipv4"]
        );
    }

    #[test]
    fn multibyte_prefix_offsets() {
        let r = scrub("ñandú: Cédula 8-123-4567, RUC: 12345678, tel (+507) 6123 4567.");
        assert_eq!(r.text, "ñandú: Cédula <CI>, RUC: <RUC>, tel <PHONE>.");
        assert_eq!(r.count("CI"), 1);
        assert_eq!(r.count("RUC"), 1);
        assert_eq!(r.count("PHONE"), 1);
    }
}
