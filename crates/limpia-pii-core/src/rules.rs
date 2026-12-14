//! Generic, language-independent PII rules: email addresses and IPv4 literals.
//!
//! Both rules replicate the exact lookbehind/lookahead semantics of the
//! original hand-written Rust/Python scanners (no regex crate involved).

use crate::helpers::{
    chars_with_offsets, has_context_label, is_ascii_alnum, is_ascii_digit, is_ascii_letter,
    is_word_char, prev_char,
};
use crate::{PiiMatch, PiiRule, RulePhase};

/// Tag emitted for scrubbed email addresses.
pub const EMAIL_TAG: &str = "EMAIL";
/// Tag emitted for scrubbed IPv4 addresses.
pub const IP_TAG: &str = "IP";

/// Labels that, when immediately preceding whitespace-terminated context,
/// indicate a version/article number rather than an IPv4 address.
pub const IP_CONTEXT_LABELS: &[&str] = &[
    "v",
    "versión",
    "version",
    "release",
    "artículo",
    "art.",
    "sección",
    "capítulo",
    "numeral",
    "inciso",
    "nº",
    "n°",
    "nro.",
    "version",
];

struct ScanMatch {
    end: usize,
    accepted: bool,
}

fn is_email_local(c: char) -> bool {
    is_word_char(c) || c == '.' || c == '+' || c == '-'
}

/// Parse an ASCII domain label at `start`: `[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?`.
/// Returns (end, all_ascii_letters, char_len).
fn parse_domain_label(chars: &[char], start: usize) -> Option<(usize, bool, usize)> {
    if start >= chars.len() || !is_ascii_alnum(chars[start]) {
        return None;
    }
    let mut end = start;
    while end < chars.len() && (is_ascii_alnum(chars[end]) || chars[end] == '-') {
        end += 1;
    }
    if end == start || chars[end - 1] == '-' {
        return None;
    }
    let len = end - start;
    let all_letters = chars[start..end].iter().all(|&c| is_ascii_letter(c));
    Some((end, all_letters, len))
}

fn match_email(chars: &[char], i: usize) -> Option<ScanMatch> {
    // (?<![\w.+-])
    if let Some(prev) = prev_char(chars, i) {
        if is_email_local(prev) {
            return None;
        }
    }
    if i >= chars.len() || !is_email_local(chars[i]) {
        return None;
    }
    // [\w.+-]+ greedy
    let mut run_end = i;
    while run_end < chars.len() && is_email_local(chars[run_end]) {
        run_end += 1;
    }
    if run_end >= chars.len() || chars[run_end] != '@' {
        return None;
    }
    let domain_start = run_end + 1;
    let (first_end, _, _) = parse_domain_label(chars, domain_start)?;
    let mut pos = first_end;
    let mut candidate: Option<usize> = None;
    // (?:\.label)* \.[A-Za-z]{2,}
    while pos < chars.len() && chars[pos] == '.' {
        let seg_start = pos + 1;
        let (seg_end, all_letters, seg_len) = match parse_domain_label(chars, seg_start) {
            Some(v) => v,
            None => break,
        };
        let lookahead_ok =
            seg_end >= chars.len() || !(is_word_char(chars[seg_end]) || chars[seg_end] == '-');
        if all_letters && seg_len >= 2 && lookahead_ok {
            candidate = Some(seg_end);
        }
        pos = seg_end;
    }
    candidate.map(|end| ScanMatch {
        end,
        accepted: true,
    })
}

fn parse_octet(chars: &[char], start: usize) -> Option<usize> {
    let at = |offset: usize| chars.get(start + offset).copied();
    let d = |offset: usize| at(offset).filter(|c| is_ascii_digit(*c));
    // 25[0-5]
    if at(0) == Some('2') && at(1) == Some('5') && matches!(at(2), Some('0'..='5')) {
        return Some(start + 3);
    }
    // 2[0-4]\d
    if at(0) == Some('2') && matches!(at(1), Some('0'..='4')) && d(2).is_some() {
        return Some(start + 3);
    }
    // 1\d\d
    if at(0) == Some('1') && d(1).is_some() && d(2).is_some() {
        return Some(start + 3);
    }
    // [1-9]?\d (greedy: prefer two digits when first is 1-9)
    if matches!(at(0), Some('1'..='9')) && d(1).is_some() {
        return Some(start + 2);
    }
    if d(0).is_some() {
        return Some(start + 1);
    }
    None
}

fn match_ip(chars: &[char], offsets: &[usize], text: &str, i: usize) -> Option<ScanMatch> {
    // (?<![\d.])
    if let Some(prev) = prev_char(chars, i) {
        if is_ascii_digit(prev) || prev == '.' {
            return None;
        }
    }
    if i >= chars.len() || !is_ascii_digit(chars[i]) {
        return None;
    }
    let mut pos = i;
    for octet_idx in 0..4 {
        let end = parse_octet(chars, pos)?;
        pos = end;
        if octet_idx < 3 {
            if chars.get(pos) != Some(&'.') {
                return None;
            }
            pos += 1;
        }
    }
    // (?!\.?\d)
    if pos < chars.len() {
        if is_ascii_digit(chars[pos]) {
            return None;
        }
        if chars[pos] == '.' && chars.get(pos + 1).is_some_and(|c| is_ascii_digit(*c)) {
            return None;
        }
    }
    let before_start = i.saturating_sub(20);
    let before = &text[offsets[before_start]..offsets[i]];
    let accepted = !has_context_label(before, IP_CONTEXT_LABELS);
    Some(ScanMatch { end: pos, accepted })
}

/// Scan left to right applying `matcher` (mimicking Python `re.sub`): rejected
/// matches are emitted verbatim and scanning resumes after the rejected span.
fn scan_rule<F>(text: &str, tag: &'static str, matcher: F, out: &mut Vec<PiiMatch>)
where
    F: Fn(&[char], &[usize], &str, usize) -> Option<ScanMatch>,
{
    let (chars, offsets) = chars_with_offsets(text);
    let mut i = 0usize;
    while i < chars.len() {
        if let Some(m) = matcher(&chars, &offsets, text, i) {
            if m.end > i {
                if m.accepted {
                    out.push(PiiMatch {
                        start: offsets[i],
                        end: offsets[m.end],
                        tag,
                    });
                }
                i = m.end;
                continue;
            }
        }
        i += 1;
    }
}

/// Generic email address rule.
///
/// Matches `local@domain.tld` with the lookbehind `(?<![\w.+-])` and the final
/// TLD constrained to at least two ASCII letters with a non-word/non-hyphen
/// lookahead, preserving the exact behavior of the original Rust filter.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmailRule;

impl PiiRule for EmailRule {
    fn name(&self) -> &'static str {
        "email"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::Email
    }

    fn tags(&self) -> &'static [&'static str] {
        &[EMAIL_TAG]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        // Every match contains '@'; skip the per-character scan when absent.
        if !text.contains('@') {
            return;
        }
        scan_rule(
            text,
            EMAIL_TAG,
            |chars, _offsets, _text, i| match_email(chars, i),
            out,
        );
    }
}

/// Generic IPv4 literal rule.
///
/// Matches dotted quads with the original octet ranges, lookbehind `(?<![\d.])`,
/// lookahead `(?!\.?\d)`, and suppression when preceded by a version/article
/// context label (see [`IP_CONTEXT_LABELS`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv4Rule;

impl PiiRule for Ipv4Rule {
    fn name(&self) -> &'static str {
        "ipv4"
    }

    fn phase(&self) -> RulePhase {
        RulePhase::Ip
    }

    fn tags(&self) -> &'static [&'static str] {
        &[IP_TAG]
    }

    fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
        // Every match contains three dots; skip the scan when absent.
        if !text.contains('.') {
            return;
        }
        scan_rule(text, IP_TAG, match_ip, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Scrubber;

    fn scrub_email(text: &str) -> (String, usize) {
        let s = Scrubber::new(vec![Box::new(EmailRule)]);
        let r = s.scrub(text);
        (r.text, *r.counts.get(EMAIL_TAG).unwrap_or(&0))
    }

    fn scrub_ip(text: &str) -> (String, usize) {
        let s = Scrubber::new(vec![Box::new(Ipv4Rule)]);
        let r = s.scrub(text);
        (r.text, *r.counts.get(IP_TAG).unwrap_or(&0))
    }

    #[test]
    fn email_basic_and_lookarounds() {
        for email in [
            "contacto@municipalidad.cl",
            "juan.perez+boletin@correo.uc.cl",
            "a_b-c@example-domain.org",
        ] {
            let (out, n) = scrub_email(&format!("Escriba a {} hoy.", email));
            assert_eq!(out, "Escriba a <EMAIL> hoy.");
            assert_eq!(n, 1);
        }
        // A leading local-part char is greedily included in the local part.
        let (out, n) = scrub_email("xcontacto@municipalidad.cl");
        assert_eq!(out, "<EMAIL>");
        assert_eq!(n, 1);
        // TLD must be at least two ASCII letters and not followed by word/'-'.
        for bad in [
            "ana@example.c",
            "ana@example.1",
            "ana@example.cl-x",
            "ana@example.clx1",
            "ana@example",
            "@example.cl",
        ] {
            let (out, n) = scrub_email(bad);
            assert_eq!(out, bad, "bad={bad}");
            assert_eq!(n, 0);
        }
    }

    #[test]
    fn email_multi_label_greedy_and_unicode() {
        let (out, n) = scrub_email("Correo: a.b@sub.dominio.municipalidad.cl; fin");
        assert_eq!(out, "Correo: <EMAIL>; fin");
        assert_eq!(n, 1);
        // Unicode local-part word chars are accepted like Python \w.
        let (out, n) = scrub_email("joñ@ejemplo.cl");
        assert_eq!(out, "<EMAIL>");
        assert_eq!(n, 1);
        // Trailing label that fails TLD lookahead backtracks to earlier label.
        let (out, n) = scrub_email("ana@example.cl.com-x");
        assert_eq!(out, "<EMAIL>.com-x");
        assert_eq!(n, 1);
    }

    #[test]
    fn email_bytes_spans_with_multibyte_prefix() {
        let text = "ñandú: ana@ejemplo.cl.";
        let s = Scrubber::new(vec![Box::new(EmailRule)]);
        let r = s.scrub(text);
        assert_eq!(r.text, "ñandú: <EMAIL>.");
        assert_eq!(r.counts[EMAIL_TAG], 1);
    }

    #[test]
    fn ip_basic_ranges_and_boundaries() {
        let (out, n) = scrub_ip("Conéctese a 10.0.0.1 desde la red.");
        assert_eq!(out, "Conéctese a <IP> desde la red.");
        assert_eq!(n, 1);
        for bad in [
            "256.1.1.1",
            "1.2.3.4.5",
            "1.2.3",
            "01.2.3.4",
            "1.2.3.04",
            "999.1.1.1",
        ] {
            let (out, n) = scrub_ip(&format!("Ver {} fin", bad));
            assert_eq!(out, format!("Ver {} fin", bad), "bad={bad}");
            assert_eq!(n, 0);
        }
        // Lookarounds only guard digits/dots: adjacent letters are allowed,
        // matching the original Python/Rust semantics.
        assert_eq!(
            scrub_ip("Ver 1.2.3.4x fin"),
            ("Ver <IP>x fin".to_string(), 1)
        );
        assert_eq!(
            scrub_ip("Ver x1.2.3.4 fin"),
            ("Ver x<IP> fin".to_string(), 1)
        );
    }

    #[test]
    fn ip_context_exclusions() {
        for labelled in [
            "versión 1.2.3.4",
            "Version 10.0.19.2",
            "v1.2.3.4",
            "Art. 3.1.2.4",
            "artículo 2.1.1.5",
            "sección 4.2.1.1",
            "N° 1.1.2.3",
            "nº 1.1.2.3",
            "capítulo 5.0.0.1",
            "numeral 1.0.0.1",
            "inciso 2.0.0.1",
            "nro. 7.7.7.7",
            "release 1.2.3.4",
        ] {
            let text = format!("Ver {} del documento.", labelled);
            let (out, n) = scrub_ip(&text);
            assert_eq!(out, text, "labelled={labelled}");
            assert_eq!(n, 0);
        }
        // Label too far before the quad (>20 chars window) does not suppress.
        let (out, _) = scrub_ip("v 123456789012345678901 1.2.3.4");
        assert_eq!(out, "v 123456789012345678901 <IP>");
        // "v" inside a word does not count as a context label.
        let (out, _) = scrub_ip("acerv 1.2.3.4");
        assert_eq!(out, "acerv <IP>");
    }

    #[test]
    fn ip_unicode_bytes_before_match() {
        let (out, n) = scrub_ip("ñandú 192.168.0.1.");
        assert_eq!(out, "ñandú <IP>.");
        assert_eq!(n, 1);
    }
}
