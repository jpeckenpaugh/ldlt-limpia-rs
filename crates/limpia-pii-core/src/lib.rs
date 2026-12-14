//! Reusable, dependency-free PII scrubbing engine and rule API.
//!
//! This crate contains no country-specific rules; country crates (for example
//! `limpia-pii-cl`) depend on it and expose a `rules()` constructor returning
//! `Vec<Box<dyn PiiRule>>`. A [`Scrubber`] applies those rules sequentially,
//! replacing each accepted span with `<TAG>` and returning the scrubbed text
//! together with deterministic per-tag counters.
//!
//! # Rule contract
//!
//! Implement [`PiiRule`] for every logical rule:
//!
//! ```
//! use limpia_pii_core::{PiiMatch, PiiRule, RulePhase};
//!
//! struct ExampleRule;
//!
//! impl PiiRule for ExampleRule {
//!     fn name(&self) -> &'static str { "example" }
//!     fn phase(&self) -> RulePhase { RulePhase::NationalId }
//!     fn tags(&self) -> &'static [&'static str] { &["EXAMPLE"] }
//!     fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
//!         if let Some(pos) = text.find("SECRET") {
//!             out.push(PiiMatch { start: pos, end: pos + 6, tag: "EXAMPLE" });
//!         }
//!     }
//! }
//! ```
//!
//! `find` must push **accepted** matches only, in ascending, non-overlapping
//! order, with byte spans (`start..end`) on UTF-8 char boundaries of `text`.
//! Rejected candidates must simply be omitted; callers that need the original
//! Python `re.sub` behavior (where a rejected candidate is consumed whole and
//! scanning resumes after it) do that inside their own scanner, as the
//! built-in rules in [`rules`] and `limpia-pii-cl` do. Empty spans
//! (`start == end`), out-of-range spans and overlaps are ignored by the engine.
//!
//! Each rule must declare every tag it can emit via [`PiiRule::tags`]; the
//! engine pre-registers those tags with a zero count so [`ScrubResult::counts`]
//! always contains deterministic zero entries.
//!
//! # Ordering and sequential replacement
//!
//! Rules are sorted stably by [`RulePhase`]:
//! [`RulePhase::Email`] < [`RulePhase::NationalId`] < [`RulePhase::Phone`] <
//! [`RulePhase::Other`] < [`RulePhase::Ip`]. Phases are applied sequentially:
//! each phase sees the **current** text produced by the previous phase, so
//! earlier replacements (for example an email containing digits) are invisible
//! to later phases, preserving the original Chile pipeline order
//! (`EMAIL` -> `RUT` -> `PHONE` -> `IP`).
//!
//! Within a single phase, all rules inspect the **same text snapshot** and
//! their accepted candidate matches are resolved together before any
//! replacement is applied. Candidates are validated (including UTF-8 char
//! boundaries), sorted deterministically by `(start, end, tag, registration
//! order)`, and grouped into connected overlapping clusters:
//!
//! - Non-overlapping matches are all applied unchanged.
//! - A cluster whose candidates all share one tag is applied once (one
//!   replacement and one count).
//! - A cluster with conflicting tags is disambiguated using
//!   [`PiiRule::context_labels`]: if exactly one candidate tag has a rule
//!   whose context label appears immediately before the span, that tag wins.
//!   Otherwise the overlap is considered ambiguous and the cluster is left
//!   untouched (precision-first: never guess or mislabel). Non-conflicting
//!   clusters in the same phase are still scrubbed.
//!
//! # Tag counters
//!
//! [`ScrubResult::counts`] is a [`BTreeMap<String, usize>`] keyed by tag, so
//! iteration and JSON serialization order are deterministic (lexicographic by
//! tag). Keys from [`PiiRule::tags`] are present even when zero; unexpected
//! tags emitted by a rule are inserted when counted. Use
//! [`ScrubResult::count`] for a simple lookup or [`ScrubResult::counts_vec`]
//! to obtain `(tag, count)` pairs in lexicographic order.

#![forbid(unsafe_code)]

pub mod helpers;
pub mod rules;

pub use helpers::{
    byte_offset, char_offsets, char_span_to_bytes, chars_with_offsets,
    consume_separated_ascii_digits, count_ascii_digits, has_context_label, is_ascii_alnum,
    is_ascii_digit, is_ascii_letter, is_luhn_valid, is_word_char, luhn_check_digit, next_char,
    next_char_at, parse_fixed_digits, prev_char, prev_char_at,
};
pub use rules::{EmailRule, Ipv4Rule, EMAIL_TAG, IP_CONTEXT_LABELS, IP_TAG};

use std::collections::BTreeMap;

/// A single accepted PII match: UTF-8 byte span `start..end` into the input
/// `&str` and the replacement tag emitted as `<tag>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PiiMatch {
    /// Inclusive byte offset of the match start.
    pub start: usize,
    /// Exclusive byte offset of the match end.
    pub end: usize,
    /// Replacement tag (e.g. `"EMAIL"`, `"RUT"`, `"PHONE"`, `"IP"`).
    pub tag: &'static str,
}

/// Deterministic application phase for a rule.
///
/// Variants are ordered by their declaration order: email rules run first,
/// then national identifiers, then phones, then country-specific `Other`
/// rules, with IPv4 detection last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RulePhase {
    /// Email addresses (generic [`EmailRule`]).
    Email = 0,
    /// National identifiers such as Chilean RUT.
    NationalId = 1,
    /// Phone numbers.
    Phone = 2,
    /// Any additional country-specific rule that should run before IP.
    Other = 3,
    /// IPv4 literals (generic [`Ipv4Rule`]); always applied last.
    Ip = 4,
}

/// A PII detection rule operating on the current text.
///
/// Implementations must be stateless/thread-safe (`Send + Sync`) and must not
/// retain references to the input.
pub trait PiiRule: Send + Sync {
    /// Short stable identifier for diagnostics (e.g. `"email"`, `"rut"`).
    fn name(&self) -> &'static str;

    /// Application phase; controls deterministic ordering in [`Scrubber`].
    fn phase(&self) -> RulePhase;

    /// All tags this rule may emit. The engine registers each tag with an
    /// initial count of zero. Tags should be uppercase ASCII without angle
    /// brackets (e.g. `"RUT"`).
    fn tags(&self) -> &'static [&'static str];

    /// Find accepted matches in `text`, pushing them onto `out`.
    ///
    /// Spans are byte offsets into `text`, must lie on char boundaries, be
    /// non-empty, and appear in ascending non-overlapping order.
    fn find(&self, text: &str, out: &mut Vec<PiiMatch>);

    /// Optional context labels used to disambiguate overlapping matches with
    /// a different tag from another rule in the same [`RulePhase`].
    ///
    /// Labels are matched case-insensitively (including accents) immediately
    /// before the candidate span, allowing only whitespace and common label
    /// separators (`:`, `#`, `N°`, `Nº`) in between. The default is empty,
    /// meaning the rule never supplies a disambiguating hint.
    fn context_labels(&self) -> &'static [&'static str] {
        &[]
    }
}

/// Result of scrubbing one document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubResult {
    /// Text after replacing every accepted span with `<TAG>`.
    pub text: String,
    /// Counts per tag, including zero entries declared by rule `tags()`.
    pub counts: BTreeMap<String, usize>,
}

impl ScrubResult {
    /// Count for `tag`, or `0` when the tag was not registered or never matched.
    pub fn count(&self, tag: &str) -> usize {
        self.counts.get(tag).copied().unwrap_or(0)
    }

    /// Counts as `(tag, count)` pairs in lexicographic tag order.
    pub fn counts_vec(&self) -> Vec<(String, usize)> {
        self.counts
            .iter()
            .map(|(tag, count)| (tag.clone(), *count))
            .collect()
    }
}

/// Applies an ordered set of [`PiiRule`]s to text.
///
/// Construction sorts rules stably by [`PiiRule::phase`], preserving
/// registration order within a phase. [`Scrubber::scrub`] runs each phase
/// sequentially on the current text; all rules in a phase inspect the same
/// snapshot and their overlapping candidates are resolved together before
/// replacement.
pub struct Scrubber {
    rules: Vec<Box<dyn PiiRule>>,
}

impl Scrubber {
    /// Build a scrubber from `rules`, stably sorted by [`PiiRule::phase`].
    pub fn new(mut rules: Vec<Box<dyn PiiRule>>) -> Self {
        rules.sort_by_key(|rule| rule.phase());
        Self { rules }
    }

    /// Build an empty scrubber (no rules, text unchanged, empty counts).
    pub fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    /// Append a rule, keeping the rule list stably sorted by phase.
    #[allow(clippy::should_implement_trait)]
    pub fn add(mut self, rule: Box<dyn PiiRule>) -> Self {
        self.rules.push(rule);
        self.rules.sort_by_key(|rule| rule.phase());
        self
    }

    /// The rules in their effective application order.
    pub fn rules(&self) -> &[Box<dyn PiiRule>] {
        &self.rules
    }

    /// Replace all accepted PII spans and return the new text with counts.
    pub fn scrub(&self, text: &str) -> ScrubResult {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for rule in &self.rules {
            for &tag in rule.tags() {
                counts.entry(tag.to_string()).or_insert(0);
            }
        }

        let mut current = text.to_string();
        let mut rule_index = 0usize;
        while rule_index < self.rules.len() {
            let phase = self.rules[rule_index].phase();
            let mut phase_end = rule_index + 1;
            while phase_end < self.rules.len() && self.rules[phase_end].phase() == phase {
                phase_end += 1;
            }

            // Every rule in the phase inspects the same text snapshot.
            let snapshot = current.as_str();
            let mut candidates: Vec<PhaseCandidate> = Vec::new();
            for (offset, rule) in self.rules[rule_index..phase_end].iter().enumerate() {
                let mut raw: Vec<PiiMatch> = Vec::new();
                rule.find(snapshot, &mut raw);
                for m in raw {
                    if m.start >= m.end
                        || m.end > snapshot.len()
                        || !snapshot.is_char_boundary(m.start)
                        || !snapshot.is_char_boundary(m.end)
                    {
                        continue;
                    }
                    candidates.push(PhaseCandidate {
                        m,
                        rule_order: rule_index + offset,
                        labels: rule.context_labels(),
                    });
                }
            }

            let resolved = resolve_phase_candidates(snapshot, candidates);
            if !resolved.is_empty() {
                let mut next = String::with_capacity(snapshot.len());
                let mut cursor = 0usize;
                for m in &resolved {
                    next.push_str(&snapshot[cursor..m.start]);
                    next.push('<');
                    next.push_str(m.tag);
                    next.push('>');
                    *counts.entry(m.tag.to_string()).or_insert(0) += 1;
                    cursor = m.end;
                }
                next.push_str(&snapshot[cursor..]);
                current = next;
            }

            rule_index = phase_end;
        }

        ScrubResult {
            text: current,
            counts,
        }
    }
}

/// A validated candidate match together with the rule metadata needed for
/// deterministic overlap resolution within one phase.
struct PhaseCandidate {
    m: PiiMatch,
    rule_order: usize,
    labels: &'static [&'static str],
}

/// Whether one of `labels` appears immediately before byte offset `start` in
/// `text`, case-insensitively, allowing only whitespace and common label
/// separators (`:`, `#`, `N°`, `Nº`) between the label and the number.
fn context_label_matches(text: &str, start: usize, labels: &[&str]) -> bool {
    if labels.is_empty() || start == 0 {
        return false;
    }
    const WINDOW_CHARS: usize = 64;
    let mut window_start = start;
    let mut taken = 0usize;
    for (idx, _) in text[..start].char_indices().rev() {
        if taken >= WINDOW_CHARS {
            break;
        }
        window_start = idx;
        taken += 1;
    }
    let before = &text[window_start..start];
    let lower: Vec<char> = before.chars().flat_map(|c| c.to_lowercase()).collect();
    let mut end = lower.len();
    loop {
        while end > 0 && lower[end - 1].is_whitespace() {
            end -= 1;
        }
        if end > 0 && matches!(lower[end - 1], ':' | '#') {
            end -= 1;
            continue;
        }
        if end > 0 && matches!(lower[end - 1], '°' | 'º') {
            if end > 1 && lower[end - 2] == 'n' {
                end -= 2;
                continue;
            }
        }
        break;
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
        } else if window_start == 0 {
            true
        } else {
            let prev = text[..window_start].chars().next_back();
            prev.is_some_and(|c| !is_word_char(c) && c != '.')
        };
        if boundary_ok {
            return true;
        }
    }
    false
}

/// Resolve all candidate matches collected from one phase's shared snapshot.
///
/// Returns sorted non-overlapping matches. See the crate-level docs for the
/// exact overlap policy.
fn resolve_phase_candidates(text: &str, mut candidates: Vec<PhaseCandidate>) -> Vec<PiiMatch> {
    candidates.sort_by(|a, b| {
        a.m.start
            .cmp(&b.m.start)
            .then(a.m.end.cmp(&b.m.end))
            .then(a.m.tag.cmp(b.m.tag))
            .then(a.rule_order.cmp(&b.rule_order))
    });
    // Exact duplicate candidates (same span and tag) carry no extra meaning.
    candidates.dedup_by(|a, b| a.m == b.m);

    let mut resolved = Vec::new();
    let mut i = 0usize;
    while i < candidates.len() {
        let mut cluster_end = candidates[i].m.end;
        let mut j = i + 1;
        while j < candidates.len() && candidates[j].m.start < cluster_end {
            cluster_end = cluster_end.max(candidates[j].m.end);
            j += 1;
        }
        let cluster = &candidates[i..j];
        let first_tag = cluster[0].m.tag;
        if cluster.iter().all(|c| c.m.tag == first_tag) {
            // Same-tag overlap: apply once over the covered span.
            let start = cluster.iter().map(|c| c.m.start).min().unwrap();
            let end = cluster.iter().map(|c| c.m.end).max().unwrap();
            resolved.push(PiiMatch {
                start,
                end,
                tag: first_tag,
            });
        } else {
            // Different tags: disambiguate via local context labels.
            let mut hinted_tag: Option<&'static str> = None;
            let mut ambiguous = false;
            for c in cluster {
                if !context_label_matches(text, c.m.start, c.labels) {
                    continue;
                }
                match hinted_tag {
                    None => hinted_tag = Some(c.m.tag),
                    Some(tag) if tag == c.m.tag => {}
                    Some(_) => {
                        ambiguous = true;
                        break;
                    }
                }
            }
            if !ambiguous {
                if let Some(tag) = hinted_tag {
                    let mut start = usize::MAX;
                    let mut end = 0usize;
                    for c in cluster.iter().filter(|c| c.m.tag == tag) {
                        start = start.min(c.m.start);
                        end = end.max(c.m.end);
                    }
                    resolved.push(PiiMatch { start, end, tag });
                }
                // No matching hint: ambiguous conflict, leave the span untouched.
            }
        }
        i = j;
    }
    resolved
}

impl Default for Scrubber {
    fn default() -> Self {
        Self::empty()
    }
}

/// Replace the accepted spans in `matches` with `<TAG>` without counting.
///
/// Invalid/overlapping spans are skipped following the same rules as
/// [`Scrubber::scrub`]. Useful for rule unit tests and custom pipelines.
pub fn replace_spans(text: &str, matches: &[PiiMatch]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for m in matches {
        if m.start < cursor || m.end <= m.start || m.end > text.len() {
            continue;
        }
        if !text.is_char_boundary(m.start) || !text.is_char_boundary(m.end) {
            continue;
        }
        out.push_str(&text[cursor..m.start]);
        out.push('<');
        out.push_str(m.tag);
        out.push('>');
        cursor = m.end;
    }
    out.push_str(&text[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MarkerRule {
        name: &'static str,
        phase: RulePhase,
        tags: &'static [&'static str],
        needle: &'static str,
        tag: &'static str,
    }

    impl PiiRule for MarkerRule {
        fn name(&self) -> &'static str {
            self.name
        }
        fn phase(&self) -> RulePhase {
            self.phase
        }
        fn tags(&self) -> &'static [&'static str] {
            self.tags
        }
        fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
            let mut offset = 0;
            while let Some(pos) = text[offset..].find(self.needle) {
                let start = offset + pos;
                let end = start + self.needle.len();
                out.push(PiiMatch {
                    start,
                    end,
                    tag: self.tag,
                });
                offset = end;
            }
        }
    }

    #[test]
    fn phases_order_rules_stably_and_counts_include_zeros() {
        let scrubber = Scrubber::new(vec![
            Box::new(MarkerRule {
                name: "ip",
                phase: RulePhase::Ip,
                tags: &["IP", "IP_EXTRA"],
                needle: "1.1.1.1",
                tag: "IP",
            }),
            Box::new(MarkerRule {
                name: "id-first",
                phase: RulePhase::NationalId,
                tags: &["ID"],
                needle: "AAA",
                tag: "ID",
            }),
            Box::new(MarkerRule {
                name: "phone",
                phase: RulePhase::Phone,
                tags: &["PHONE"],
                needle: "+56",
                tag: "PHONE",
            }),
            Box::new(MarkerRule {
                name: "id-second",
                phase: RulePhase::NationalId,
                tags: &["ID"],
                needle: "BBB",
                tag: "ID2",
            }),
        ]);
        let names: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["id-first", "id-second", "phone", "ip"]);

        let result = scrubber.scrub("BBB AAA +56 1.1.1.1");
        assert_eq!(result.text, "<ID2> <ID> <PHONE> <IP>");
        assert_eq!(result.count("ID"), 1);
        assert_eq!(result.count("ID2"), 1);
        assert_eq!(result.count("PHONE"), 1);
        assert_eq!(result.count("IP"), 1);
        assert_eq!(result.count("IP_EXTRA"), 0);
        assert_eq!(result.count("MISSING"), 0);
        // BTreeMap keys are deterministic and sorted.
        let keys: Vec<&str> = result.counts.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["ID", "ID2", "IP", "IP_EXTRA", "PHONE"]);
        assert_eq!(
            result.counts_vec(),
            vec![
                ("ID".to_string(), 1),
                ("ID2".to_string(), 1),
                ("IP".to_string(), 1),
                ("IP_EXTRA".to_string(), 0),
                ("PHONE".to_string(), 1),
            ]
        );
    }

    #[test]
    fn each_rule_sees_output_of_previous_rule() {
        // First rule turns "foo" into "<A>"; second rule matches "<A>" only
        // because it runs on the already-replaced text.
        let scrubber = Scrubber::new(vec![
            Box::new(MarkerRule {
                name: "first",
                phase: RulePhase::Email,
                tags: &["A"],
                needle: "foo",
                tag: "A",
            }),
            Box::new(MarkerRule {
                name: "second",
                phase: RulePhase::Phone,
                tags: &["B"],
                needle: "<A>",
                tag: "B",
            }),
        ]);
        let result = scrubber.scrub("foo");
        assert_eq!(result.text, "<B>");
        assert_eq!(result.count("A"), 1);
        assert_eq!(result.count("B"), 1);
    }

    #[test]
    fn add_resorts_stably_and_empty_changes_nothing() {
        let scrubber = Scrubber::empty()
            .add(Box::new(MarkerRule {
                name: "ip",
                phase: RulePhase::Ip,
                tags: &["IP"],
                needle: "x",
                tag: "IP",
            }))
            .add(Box::new(MarkerRule {
                name: "email",
                phase: RulePhase::Email,
                tags: &["EMAIL"],
                needle: "y",
                tag: "EMAIL",
            }));
        let names: Vec<&str> = scrubber.rules().iter().map(|r| r.name()).collect();
        assert_eq!(names, vec!["email", "ip"]);
        let r = Scrubber::default().scrub("unchanged");
        assert_eq!(r.text, "unchanged");
        assert!(r.counts.is_empty());
    }

    #[test]
    fn invalid_and_overlapping_spans_are_ignored() {
        struct BadRule;
        impl PiiRule for BadRule {
            fn name(&self) -> &'static str {
                "bad"
            }
            fn phase(&self) -> RulePhase {
                RulePhase::Other
            }
            fn tags(&self) -> &'static [&'static str] {
                &["BAD"]
            }
            fn find(&self, _text: &str, out: &mut Vec<PiiMatch>) {
                out.push(PiiMatch {
                    start: 0,
                    end: 0,
                    tag: "BAD",
                });
                out.push(PiiMatch {
                    start: 1,
                    end: 3,
                    tag: "BAD",
                }); // not a char boundary
                out.push(PiiMatch {
                    start: 98,
                    end: 99,
                    tag: "BAD",
                }); // out of range
            }
        }
        let r = Scrubber::new(vec![Box::new(BadRule)]).scrub("ééé");
        // 1..3 starts inside the first 'é' (2 bytes); all spans are invalid.
        assert_eq!(r.text, "ééé");
        assert_eq!(r.count("BAD"), 0);
        // A partial overlap also leaves the unmatched remainder intact.
        let text = "abcdef";
        let matches = vec![
            PiiMatch {
                start: 0,
                end: 2,
                tag: "A",
            },
            PiiMatch {
                start: 1,
                end: 4,
                tag: "B",
            },
            PiiMatch {
                start: 4,
                end: 6,
                tag: "C",
            },
        ];
        assert_eq!(replace_spans(text, &matches), "<A>cd<C>");
    }

    #[test]
    fn replace_spans_multibyte_and_overlap() {
        let text = "ñ aé b";
        let matches = vec![
            PiiMatch {
                start: 0,
                end: 2,
                tag: "N",
            },
            PiiMatch {
                start: 3,
                end: 8,
                tag: "X",
            }, // includes "aé b"
            PiiMatch {
                start: 5,
                end: 6,
                tag: "Y",
            }, // overlap ignored
        ];
        assert_eq!(replace_spans(text, &matches), "<N> <X>");
    }

    struct ContextRule {
        name: &'static str,
        phase: RulePhase,
        tags: &'static [&'static str],
        needle: &'static str,
        tag: &'static str,
        labels: &'static [&'static str],
    }

    impl PiiRule for ContextRule {
        fn name(&self) -> &'static str {
            self.name
        }
        fn phase(&self) -> RulePhase {
            self.phase
        }
        fn tags(&self) -> &'static [&'static str] {
            self.tags
        }
        fn find(&self, text: &str, out: &mut Vec<PiiMatch>) {
            let mut offset = 0;
            while let Some(pos) = text[offset..].find(self.needle) {
                let start = offset + pos;
                let end = start + self.needle.len();
                out.push(PiiMatch {
                    start,
                    end,
                    tag: self.tag,
                });
                offset = end;
            }
        }
        fn context_labels(&self) -> &'static [&'static str] {
            self.labels
        }
    }

    fn overlap_scrubber() -> Scrubber {
        Scrubber::new(vec![
            Box::new(ContextRule {
                name: "ruc",
                phase: RulePhase::NationalId,
                tags: &["RUC"],
                needle: "20123456786",
                tag: "RUC",
                labels: &["ruc"],
            }),
            Box::new(ContextRule {
                name: "cuil",
                phase: RulePhase::NationalId,
                tags: &["CUIL"],
                needle: "20123456786",
                tag: "CUIL",
                labels: &["cuil"],
            }),
        ])
    }

    #[test]
    fn same_phase_same_tag_overlap_applied_once() {
        let scrubber = Scrubber::new(vec![
            Box::new(ContextRule {
                name: "dni-ar",
                phase: RulePhase::NationalId,
                tags: &["DNI"],
                needle: "12345678",
                tag: "DNI",
                labels: &["dni"],
            }),
            Box::new(ContextRule {
                name: "dni-pe",
                phase: RulePhase::NationalId,
                tags: &["DNI"],
                needle: "12345678",
                tag: "DNI",
                labels: &["dni"],
            }),
        ]);
        let r = scrubber.scrub("DNI 12345678 fin");
        assert_eq!(r.text, "DNI <DNI> fin");
        assert_eq!(r.count("DNI"), 1);
    }

    #[test]
    fn different_tag_overlap_prefers_context_hint() {
        let scrubber = overlap_scrubber();
        let r = scrubber.scrub("RUC 20123456786 fin");
        assert_eq!(r.text, "RUC <RUC> fin");
        assert_eq!(r.count("RUC"), 1);
        assert_eq!(r.count("CUIL"), 0);

        let r = scrubber.scrub("CUIL: 20123456786 fin");
        assert_eq!(r.text, "CUIL: <CUIL> fin");
        assert_eq!(r.count("RUC"), 0);
        assert_eq!(r.count("CUIL"), 1);

        // Accented multibyte prefix keeps byte offsets valid.
        let r = scrubber.scrub("ñandú RUC 20123456786 fin");
        assert_eq!(r.text, "ñandú RUC <RUC> fin");
        assert_eq!(r.count("RUC"), 1);
    }

    #[test]
    fn different_tag_overlap_without_hint_left_untouched() {
        let scrubber = overlap_scrubber();
        let r = scrubber.scrub("valor 20123456786 fin");
        assert_eq!(r.text, "valor 20123456786 fin");
        assert_eq!(r.count("RUC"), 0);
        assert_eq!(r.count("CUIL"), 0);

        // A label that is not immediately adjacent does not disambiguate.
        let r = scrubber.scrub("RUC es 20123456786 fin");
        assert_eq!(r.text, "RUC es 20123456786 fin");
        assert_eq!(r.count("RUC"), 0);
        assert_eq!(r.count("CUIL"), 0);
    }

    #[test]
    fn ambiguous_overlap_does_not_block_non_conflicting_matches() {
        let scrubber = Scrubber::new(vec![
            Box::new(ContextRule {
                name: "ruc",
                phase: RulePhase::NationalId,
                tags: &["RUC"],
                needle: "20123456786",
                tag: "RUC",
                labels: &["ruc"],
            }),
            Box::new(ContextRule {
                name: "cuil",
                phase: RulePhase::NationalId,
                tags: &["CUIL"],
                needle: "20123456786",
                tag: "CUIL",
                labels: &["cuil"],
            }),
            Box::new(ContextRule {
                name: "cpf",
                phase: RulePhase::NationalId,
                tags: &["CPF"],
                needle: "52998224725",
                tag: "CPF",
                labels: &["cpf"],
            }),
        ]);
        let r = scrubber.scrub("ñandú 20123456786 CPF 52998224725 fin");
        assert_eq!(r.text, "ñandú 20123456786 CPF <CPF> fin");
        assert_eq!(r.count("RUC"), 0);
        assert_eq!(r.count("CUIL"), 0);
        assert_eq!(r.count("CPF"), 1);
    }
}
