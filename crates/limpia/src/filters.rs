//! Document quality filters ported from the Python `limpia` package.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::hash::Hash;

use crate::config::{FineWebConfig, GopherQualityConfig, GopherRepetitionConfig, LanguageConfig};
use crate::document::Document;
use crate::hashing::{FastMap, FastSet};
use crate::pipeline::Filter;
use crate::text::{
    is_py_whitespace, needs_lowercase, split_lines_ref, split_paragraphs_ref, split_words_ref,
    strip_punctuation_str,
};

const ELLIPSES: (&str, &str) = ("...", "…");

fn char_len(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.chars().count()
    }
}

fn has_alphabetic(s: &str) -> bool {
    if s.is_ascii() {
        s.bytes().any(|b| b.is_ascii_alphabetic())
    } else {
        s.chars().any(|c| c.is_alphabetic())
    }
}

/// Return (fraction of items that repeat an earlier item, their character fraction).
///
/// The first occurrence of an item is not counted as a duplicate. The character
/// fraction is the characters of the repeated items divided by `total_chars`.
pub fn duplicate_fractions(items: &[String], total_chars: usize) -> (f64, f64) {
    duplicate_fractions_ref(items, total_chars)
}

fn duplicate_fractions_ref<S: AsRef<str>>(items: &[S], total_chars: usize) -> (f64, f64) {
    if items.is_empty() {
        return (0.0, 0.0);
    }
    let mut seen: FastSet<&str> = FastSet::default();
    let mut dup_items = 0usize;
    let mut dup_chars = 0usize;
    for item in items {
        let s = item.as_ref();
        if seen.contains(s) {
            dup_items += 1;
            dup_chars += char_len(s);
        } else {
            seen.insert(s);
        }
    }
    let item_frac = dup_items as f64 / items.len() as f64;
    let char_frac = if total_chars > 0 {
        dup_chars as f64 / total_chars as f64
    } else {
        0.0
    };
    (item_frac, char_frac)
}

const PACK_BITS: u32 = 12;
const PACK_MAX_ID: u32 = (1 << PACK_BITS) - 1;

/// Map each word to a small integer ID unique within the document. Returns
/// `None` when there are too many distinct words for 12-bit packed keys.
fn build_word_ids<S: AsRef<str> + Eq + Hash>(words: &[S]) -> Option<Vec<u32>> {
    let mut map: FastMap<&str, u32> =
        FastMap::with_capacity_and_hasher(words.len(), Default::default());
    let mut ids = Vec::with_capacity(words.len());
    for word in words {
        let s = word.as_ref();
        match map.get(s) {
            Some(&id) => ids.push(id),
            None => {
                let id = map.len() as u32;
                if id > PACK_MAX_ID {
                    return None;
                }
                map.insert(s, id);
                ids.push(id);
            }
        }
    }
    Some(ids)
}

#[inline]
fn packed_key(ids: &[u32], start: usize, n: usize) -> u128 {
    let mut key = 0u128;
    for k in 0..n {
        key = (key << PACK_BITS) | ids[start + k] as u128;
    }
    key
}

fn top_ngram_char_fraction_packed<S: AsRef<str>>(
    words: &[S],
    ids: &[u32],
    n: usize,
    total_chars: usize,
) -> f64 {
    let count_ngrams = words.len() - n + 1;
    let mut counts: FastMap<u128, (usize, usize)> =
        FastMap::with_capacity_and_hasher(count_ngrams, Default::default());
    let mut order: Vec<u128> = Vec::with_capacity(count_ngrams);
    for i in 0..count_ngrams {
        let key = packed_key(ids, i, n);
        match counts.get_mut(&key) {
            Some(entry) => entry.0 += 1,
            None => {
                counts.insert(key, (1, i));
                order.push(key);
            }
        }
    }
    let mut best: Option<(usize, usize, u128)> = None;
    for key in &order {
        let (count, first) = *counts.get(key).unwrap();
        if best.map_or(true, |(best_count, _, _)| count > best_count) {
            best = Some((count, first, *key));
        }
    }
    let (best_count, first, _) = match best {
        Some(v) => v,
        None => return 0.0,
    };
    if best_count < 2 {
        return 0.0;
    }
    let gram = &words[first..first + n];
    let ngram_chars = gram.iter().map(|w| char_len(w.as_ref())).sum::<usize>() + (n - 1);
    let frac = (best_count * ngram_chars) as f64 / total_chars as f64;
    frac.min(1.0)
}

fn duplicated_ngram_char_fraction_packed<S: AsRef<str>>(
    words: &[S],
    ids: &[u32],
    n: usize,
    total_chars: usize,
) -> f64 {
    let count_ngrams = words.len() - n + 1;
    let mut marked = vec![false; words.len()];
    let mut seen: FastSet<u128> =
        FastSet::with_capacity_and_hasher(count_ngrams, Default::default());
    for i in 0..count_ngrams {
        let key = packed_key(ids, i, n);
        if !seen.insert(key) {
            for slot in marked.iter_mut().skip(i).take(n) {
                *slot = true;
            }
        }
    }
    let mut covered = 0usize;
    for (word, is_marked) in words.iter().zip(marked.iter()) {
        if *is_marked {
            covered += char_len(word.as_ref());
        }
    }
    let frac = covered as f64 / total_chars as f64;
    frac.min(1.0)
}

fn top_ngram_char_fraction_impl<S>(words: &[S], n: usize, total_chars: usize) -> f64
where
    S: AsRef<str> + Eq + Hash,
{
    if total_chars == 0 || n == 0 || words.len() < n {
        return 0.0;
    }
    if n <= 10 {
        if let Some(ids) = build_word_ids(words) {
            return top_ngram_char_fraction_packed(words, &ids, n, total_chars);
        }
    }
    let mut counts: FastMap<&[S], usize> =
        FastMap::with_capacity_and_hasher(words.len() - n + 1, Default::default());
    let mut order: Vec<&[S]> = Vec::with_capacity(words.len() - n + 1);
    for i in 0..=(words.len() - n) {
        let gram = &words[i..i + n];
        match counts.get_mut(gram) {
            Some(c) => *c += 1,
            None => {
                counts.insert(gram, 1);
                order.push(gram);
            }
        }
    }
    let mut best_gram: Option<&[S]> = None;
    let mut best_count = 0usize;
    for gram in &order {
        let count = *counts.get(gram).unwrap_or(&0);
        if count > best_count {
            best_count = count;
            best_gram = Some(gram);
        }
    }
    if best_count < 2 {
        return 0.0;
    }
    let gram = match best_gram {
        Some(g) => g,
        None => return 0.0,
    };
    let ngram_chars = gram.iter().map(|w| char_len(w.as_ref())).sum::<usize>() + (gram.len() - 1);
    let frac = (best_count * ngram_chars) as f64 / total_chars as f64;
    frac.min(1.0)
}

fn top_ngram_with_ids<S: AsRef<str> + Eq + Hash>(
    words: &[S],
    ids: &Option<Vec<u32>>,
    n: usize,
    total_chars: usize,
) -> f64 {
    if total_chars == 0 || n == 0 || words.len() < n {
        return 0.0;
    }
    if let Some(ids) = ids {
        if n <= 10 {
            return top_ngram_char_fraction_packed(words, ids, n, total_chars);
        }
    }
    top_ngram_char_fraction_impl(words, n, total_chars)
}

fn duplicated_ngram_with_ids<S: AsRef<str> + Eq + Hash>(
    words: &[S],
    ids: &Option<Vec<u32>>,
    n: usize,
    total_chars: usize,
) -> f64 {
    if total_chars == 0 || n == 0 || words.len() < n {
        return 0.0;
    }
    if let Some(ids) = ids {
        if n <= 10 {
            return duplicated_ngram_char_fraction_packed(words, ids, n, total_chars);
        }
    }
    duplicated_ngram_char_fraction_impl(words, n, total_chars)
}

/// Fraction of characters contained within the most frequent word n-gram.
///
/// Ties between equally frequent n-grams go to the one that occurs first.
/// An n-gram that occurs only once is not repetition, so the result is 0.
pub fn top_ngram_char_fraction(words: &[String], n: usize, total_chars: usize) -> f64 {
    top_ngram_char_fraction_impl(words, n, total_chars)
}

fn duplicated_ngram_char_fraction_impl<S>(words: &[S], n: usize, total_chars: usize) -> f64
where
    S: AsRef<str> + Eq + Hash,
{
    if total_chars == 0 || n == 0 || words.len() < n {
        return 0.0;
    }
    if n <= 10 {
        if let Some(ids) = build_word_ids(words) {
            return duplicated_ngram_char_fraction_packed(words, &ids, n, total_chars);
        }
    }
    let mut marked = vec![false; words.len()];
    let mut seen: FastSet<&[S]> =
        FastSet::with_capacity_and_hasher(words.len() - n + 1, Default::default());
    for i in 0..=(words.len() - n) {
        let gram = &words[i..i + n];
        if !seen.insert(gram) {
            for slot in marked.iter_mut().skip(i).take(n) {
                *slot = true;
            }
        }
    }
    let mut covered = 0usize;
    for (word, is_marked) in words.iter().zip(marked.iter()) {
        if *is_marked {
            covered += char_len(word.as_ref());
        }
    }
    let frac = covered as f64 / total_chars as f64;
    frac.min(1.0)
}

/// Fraction of characters inside word n-grams that already occurred earlier.
///
/// A word is marked if it belongs to any n-gram occurrence whose n-gram has
/// appeared at an earlier position. Overlapping occurrences mark each word at
/// most once.
pub fn duplicated_ngram_char_fraction(words: &[String], n: usize, total_chars: usize) -> f64 {
    duplicated_ngram_char_fraction_impl(words, n, total_chars)
}

fn count_nonoverlapping(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    haystack.match_indices(needle).count()
}

fn starts_with_any(line: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|p| !p.is_empty() && line.starts_with(p.as_str()))
}

fn ends_with_any(line: &str, suffixes: &[String]) -> bool {
    suffixes
        .iter()
        .any(|s| !s.is_empty() && line.ends_with(s.as_str()))
}

struct GopherQualityStats {
    n_words: usize,
    mean_word_length: f64,
    hash_word_ratio: f64,
    ellipsis_word_ratio: f64,
    bullet_lines_ratio: f64,
    ellipsis_lines_ratio: f64,
    alpha_words_ratio: f64,
    distinct_stopwords: usize,
}

/// Gopher quality rules (word counts, lengths, symbols, bullets, stopwords).
pub struct GopherQualityFilter {
    min_words: f64,
    max_words: f64,
    min_mean_word_length: f64,
    max_mean_word_length: f64,
    max_symbol_word_ratio: f64,
    max_bullet_lines_ratio: f64,
    max_ellipsis_lines_ratio: f64,
    min_alpha_words_ratio: f64,
    min_stopwords: f64,
    bullet_prefixes: Vec<String>,
    stopwords: FastSet<String>,
}

impl GopherQualityFilter {
    pub fn new(config: &GopherQualityConfig, stopwords: &HashSet<String>) -> Self {
        Self {
            min_words: config.min_words as f64,
            max_words: config.max_words as f64,
            min_mean_word_length: config.min_mean_word_length,
            max_mean_word_length: config.max_mean_word_length,
            max_symbol_word_ratio: config.max_symbol_word_ratio,
            max_bullet_lines_ratio: config.max_bullet_lines_ratio,
            max_ellipsis_lines_ratio: config.max_ellipsis_lines_ratio,
            min_alpha_words_ratio: config.min_alpha_words_ratio,
            min_stopwords: config.min_stopwords as f64,
            bullet_prefixes: config.bullet_prefixes.clone(),
            stopwords: stopwords.iter().cloned().collect(),
        }
    }

    fn compute(&self, text: &str) -> GopherQualityStats {
        let words = split_words_ref(text, false);
        self.compute_with_words(text, &words)
    }

    pub fn measure(&self, text: &str) -> BTreeMap<String, f64> {
        let s = self.compute(text);
        let mut stats = BTreeMap::new();
        stats.insert("n_words".to_string(), s.n_words as f64);
        stats.insert("mean_word_length".to_string(), s.mean_word_length);
        stats.insert("hash_word_ratio".to_string(), s.hash_word_ratio);
        stats.insert("ellipsis_word_ratio".to_string(), s.ellipsis_word_ratio);
        stats.insert("bullet_lines_ratio".to_string(), s.bullet_lines_ratio);
        stats.insert("ellipsis_lines_ratio".to_string(), s.ellipsis_lines_ratio);
        stats.insert("alpha_words_ratio".to_string(), s.alpha_words_ratio);
        stats.insert(
            "distinct_stopwords".to_string(),
            s.distinct_stopwords as f64,
        );
        stats
    }
}

impl Filter for GopherQualityFilter {
    fn name(&self) -> &str {
        "gopher_quality"
    }

    fn check(&self, doc: &Document) -> Option<String> {
        // Fast path: `n_words` is the first rule and the most selective one,
        // so avoid measuring the remaining statistics when it already fails.
        let words = split_words_ref(&doc.text, false);
        if (words.len() as f64) < self.min_words {
            return Some("gopher_quality:too_few_words".to_string());
        }
        if (words.len() as f64) > self.max_words {
            return Some("gopher_quality:too_many_words".to_string());
        }
        let s = self.compute_with_words(&doc.text, &words);
        let mean = s.mean_word_length;
        if mean < self.min_mean_word_length {
            return Some("gopher_quality:short_mean_word_length".to_string());
        }
        if mean > self.max_mean_word_length {
            return Some("gopher_quality:long_mean_word_length".to_string());
        }
        if s.hash_word_ratio > self.max_symbol_word_ratio {
            return Some("gopher_quality:hash_ratio".to_string());
        }
        if s.ellipsis_word_ratio > self.max_symbol_word_ratio {
            return Some("gopher_quality:ellipsis_ratio".to_string());
        }
        if s.bullet_lines_ratio > self.max_bullet_lines_ratio {
            return Some("gopher_quality:bullet_lines".to_string());
        }
        if s.ellipsis_lines_ratio > self.max_ellipsis_lines_ratio {
            return Some("gopher_quality:ellipsis_lines".to_string());
        }
        if s.alpha_words_ratio < self.min_alpha_words_ratio {
            return Some("gopher_quality:alpha_words_ratio".to_string());
        }
        if (s.distinct_stopwords as f64) < self.min_stopwords {
            return Some("gopher_quality:too_few_stopwords".to_string());
        }
        None
    }
}

impl GopherQualityFilter {
    fn compute_with_words(&self, text: &str, words: &[Cow<'_, str>]) -> GopherQualityStats {
        let n_words = words.len();

        let total_word_chars: usize = words.iter().map(|w| char_len(w.as_ref())).sum();
        let mean_word_length = if n_words > 0 {
            total_word_chars as f64 / n_words as f64
        } else {
            0.0
        };
        let hash_count = text.bytes().filter(|&b| b == b'#').count();
        let hash_word_ratio = if n_words > 0 {
            hash_count as f64 / n_words as f64
        } else {
            0.0
        };
        let ellipses =
            count_nonoverlapping(text, ELLIPSES.0) + count_nonoverlapping(text, ELLIPSES.1);
        let ellipsis_word_ratio = if n_words > 0 {
            ellipses as f64 / n_words as f64
        } else {
            0.0
        };
        let lines = split_lines_ref(text);
        let bullet_lines_ratio = if lines.is_empty() {
            0.0
        } else {
            lines
                .iter()
                .filter(|line| starts_with_any(line, &self.bullet_prefixes))
                .count() as f64
                / lines.len() as f64
        };
        let ellipsis_lines_ratio = if lines.is_empty() {
            0.0
        } else {
            lines
                .iter()
                .filter(|line| line.ends_with(ELLIPSES.0) || line.ends_with(ELLIPSES.1))
                .count() as f64
                / lines.len() as f64
        };
        let mut token_count = 0usize;
        let mut alpha_count = 0usize;
        for token in text.split(is_py_whitespace) {
            if token.is_empty() {
                continue;
            }
            token_count += 1;
            if has_alphabetic(token) {
                alpha_count += 1;
            }
        }
        let alpha_words_ratio = if token_count == 0 {
            0.0
        } else {
            alpha_count as f64 / token_count as f64
        };
        let mut distinct_lower: FastSet<Cow<'_, str>> = FastSet::default();
        for word in words {
            let raw = word.as_ref();
            if needs_lowercase(raw) {
                distinct_lower.insert(Cow::Owned(raw.to_lowercase()));
            } else {
                distinct_lower.insert(Cow::Borrowed(raw));
            }
        }
        let distinct_stopwords = distinct_lower
            .iter()
            .filter(|w| self.stopwords.contains(w.as_ref()))
            .count();
        GopherQualityStats {
            n_words,
            mean_word_length,
            hash_word_ratio,
            ellipsis_word_ratio,
            bullet_lines_ratio,
            ellipsis_lines_ratio,
            alpha_words_ratio,
            distinct_stopwords,
        }
    }
}

struct FineWebStats {
    terminal_punct_ratio: f64,
    short_line_ratio: f64,
    dup_line_char_frac: f64,
    newline_word_ratio: f64,
}

/// FineWeb line-level heuristics.
pub struct FineWebLineFilter {
    min_terminal_punct_ratio: Option<f64>,
    max_short_line_ratio: Option<f64>,
    short_line_chars: f64,
    max_dup_line_char_frac: Option<f64>,
    max_newline_word_ratio: Option<f64>,
    terminal_punctuation: Vec<String>,
}

impl FineWebLineFilter {
    pub fn new(config: &FineWebConfig) -> Self {
        Self {
            min_terminal_punct_ratio: config.min_terminal_punct_ratio,
            max_short_line_ratio: config.max_short_line_ratio,
            short_line_chars: config.short_line_chars as f64,
            max_dup_line_char_frac: config.max_dup_line_char_frac,
            max_newline_word_ratio: config.max_newline_word_ratio,
            terminal_punctuation: config.terminal_punctuation.clone(),
        }
    }

    fn compute_nonempty(&self, text: &str, lines: &[&str]) -> FineWebStats {
        let n_lines = lines.len() as f64;
        let terminal = lines
            .iter()
            .filter(|line| ends_with_any(line, &self.terminal_punctuation))
            .count() as f64
            / n_lines;
        let short = lines
            .iter()
            .filter(|line| (char_len(line) as f64) < self.short_line_chars)
            .count() as f64
            / n_lines;
        let newline_count = text.bytes().filter(|&b| b == b'\n').count();
        let total_without_newlines = char_len(text) - newline_count;
        let (_, dup_chars) = duplicate_fractions_ref(lines, total_without_newlines);
        let mut word_count = 0usize;
        for token in text.split(is_py_whitespace) {
            if token.is_empty() {
                continue;
            }
            if !strip_punctuation_str(token).is_empty() {
                word_count += 1;
            }
        }
        let word_count = word_count.max(1);
        let newline_word_ratio = newline_count as f64 / word_count as f64;
        FineWebStats {
            terminal_punct_ratio: terminal,
            short_line_ratio: short,
            dup_line_char_frac: dup_chars,
            newline_word_ratio,
        }
    }

    pub fn measure(&self, text: &str) -> BTreeMap<String, f64> {
        let lines = split_lines_ref(text);
        let mut stats = BTreeMap::new();
        if lines.is_empty() {
            stats.insert("terminal_punct_ratio".to_string(), 0.0);
            stats.insert("short_line_ratio".to_string(), 0.0);
            stats.insert("dup_line_char_frac".to_string(), 0.0);
            stats.insert("newline_word_ratio".to_string(), 0.0);
            return stats;
        }
        let s = self.compute_nonempty(text, &lines);
        stats.insert("terminal_punct_ratio".to_string(), s.terminal_punct_ratio);
        stats.insert("short_line_ratio".to_string(), s.short_line_ratio);
        stats.insert("dup_line_char_frac".to_string(), s.dup_line_char_frac);
        stats.insert("newline_word_ratio".to_string(), s.newline_word_ratio);
        stats
    }
}

impl Filter for FineWebLineFilter {
    fn name(&self) -> &str {
        "fineweb_lines"
    }

    fn check(&self, doc: &Document) -> Option<String> {
        let lines = split_lines_ref(&doc.text);
        if lines.is_empty() {
            return Some("fineweb_lines:empty".to_string());
        }
        let s = self.compute_nonempty(&doc.text, &lines);
        if let Some(limit) = self.min_terminal_punct_ratio {
            if s.terminal_punct_ratio <= limit {
                return Some("fineweb_lines:terminal_punct_ratio".to_string());
            }
        }
        if let Some(limit) = self.max_short_line_ratio {
            if s.short_line_ratio >= limit {
                return Some("fineweb_lines:short_line_ratio".to_string());
            }
        }
        if let Some(limit) = self.max_dup_line_char_frac {
            if s.dup_line_char_frac >= limit {
                return Some("fineweb_lines:dup_line_char_frac".to_string());
            }
        }
        if let Some(limit) = self.max_newline_word_ratio {
            if s.newline_word_ratio > limit {
                return Some("fineweb_lines:list_ratio".to_string());
            }
        }
        None
    }
}

/// Duplicate line/paragraph fractions and top / duplicated n-gram fractions.
pub struct GopherRepetitionFilter {
    max_dup_line_frac: Option<f64>,
    max_dup_para_frac: Option<f64>,
    max_dup_line_char_frac: Option<f64>,
    max_dup_para_char_frac: Option<f64>,
    max_top_ngram_char_frac: BTreeMap<usize, f64>,
    max_dup_ngram_char_frac: BTreeMap<usize, f64>,
}

impl GopherRepetitionFilter {
    pub fn new(config: &GopherRepetitionConfig) -> Self {
        Self {
            max_dup_line_frac: config.max_dup_line_frac,
            max_dup_para_frac: config.max_dup_para_frac,
            max_dup_line_char_frac: config.max_dup_line_char_frac,
            max_dup_para_char_frac: config.max_dup_para_char_frac,
            max_top_ngram_char_frac: config.max_top_ngram_char_frac.clone(),
            max_dup_ngram_char_frac: config.max_dup_ngram_char_frac.clone(),
        }
    }

    pub fn measure(&self, text: &str) -> BTreeMap<String, f64> {
        let lines = split_lines_ref(text);
        let paragraphs = split_paragraphs_ref(text);
        let total = char_len(text);
        let (dup_line, dup_line_chars) = duplicate_fractions_ref(&lines, total);
        let (dup_para, dup_para_chars) = duplicate_fractions_ref(&paragraphs, total);
        let words = split_words_ref(text, true);
        let ids =
            if self.max_top_ngram_char_frac.is_empty() && self.max_dup_ngram_char_frac.is_empty() {
                None
            } else {
                build_word_ids(&words)
            };

        let mut stats = BTreeMap::new();
        stats.insert("dup_line_frac".to_string(), dup_line);
        stats.insert("dup_line_char_frac".to_string(), dup_line_chars);
        stats.insert("dup_para_frac".to_string(), dup_para);
        stats.insert("dup_para_char_frac".to_string(), dup_para_chars);
        for &n in self.max_top_ngram_char_frac.keys() {
            stats.insert(
                format!("top_{n}gram_char_frac"),
                top_ngram_with_ids(&words, &ids, n, total),
            );
        }
        for &n in self.max_dup_ngram_char_frac.keys() {
            stats.insert(
                format!("dup_{n}gram_char_frac"),
                duplicated_ngram_with_ids(&words, &ids, n, total),
            );
        }
        stats
    }
}

impl Filter for GopherRepetitionFilter {
    fn name(&self) -> &str {
        "gopher_repetition"
    }

    fn check(&self, doc: &Document) -> Option<String> {
        let text = &doc.text;
        let total = char_len(text);
        let lines = split_lines_ref(text);
        let (dup_line, dup_line_chars) = duplicate_fractions_ref(&lines, total);
        if let Some(limit) = self.max_dup_line_frac {
            if dup_line > limit {
                return Some("gopher_repetition:dup_line_frac".to_string());
            }
        }
        let paragraphs = split_paragraphs_ref(text);
        let (dup_para, dup_para_chars) = duplicate_fractions_ref(&paragraphs, total);
        if let Some(limit) = self.max_dup_para_frac {
            if dup_para > limit {
                return Some("gopher_repetition:dup_para_frac".to_string());
            }
        }
        if let Some(limit) = self.max_dup_line_char_frac {
            if dup_line_chars > limit {
                return Some("gopher_repetition:dup_line_char_frac".to_string());
            }
        }
        if let Some(limit) = self.max_dup_para_char_frac {
            if dup_para_chars > limit {
                return Some("gopher_repetition:dup_para_char_frac".to_string());
            }
        }
        if self.max_top_ngram_char_frac.is_empty() && self.max_dup_ngram_char_frac.is_empty() {
            return None;
        }
        let words = split_words_ref(text, true);
        let ids = build_word_ids(&words);
        for (&n, &limit) in &self.max_top_ngram_char_frac {
            if top_ngram_with_ids(&words, &ids, n, total) > limit {
                return Some(format!("gopher_repetition:top_{n}gram"));
            }
        }
        for (&n, &limit) in &self.max_dup_ngram_char_frac {
            if duplicated_ngram_with_ids(&words, &ids, n, total) > limit {
                return Some(format!("gopher_repetition:dup_{n}gram"));
            }
        }
        None
    }
}

/// The default filter stack, cheapest and most selective first.
pub fn quality_filters(config: &LanguageConfig) -> Vec<Box<dyn Filter>> {
    vec![
        Box::new(GopherQualityFilter::new(
            &config.gopher_quality,
            &config.stopwords,
        )),
        Box::new(FineWebLineFilter::new(&config.fineweb)),
        Box::new(GopherRepetitionFilter::new(&config.gopher_repetition)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_fractions_counts_only_repeats() {
        let items: Vec<String> = ["abc", "de", "abc", "abc", "f"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (frac, char_frac) = duplicate_fractions(&items, 16);
        assert!((frac - 2.0 / 5.0).abs() < 1e-12);
        assert!((char_frac - 6.0 / 16.0).abs() < 1e-12);
        assert_eq!(duplicate_fractions(&[], 0), (0.0, 0.0));
    }

    #[test]
    fn top_ngram_matches_reference() {
        let text = "x y x y x y la universidad nacional la universidad nacional";
        let words: Vec<String> = text.split_whitespace().map(|s| s.to_string()).collect();
        let got = top_ngram_char_fraction(&words, 2, text.chars().count());
        assert!((got - 9.0 / text.chars().count() as f64).abs() < 1e-12);

        let tie = "ab cd ab cd ef";
        let words: Vec<String> = tie.split_whitespace().map(|s| s.to_string()).collect();
        let total = tie.chars().count();
        assert!((top_ngram_char_fraction(&words, 1, total) - 4.0 / 14.0).abs() < 1e-12);
        assert!((top_ngram_char_fraction(&words, 2, total) - 10.0 / 14.0).abs() < 1e-12);
        let short: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        assert_eq!(top_ngram_char_fraction(&short, 2, 5), 0.0);
    }

    #[test]
    fn duplicated_ngram_overlap_counts_once() {
        let words: Vec<String> = ["a", "a", "a", "a", "a"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let got = duplicated_ngram_char_fraction(&words, 2, 9);
        assert!(got <= 1.0 && got > 0.0);
    }

    #[test]
    fn character_fractions_divide_by_document_length() {
        let items = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let lines = items(&["uno dos", "uno dos", "tres"]);
        let (frac, char_frac) = duplicate_fractions(&lines, 20);
        assert!((frac - 1.0 / 3.0).abs() < 1e-12);
        assert!((char_frac - 7.0 / 20.0).abs() < 1e-12);
    }
}
