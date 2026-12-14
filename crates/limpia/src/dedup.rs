//! Exact and near-duplicate detection.
//!
//! This is a zero-dependency Rust port of `limpia.dedup`: exact deduplication
//! on normalized text, MinHash signatures (Broder, 1997), LSH banding and the
//! choice of `(bands, rows)`, union-find clustering, and pairwise clustering
//! metrics.
//!
//! # Determinism and NumPy RNG parity
//!
//! The permutation family is the same universal family used by Python,
//! `h(x) = (a * x + b) mod (2**31 - 1)`, with `a in [1, PRIME)` and
//! `b in [0, PRIME)`. The arithmetic fits exactly in `u64` because
//! `a * h + b < 2**62 + 2**31 < 2**63`.
//!
//! The generator of `(a, b)` uses the `ldlt-numrust` port of NumPy's
//! `SeedSequence`/`PCG64` and its `uint64` bounded-integer path, mirroring
//! Python's `default_rng(seed).integers(..., dtype=np.uint64)`. Signatures
//! are therefore bit-for-bit identical to Python's for the same seed.
//! Exact keys and shingle hashes use the same BLAKE2b-64 hash as Python.
//!
//! # API notes
//!
//! * [`shingles`] returns `Result<HashSet<String>, String>` so an invalid
//!   `unit` is reported as an error instead of silently falling back.
//! * [`lsh_clusters`] validates `bands * rows <= num_perm` and returns a
//!   `Result`. [`MinHashDeduplicator::cluster`] is infallible because the
//!   configuration is validated in its constructor.
//! * [`PairwiseScores`] uses `f64` for `true_pairs` and `predicted_pairs` to
//!   match the Python API.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use crate::document::Document;
use crate::hashing::{hash64, FastMap, FastSet};
use crate::pipeline::Filter;
use crate::text::normalize_for_matching;

/// The 31-bit Mersenne prime used by the universal hash family.
pub const PRIME: u64 = (1u64 << 31) - 1;
/// Signature value for an empty shingle set (larger than any hash value).
pub const EMPTY: u32 = PRIME as u32;

const QUAD_POINTS: usize = 2001; // odd, required by Simpson's rule

// ---------------------------------------------------------------- shingling

/// Normalized word or character n-gram shingles.
///
/// Texts shorter than `n` units yield a single shingle with the whole text,
/// so that short documents can still be matched with each other instead of
/// all mapping to the empty set. Empty normalized text yields an empty set.
/// An unrecognised `unit` is an error (valid values are `"word"` and `"char"`).
pub fn shingles(text: &str, n: usize, unit: &str) -> Result<HashSet<String>, String> {
    let norm = normalize_for_matching(text);
    match unit {
        "word" => {
            let units: Vec<&str> = norm.split_whitespace().collect();
            if units.is_empty() {
                return Ok(HashSet::new());
            }
            if units.len() < n {
                let mut out = HashSet::with_capacity(1);
                out.insert(units.join(" "));
                return Ok(out);
            }
            let mut out = HashSet::new();
            for i in 0..=(units.len() - n) {
                out.insert(units[i..i + n].join(" "));
            }
            Ok(out)
        }
        "char" => {
            let units: Vec<char> = norm.chars().collect();
            if units.is_empty() {
                return Ok(HashSet::new());
            }
            if units.len() < n {
                let mut out = HashSet::with_capacity(1);
                out.insert(units.into_iter().collect::<String>());
                return Ok(out);
            }
            let mut out = HashSet::new();
            for i in 0..=(units.len() - n) {
                out.insert(units[i..i + n].iter().collect::<String>());
            }
            Ok(out)
        }
        other => Err(format!("unit must be 'word' or 'char', got '{other}'")),
    }
}

/// Exact Jaccard similarity (`1.0` for two empty sets).
pub fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let inter = small.iter().filter(|s| large.contains(*s)).count();
    let union = a.len() + b.len() - inter;
    inter as f64 / union as f64
}

/// Estimate Jaccard similarity as the fraction of equal signature coordinates.
pub fn estimate_jaccard(sig_a: &[u32], sig_b: &[u32]) -> f64 {
    if sig_a.len() != sig_b.len() || sig_a.is_empty() {
        return 0.0;
    }
    let equal = sig_a
        .iter()
        .zip(sig_b.iter())
        .filter(|(x, y)| x == y)
        .count();
    equal as f64 / sig_a.len() as f64
}

// ---------------------------------------------------------------- MinHash

/// Small deterministic SplitMix64 PRNG used only by unit tests for random graphs.
#[cfg(test)]
struct SplitMix64 {
    state: u64,
}

#[cfg(test)]
impl SplitMix64 {
    fn new(seed: u64) -> Self {
        // Mix the seed once so that nearby seeds enter unrelated streams.
        let mut mixer = Self { state: seed };
        let mixed = mixer.next_u64();
        Self { state: mixed }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Compute MinHash signatures with `num_perm` hash functions.
#[derive(Clone, Debug)]
pub struct MinHasher {
    pub num_perm: usize,
    pub ngram: usize,
    pub unit: String,
    pub seed: u64,
    /// Multipliers of the universal hash family, each in `[1, PRIME)`.
    pub a: Vec<u64>,
    /// Addends of the universal hash family, each in `[0, PRIME)`.
    pub b: Vec<u64>,
}

impl MinHasher {
    /// Create a MinHasher. `num_perm` must be positive and `unit` must be
    /// `"word"` or `"char"`.
    pub fn new<U: AsRef<str>>(
        num_perm: usize,
        seed: u64,
        ngram: usize,
        unit: U,
    ) -> Result<Self, String> {
        if num_perm == 0 {
            return Err("num_perm must be positive".to_string());
        }
        let unit = unit.as_ref();
        if unit != "word" && unit != "char" {
            return Err(format!("unit must be 'word' or 'char', got '{unit}'"));
        }
        // NumPy: rng = np.random.default_rng(seed)
        //        a = rng.integers(1, PRIME, size=num_perm, dtype=np.uint64)
        //        b = rng.integers(0, PRIME, size=num_perm, dtype=np.uint64)
        let mut rng = ldlt_numrust::PCG64::new(seed);
        let mut a = vec![0u64; num_perm];
        let mut b = vec![0u64; num_perm];
        rng.integers_u64(1, PRIME as u128, &mut a, false)
            .map_err(|e| format!("invalid MinHash multiplier range: {e:?}"))?;
        rng.integers_u64(0, PRIME as u128, &mut b, false)
            .map_err(|e| format!("invalid MinHash addend range: {e:?}"))?;
        Ok(Self {
            num_perm,
            ngram,
            unit: unit.to_string(),
            seed,
            a,
            b,
        })
    }

    /// Map shingles to integers in `[0, PRIME)`.
    pub fn hash_shingles<I, S>(&self, items: I) -> Vec<u32>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        items
            .into_iter()
            .map(|s| (hash64(s.as_ref()) % PRIME) as u32)
            .collect()
    }

    /// Signature of a set given its shingle hashes. An empty input yields the
    /// all-`EMPTY` signature.
    pub fn signature_from_hashes(&self, hashes: &[u32]) -> Vec<u32> {
        if hashes.is_empty() {
            return vec![EMPTY; self.num_perm];
        }
        let mut sig = Vec::with_capacity(self.num_perm);
        for j in 0..self.num_perm {
            let aj = self.a[j];
            let bj = self.b[j];
            let mut best = PRIME;
            for &h in hashes {
                // `aj * h + bj < PRIME^2 < 2^62`; reduce modulo the Mersenne
                // prime 2^31 - 1 with shifts/adds instead of a `%` sequence.
                let x = aj * (h as u64) + bj;
                let mut v = (x & PRIME) + (x >> 31);
                if v >= PRIME {
                    v -= PRIME;
                }
                if v < best {
                    best = v;
                }
            }
            // `hashes` is non-empty and each value is < PRIME, so best < PRIME.
            sig.push(best as u32);
        }
        sig
    }

    /// Signature of one document's text.
    pub fn signature(&self, text: &str) -> Vec<u32> {
        let norm = normalize_for_matching(text);
        let n = self.ngram;
        let mut hashes: Vec<u32> = Vec::new();
        if self.unit == "word" {
            let words: Vec<&str> = norm.split_whitespace().collect();
            if words.is_empty() {
                return vec![EMPTY; self.num_perm];
            }
            if n == 0 {
                hashes.push((hash64("") % PRIME) as u32);
            } else if words.len() < n {
                // Matches `shingles`: short texts hash their whole joined text.
                hashes.push((hash64(&words.join(" ")) % PRIME) as u32);
            } else {
                hashes.reserve(words.len() - n + 1);
                let mut buf = String::new();
                for window in words.windows(n) {
                    buf.clear();
                    buf.push_str(window[0]);
                    for word in &window[1..] {
                        buf.push(' ');
                        buf.push_str(word);
                    }
                    hashes.push((hash64(&buf) % PRIME) as u32);
                }
            }
        } else {
            let chars: Vec<char> = norm.chars().collect();
            if chars.is_empty() {
                return vec![EMPTY; self.num_perm];
            }
            if n == 0 {
                hashes.push((hash64("") % PRIME) as u32);
            } else if chars.len() < n {
                hashes.push((hash64(&norm) % PRIME) as u32);
            } else {
                hashes.reserve(chars.len() - n + 1);
                let mut buf = String::new();
                for window in chars.windows(n) {
                    buf.clear();
                    buf.extend(window.iter().copied());
                    hashes.push((hash64(&buf) % PRIME) as u32);
                }
            }
        }
        // Duplicate shingles do not affect the coordinate-wise minimum, so
        // bypassing the intermediate HashSet<String> in `shingles` is exact.
        self.signature_from_hashes(&hashes)
    }

    /// Compute signatures for a sequence of texts.
    pub fn signatures<'a, I: IntoIterator<Item = &'a str>>(&self, texts: I) -> Vec<Vec<u32>> {
        texts.into_iter().map(|t| self.signature(t)).collect()
    }
}

impl Default for MinHasher {
    fn default() -> Self {
        Self::new(128, 0, 5, "word").expect("default MinHasher parameters are valid")
    }
}

// ---------------------------------------------------------------- exact dedup

/// 64-bit key of the normalized text (not skipping empty text).
pub fn exact_key(text: &str) -> u64 {
    let norm = normalize_for_matching(text);
    hash64(&norm)
}

/// Streaming filter that keeps the first occurrence of each normalized text.
///
/// Documents whose normalized text is empty are never treated as duplicates.
pub struct ExactDedupFilter {
    seen: RefCell<FastSet<u64>>,
}

impl ExactDedupFilter {
    pub fn new() -> Self {
        Self {
            seen: RefCell::new(FastSet::default()),
        }
    }
}

impl Default for ExactDedupFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl Filter for ExactDedupFilter {
    fn name(&self) -> &str {
        "exact_dedup"
    }

    fn check(&self, doc: &Document) -> Option<String> {
        let norm = normalize_for_matching(&doc.text);
        if norm.is_empty() {
            return None;
        }
        let key = hash64(&norm);
        let mut seen = self.seen.borrow_mut();
        if !seen.insert(key) {
            Some("exact_dedup:duplicate".to_string())
        } else {
            None
        }
    }
}

/// Cluster root (index of first occurrence) for every text.
///
/// Texts that normalize to the empty string are their own roots.
pub fn exact_clusters(texts: &[&str]) -> Vec<usize> {
    let mut first: FastMap<u64, usize> = FastMap::default();
    let mut roots = Vec::with_capacity(texts.len());
    for (i, text) in texts.iter().enumerate() {
        let norm = normalize_for_matching(text);
        if norm.is_empty() {
            roots.push(i);
        } else {
            let key = hash64(&norm);
            let root = *first.entry(key).or_insert(i);
            roots.push(root);
        }
    }
    roots
}

// ---------------------------------------------------------------- LSH math

/// Probability that two documents with Jaccard `s` share at least one band:
/// `1 - (1 - s**rows)**bands`.
pub fn collision_probability(s: f64, bands: usize, rows: usize) -> f64 {
    1.0 - (1.0 - s.powi(rows as i32)).powi(bands as i32)
}

fn simpson<F: Fn(f64) -> f64>(a: f64, b: f64, f: F) -> f64 {
    let n = QUAD_POINTS;
    let h = (b - a) / (n - 1) as f64;
    let mut sum = f(a) + f(b);
    for i in 1..(n - 1) {
        let x = a + h * i as f64;
        let w = if i % 2 == 1 { 4.0 } else { 2.0 };
        sum += w * f(x);
    }
    h / 3.0 * sum
}

/// False-positive area `integral_0^threshold P(s) ds` (Simpson quadrature,
/// 2001 points, matching the Python implementation).
pub fn false_positive_area(threshold: f64, bands: usize, rows: usize) -> f64 {
    simpson(0.0, threshold, |s| collision_probability(s, bands, rows))
}

/// False-negative area `integral_threshold^1 (1 - P(s)) ds`.
pub fn false_negative_area(threshold: f64, bands: usize, rows: usize) -> f64 {
    simpson(threshold, 1.0, |s| {
        1.0 - collision_probability(s, bands, rows)
    })
}

/// Return `(bands, rows)` minimizing the weighted FP + FN area.
///
/// Ties are broken towards fewer bands (iteration order), matching Python.
pub fn optimal_bands_rows(threshold: f64, num_perm: usize) -> Result<(usize, usize), String> {
    if !(threshold > 0.0 && threshold < 1.0) {
        return Err("threshold must be in (0, 1)".to_string());
    }
    if num_perm == 0 {
        return Err("num_perm must be positive".to_string());
    }
    let mut best: Option<(f64, usize, usize)> = None;
    for bands in 1..=num_perm {
        let max_rows = num_perm / bands;
        for rows in 1..=max_rows {
            let err = 0.5 * false_positive_area(threshold, bands, rows)
                + 0.5 * false_negative_area(threshold, bands, rows);
            match best {
                Some((best_err, _, _)) if err < best_err - 1e-12 => {
                    best = Some((err, bands, rows));
                }
                None => best = Some((err, bands, rows)),
                _ => {}
            }
        }
    }
    let (_, bands, rows) = best.expect("num_perm > 0 guarantees at least one candidate");
    Ok((bands, rows))
}

// ---------------------------------------------------------------- union-find

/// Disjoint-set forest whose roots are always the smallest member index.
///
/// This mirrors the Python implementation's path halving and union policy:
/// the larger root is always attached under the smaller one, so the
/// representative of every set is its smallest index. `Cell` provides interior
/// mutability so `find`/`union` work on both mutable and immutable bindings.
#[derive(Clone, Debug)]
pub struct UnionFind {
    parent: Vec<Cell<usize>>,
}

impl UnionFind {
    pub fn new(n: usize) -> Self {
        Self {
            parent: (0..n).map(Cell::new).collect(),
        }
    }

    /// Find the smallest member index of `x`'s set, using path halving.
    pub fn find(&self, x: usize) -> usize {
        let mut x = x;
        loop {
            let p = self.parent[x].get();
            if p == x {
                return x;
            }
            let gp = self.parent[p].get();
            self.parent[x].set(gp);
            x = gp;
        }
    }

    /// Union the sets of `a` and `b`; returns the new root (the smaller root).
    pub fn union(&self, a: usize, b: usize) -> usize {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return ra;
        }
        let (lo, hi) = if ra < rb { (ra, rb) } else { (rb, ra) };
        self.parent[hi].set(lo);
        lo
    }

    /// Root of every member `0..n`.
    pub fn roots(&self) -> Vec<usize> {
        (0..self.parent.len()).map(|i| self.find(i)).collect()
    }
}

// ---------------------------------------------------------------- LSH clustering

/// Cluster documents whose signatures share a band; return each one's root.
///
/// Candidates are merged with union-find, so clustering is transitive and the
/// root of each cluster is its smallest index (the first occurrence). With
/// `verify_threshold` set, each candidate pair is merged only if its estimated
/// Jaccard reaches the threshold. Documents with the all-`EMPTY` signature
/// stay singletons.
pub fn lsh_clusters(
    signatures: &[Vec<u32>],
    bands: usize,
    rows: usize,
    verify_threshold: Option<f64>,
) -> Result<Vec<usize>, String> {
    if bands == 0 || rows == 0 {
        return Err("bands and rows must be positive".to_string());
    }
    let n_docs = signatures.len();
    if n_docs == 0 {
        return Ok(Vec::new());
    }
    let num_perm = signatures[0].len();
    let product = bands
        .checked_mul(rows)
        .ok_or_else(|| "bands * rows overflows usize".to_string())?;
    if product > num_perm {
        return Err(format!(
            "bands * rows = {product} exceeds num_perm = {num_perm}"
        ));
    }
    if signatures.iter().any(|s| s.len() != num_perm) {
        return Err("all signatures must have the same length".to_string());
    }

    let uf = UnionFind::new(n_docs);
    let empty: Vec<bool> = signatures
        .iter()
        .map(|s| s.iter().all(|&v| v == EMPTY))
        .collect();

    for band in 0..bands {
        let start = band * rows;
        let mut buckets: FastMap<&[u32], Vec<usize>> = FastMap::default();
        for (doc, sig) in signatures.iter().enumerate() {
            if empty[doc] {
                continue;
            }
            buckets
                .entry(&sig[start..start + rows])
                .or_default()
                .push(doc);
        }
        for members in buckets.values() {
            if members.len() < 2 {
                continue;
            }
            match verify_threshold {
                None => {
                    let head = members[0];
                    for &other in &members[1..] {
                        uf.union(head, other);
                    }
                }
                Some(threshold) => {
                    for i in 0..members.len() {
                        let a = members[i];
                        for &b in &members[i + 1..] {
                            if uf.find(a) == uf.find(b) {
                                continue;
                            }
                            if estimate_jaccard(&signatures[a], &signatures[b]) >= threshold {
                                uf.union(a, b);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(uf.roots())
}

// ---------------------------------------------------------------- pairwise metrics

/// Pairwise precision, recall, F1 and pair counts of a predicted clustering.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PairwiseScores {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub true_pairs: f64,
    pub predicted_pairs: f64,
}

fn pair_count(counts: impl IntoIterator<Item = usize>) -> u64 {
    counts
        .into_iter()
        .map(|c| (c as u64) * (c as u64 - 1) / 2)
        .sum()
}

/// Pairwise precision, recall and F1 of a predicted clustering.
///
/// With no predicted pairs, precision is defined as `1.0`; with no true pairs,
/// recall is `1.0`.
pub fn pairwise_scores(predicted: &[usize], truth: &[usize]) -> Result<PairwiseScores, String> {
    if predicted.len() != truth.len() {
        return Err("predicted and truth must have the same length".to_string());
    }
    let mut pred_counts: FastMap<usize, usize> = FastMap::default();
    let mut true_counts: FastMap<usize, usize> = FastMap::default();
    let mut joint_counts: FastMap<(usize, usize), usize> = FastMap::default();
    for (&p, &t) in predicted.iter().zip(truth.iter()) {
        *pred_counts.entry(p).or_insert(0) += 1;
        *true_counts.entry(t).or_insert(0) += 1;
        *joint_counts.entry((p, t)).or_insert(0) += 1;
    }
    let pred_pairs = pair_count(pred_counts.values().copied());
    let true_pairs = pair_count(true_counts.values().copied());
    let tp = pair_count(joint_counts.values().copied());
    let precision = if pred_pairs > 0 {
        tp as f64 / pred_pairs as f64
    } else {
        1.0
    };
    let recall = if true_pairs > 0 {
        tp as f64 / true_pairs as f64
    } else {
        1.0
    };
    let f1 = if precision + recall > 0.0 {
        2.0 * precision * recall / (precision + recall)
    } else {
        0.0
    };
    Ok(PairwiseScores {
        precision,
        recall,
        f1,
        true_pairs: true_pairs as f64,
        predicted_pairs: pred_pairs as f64,
    })
}

// ---------------------------------------------------------------- near dedup

/// Near-dedup parameters.
#[derive(Clone, Debug, PartialEq)]
pub struct MinHashDedupConfig {
    pub threshold: f64,
    pub num_perm: usize,
    pub ngram: usize,
    pub unit: String,
    pub seed: u64,
    pub bands: Option<usize>,
    pub rows: Option<usize>,
    pub verify: bool,
}

impl Default for MinHashDedupConfig {
    fn default() -> Self {
        Self {
            threshold: 0.8,
            num_perm: 128,
            ngram: 5,
            unit: "word".to_string(),
            seed: 0,
            bands: None,
            rows: None,
            verify: false,
        }
    }
}

/// Conversion helper allowing `MinHashDeduplicator::new` to accept either an
/// owned/borrowed config or an `Option` (like Python's `config or default`).
pub trait IntoDedupConfig {
    fn into_dedup_config(self) -> Option<MinHashDedupConfig>;
}

impl IntoDedupConfig for MinHashDedupConfig {
    fn into_dedup_config(self) -> Option<MinHashDedupConfig> {
        Some(self)
    }
}

impl IntoDedupConfig for &MinHashDedupConfig {
    fn into_dedup_config(self) -> Option<MinHashDedupConfig> {
        Some(self.clone())
    }
}

impl IntoDedupConfig for Option<MinHashDedupConfig> {
    fn into_dedup_config(self) -> Option<MinHashDedupConfig> {
        self
    }
}

/// Near-duplicate remover: MinHash signatures, LSH banding and union-find.
#[derive(Clone, Debug)]
pub struct MinHashDeduplicator {
    pub config: MinHashDedupConfig,
    pub bands: usize,
    pub rows: usize,
    pub minhasher: MinHasher,
}

impl MinHashDeduplicator {
    /// Build a deduplicator. When bands/rows are not given explicitly they are
    /// chosen by [`optimal_bands_rows`]; if one is given, both must be given.
    pub fn new<C: IntoDedupConfig>(config: C) -> Result<Self, String> {
        let config = config.into_dedup_config().unwrap_or_default();
        let (bands, rows) = match (config.bands, config.rows) {
            (Some(b), Some(r)) => {
                if b == 0 || r == 0 {
                    return Err("bands and rows must be positive".to_string());
                }
                let product = b
                    .checked_mul(r)
                    .ok_or_else(|| "bands * rows overflows usize".to_string())?;
                if product > config.num_perm {
                    return Err(format!(
                        "bands * rows = {product} exceeds num_perm = {}",
                        config.num_perm
                    ));
                }
                (b, r)
            }
            (None, None) => optimal_bands_rows(config.threshold, config.num_perm)?,
            _ => return Err("set both bands and rows, or neither".to_string()),
        };
        let minhasher = MinHasher::new(
            config.num_perm,
            config.seed,
            config.ngram,
            config.unit.as_str(),
        )?;
        Ok(Self {
            config,
            bands,
            rows,
            minhasher,
        })
    }

    /// Signatures for a sequence of texts.
    pub fn signatures<'a, I: IntoIterator<Item = &'a str>>(&self, texts: I) -> Vec<Vec<u32>> {
        self.minhasher.signatures(texts)
    }

    /// Root index per document; a document is kept iff it is its own root.
    ///
    /// The configuration (including `bands * rows <= num_perm`) is validated
    /// in `new`, so this cannot fail for signatures produced by this struct.
    pub fn cluster(&self, signatures: &[Vec<u32>]) -> Vec<usize> {
        let verify = if self.config.verify {
            Some(self.config.threshold)
        } else {
            None
        };
        lsh_clusters(signatures, self.bands, self.rows, verify)
            .expect("MinHashDeduplicator configuration was validated in new")
    }

    /// In-memory convenience: return kept documents and the cluster roots.
    pub fn deduplicate(&self, docs: &[Document]) -> (Vec<Document>, Vec<usize>) {
        let sigs = self.signatures(docs.iter().map(|d| d.text.as_str()));
        let roots = self.cluster(&sigs);
        let kept = docs
            .iter()
            .enumerate()
            .filter(|(i, _)| roots[*i] == *i)
            .map(|(_, d)| d.clone())
            .collect();
        (kept, roots)
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as TestHashMap;

    fn set(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn set_with_jaccard(size: usize, shift: usize) -> (HashSet<String>, HashSet<String>, f64) {
        let a: HashSet<String> = (0..size).map(|i| format!("frase número {i}")).collect();
        let b: HashSet<String> = (shift..size + shift)
            .map(|i| format!("frase número {i}"))
            .collect();
        let j = (size - shift) as f64 / (size + shift) as f64;
        (a, b, j)
    }

    #[test]
    fn shingles_word_and_char() {
        assert_eq!(
            shingles("Uno, dos; TRES cuatro", 2, "word").unwrap(),
            set(&["uno dos", "dos tres", "tres cuatro"])
        );
        assert_eq!(shingles("hola", 5, "word").unwrap(), set(&["hola"]));
        assert_eq!(
            shingles("ab c", 2, "char").unwrap(),
            set(&["ab", "b ", " c"])
        );
        assert!(shingles("   ", 3, "word").unwrap().is_empty());
        assert_eq!(shingles("!!! ???", 3, "word").unwrap(), HashSet::new());
        assert_eq!(shingles("★★★", 2, "char").unwrap(), HashSet::new());
        assert_eq!(
            shingles("ñandú", 2, "char").unwrap(),
            set(&["ña", "an", "nd", "dú"])
        );
        assert!(shingles("x", 1, "byte").is_err());
        assert_eq!(jaccard(&HashSet::new(), &HashSet::new()), 1.0);
        let a = set(&["a", "b"]);
        let b = set(&["b", "c"]);
        assert!((jaccard(&a, &b) - 1.0 / 3.0).abs() < 1e-12);
    }

    #[test]
    fn signature_basic_properties() {
        let mh = MinHasher::new(64, 1, 5, "word").unwrap();
        let sig = mh.signature("el perro come pan con mantequilla todos los días");
        assert_eq!(sig.len(), 64);
        assert!(sig.iter().all(|&v| v < PRIME as u32));
        assert!(mh.signature("").iter().all(|&v| v == EMPTY));
        assert!(mh.signature("   ").iter().all(|&v| v == EMPTY));
        assert!(MinHasher::new(0, 0, 5, "word").is_err());
        assert!(MinHasher::new(8, 0, 5, "byte").is_err());
    }

    #[test]
    fn signature_matches_naive_reference() {
        let mh = MinHasher::new(32, 3, 3, "word").unwrap();
        let items = shingles(
            "uno dos tres cuatro cinco seis siete ocho nueve diez once",
            3,
            "word",
        )
        .unwrap();
        let hashes = mh.hash_shingles(&items);
        let expected: Vec<u32> = (0..mh.num_perm)
            .map(|j| {
                hashes
                    .iter()
                    .map(|&h| ((mh.a[j] * h as u64 + mh.b[j]) % PRIME) as u32)
                    .min()
                    .unwrap()
            })
            .collect();
        assert_eq!(mh.signature_from_hashes(&hashes), expected);
    }

    #[test]
    fn jaccard_estimate_error_within_hoeffding_bound() {
        for (shift, num_perm) in [(150usize, 256usize), (67, 256), (67, 64)] {
            let (a, b, j_true) = set_with_jaccard(200, shift);
            let trials = 150usize;
            let eps_val = ((2.0 * trials as f64 / 1e-3).ln() / (2.0 * num_perm as f64)).sqrt();
            let proto = MinHasher::new(num_perm, 0, 5, "word").unwrap();
            let ha = proto.hash_shingles(&a);
            let hb = proto.hash_shingles(&b);
            let mut estimates = Vec::with_capacity(trials);
            for seed in 0..trials as u64 {
                let mh = MinHasher::new(num_perm, seed, 5, "word").unwrap();
                let sa = mh.signature_from_hashes(&ha);
                let sb = mh.signature_from_hashes(&hb);
                let est = estimate_jaccard(&sa, &sb);
                assert!(
                    (est - j_true).abs() <= eps_val,
                    "seed={seed} shift={shift} k={num_perm} est={est} true={j_true} eps={eps_val}"
                );
                estimates.push(est);
            }
            let mean = estimates.iter().sum::<f64>() / trials as f64;
            let stderr = (j_true * (1.0 - j_true) / (num_perm as f64 * trials as f64)).sqrt();
            assert!((mean - j_true).abs() <= 4.0 * stderr + 1e-9);
            let var = estimates
                .iter()
                .map(|e| (e - mean) * (e - mean))
                .sum::<f64>()
                / trials as f64;
            let expected_var = j_true * (1.0 - j_true) / num_perm as f64;
            let rel = (var - expected_var).abs() / expected_var;
            assert!(rel < 0.40, "var={var} expected={expected_var} rel={rel}");
        }
    }

    #[test]
    fn lsh_candidate_probability_matches_s_curve() {
        for (shift, bands, rows) in [
            (150usize, 10usize, 5usize),
            (67, 10, 5),
            (13, 10, 5),
            (40, 8, 8),
        ] {
            let (a, b, s) = set_with_jaccard(200, shift);
            let trials = 300usize;
            let proto = MinHasher::new(bands * rows, 0, 5, "word").unwrap();
            let ha = proto.hash_shingles(&a);
            let hb = proto.hash_shingles(&b);
            let mut hits = 0usize;
            for seed in 0..trials as u64 {
                let mh = MinHasher::new(bands * rows, 10_000 + seed, 5, "word").unwrap();
                let sigs = vec![mh.signature_from_hashes(&ha), mh.signature_from_hashes(&hb)];
                let roots = lsh_clusters(&sigs, bands, rows, None).unwrap();
                if roots[1] == roots[0] {
                    hits += 1;
                }
            }
            let p = collision_probability(s, bands, rows);
            let tol = 4.0 * ((p * (1.0 - p)).max(1e-4) / trials as f64).sqrt() + 0.01;
            let rate = hits as f64 / trials as f64;
            assert!(
                (rate - p).abs() <= tol,
                "s={s} b={bands} r={rows} p={p} rate={rate} tol={tol}"
            );
        }
    }

    #[test]
    fn signatures_are_deterministic_under_seed() {
        let texts = [
            "la casa es azul y grande",
            "la casa es azul y pequeña",
            "otra cosa distinta",
        ];
        let s1 = MinHasher::new(64, 42, 5, "word").unwrap().signatures(texts);
        let s2 = MinHasher::new(64, 42, 5, "word").unwrap().signatures(texts);
        let s3 = MinHasher::new(64, 43, 5, "word").unwrap().signatures(texts);
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);
    }

    fn exact_fp_f64(t: f64, b: usize, r: usize) -> f64 {
        let mut acc = t;
        let mut comb = 1.0f64;
        for k in 0..=b {
            if k > 0 {
                comb = comb * (b - k + 1) as f64 / k as f64;
            }
            let term = comb * if k % 2 == 0 { 1.0 } else { -1.0 } * t.powi((r * k + 1) as i32)
                / (r * k + 1) as f64;
            acc -= term;
        }
        acc
    }

    fn exact_fn_f64(t: f64, b: usize, r: usize) -> f64 {
        let mut acc = 0.0;
        let mut comb = 1.0f64;
        for k in 0..=b {
            if k > 0 {
                comb = comb * (b - k + 1) as f64 / k as f64;
            }
            let term =
                comb * if k % 2 == 0 { 1.0 } else { -1.0 } * (1.0 - t.powi((r * k + 1) as i32))
                    / (r * k + 1) as f64;
            acc += term;
        }
        acc
    }

    #[test]
    fn quadrature_matches_exact_integration() {
        for (b, r) in [(1, 1), (4, 3), (9, 13), (16, 8), (20, 6)] {
            for t in [0.5, 0.7, 0.85] {
                let fp = false_positive_area(t, b, r);
                let fn_ = false_negative_area(t, b, r);
                assert!(
                    (fp - exact_fp_f64(t, b, r)).abs() < 1e-7,
                    "fp b={b} r={r} t={t} got={fp} want={}",
                    exact_fp_f64(t, b, r)
                );
                assert!(
                    (fn_ - exact_fn_f64(t, b, r)).abs() < 1e-7,
                    "fn b={b} r={r} t={t} got={fn_} want={}",
                    exact_fn_f64(t, b, r)
                );
            }
        }
    }

    #[test]
    fn optimal_bands_rows_matches_brute_force() {
        for num_perm in [8usize, 12, 20] {
            for t in [0.5, 0.7, 0.85] {
                let mut best_err = f64::INFINITY;
                for b in 1..=num_perm {
                    for r in 1..=(num_perm / b) {
                        let err = 0.5 * exact_fp_f64(t, b, r) + 0.5 * exact_fn_f64(t, b, r);
                        if err < best_err {
                            best_err = err;
                        }
                    }
                }
                let (b, r) = optimal_bands_rows(t, num_perm).unwrap();
                assert!(b * r <= num_perm);
                let got = 0.5 * exact_fp_f64(t, b, r) + 0.5 * exact_fn_f64(t, b, r);
                assert!(
                    got - best_err < 1e-9,
                    "k={num_perm} t={t} chosen=({b},{r}) got={got} best={best_err}"
                );
            }
        }
        assert_eq!(optimal_bands_rows(0.6, 128).unwrap(), (18, 7));
        assert_eq!(optimal_bands_rows(0.7, 128).unwrap(), (14, 9));
        assert_eq!(optimal_bands_rows(0.8, 128).unwrap(), (9, 13));
        assert!(optimal_bands_rows(1.0, 128).is_err());
        assert!(optimal_bands_rows(0.0, 128).is_err());
    }

    #[test]
    fn optimal_bands_rows_knees_are_monotone() {
        let mut knees = Vec::new();
        for t in [0.5, 0.7, 0.9] {
            let (b, r) = optimal_bands_rows(t, 128).unwrap();
            knees.push((1.0 / b as f64).powf(1.0 / r as f64));
        }
        let mut sorted = knees.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
        assert_eq!(knees, sorted);
    }

    #[test]
    fn union_find_matches_bfs_components() {
        for seed in 0..10u64 {
            let mut rng = SplitMix64::new(seed);
            let n = 60usize;
            let edge_count = (rng.next_u64() % 81) as usize;
            let mut edges = Vec::new();
            let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
            for _ in 0..edge_count {
                let a = (rng.next_u64() % n as u64) as usize;
                let b = (rng.next_u64() % n as u64) as usize;
                edges.push((a, b));
                adj[a].push(b);
                adj[b].push(a);
            }
            let uf = UnionFind::new(n);
            for &(a, b) in &edges {
                uf.union(a, b);
            }
            for start in 0..n {
                let mut seen = vec![false; n];
                let mut stack = vec![start];
                seen[start] = true;
                while let Some(u) = stack.pop() {
                    for &v in &adj[u] {
                        if !seen[v] {
                            seen[v] = true;
                            stack.push(v);
                        }
                    }
                }
                let min = (0..n).find(|&i| seen[i]).unwrap();
                assert_eq!(uf.find(start), min);
            }
        }
    }

    fn barycentric_pairs(labels: &[usize]) -> f64 {
        let mut counts: TestHashMap<usize, usize> = TestHashMap::new();
        for &l in labels {
            *counts.entry(l).or_insert(0) += 1;
        }
        counts.values().map(|&c| (c * (c - 1) / 2) as f64).sum()
    }

    #[test]
    fn pairwise_scores_match_brute_force() {
        for seed in 0..10u64 {
            let mut rng = SplitMix64::new(seed + 99);
            let n = 2 + (rng.next_u64() % 39) as usize;
            let pred: Vec<usize> = (0..n).map(|_| (rng.next_u64() % 6) as usize).collect();
            let truth: Vec<usize> = (0..n).map(|_| (rng.next_u64() % 6) as usize).collect();
            let pp = barycentric_pairs(&pred);
            let tp = barycentric_pairs(&truth);
            let mut both: TestHashMap<(usize, usize), usize> = TestHashMap::new();
            for (&p, &t) in pred.iter().zip(truth.iter()) {
                *both.entry((p, t)).or_insert(0) += 1;
            }
            let tpairs: f64 = both.values().map(|&c| (c * (c - 1) / 2) as f64).sum();
            let got = pairwise_scores(&pred, &truth).unwrap();
            let expected_p = if pp > 0.0 { tpairs / pp } else { 1.0 };
            let expected_r = if tp > 0.0 { tpairs / tp } else { 1.0 };
            assert!((got.precision - expected_p).abs() < 1e-12);
            assert!((got.recall - expected_r).abs() < 1e-12);
            assert_eq!(got.predicted_pairs, pp);
            assert_eq!(got.true_pairs, tp);
        }
        assert!(pairwise_scores(&[0], &[0, 1]).is_err());
        let empty = pairwise_scores(&[], &[]).unwrap();
        assert_eq!(empty.precision, 1.0);
        assert_eq!(empty.recall, 1.0);
        assert_eq!(empty.f1, 1.0);
    }

    fn doc(id: &str, text: &str) -> Document {
        Document {
            id: id.to_string(),
            text: text.to_string(),
            metadata: Vec::new(),
        }
    }

    #[test]
    fn exact_dedup_clusters_and_filter() {
        let texts = [
            "Esta es mi casa.",
            "esta es mi casa",
            "  ESTA ES MI CASA!!! ",
            "Otra cosa distinta.",
        ];
        assert_eq!(exact_clusters(&texts), vec![0, 0, 0, 3]);
        let filter = ExactDedupFilter::new();
        assert_eq!(filter.name(), "exact_dedup");
        assert_eq!(filter.check(&doc("0", texts[0])), None);
        assert_eq!(
            filter.check(&doc("1", texts[1])),
            Some("exact_dedup:duplicate".to_string())
        );
        assert_eq!(
            filter.check(&doc("2", texts[2])),
            Some("exact_dedup:duplicate".to_string())
        );
        assert_eq!(filter.check(&doc("3", texts[3])), None);
    }

    #[test]
    fn exact_dedup_keeps_texts_that_normalize_to_nothing() {
        let empty_texts = ["", "   ", "!!! ???", "★★★", "😀😀", "— « » —"];
        let mut texts: Vec<&str> = empty_texts.to_vec();
        texts.push("Hola.");
        texts.push("hola");
        let n = empty_texts.len();
        let roots = exact_clusters(&texts);
        let expected: Vec<usize> = (0..n).chain([n, n]).collect();
        assert_eq!(roots, expected);

        let filter = ExactDedupFilter::new();
        let kept = texts
            .iter()
            .filter(|t| filter.check(&doc("x", t)).is_none())
            .count();
        assert_eq!(kept, n + 1);
    }

    #[test]
    fn exact_dedup_keeps_accent_differences() {
        assert_eq!(
            exact_clusters(&["Esta es mi casa.", "Está es mi casa."]),
            vec![0, 1]
        );
    }

    #[test]
    fn lsh_clustering_transitive_and_verifiable() {
        let sigs = vec![
            vec![1, 1, 9, 9],
            vec![1, 1, 2, 2],
            vec![7, 7, 2, 2],
            vec![5, 5, 6, 6],
        ];
        assert_eq!(lsh_clusters(&sigs, 2, 2, None).unwrap(), vec![0, 0, 0, 3]);
        assert_eq!(
            lsh_clusters(&sigs, 2, 2, Some(0.75)).unwrap(),
            vec![0, 1, 2, 3]
        );
        assert!(lsh_clusters(&sigs, 3, 2, None).is_err());
        assert_eq!(lsh_clusters(&[], 2, 2, None).unwrap(), Vec::<usize>::new());
    }

    #[test]
    fn near_dedup_keeps_empty_as_singletons() {
        let empty_texts = ["", "   ", "!!! ???", "★★★", "😀😀", "— « » —"];
        let n = empty_texts.len();
        let mut texts: Vec<&str> = empty_texts.to_vec();
        texts.push("El perro come pan con mantequilla todos los días en la casa azul.");
        texts.push("EL PERRO COME PAN CON MANTEQUILLA TODOS LOS DÍAS EN LA CASA AZUL!!!");
        let dd = MinHashDeduplicator::new(MinHashDedupConfig {
            threshold: 0.8,
            num_perm: 64,
            seed: 0,
            ..Default::default()
        })
        .unwrap();
        let sigs = dd.signatures(texts.iter().copied());
        for sig in sigs.iter().take(n) {
            assert!(sig.iter().all(|&v| v == EMPTY));
        }
        for verify in [false, true] {
            let roots = lsh_clusters(
                &sigs,
                dd.bands,
                dd.rows,
                if verify { Some(0.8) } else { None },
            )
            .unwrap();
            let mut expected: Vec<usize> = (0..n).collect();
            expected.push(n);
            expected.push(n);
            assert_eq!(roots, expected);
        }
    }

    #[test]
    fn near_dedup_explicit_bands_and_default_construction() {
        assert!(MinHashDeduplicator::new(MinHashDedupConfig {
            bands: Some(4),
            ..Default::default()
        })
        .is_err());
        let dd = MinHashDeduplicator::new(MinHashDedupConfig {
            num_perm: 32,
            bands: Some(4),
            rows: Some(8),
            ..Default::default()
        })
        .unwrap();
        assert_eq!((dd.bands, dd.rows), (4, 8));
        let dd_default = MinHashDeduplicator::new(MinHashDedupConfig::default()).unwrap();
        assert_eq!((dd_default.bands, dd_default.rows), (9, 13));
    }

    #[test]
    fn near_duplicates_cluster_and_first_occurrence_is_kept() {
        let base = "El gobierno anunció un nuevo plan de salud para las familias de la ciudad. \
                    Los vecinos del barrio participaron en la reunión del consejo municipal. \
                    Según el informe, el programa de educación y vivienda tendrá apoyo durante el invierno.";
        let copy = "El gobierno anunció un nuevo plan de salud para las familias de la ciudad. \
                    Los vecinos del barrio participaron en la reunión del consejo municipal. \
                    Según el informe, el programa de educación y vivienda tendrá apoyo durante el verano.";
        let other = "La selección de fútbol ganó el campeonato después de un partido difícil en el estadio. \
                     El entrenador destacó el trabajo del equipo durante toda la temporada. \
                     Los hinchas celebraron en las calles hasta la madrugada del domingo.";
        let docs = vec![
            doc("a", base),
            doc("b", other),
            doc("a-copy", copy),
            doc("a-copy2", base),
        ];
        let dd = MinHashDeduplicator::new(MinHashDedupConfig {
            threshold: 0.7,
            num_perm: 128,
            seed: 1,
            ..Default::default()
        })
        .unwrap();
        let (kept, roots) = dd.deduplicate(&docs);
        assert_eq!(
            kept.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        assert_eq!(roots, vec![0, 1, 0, 0]);
    }
}
