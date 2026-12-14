//! Benchmark decontamination by word n-gram overlap.

use std::collections::HashSet;

use crate::document::Document;
use crate::hashing::hash64;
use crate::json::JsonValue;
use crate::pipeline::{Filter, Transform};
use crate::text::normalize_for_matching;

fn ngram_hashes(text: &str, n: usize) -> Vec<u64> {
    let normalized = normalize_for_matching(text);
    let words: Vec<&str> = normalized.split_whitespace().collect();
    if n == 0 || words.len() < n {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(words.len() - n + 1);
    for i in 0..=(words.len() - n) {
        let joined = words[i..i + n].join(" ");
        out.push(hash64(&joined));
    }
    out
}

/// Set of hashed word n-grams from benchmark texts.
#[derive(Clone, Debug)]
pub struct NGramIndex {
    pub n: usize,
    pub grams: HashSet<u64>,
    pub indexed_texts: usize,
    pub skipped_short: usize,
}

impl NGramIndex {
    pub fn new(n: usize) -> Self {
        assert!(n > 0, "n must be positive");
        Self {
            n,
            grams: HashSet::new(),
            indexed_texts: 0,
            skipped_short: 0,
        }
    }

    pub fn from_texts<I, S>(texts: I, n: usize) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut index = Self::new(n);
        for text in texts {
            index.add(text.as_ref());
        }
        index
    }

    pub fn add(&mut self, text: &str) {
        let grams = ngram_hashes(text, self.n);
        if grams.is_empty() {
            self.skipped_short += 1;
            return;
        }
        self.grams.extend(grams);
        self.indexed_texts += 1;
    }

    pub fn len(&self) -> usize {
        self.grams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.grams.is_empty()
    }

    /// Return (matched n-grams, total n-grams) of `text`.
    pub fn overlap(&self, text: &str) -> (usize, usize) {
        let grams = ngram_hashes(text, self.n);
        let total = grams.len();
        let matched = grams.iter().filter(|g| self.grams.contains(g)).count();
        (matched, total)
    }
}

/// Contamination decision threshold.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContaminationPolicy {
    pub min_matches: usize,
    pub min_fraction: f64,
}

impl Default for ContaminationPolicy {
    fn default() -> Self {
        Self {
            min_matches: 1,
            min_fraction: 0.0,
        }
    }
}

impl ContaminationPolicy {
    pub fn new(min_matches: usize, min_fraction: f64) -> Self {
        Self {
            min_matches,
            min_fraction,
        }
    }

    pub fn is_contaminated(&self, matched: usize, total: usize) -> bool {
        if matched < self.min_matches || total == 0 {
            return false;
        }
        matched as f64 / total as f64 >= self.min_fraction
    }
}

/// Drop contaminated documents.
pub struct DecontaminationFilter {
    index: NGramIndex,
    policy: ContaminationPolicy,
}

impl DecontaminationFilter {
    pub fn new(index: NGramIndex, policy: Option<ContaminationPolicy>) -> Self {
        Self {
            index,
            policy: policy.unwrap_or_default(),
        }
    }
}

impl Filter for DecontaminationFilter {
    fn name(&self) -> &str {
        "decontam"
    }

    fn check(&self, doc: &Document) -> Option<String> {
        let (matched, total) = self.index.overlap(&doc.text);
        if self.policy.is_contaminated(matched, total) {
            Some("decontam:contaminated".to_string())
        } else {
            None
        }
    }
}

/// Keep every document but annotate overlap in `metadata["contamination"]`.
pub struct DecontaminationTagger {
    index: NGramIndex,
    policy: ContaminationPolicy,
}

impl DecontaminationTagger {
    pub fn new(index: NGramIndex, policy: Option<ContaminationPolicy>) -> Self {
        Self {
            index,
            policy: policy.unwrap_or_default(),
        }
    }
}

impl Transform for DecontaminationTagger {
    fn name(&self) -> &str {
        "decontam_flag"
    }

    fn apply(&self, doc: &Document) -> (Document, Vec<(String, usize)>) {
        let (matched, total) = self.index.overlap(&doc.text);
        let flagged = self.policy.is_contaminated(matched, total);
        let value = JsonValue::Object(vec![
            ("matched_ngrams".to_string(), JsonValue::Int(matched as i64)),
            ("total_ngrams".to_string(), JsonValue::Int(total as i64)),
            ("flagged".to_string(), JsonValue::Bool(flagged)),
        ]);
        let new_doc = doc.with_metadata("contamination", value);
        (new_doc, vec![("flagged".to_string(), usize::from(flagged))])
    }
}

/// Result of configuring a decontamination step.
pub enum DecontamStep {
    Drop(DecontaminationFilter),
    Flag(DecontaminationTagger),
}

impl DecontamStep {
    pub fn as_filter(&self) -> Option<&dyn Filter> {
        match self {
            DecontamStep::Drop(f) => Some(f),
            DecontamStep::Flag(_) => None,
        }
    }

    pub fn as_transform(&self) -> Option<&dyn Transform> {
        match self {
            DecontamStep::Drop(_) => None,
            DecontamStep::Flag(t) => Some(t),
        }
    }
}

pub fn decontamination_step(
    index: NGramIndex,
    mode: &str,
    policy: Option<ContaminationPolicy>,
) -> Result<DecontamStep, String> {
    match mode {
        "drop" => Ok(DecontamStep::Drop(DecontaminationFilter::new(
            index, policy,
        ))),
        "flag" => Ok(DecontamStep::Flag(DecontaminationTagger::new(
            index, policy,
        ))),
        _ => Err(format!("mode must be 'drop' or 'flag', got '{}'", mode)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::normalize_for_matching;
    use std::collections::HashSet;

    const BENCHMARK: [&str; 3] = [
        "¿Cuál es la capital de la región de Los Ríos? Responda con el nombre de la ciudad y explique brevemente su importancia histórica para el sur del país.",
        "Lea el siguiente párrafo y determine si la conclusión del autor se sigue lógicamente de las premisas presentadas en el texto o si contiene una falacia.",
        "Pregunta corta.",
    ];
    const PASSAGE: &str = "lea el siguiente párrafo y determine si la conclusión del autor se sigue lógicamente de las premisas";
    const CLEAN_ES: &str = "La biblioteca municipal de San Esteban abrió sus puertas hace más de un siglo y desde entonces ha sido un punto de encuentro para estudiantes, trabajadores y vecinos del barrio. Durante el invierno, las salas de lectura se llenan de personas que buscan un lugar tranquilo para estudiar o simplemente leer el diario.\n\nEl edificio actual fue restaurado después de un incendio. La restauración respetó la fachada original, pero incorporó una rampa de acceso, un ascensor y una sala infantil con libros en español y en mapudungun.\n\n—¿Vienes a la biblioteca mañana? —preguntó Camila.\n—Sí, tengo que terminar el informe de historia antes del viernes.\n\nLos bibliotecarios organizan talleres de escritura todos los sábados por la mañana, y la inscripción es gratuita para cualquier persona que viva en la comuna.";

    fn reference_overlap(benchmark: &[&str], text: &str, n: usize) -> (usize, usize) {
        let grams = |t: &str| -> Vec<Vec<String>> {
            let normalized = normalize_for_matching(t);
            let words: Vec<String> = normalized
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
            if words.len() < n {
                return Vec::new();
            }
            (0..=(words.len() - n))
                .map(|i| words[i..i + n].to_vec())
                .collect()
        };
        let mut bench: HashSet<Vec<String>> = HashSet::new();
        for t in benchmark {
            for g in grams(t) {
                bench.insert(g);
            }
        }
        let doc = grams(text);
        let matched = doc.iter().filter(|g| bench.contains(*g)).count();
        (matched, doc.len())
    }

    #[test]
    fn index_accounting() {
        let index = NGramIndex::from_texts(BENCHMARK.iter().copied(), 13);
        assert_eq!(index.indexed_texts, 2);
        assert_eq!(index.skipped_short, 1);
        assert!(index.len() > 0);
    }

    #[test]
    #[should_panic]
    fn invalid_ngram_size() {
        let _ = NGramIndex::new(0);
    }

    #[test]
    fn planted_contamination_is_recovered_and_clean_untouched() {
        let index = NGramIndex::from_texts(BENCHMARK.iter().copied(), 13);
        let planted = format!(
            "{} {}. Fin.",
            CLEAN_ES,
            PASSAGE.to_uppercase().replace(" de ", ", de ")
        );
        let filter = DecontaminationFilter::new(index.clone(), None);
        let clean_doc = Document {
            id: "clean".to_string(),
            text: CLEAN_ES.to_string(),
            metadata: Vec::new(),
        };
        let planted_doc = Document {
            id: "planted".to_string(),
            text: planted,
            metadata: Vec::new(),
        };
        assert_eq!(filter.check(&clean_doc), None);
        assert_eq!(
            filter.check(&planted_doc),
            Some("decontam:contaminated".to_string())
        );
    }

    #[test]
    fn overlap_matches_unhashed_reference() {
        let index = NGramIndex::from_texts(BENCHMARK.iter().copied(), 13);
        let words: Vec<String> = format!("{} {} {}", CLEAN_ES, BENCHMARK[0], BENCHMARK[1])
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();
        for seed in 0..10usize {
            let start = (seed * 37) % (words.len() - 40);
            let len = 5 + (seed * 13) % 56;
            let text = words[start..(start + len).min(words.len())].join(" ");
            assert_eq!(
                index.overlap(&text),
                reference_overlap(&BENCHMARK, &text, 13)
            );
        }
    }

    #[test]
    fn ngram_length_boundary() {
        let twelve_words = PASSAGE
            .split_whitespace()
            .take(12)
            .collect::<Vec<_>>()
            .join(" ");
        let index13 = NGramIndex::from_texts(BENCHMARK.iter().copied(), 13);
        assert_eq!(index13.overlap(&twelve_words).0, 0);
        let index8 = NGramIndex::from_texts(BENCHMARK.iter().copied(), 8);
        assert_eq!(index8.overlap(&twelve_words), (5, 5));
    }

    #[test]
    fn fraction_policy_tolerates_a_short_quote_in_a_long_document() {
        let index = NGramIndex::from_texts(BENCHMARK.iter().copied(), 13);
        let doc = format!("{} {}", CLEAN_ES, PASSAGE);
        let (matched, total) = index.overlap(&doc);
        assert!(ContaminationPolicy::default().is_contaminated(matched, total));
        assert!(!ContaminationPolicy::new(1, 0.2).is_contaminated(matched, total));
        assert!(ContaminationPolicy::new(1, 0.2)
            .is_contaminated(index.overlap(PASSAGE).0, index.overlap(PASSAGE).1));
    }

    #[test]
    fn invalid_mode_is_error() {
        let index = NGramIndex::from_texts(BENCHMARK.iter().copied(), 13);
        assert!(decontamination_step(index, "delete", None).is_err());
    }
}
