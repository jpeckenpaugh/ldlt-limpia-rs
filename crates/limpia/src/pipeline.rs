//! Composable processing steps with per-step accounting.
//!
//! Mirrors Python `limpia.pipeline`: steps never drop documents themselves;
//! filters return a decision and transforms return a rewritten document plus
//! counters, while the pipeline does all bookkeeping.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use crate::document::Document;
use crate::json::{to_json_pretty_sorted, JsonValue};

/// Version reported in pipeline reports.
pub const LIMPIA_VERSION: &str = "0.1.0";

/// A step that keeps or removes a document without changing it.
pub trait Filter {
    fn name(&self) -> &str;
    /// Return `None` to keep the document, or a short removal reason.
    fn check(&self, doc: &Document) -> Option<String>;
}

/// A step that may rewrite a document and reports what it changed.
pub trait Transform {
    fn name(&self) -> &str;
    fn apply(&self, doc: &Document) -> (Document, Vec<(String, usize)>);
}

/// One pipeline step: either a filter or a transform.
pub enum Step {
    Filter(Box<dyn Filter>),
    Transform(Box<dyn Transform>),
}

impl Step {
    pub fn filter<F: Filter + 'static>(filter: F) -> Self {
        Step::Filter(Box::new(filter))
    }

    pub fn transform<T: Transform + 'static>(transform: T) -> Self {
        Step::Transform(Box::new(transform))
    }

    pub fn name(&self) -> &str {
        match self {
            Step::Filter(f) => f.name(),
            Step::Transform(t) => t.name(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Step::Filter(_) => "filter",
            Step::Transform(_) => "transform",
        }
    }
}

impl From<Box<dyn Filter>> for Step {
    fn from(filter: Box<dyn Filter>) -> Self {
        Step::Filter(filter)
    }
}

impl From<Box<dyn Transform>> for Step {
    fn from(transform: Box<dyn Transform>) -> Self {
        Step::Transform(transform)
    }
}

/// Per-step accounting, matching Python `StepStats`.
#[derive(Clone, Debug)]
pub struct StepStats {
    pub name: String,
    pub kind: String,
    pub seen: usize,
    pub kept: usize,
    pub removed: usize,
    pub modified: usize,
    pub reasons: BTreeMap<String, usize>,
    pub counters: BTreeMap<String, usize>,
}

impl StepStats {
    fn new(name: &str, kind: &str) -> Self {
        StepStats {
            name: name.to_string(),
            kind: kind.to_string(),
            seen: 0,
            kept: 0,
            removed: 0,
            modified: 0,
            reasons: BTreeMap::new(),
            counters: BTreeMap::new(),
        }
    }

    fn to_json(&self) -> JsonValue {
        let reasons: Vec<(String, JsonValue)> = self
            .reasons
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Int(*v as i64)))
            .collect();
        let counters: Vec<(String, JsonValue)> = self
            .counters
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Int(*v as i64)))
            .collect();
        JsonValue::Object(vec![
            ("name".to_string(), JsonValue::Str(self.name.clone())),
            ("kind".to_string(), JsonValue::Str(self.kind.clone())),
            ("seen".to_string(), JsonValue::Int(self.seen as i64)),
            ("kept".to_string(), JsonValue::Int(self.kept as i64)),
            ("removed".to_string(), JsonValue::Int(self.removed as i64)),
            ("modified".to_string(), JsonValue::Int(self.modified as i64)),
            ("reasons".to_string(), JsonValue::Object(reasons)),
            ("counters".to_string(), JsonValue::Object(counters)),
        ])
    }
}

/// Run documents through an ordered sequence of filters and transforms.
pub struct Pipeline {
    steps: Vec<Step>,
    stats: Vec<StepStats>,
    pub input_docs: usize,
    pub output_docs: usize,
}

impl Pipeline {
    /// Build a pipeline, rejecting duplicate step names.
    pub fn new(steps: Vec<Step>) -> Result<Pipeline, String> {
        let names: Vec<&str> = steps.iter().map(|s| s.name()).collect();
        let mut seen = HashSet::new();
        if !names.iter().all(|n| seen.insert(*n)) {
            let rendered: Vec<String> = names.iter().map(|n| format!("'{}'", n)).collect();
            return Err(format!(
                "step names must be unique, got [{}]",
                rendered.join(", ")
            ));
        }
        let stats = steps
            .iter()
            .map(|s| StepStats::new(s.name(), s.kind()))
            .collect();
        Ok(Pipeline {
            steps,
            stats,
            input_docs: 0,
            output_docs: 0,
        })
    }

    /// Process one document; return it (possibly rewritten) or `None`.
    pub fn process(&mut self, mut doc: Document) -> Option<Document> {
        self.input_docs += 1;
        for (step, stats) in self.steps.iter().zip(self.stats.iter_mut()) {
            stats.seen += 1;
            match step {
                Step::Filter(filter) => {
                    if let Some(reason) = filter.check(&doc) {
                        stats.removed += 1;
                        *stats.reasons.entry(reason).or_insert(0) += 1;
                        return None;
                    }
                }
                Step::Transform(transform) => {
                    let (new_doc, counts) = transform.apply(&doc);
                    for (key, value) in counts {
                        if value > 0 {
                            *stats.counters.entry(key).or_insert(0) += value;
                        }
                    }
                    if new_doc != doc {
                        stats.modified += 1;
                    }
                    doc = new_doc;
                }
            }
            stats.kept += 1;
        }
        self.output_docs += 1;
        Some(doc)
    }

    /// Process a sequence of documents, returning those that survived.
    pub fn run<I: IntoIterator<Item = Document>>(&mut self, docs: I) -> Vec<Document> {
        let mut out = Vec::new();
        for doc in docs {
            if let Some(processed) = self.process(doc) {
                out.push(processed);
            }
        }
        out
    }

    /// Report matching Python `Pipeline.report()`.
    pub fn report(&self) -> JsonValue {
        JsonValue::Object(vec![
            (
                "limpia_version".to_string(),
                JsonValue::Str(LIMPIA_VERSION.to_string()),
            ),
            (
                "input_docs".to_string(),
                JsonValue::Int(self.input_docs as i64),
            ),
            (
                "output_docs".to_string(),
                JsonValue::Int(self.output_docs as i64),
            ),
            (
                "steps".to_string(),
                JsonValue::Array(self.stats.iter().map(|s| s.to_json()).collect()),
            ),
        ])
    }

    /// Write the pretty sorted report with a trailing newline.
    pub fn write_report(&self, path: &str) -> Result<(), String> {
        let text = to_json_pretty_sorted(&self.report()) + "\n";
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("{path}: failed to create parent directory: {e}"))?;
            }
        }
        fs::write(p, text).map_err(|e| format!("{path}: failed to write report: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MinLen(usize);
    impl Filter for MinLen {
        fn name(&self) -> &str {
            "min_length"
        }
        fn check(&self, doc: &Document) -> Option<String> {
            if doc.text.chars().count() >= self.0 {
                None
            } else {
                Some("too_short".to_string())
            }
        }
    }

    struct Upper;
    impl Transform for Upper {
        fn name(&self) -> &str {
            "upper"
        }
        fn apply(&self, doc: &Document) -> (Document, Vec<(String, usize)>) {
            let new = doc.text.to_uppercase();
            let changed = doc
                .text
                .chars()
                .zip(new.chars())
                .filter(|(a, b)| a != b)
                .count();
            (
                doc.with_text(new),
                vec![("chars_changed".to_string(), changed)],
            )
        }
    }

    #[test]
    fn counts_and_report_match_reference() {
        let mut pipe =
            Pipeline::new(vec![Step::filter(MinLen(4)), Step::transform(Upper)]).unwrap();
        let docs = vec![
            Document::new("a", "hola", vec![]),
            Document::new("b", "chao", vec![]),
            Document::new("c", "ya", vec![]),
        ];
        let out = pipe.run(docs);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].text, "CHAO");
        let report = pipe.report();
        assert_eq!(
            to_json_pretty_sorted(&report),
            "{\n  \"input_docs\": 3,\n  \"limpia_version\": \"0.1.0\",\n  \"output_docs\": 2,\n  \"steps\": [\n    {\n      \"counters\": {},\n      \"kept\": 2,\n      \"kind\": \"filter\",\n      \"modified\": 0,\n      \"name\": \"min_length\",\n      \"reasons\": {\n        \"too_short\": 1\n      },\n      \"removed\": 1,\n      \"seen\": 3\n    },\n    {\n      \"counters\": {\n        \"chars_changed\": 8\n      },\n      \"kept\": 2,\n      \"kind\": \"transform\",\n      \"modified\": 2,\n      \"name\": \"upper\",\n      \"reasons\": {},\n      \"removed\": 0,\n      \"seen\": 2\n    }\n  ]\n}"
        );
    }

    #[test]
    fn duplicate_names_rejected() {
        let steps = vec![Step::filter(MinLen(1)), Step::filter(MinLen(2))];
        assert!(Pipeline::new(steps).is_err());
    }
}
