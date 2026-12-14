//! Per-language threshold configuration and a small YAML-subset parser.
//!
//! Thresholds live in YAML so each number can declare where it came from and
//! why it applies. Validation mirrors the Python loader: every threshold has
//! `value`, `source` (a key of `sources`) and a non-empty `rationale`; unknown
//! or missing keys are errors; `null` is only accepted for optional thresholds.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use crate::json::{format_json_float, JsonValue};

const CONFIG_ES: &str = include_str!("../resources/configs/es.yaml");
const CONFIG_ES_FINEWEB2: &str = include_str!("../resources/configs/es-fineweb2.yaml");
const CONFIG_PT: &str = include_str!("../resources/configs/pt.yaml");
const CONFIG_PT_FINEWEB2: &str = include_str!("../resources/configs/pt-fineweb2.yaml");

const STOPWORDS_ES: &str = include_str!("../resources/stopwords/es.txt");
const STOPWORDS_ES_FINEWEB2: &str = include_str!("../resources/stopwords/es-fineweb2.txt");
const STOPWORDS_PT: &str = include_str!("../resources/stopwords/pt.txt");
const STOPWORDS_PT_FINEWEB2: &str = include_str!("../resources/stopwords/pt-fineweb2.txt");

/// Thresholds for the Gopher-style document quality filter.
#[derive(Clone, Debug, PartialEq)]
pub struct GopherQualityConfig {
    pub min_words: usize,
    pub max_words: usize,
    pub min_mean_word_length: f64,
    pub max_mean_word_length: f64,
    pub max_symbol_word_ratio: f64,
    pub max_bullet_lines_ratio: f64,
    pub max_ellipsis_lines_ratio: f64,
    pub min_alpha_words_ratio: f64,
    pub min_stopwords: usize,
    pub bullet_prefixes: Vec<String>,
}

/// Thresholds for the Gopher-style repetition filter.
#[derive(Clone, Debug, PartialEq)]
pub struct GopherRepetitionConfig {
    pub max_dup_line_frac: Option<f64>,
    pub max_dup_para_frac: Option<f64>,
    pub max_dup_line_char_frac: Option<f64>,
    pub max_dup_para_char_frac: Option<f64>,
    pub max_top_ngram_char_frac: BTreeMap<usize, f64>,
    pub max_dup_ngram_char_frac: BTreeMap<usize, f64>,
}

/// Thresholds for the FineWeb-style quality filter.
#[derive(Clone, Debug, PartialEq)]
pub struct FineWebConfig {
    pub min_terminal_punct_ratio: Option<f64>,
    pub max_short_line_ratio: Option<f64>,
    pub short_line_chars: usize,
    pub max_dup_line_char_frac: Option<f64>,
    pub max_newline_word_ratio: Option<f64>,
    pub terminal_punctuation: Vec<String>,
}

/// Provenance metadata for one threshold entry.
#[derive(Clone, Debug, PartialEq)]
pub struct ProvenanceEntry {
    pub value: JsonValue,
    pub source: String,
    pub rationale: String,
}

/// Source references, keyed by source name then `citation`/`url`.
pub type Sources = BTreeMap<String, BTreeMap<String, String>>;

/// Provenance entries, keyed by section name then threshold name.
pub type Provenance = BTreeMap<String, BTreeMap<String, ProvenanceEntry>>;

/// Full per-language configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct LanguageConfig {
    pub language: String,
    pub stopwords: HashSet<String>,
    pub gopher_quality: GopherQualityConfig,
    pub gopher_repetition: GopherRepetitionConfig,
    pub fineweb: FineWebConfig,
    pub sources: Sources,
    pub provenance: Provenance,
}

/// Return the sorted list of bundled language configuration names.
pub fn available_languages() -> Vec<&'static str> {
    vec!["es", "es-fineweb2", "pt", "pt-fineweb2"]
}

fn bundled_config(name: &str) -> Option<&'static str> {
    match name {
        "es" => Some(CONFIG_ES),
        "es-fineweb2" => Some(CONFIG_ES_FINEWEB2),
        "pt" => Some(CONFIG_PT),
        "pt-fineweb2" => Some(CONFIG_PT_FINEWEB2),
        _ => None,
    }
}

fn bundled_stopwords(name: &str) -> Option<&'static str> {
    match name {
        "es" => Some(STOPWORDS_ES),
        "es-fineweb2" => Some(STOPWORDS_ES_FINEWEB2),
        "pt" => Some(STOPWORDS_PT),
        "pt-fineweb2" => Some(STOPWORDS_PT_FINEWEB2),
        _ => None,
    }
}

/// Load a bundled stopword list (`#` comments and blank lines ignored).
pub fn load_stopwords(name: &str) -> Result<HashSet<String>, String> {
    let text =
        bundled_stopwords(name).ok_or_else(|| format!("no bundled stopwords for '{name}'"))?;
    let mut words = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || line.starts_with('#') {
            continue;
        }
        words.insert(trimmed.to_lowercase());
    }
    Ok(words)
}

/// Load a bundled config by language name (`es`, `pt`, `es-fineweb2`,
/// `pt-fineweb2`) or a `.yaml`/`.yml` file path.
pub fn load_language_config(lang_or_path: &str) -> Result<LanguageConfig, String> {
    let p = Path::new(lang_or_path);
    let is_yaml = matches!(
        p.extension().and_then(|e| e.to_str()),
        Some("yaml") | Some("yml")
    );
    if is_yaml {
        let text = fs::read_to_string(p)
            .map_err(|e| format!("{lang_or_path}: failed to read config: {e}"))?;
        parse_language_config_yaml(&text)
    } else {
        let text = bundled_config(lang_or_path).ok_or_else(|| {
            format!(
                "no bundled config for '{lang_or_path}'; available: {:?}",
                available_languages()
            )
        })?;
        parse_language_config_yaml(text)
    }
}

/// Parse and validate a config from YAML text.
pub fn parse_language_config_yaml(text: &str) -> Result<LanguageConfig, String> {
    let raw = parse_yaml(text)?;
    let root = match &raw {
        JsonValue::Object(entries) => entries,
        _ => return Err("config root must be a mapping".to_string()),
    };
    let sources = parse_sources(root)?;
    let gq = validate_section(
        "gopher_quality",
        root,
        &sources,
        &[
            ("min_words", FieldType::Int),
            ("max_words", FieldType::Int),
            ("min_mean_word_length", FieldType::Float),
            ("max_mean_word_length", FieldType::Float),
            ("max_symbol_word_ratio", FieldType::Float),
            ("max_bullet_lines_ratio", FieldType::Float),
            ("max_ellipsis_lines_ratio", FieldType::Float),
            ("min_alpha_words_ratio", FieldType::Float),
            ("min_stopwords", FieldType::Int),
            ("bullet_prefixes", FieldType::StringList),
        ],
    )?;
    let gr = validate_section(
        "gopher_repetition",
        root,
        &sources,
        &[
            ("max_dup_line_frac", FieldType::OptFloat),
            ("max_dup_para_frac", FieldType::OptFloat),
            ("max_dup_line_char_frac", FieldType::OptFloat),
            ("max_dup_para_char_frac", FieldType::OptFloat),
            ("max_top_ngram_char_frac", FieldType::IntFloatMap),
            ("max_dup_ngram_char_frac", FieldType::IntFloatMap),
        ],
    )?;
    let fw = validate_section(
        "fineweb",
        root,
        &sources,
        &[
            ("min_terminal_punct_ratio", FieldType::OptFloat),
            ("max_short_line_ratio", FieldType::OptFloat),
            ("short_line_chars", FieldType::Int),
            ("max_dup_line_char_frac", FieldType::OptFloat),
            ("max_newline_word_ratio", FieldType::OptFloat),
            ("terminal_punctuation", FieldType::StringList),
        ],
    )?;

    let gq_values = gq.values;
    let gq_prov = gq.provenance;
    let gr_values = gr.values;
    let gr_prov = gr.provenance;
    let fw_values = fw.values;
    let fw_prov = fw.provenance;

    let language =
        get_str(root, "language").ok_or_else(|| "missing string field 'language'".to_string())?;
    let stopword_name =
        get_str(root, "stopwords").ok_or_else(|| "missing string field 'stopwords'".to_string())?;
    let stopwords = load_stopwords(stopword_name)?;

    let gopher_quality = GopherQualityConfig {
        min_words: get_usize(&gq_values, "min_words")?,
        max_words: get_usize(&gq_values, "max_words")?,
        min_mean_word_length: get_f64(&gq_values, "min_mean_word_length")?,
        max_mean_word_length: get_f64(&gq_values, "max_mean_word_length")?,
        max_symbol_word_ratio: get_f64(&gq_values, "max_symbol_word_ratio")?,
        max_bullet_lines_ratio: get_f64(&gq_values, "max_bullet_lines_ratio")?,
        max_ellipsis_lines_ratio: get_f64(&gq_values, "max_ellipsis_lines_ratio")?,
        min_alpha_words_ratio: get_f64(&gq_values, "min_alpha_words_ratio")?,
        min_stopwords: get_usize(&gq_values, "min_stopwords")?,
        bullet_prefixes: get_strings(&gq_values, "bullet_prefixes")?,
    };
    let gopher_repetition = GopherRepetitionConfig {
        max_dup_line_frac: get_opt_f64(&gr_values, "max_dup_line_frac")?,
        max_dup_para_frac: get_opt_f64(&gr_values, "max_dup_para_frac")?,
        max_dup_line_char_frac: get_opt_f64(&gr_values, "max_dup_line_char_frac")?,
        max_dup_para_char_frac: get_opt_f64(&gr_values, "max_dup_para_char_frac")?,
        max_top_ngram_char_frac: get_int_float_map(&gr_values, "max_top_ngram_char_frac")?,
        max_dup_ngram_char_frac: get_int_float_map(&gr_values, "max_dup_ngram_char_frac")?,
    };
    let fineweb = FineWebConfig {
        min_terminal_punct_ratio: get_opt_f64(&fw_values, "min_terminal_punct_ratio")?,
        max_short_line_ratio: get_opt_f64(&fw_values, "max_short_line_ratio")?,
        short_line_chars: get_usize(&fw_values, "short_line_chars")?,
        max_dup_line_char_frac: get_opt_f64(&fw_values, "max_dup_line_char_frac")?,
        max_newline_word_ratio: get_opt_f64(&fw_values, "max_newline_word_ratio")?,
        terminal_punctuation: get_strings(&fw_values, "terminal_punctuation")?,
    };

    let mut provenance = Provenance::new();
    provenance.insert("gopher_quality".to_string(), gq_prov);
    provenance.insert("gopher_repetition".to_string(), gr_prov);
    provenance.insert("fineweb".to_string(), fw_prov);

    Ok(LanguageConfig {
        language: language.to_string(),
        stopwords,
        gopher_quality,
        gopher_repetition,
        fineweb,
        sources,
        provenance,
    })
}

fn get_str<'a>(root: &'a [(String, JsonValue)], key: &str) -> Option<&'a str> {
    root.iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| v.as_str())
}

fn parse_sources(root: &[(String, JsonValue)]) -> Result<Sources, String> {
    let mut sources = Sources::new();
    let raw = match root.iter().find(|(k, _)| k == "sources").map(|(_, v)| v) {
        None | Some(JsonValue::Null) => return Ok(sources),
        Some(JsonValue::Object(entries)) => entries,
        Some(_) => return Err("'sources' must be a mapping".to_string()),
    };
    for (key, value) in raw {
        let entries = match value {
            JsonValue::Object(entries) => entries,
            _ => return Err(format!("source '{key}' needs 'citation' and 'url'")),
        };
        let has_citation = entries.iter().any(|(k, _)| k == "citation");
        let has_url = entries.iter().any(|(k, _)| k == "url");
        if !has_citation || !has_url {
            return Err(format!("source '{key}' needs 'citation' and 'url'"));
        }
        let mut src = BTreeMap::new();
        for field in ["citation", "url"] {
            let v = entries
                .iter()
                .find(|(k, _)| k == field)
                .map(|(_, v)| v)
                .unwrap();
            let s = match v {
                JsonValue::Str(s) => s.clone(),
                other => value_to_python_string(other),
            };
            src.insert(field.to_string(), s);
        }
        sources.insert(key.clone(), src);
    }
    Ok(sources)
}

#[derive(Clone, Copy)]
enum FieldType {
    Int,
    Float,
    OptFloat,
    StringList,
    IntFloatMap,
}

struct SectionData {
    values: BTreeMap<String, JsonValue>,
    provenance: BTreeMap<String, ProvenanceEntry>,
}

fn format_key_list(keys: &BTreeSet<String>) -> String {
    let joined = keys
        .iter()
        .map(|k| format!("'{k}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{joined}]")
}

fn validate_section(
    name: &str,
    root: &[(String, JsonValue)],
    sources: &Sources,
    expected: &[(&str, FieldType)],
) -> Result<SectionData, String> {
    let raw_entries: &[(String, JsonValue)] =
        match root.iter().find(|(k, _)| k == name).map(|(_, v)| v) {
            None | Some(JsonValue::Null) => &[],
            Some(JsonValue::Object(entries)) => entries,
            Some(_) => return Err(format!("[{name}] must be a mapping")),
        };

    let expected_keys: BTreeSet<&str> = expected.iter().map(|(k, _)| *k).collect();
    let present_keys: BTreeSet<&str> = raw_entries.iter().map(|(k, _)| k.as_str()).collect();
    let missing: BTreeSet<String> = expected_keys
        .iter()
        .filter(|k| !present_keys.contains(**k))
        .map(|k| k.to_string())
        .collect();
    let unknown: BTreeSet<String> = present_keys
        .iter()
        .filter(|k| !expected_keys.contains(**k))
        .map(|k| k.to_string())
        .collect();
    if !missing.is_empty() || !unknown.is_empty() {
        return Err(format!(
            "[{name}] missing keys {}, unknown keys {}",
            format_key_list(&missing),
            format_key_list(&unknown)
        ));
    }

    let mut values = BTreeMap::new();
    let mut provenance = BTreeMap::new();
    for (key, entry) in raw_entries {
        let fields = match entry {
            JsonValue::Object(fields) => fields,
            _ => {
                return Err(format!(
                    "[{name}.{key}] needs 'value', 'source' and 'rationale'"
                ))
            }
        };
        let get_field = |field: &str| fields.iter().find(|(k, _)| k == field).map(|(_, v)| v);
        let (value, source, rationale) = match (
            get_field("value"),
            get_field("source"),
            get_field("rationale"),
        ) {
            (Some(v), Some(s), Some(r)) => (v, s, r),
            _ => {
                return Err(format!(
                    "[{name}.{key}] needs 'value', 'source' and 'rationale'"
                ))
            }
        };

        let source_name = match source {
            JsonValue::Str(s) => s.clone(),
            other => {
                return Err(format!(
                    "[{name}.{key}] unknown source {}",
                    value_repr(other)
                ))
            }
        };
        if !sources.contains_key(&source_name) {
            return Err(format!(
                "[{name}.{key}] unknown source {}",
                value_repr(source)
            ));
        }

        let rationale_str = match rationale {
            JsonValue::Str(s) => s.clone(),
            other => value_to_python_string(other),
        };
        if rationale_str.trim().is_empty() {
            return Err(format!("[{name}.{key}] empty rationale"));
        }

        let field_type = expected
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, t)| *t)
            .unwrap();
        let coerced = coerce_value(name, key, value, field_type)
            .map_err(|e| format!("[{name}.{key}] {e}"))?;
        values.insert(key.clone(), coerced);
        provenance.insert(
            key.clone(),
            ProvenanceEntry {
                value: value.clone(),
                source: source_name,
                rationale: rationale_str,
            },
        );
    }

    Ok(SectionData { values, provenance })
}

fn coerce_f64(value: &JsonValue) -> Result<f64, String> {
    match value {
        JsonValue::Int(i) => Ok(*i as f64),
        JsonValue::Float(f) => Ok(*f),
        JsonValue::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
        JsonValue::Str(s) => s
            .parse::<f64>()
            .map_err(|_| format!("could not convert string to float: {}", value_repr(value))),
        other => Err(format!("expected a number, got {}", value_repr(other))),
    }
}

fn coerce_value(
    _section: &str,
    _key: &str,
    value: &JsonValue,
    field_type: FieldType,
) -> Result<JsonValue, String> {
    if value.is_null() {
        return match field_type {
            FieldType::OptFloat => Ok(JsonValue::Null),
            _ => Err("null is not allowed here".to_string()),
        };
    }
    match field_type {
        FieldType::Int => match value {
            JsonValue::Int(i) if *i >= 0 => Ok(JsonValue::Int(*i)),
            JsonValue::Int(i) => Err(format!("expected a non-negative integer, got {i}")),
            other => Err(format!("expected an integer, got {}", value_repr(other))),
        },
        FieldType::Float => coerce_f64(value).map(JsonValue::Float),
        FieldType::OptFloat => coerce_f64(value).map(JsonValue::Float),
        FieldType::StringList => match value {
            JsonValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        JsonValue::Str(s) => out.push(JsonValue::Str(s.clone())),
                        other => out.push(JsonValue::Str(value_to_python_string(other))),
                    }
                }
                Ok(JsonValue::Array(out))
            }
            other => Err(format!("expected a list, got {}", value_repr(other))),
        },
        FieldType::IntFloatMap => match value {
            JsonValue::Object(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    let parsed_key: i64 = k.trim().parse().map_err(|_| {
                        format!(
                            "invalid integer map key {}",
                            value_repr(&JsonValue::Str(k.clone()))
                        )
                    })?;
                    if parsed_key < 0 {
                        return Err(format!("invalid negative map key {parsed_key}"));
                    }
                    let fv = coerce_f64(v)?;
                    out.push((parsed_key.to_string(), JsonValue::Float(fv)));
                }
                Ok(JsonValue::Object(out))
            }
            other => Err(format!("expected a mapping, got {}", value_repr(other))),
        },
    }
}

fn value_to_python_string(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => "None".to_string(),
        JsonValue::Bool(true) => "True".to_string(),
        JsonValue::Bool(false) => "False".to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format_json_float(*f),
        JsonValue::Str(s) => s.clone(),
        other => value_repr(other),
    }
}

fn value_repr(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => "None".to_string(),
        JsonValue::Bool(true) => "True".to_string(),
        JsonValue::Bool(false) => "False".to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format_json_float(*f),
        JsonValue::Str(s) => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")),
        JsonValue::Array(items) => format!(
            "[{}]",
            items.iter().map(value_repr).collect::<Vec<_>>().join(", ")
        ),
        JsonValue::Object(entries) => format!(
            "{{{}}}",
            entries
                .iter()
                .map(|(k, v)| format!("'{}': {}", k, value_repr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn get_usize(values: &BTreeMap<String, JsonValue>, key: &str) -> Result<usize, String> {
    match values.get(key) {
        Some(JsonValue::Int(i)) => Ok(*i as usize),
        _ => Err(format!("internal error: missing integer field '{key}'")),
    }
}

fn get_f64(values: &BTreeMap<String, JsonValue>, key: &str) -> Result<f64, String> {
    match values.get(key) {
        Some(JsonValue::Float(f)) => Ok(*f),
        Some(JsonValue::Int(i)) => Ok(*i as f64),
        _ => Err(format!("internal error: missing float field '{key}'")),
    }
}

fn get_opt_f64(values: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<f64>, String> {
    match values.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Float(f)) => Ok(Some(*f)),
        Some(JsonValue::Int(i)) => Ok(Some(*i as f64)),
        _ => Err(format!(
            "internal error: missing optional float field '{key}'"
        )),
    }
}

fn get_strings(values: &BTreeMap<String, JsonValue>, key: &str) -> Result<Vec<String>, String> {
    match values.get(key) {
        Some(JsonValue::Array(items)) => items
            .iter()
            .map(|v| match v {
                JsonValue::Str(s) => Ok(s.clone()),
                _ => Err(format!("internal error: non-string in list '{key}'")),
            })
            .collect(),
        _ => Err(format!("internal error: missing list field '{key}'")),
    }
}

fn get_int_float_map(
    values: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<BTreeMap<usize, f64>, String> {
    match values.get(key) {
        Some(JsonValue::Object(entries)) => {
            let mut out = BTreeMap::new();
            for (k, v) in entries {
                let ik: usize = k
                    .parse()
                    .map_err(|_| format!("internal error: bad map key '{k}' in '{key}'"))?;
                let fv = match v {
                    JsonValue::Float(f) => *f,
                    JsonValue::Int(i) => *i as f64,
                    _ => return Err(format!("internal error: bad map value in '{key}'")),
                };
                out.insert(ik, fv);
            }
            Ok(out)
        }
        _ => Err(format!("internal error: missing map field '{key}'")),
    }
}

// ---------------------------------------------------------------------------
// Small YAML-subset parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct YLine {
    indent: usize,
    content: String,
}

fn strip_comment(line: &str, in_single: &mut bool, in_double: &mut bool) -> String {
    let mut out = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if *in_double {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else if c == '"' {
                *in_double = false;
            }
        } else if *in_single {
            out.push(c);
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    out.push(chars.next().unwrap());
                } else {
                    *in_single = false;
                }
            }
        } else {
            match c {
                '"' => {
                    *in_double = true;
                    out.push(c);
                }
                '\'' => {
                    *in_single = true;
                    out.push(c);
                }
                '#' => {
                    let preceded_by_space = match out.chars().last() {
                        None => true,
                        Some(' ') | Some('\t') => true,
                        _ => false,
                    };
                    if preceded_by_space {
                        break;
                    }
                    out.push(c);
                }
                _ => out.push(c),
            }
        }
    }
    out
}

fn tokenize_yaml(input: &str) -> Vec<YLine> {
    let mut lines = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    for raw_line in input.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let stripped = strip_comment(line, &mut in_single, &mut in_double);
        let trimmed_end = stripped.trim_end();
        if trimmed_end.trim().is_empty() {
            continue;
        }
        let indent = trimmed_end.chars().take_while(|&c| c == ' ').count();
        let content = trimmed_end[indent..].to_string();
        if content.starts_with('\t') {
            continue;
        }
        lines.push(YLine { indent, content });
    }
    lines
}

fn is_seq_item(content: &str) -> bool {
    content == "-" || content.starts_with("- ") || content.starts_with("-\t")
}

struct YamlParser {
    lines: Vec<YLine>,
    idx: usize,
}

fn parse_yaml(input: &str) -> Result<JsonValue, String> {
    let lines = tokenize_yaml(input);
    if lines.is_empty() {
        return Ok(JsonValue::Null);
    }
    let mut parser = YamlParser { lines, idx: 0 };
    let base_indent = parser.lines[0].indent;
    let value = parser.parse_block(base_indent)?;
    if parser.idx < parser.lines.len() {
        let line = &parser.lines[parser.idx];
        return Err(format!("unexpected YAML content: '{}'", line.content));
    }
    Ok(value)
}

impl YamlParser {
    fn parse_block(&mut self, indent: usize) -> Result<JsonValue, String> {
        if self.idx >= self.lines.len() {
            return Ok(JsonValue::Null);
        }
        if is_seq_item(&self.lines[self.idx].content) {
            self.parse_sequence(indent)
        } else {
            self.parse_mapping(indent)
        }
    }

    fn parse_mapping(&mut self, indent: usize) -> Result<JsonValue, String> {
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        while self.idx < self.lines.len() {
            let line_indent = self.lines[self.idx].indent;
            if line_indent < indent {
                break;
            }
            if line_indent > indent {
                return Err(format!(
                    "unexpected indentation in '{}'",
                    self.lines[self.idx].content
                ));
            }
            if is_seq_item(&self.lines[self.idx].content) {
                break;
            }
            let content = self.lines[self.idx].content.clone();
            let (key_raw, rest) = split_mapping_entry(&content)?;
            let key = parse_key(key_raw)?;
            self.idx += 1;
            let rest_trimmed = rest.trim();
            let value = if !rest_trimmed.is_empty() {
                self.parse_inline_value_with_continuation(rest_trimmed, indent)?
            } else if self.idx < self.lines.len() {
                let next = &self.lines[self.idx];
                if next.indent > indent {
                    let child_indent = next.indent;
                    self.parse_block(child_indent)?
                } else if next.indent == indent && is_seq_item(&next.content) {
                    self.parse_sequence(indent)?
                } else {
                    JsonValue::Null
                }
            } else {
                JsonValue::Null
            };
            if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = value;
            } else {
                entries.push((key, value));
            }
        }
        Ok(JsonValue::Object(entries))
    }

    fn parse_sequence(&mut self, indent: usize) -> Result<JsonValue, String> {
        let mut items = Vec::new();
        while self.idx < self.lines.len() {
            let line = &self.lines[self.idx];
            if line.indent != indent || !is_seq_item(&line.content) {
                break;
            }
            let content = line.content.clone();
            let rest = content[1..].trim_start();
            self.idx += 1;
            if rest.is_empty() {
                if self.idx < self.lines.len() && self.lines[self.idx].indent > indent {
                    let child_indent = self.lines[self.idx].indent;
                    items.push(self.parse_block(child_indent)?);
                } else {
                    items.push(JsonValue::Null);
                }
            } else {
                items.push(self.parse_inline_value_with_continuation(rest, indent)?);
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_inline_value_with_continuation(
        &mut self,
        first: &str,
        base_indent: usize,
    ) -> Result<JsonValue, String> {
        let mut buf = first.to_string();
        let starts_quoted = first.starts_with('"') || first.starts_with('\'');
        let starts_flow = first.starts_with('[') || first.starts_with('{');
        loop {
            let complete = inline_is_complete(&buf);
            if !complete {
                if self.idx < self.lines.len() && self.lines[self.idx].indent > base_indent {
                    let cont = self.lines[self.idx].content.trim().to_string();
                    self.idx += 1;
                    buf.push(' ');
                    buf.push_str(&cont);
                    continue;
                }
                break;
            }
            if !starts_quoted && !starts_flow && self.idx < self.lines.len() {
                let next = &self.lines[self.idx];
                if next.indent > base_indent {
                    let cont = next.content.trim().to_string();
                    self.idx += 1;
                    buf.push(' ');
                    buf.push_str(&cont);
                    continue;
                }
            }
            break;
        }
        parse_inline_value(&buf)
    }
}

fn split_mapping_entry(content: &str) -> Result<(&str, &str), String> {
    let bytes = content.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b':' {
            return Ok((&content[..i], &content[i + 1..]));
        }
        i += 1;
    }
    Err(format!("expected 'key: value' in '{content}'"))
}

fn parse_key(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty mapping key".to_string());
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let mut p = FlowParser { s: trimmed, pos: 0 };
        let s = if trimmed.starts_with('"') {
            p.parse_double_string()?
        } else {
            p.parse_single_string()?
        };
        p.skip_ws();
        if p.pos != p.s.len() {
            return Err(format!("invalid quoted key '{trimmed}'"));
        }
        Ok(s)
    } else {
        Ok(trimmed.to_string())
    }
}

/// Check whether quotes and flow brackets are balanced.
fn inline_is_complete(s: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut depth: i32 = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if in_double {
            if c == '\\' {
                chars.next();
            } else if c == '"' {
                in_double = false;
            }
        } else if in_single {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    in_single = false;
                }
            }
        } else {
            match c {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                _ => {}
            }
        }
    }
    !in_single && !in_double && depth <= 0
}

fn parse_inline_value(s: &str) -> Result<JsonValue, String> {
    let mut parser = FlowParser { s, pos: 0 };
    let value = parser.parse_value(true)?;
    parser.skip_ws();
    if parser.pos != parser.s.len() {
        return Err(format!(
            "unexpected trailing characters in '{}'",
            &parser.s[parser.pos..]
        ));
    }
    Ok(value)
}

struct FlowParser<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> FlowParser<'a> {
    fn peek(&self) -> Option<char> {
        self.s[self.pos..].chars().next()
    }

    fn advance(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, at_top_level: bool) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            None => Ok(JsonValue::Null),
            Some('"') => self.parse_double_string().map(JsonValue::Str),
            Some('\'') => self.parse_single_string().map(JsonValue::Str),
            Some('[') => self.parse_flow_list(),
            Some('{') => self.parse_flow_map(),
            Some(_) => {
                let token = self.read_plain(if at_top_level { &[] } else { &[',', ']', '}'] })?;
                parse_plain_scalar(&token)
            }
        }
    }

    fn read_plain(&mut self, terminators: &[char]) -> Result<String, String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if terminators.contains(&c) {
                break;
            }
            self.pos += c.len_utf8();
        }
        Ok(self.s[start..self.pos].trim().to_string())
    }

    fn parse_double_string(&mut self) -> Result<String, String> {
        if self.advance() != Some('"') {
            return Err("expected '\"'".to_string());
        }
        let mut out = String::new();
        loop {
            let c = self
                .advance()
                .ok_or_else(|| "unterminated double-quoted string".to_string())?;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self
                        .advance()
                        .ok_or_else(|| "incomplete escape in double-quoted string".to_string())?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '0' => out.push('\0'),
                        'a' => out.push('\u{07}'),
                        'v' => out.push('\u{0b}'),
                        'e' => out.push('\u{1b}'),
                        ' ' => out.push(' '),
                        '_' => out.push('\u{00a0}'),
                        'N' => out.push('\u{0085}'),
                        'L' => out.push('\u{2028}'),
                        'P' => out.push('\u{2029}'),
                        'x' => {
                            let ch = self.parse_hex_escape(2)?;
                            out.push(ch);
                        }
                        'u' => {
                            let ch = self.parse_hex_escape(4)?;
                            out.push(ch);
                        }
                        'U' => {
                            let ch = self.parse_hex_escape(8)?;
                            out.push(ch);
                        }
                        other => return Err(format!("invalid escape '\\{other}'")),
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn parse_hex_escape(&mut self, digits: usize) -> Result<char, String> {
        if self.pos + digits > self.s.len() {
            return Err("incomplete hex escape".to_string());
        }
        let hex = &self.s[self.pos..self.pos + digits];
        let value =
            u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex escape '{hex}'"))?;
        self.pos += digits;
        char::from_u32(value).ok_or_else(|| "invalid unicode escape".to_string())
    }

    fn parse_single_string(&mut self) -> Result<String, String> {
        if self.advance() != Some('\'') {
            return Err("expected '\\''".to_string());
        }
        let mut out = String::new();
        loop {
            let c = self
                .advance()
                .ok_or_else(|| "unterminated single-quoted string".to_string())?;
            if c == '\'' {
                if self.peek() == Some('\'') {
                    self.pos += 1;
                    out.push('\'');
                } else {
                    return Ok(out);
                }
            } else {
                out.push(c);
            }
        }
    }

    fn parse_flow_list(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(']') {
                self.pos += 1;
                return Ok(JsonValue::Array(items));
            }
            if self.peek().is_none() {
                return Err("unterminated flow list".to_string());
            }
            let value = self.parse_value(false)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                }
                Some(']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in flow list".to_string()),
            }
        }
    }

    fn parse_flow_map(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some('}') {
                self.pos += 1;
                return Ok(JsonValue::Object(entries));
            }
            if self.peek().is_none() {
                return Err("unterminated flow map".to_string());
            }
            let key = match self.peek() {
                Some('"') => self.parse_double_string()?,
                Some('\'') => self.parse_single_string()?,
                _ => {
                    let raw = self.read_plain(&[':', ',', '}'])?;
                    if raw.is_empty() {
                        return Err("empty key in flow map".to_string());
                    }
                    scalar_key(&parse_plain_scalar(&raw)?)
                }
            };
            self.skip_ws();
            if self.peek() != Some(':') {
                return Err("expected ':' in flow map".to_string());
            }
            self.pos += 1;
            let value = self.parse_value(false)?;
            if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = value;
            } else {
                entries.push((key, value));
            }
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                }
                Some('}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err("expected ',' or '}' in flow map".to_string()),
            }
        }
    }
}

fn scalar_key(value: &JsonValue) -> String {
    match value {
        JsonValue::Str(s) => s.clone(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format_json_float(*f),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Null => "null".to_string(),
        other => value_to_python_string(other),
    }
}

fn parse_plain_scalar(token: &str) -> Result<JsonValue, String> {
    let s = token.trim();
    if s.is_empty() || matches!(s, "null" | "Null" | "NULL" | "~") {
        return Ok(JsonValue::Null);
    }
    if matches!(s, "true" | "True" | "TRUE") {
        return Ok(JsonValue::Bool(true));
    }
    if matches!(s, "false" | "False" | "FALSE") {
        return Ok(JsonValue::Bool(false));
    }
    let int_chars = s
        .strip_prefix('+')
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    if !int_chars.is_empty() && int_chars.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(i) = s.parse::<i64>() {
            return Ok(JsonValue::Int(i));
        }
    }
    let first = s.chars().next().unwrap();
    if (first.is_ascii_digit() || first == '.' || first == '-' || first == '+')
        && (s.contains('.') || s.contains('e') || s.contains('E'))
    {
        if let Ok(f) = s.parse::<f64>() {
            return Ok(JsonValue::Float(f));
        }
    }
    Ok(JsonValue::Str(s.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_languages_are_sorted() {
        assert_eq!(
            available_languages(),
            vec!["es", "es-fineweb2", "pt", "pt-fineweb2"]
        );
    }

    #[test]
    fn loads_es_gopher_values() {
        let cfg = load_language_config("es").unwrap();
        assert_eq!(cfg.language, "es");
        let q = &cfg.gopher_quality;
        let r = &cfg.gopher_repetition;
        assert_eq!((q.min_words, q.max_words), (50, 100_000));
        assert_eq!(q.min_mean_word_length, 3.0);
        assert_eq!(q.max_mean_word_length, 10.0);
        assert_eq!(q.max_symbol_word_ratio, 0.1);
        assert_eq!(q.max_bullet_lines_ratio, 0.9);
        assert_eq!(q.max_ellipsis_lines_ratio, 0.3);
        assert_eq!(q.min_alpha_words_ratio, 0.8);
        assert_eq!(q.min_stopwords, 2);
        assert!(!q.bullet_prefixes.iter().any(|p| p == "—"));
        assert_eq!(
            r.max_top_ngram_char_frac,
            BTreeMap::from([(2, 0.20), (3, 0.18), (4, 0.16)])
        );
        let expected_dup: BTreeMap<usize, f64> = (5..=10)
            .map(|n| {
                (
                    n,
                    ((0.15 - 0.01 * (n as f64 - 5.0)) * 100.0).round() / 100.0,
                )
            })
            .collect();
        assert_eq!(r.max_dup_ngram_char_frac, expected_dup);
        assert!(cfg.fineweb.max_newline_word_ratio.is_none());
        assert_eq!(cfg.fineweb.terminal_punctuation.len(), 8);
        assert_eq!(cfg.gopher_quality.bullet_prefixes.len(), 7);
    }

    #[test]
    fn loads_fineweb2_values() {
        let es = load_language_config("es-fineweb2").unwrap();
        assert_eq!(es.language, "es");
        assert_eq!(es.gopher_quality.max_mean_word_length, 14.0);
        assert_eq!(es.gopher_quality.min_alpha_words_ratio, 0.825);
        assert_eq!(es.gopher_repetition.max_dup_line_frac, Some(0.252));
        assert_eq!(
            es.gopher_repetition.max_top_ngram_char_frac,
            BTreeMap::from([(2, 0.156), (3, 0.14), (4, 0.125)])
        );
        assert!(es.gopher_repetition.max_dup_para_frac.is_none());
        assert!(es.gopher_repetition.max_dup_line_char_frac.is_none());
        assert!(es.gopher_repetition.max_dup_para_char_frac.is_none());
        assert!(es.fineweb.max_short_line_ratio.is_none());
        assert_eq!(es.fineweb.min_terminal_punct_ratio, Some(0.182));
        assert_eq!(es.fineweb.max_newline_word_ratio, Some(0.138));
        assert_eq!(es.fineweb.max_dup_line_char_frac, Some(0.1));
        assert_eq!(es.stopwords.len(), 16);

        let pt = load_language_config("pt-fineweb2").unwrap();
        assert_eq!(pt.language, "pt");
        assert_eq!(pt.gopher_quality.max_mean_word_length, 13.0);
        assert_eq!(pt.gopher_quality.min_alpha_words_ratio, 0.814);
        assert_eq!(pt.gopher_repetition.max_dup_line_frac, Some(0.287));
        assert_eq!(
            pt.gopher_repetition.max_top_ngram_char_frac,
            BTreeMap::from([(2, 0.371), (3, 0.191), (4, 0.163)])
        );
        assert_eq!(pt.fineweb.min_terminal_punct_ratio, Some(0.077));
        assert_eq!(pt.fineweb.max_newline_word_ratio, Some(0.186));
        assert_eq!(pt.stopwords.len(), 16);
    }

    #[test]
    fn stopwords_are_clean_and_language_specific() {
        let es = load_stopwords("es").unwrap();
        let pt = load_stopwords("pt").unwrap();
        for w in ["de", "que", "el", "los"] {
            assert!(es.contains(w));
        }
        for w in ["de", "que", "não", "você"] {
            assert!(pt.contains(w));
        }
        assert!(!es.contains("não"));
        assert!(!pt.contains("los"));
        assert!(es
            .iter()
            .all(|w| !w.starts_with('#') && *w == w.trim().to_lowercase()));
    }

    #[test]
    fn provenance_is_complete() {
        for lang in available_languages() {
            let cfg = load_language_config(lang).unwrap();
            let mut n = 0;
            for section in cfg.provenance.values() {
                for entry in section.values() {
                    n += 1;
                    assert!(cfg.sources.contains_key(&entry.source));
                    assert!(entry.rationale.len() > 20);
                }
            }
            assert_eq!(n, 22);
            let urls: BTreeSet<&str> = cfg
                .sources
                .values()
                .filter_map(|s| s.get("url").map(|u| u.as_str()))
                .collect();
            assert!(urls.contains("https://arxiv.org/abs/2112.11446"));
            assert!(urls.contains("https://arxiv.org/abs/2406.17557"));
            assert!(urls.contains("https://arxiv.org/abs/2506.20920"));
        }
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let base = CONFIG_ES.to_string();
        let cases: &[(&str, &str, &str)] = &[
            (
                "  min_words:\n    value: 50\n    source: gopher\n    rationale: \"Shorter pages are mostly navigation, captions or stubs.\"",
                "  min_words:\n    value: 50\n    source: gopher",
                "rationale",
            ),
            (
                "  min_words:\n    value: 50\n    source: gopher\n    rationale: \"Shorter pages are mostly navigation, captions or stubs.\"\n",
                "",
                "missing keys",
            ),
            (
                "  short_line_chars:\n    value: 30\n    source: fineweb\n    rationale: \"A line shorter than this many characters counts as short.\"",
                "  short_line_chars:\n    value: 30\n    source: fineweb\n    rationale: \"A line shorter than this many characters counts as short.\"\n  typo_key:\n    value: 1\n    source: fineweb\n    rationale: \"A line shorter than this many characters counts as short.\"",
                "unknown",
            ),
            (
                "    source: fineweb\n",
                "    source: blog\n",
                "unknown source",
            ),
            (
                "  min_words:\n    value: 50",
                "  min_words:\n    value: 50.5",
                "integer",
            ),
            (
                "    url: \"https://arxiv.org/abs/2112.11446\"\n",
                "",
                "citation",
            ),
            (
                "  min_words:\n    value: 50",
                "  min_words:\n    value: null",
                "null",
            ),
        ];
        for (old, new, expected) in cases {
            assert!(base.contains(old), "fixture missing {old:?}");
            let mutated = if old.ends_with('\n') {
                base.replacen(old, new, 1)
            } else {
                // Replace only the first occurrence (specific enough via context).
                base.replacen(old, new, 1)
            };
            let err = parse_language_config_yaml(&mutated).unwrap_err();
            assert!(err.contains(expected), "expected {expected:?} in {err:?}");
        }
        let err = load_language_config("xx").unwrap_err();
        assert!(err.contains("available"));
    }

    #[test]
    fn parses_custom_yaml_variants() {
        let yaml = r#"
# comment
language: es
stopwords: es
sources:
  gopher:
    citation: "A citation: with colon, and comma"
    url: "https://example.com/x#y"
gopher_quality:
  min_words:
    value: 20
    source: gopher
    rationale: "A long enough rationale for the test threshold."
  max_words: {value: 100, source: gopher, rationale: "block inline map value"}
"#;
        // Note: inline map as section entry is valid flow YAML; check parser too.
        let _ = yaml;
        let cfg_text = CONFIG_ES.replacen(
            "    value: 50\n    source: gopher",
            "    value: 20\n    source: gopher",
            1,
        );
        let cfg = parse_language_config_yaml(&cfg_text).unwrap();
        assert_eq!(cfg.gopher_quality.min_words, 20);

        // Block sequences and single-quoted folded strings (PyYAML style).
        let variant = r#"
language: pt
stopwords: pt
sources:
  gopher:
    citation: 'It''s cited'
    url: https://example.com/a
gopher_quality:
  min_words: {value: 50, source: gopher, rationale: "ok"}
  max_words: {value: 100000, source: gopher, rationale: "ok"}
  min_mean_word_length: {value: 3.0, source: gopher, rationale: "ok"}
  max_mean_word_length: {value: 10.0, source: gopher, rationale: "ok"}
  max_symbol_word_ratio: {value: 0.1, source: gopher, rationale: "ok"}
  max_bullet_lines_ratio: {value: 0.9, source: gopher, rationale: "ok"}
  max_ellipsis_lines_ratio: {value: 0.3, source: gopher, rationale: "ok"}
  min_alpha_words_ratio: {value: 0.8, source: gopher, rationale: "ok"}
  min_stopwords: {value: 2, source: gopher, rationale: "ok"}
  bullet_prefixes:
    value:
    - "•"
    - '-'
    - '*'
    source: gopher
    rationale: 'A rationale that spans
      multiple lines and has ''quotes''.'
gopher_repetition:
  max_dup_line_frac: {value: 0.3, source: gopher, rationale: "ok"}
  max_dup_para_frac: {value: 0.3, source: gopher, rationale: "ok"}
  max_dup_line_char_frac: {value: 0.2, source: gopher, rationale: "ok"}
  max_dup_para_char_frac: {value: 0.2, source: gopher, rationale: "ok"}
  max_top_ngram_char_frac: {value: {2: 0.2, 3: 0.18}, source: gopher, rationale: "ok"}
  max_dup_ngram_char_frac: {value: {5: 0.15}, source: gopher, rationale: "ok"}
fineweb:
  min_terminal_punct_ratio: {value: null, source: gopher, rationale: "ok"}
  max_short_line_ratio: {value: 0.6, source: gopher, rationale: "ok"}
  short_line_chars: {value: 30, source: gopher, rationale: "ok"}
  max_dup_line_char_frac: {value: 0.1, source: gopher, rationale: "ok"}
  max_newline_word_ratio: {value: null, source: gopher, rationale: "ok"}
  terminal_punctuation: {value: [".", "!", "?"], source: gopher, rationale: "ok"}
"#;
        let cfg = parse_language_config_yaml(variant).unwrap();
        assert_eq!(cfg.gopher_quality.bullet_prefixes, vec!["•", "-", "*"]);
        assert_eq!(
            cfg.gopher_repetition.max_top_ngram_char_frac,
            BTreeMap::from([(2, 0.2), (3, 0.18)])
        );
        assert_eq!(
            cfg.provenance["gopher_quality"]["bullet_prefixes"].rationale,
            "A rationale that spans multiple lines and has 'quotes'."
        );
        assert_eq!(cfg.sources["gopher"]["citation"], "It's cited");
    }
}
