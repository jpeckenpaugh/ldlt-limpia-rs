//! Runtime default settings loaded from `config/default.toml`.
//!
//! The file uses a small TOML subset (`[run]`/`[dedup]` tables with
//! `key = value` string/bool/integer/float entries). CLI flags override these
//! defaults. If `LIMPIA_CONFIG` is set, that path must exist and parse; without
//! it, the loader searches the current directory and its ancestors for
//! `config/default.toml`, falling back to built-in defaults when absent.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub struct RunDefaults {
    pub text_key: String,
    pub id_key: String,
    pub lang: String,
    pub no_quality: bool,
    pub exact_dedup: bool,
    pub pii: bool,
    pub pii_countries: String,
    pub decontam_n: usize,
    pub decontam_mode: String,
    pub decontam_min_matches: usize,
    pub decontam_min_fraction: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DedupDefaults {
    pub text_key: String,
    pub id_key: String,
    pub threshold: f64,
    pub num_perm: usize,
    pub ngram: usize,
    pub unit: String,
    pub seed: u64,
    pub verify: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Defaults {
    pub run: RunDefaults,
    pub dedup: DedupDefaults,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            run: RunDefaults {
                text_key: "text".to_string(),
                id_key: "id".to_string(),
                lang: "es".to_string(),
                no_quality: false,
                exact_dedup: false,
                pii: false,
                pii_countries: "cl".to_string(),
                decontam_n: 13,
                decontam_mode: "drop".to_string(),
                decontam_min_matches: 1,
                decontam_min_fraction: 0.0,
            },
            dedup: DedupDefaults {
                text_key: "text".to_string(),
                id_key: "id".to_string(),
                threshold: 0.8,
                num_perm: 128,
                ngram: 5,
                unit: "word".to_string(),
                seed: 0,
                verify: false,
            },
        }
    }
}

/// Parse a minimal TOML subset into `Defaults`, overriding built-in defaults.
pub fn parse_defaults_toml(text: &str) -> Result<Defaults, String> {
    let mut defaults = Defaults::default();
    let mut section = String::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            if section != "run" && section != "dedup" {
                return Err(format!(
                    "config line {line_no}: unknown section [{section}]"
                ));
            }
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("config line {line_no}: expected key = value"))?;
        let key = key.trim();
        let value = value.trim();
        match section.as_str() {
            "run" => apply_run(&mut defaults.run, key, value, line_no)?,
            "dedup" => apply_dedup(&mut defaults.dedup, key, value, line_no)?,
            _ => {
                return Err(format!(
                    "config line {line_no}: key '{key}' outside [run] or [dedup]"
                ))
            }
        }
    }
    Ok(defaults)
}

fn parse_string(value: &str, line_no: usize) -> Result<String, String> {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        Ok(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
    } else {
        Err(format!(
            "config line {line_no}: expected double-quoted string, got {value}"
        ))
    }
}

fn parse_bool(value: &str, line_no: usize) -> Result<bool, String> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!(
            "config line {line_no}: expected true/false, got {value}"
        )),
    }
}

fn parse_usize(value: &str, line_no: usize) -> Result<usize, String> {
    value
        .parse()
        .map_err(|_| format!("config line {line_no}: expected integer, got {value}"))
}

fn parse_u64(value: &str, line_no: usize) -> Result<u64, String> {
    value
        .parse()
        .map_err(|_| format!("config line {line_no}: expected integer, got {value}"))
}

fn parse_f64(value: &str, line_no: usize) -> Result<f64, String> {
    value
        .parse()
        .map_err(|_| format!("config line {line_no}: expected float, got {value}"))
}

fn apply_run(
    defaults: &mut RunDefaults,
    key: &str,
    value: &str,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "text_key" => defaults.text_key = parse_string(value, line_no)?,
        "id_key" => defaults.id_key = parse_string(value, line_no)?,
        "lang" => defaults.lang = parse_string(value, line_no)?,
        "no_quality" => defaults.no_quality = parse_bool(value, line_no)?,
        "exact_dedup" => defaults.exact_dedup = parse_bool(value, line_no)?,
        "pii" => defaults.pii = parse_bool(value, line_no)?,
        "pii_countries" => defaults.pii_countries = parse_string(value, line_no)?,
        "decontam_n" => defaults.decontam_n = parse_usize(value, line_no)?,
        "decontam_mode" => defaults.decontam_mode = parse_string(value, line_no)?,
        "decontam_min_matches" => defaults.decontam_min_matches = parse_usize(value, line_no)?,
        "decontam_min_fraction" => defaults.decontam_min_fraction = parse_f64(value, line_no)?,
        other => {
            return Err(format!(
                "config line {line_no}: unknown [run] key '{other}'"
            ))
        }
    }
    Ok(())
}

fn apply_dedup(
    defaults: &mut DedupDefaults,
    key: &str,
    value: &str,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "text_key" => defaults.text_key = parse_string(value, line_no)?,
        "id_key" => defaults.id_key = parse_string(value, line_no)?,
        "threshold" => defaults.threshold = parse_f64(value, line_no)?,
        "num_perm" => defaults.num_perm = parse_usize(value, line_no)?,
        "ngram" => defaults.ngram = parse_usize(value, line_no)?,
        "unit" => defaults.unit = parse_string(value, line_no)?,
        "seed" => defaults.seed = parse_u64(value, line_no)?,
        "verify" => defaults.verify = parse_bool(value, line_no)?,
        other => {
            return Err(format!(
                "config line {line_no}: unknown [dedup] key '{other}'"
            ))
        }
    }
    Ok(())
}

/// Load defaults from an explicit path.
pub fn load_defaults_from_path(path: &Path) -> Result<Defaults, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("{}: failed to read config: {e}", path.display()))?;
    parse_defaults_toml(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Locate and load defaults: `LIMPIA_CONFIG` wins; otherwise search CWD and its
/// ancestors for `config/default.toml`; built-in defaults if not found.
pub fn load_defaults() -> Result<Defaults, String> {
    if let Ok(path) = env::var("LIMPIA_CONFIG") {
        if path.trim().is_empty() {
            return Err("LIMPIA_CONFIG is empty".to_string());
        }
        return load_defaults_from_path(Path::new(&path));
    }
    let cwd = env::current_dir().map_err(|e| format!("failed to get current directory: {e}"))?;
    let mut dir: Option<&Path> = Some(&cwd);
    while let Some(d) = dir {
        let candidate: PathBuf = d.join("config").join("default.toml");
        if candidate.is_file() {
            return load_defaults_from_path(&candidate);
        }
        dir = d.parent();
    }
    Ok(Defaults::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_defaults_match_shipped_config() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("config")
            .join("default.toml");
        let parsed = load_defaults_from_path(&root).unwrap();
        assert_eq!(parsed, Defaults::default());
    }

    #[test]
    fn parses_all_sections_and_overrides() {
        let text = r#"
# comment
[run]
lang = "pt"
no_quality = true
pii = true
pii_countries = "cl,br"
decontam_n = 9
decontam_mode = "flag"
decontam_min_matches = 2
decontam_min_fraction = 0.25
[dedup]
threshold = 0.7
num_perm = 64
ngram = 3
unit = "char"
seed = 42
verify = true
"#;
        let parsed = parse_defaults_toml(text).unwrap();
        assert_eq!(parsed.run.lang, "pt");
        assert!(parsed.run.no_quality);
        assert!(parsed.run.pii);
        assert_eq!(parsed.run.pii_countries, "cl,br");
        assert_eq!(parsed.run.decontam_n, 9);
        assert_eq!(parsed.run.decontam_mode, "flag");
        assert_eq!(parsed.run.decontam_min_matches, 2);
        assert_eq!(parsed.run.decontam_min_fraction, 0.25);
        assert_eq!(parsed.dedup.threshold, 0.7);
        assert_eq!(parsed.dedup.num_perm, 64);
        assert_eq!(parsed.dedup.ngram, 3);
        assert_eq!(parsed.dedup.unit, "char");
        assert_eq!(parsed.dedup.seed, 42);
        assert!(parsed.dedup.verify);
    }

    #[test]
    fn rejects_unknown_section_keys_and_bad_types() {
        assert!(parse_defaults_toml("[other]\nx = 1\n").is_err());
        assert!(parse_defaults_toml("[run]\nunknown = 1\n").is_err());
        assert!(parse_defaults_toml("[run]\npii = maybe\n").is_err());
        assert!(parse_defaults_toml("[dedup]\nthreshold = nope\n").is_err());
        assert!(parse_defaults_toml("not a line\n").is_err());
    }
}
