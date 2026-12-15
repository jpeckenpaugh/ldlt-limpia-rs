//! Command-line interface over JSONL files.
//!
//! Two commands mirror the Python CLI:
//! * `limpia run` streams documents through filters and transforms in one pass.
//! * `limpia dedup` computes MinHash signatures and removes near-duplicates.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::config::load_language_config;
use crate::decontam::{decontamination_step, ContaminationPolicy, DecontamStep, NGramIndex};
use crate::dedup::{ExactDedupFilter, MinHashDedupConfig, MinHashDeduplicator};
use crate::document::Document;
use crate::filters::quality_filters;
use crate::io::{read_jsonl, write_jsonl};
use crate::json::{to_json_pretty_sorted, JsonValue};
use crate::pii::{parse_countries, PIIScrubber, PiiCountry};
use crate::pipeline::{Pipeline, Step, LIMPIA_VERSION};
use crate::settings::{load_defaults, DedupDefaults, RunDefaults};

const USAGE: &str = "usage: limpia [-h] [--version] {run,dedup} ...\n\
\n\
commands:\n\
  run    stream documents through filters and transforms\n\
  dedup  MinHash LSH near-duplicate removal (two passes)\n";

const RUN_USAGE: &str =
    "usage: limpia run <input> <output> [--report PATH] [--text-key K] [--id-key K]\n\
                    [--lang L] [--no-quality] [--exact-dedup] [--pii]\n\
                    [--pii-countries LIST] [--decontam PATH] [--decontam-n N]\n\
                    [--decontam-mode drop|flag] [--decontam-min-matches N]\n\
                    [--decontam-min-fraction F]\n\
\n\
PII country codes for --pii-countries (comma-separated, case-insensitive):\n\
  cl, br, ar, pe, co, bo, ec, py, uy, ve, mx, gt, hn, sv, ni, cr, pa, cu, do,\n\
  es, pt, gq, ao, mz, gw, cv, st, tl, or all (all 28 countries; default cl)\n";

const DEDUP_USAGE: &str =
    "usage: limpia dedup <input> <output> [--report PATH] [--text-key K] [--id-key K]\n\
                      [--threshold T] [--num-perm N] [--ngram N] [--unit word|char]\n\
                      [--seed N] [--verify]\n";

#[derive(Debug)]
struct RunArgs {
    input: String,
    output: String,
    report: Option<String>,
    text_key: String,
    id_key: String,
    lang: String,
    no_quality: bool,
    exact_dedup: bool,
    pii: bool,
    pii_countries: Vec<PiiCountry>,
    decontam: Option<String>,
    decontam_n: usize,
    decontam_mode: String,
    decontam_min_matches: usize,
    decontam_min_fraction: f64,
}

#[derive(Debug)]
struct DedupArgs {
    input: String,
    output: String,
    report: Option<String>,
    text_key: String,
    id_key: String,
    threshold: f64,
    num_perm: usize,
    ngram: usize,
    unit: String,
    seed: u64,
    verify: bool,
}

/// Entry point: returns the process exit code (0 success, 2 error).
pub fn main() -> i32 {
    let args: Vec<String> = env::args().skip(1).collect();
    match run_args(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            2
        }
    }
}

fn run_args(args: &[String]) -> Result<i32, String> {
    if args.is_empty() {
        eprintln!("{USAGE}");
        return Err("a command is required (run or dedup)".to_string());
    }
    // Global options before the command.
    match args[0].as_str() {
        "--version" => {
            println!("limpia {LIMPIA_VERSION}");
            return Ok(0);
        }
        "-h" | "--help" => {
            print!("{USAGE}");
            return Ok(0);
        }
        _ => {}
    }
    let command = args[0].clone();
    let rest = &args[1..];
    match command.as_str() {
        "run" => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                print!("{RUN_USAGE}");
                return Ok(0);
            }
            let defaults = load_defaults()?;
            let parsed = parse_run(rest, &defaults.run)?;
            cmd_run(&parsed)
        }
        "dedup" => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                print!("{DEDUP_USAGE}");
                return Ok(0);
            }
            let defaults = load_defaults()?;
            let parsed = parse_dedup(rest, &defaults.dedup)?;
            cmd_dedup(&parsed)
        }
        "--version" => {
            println!("limpia {LIMPIA_VERSION}");
            Ok(0)
        }
        other => Err(format!(
            "invalid choice: '{other}' (choose from 'run', 'dedup')"
        )),
    }
}

/// Split `--opt=value` into (`--opt`, Some(value)); leave bare flags alone.
fn split_option(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some(pos) = arg.find('=') {
            return (&arg[..pos], Some(&arg[pos + 1..]));
        }
    }
    (arg, None)
}

fn take_value(
    args: &[String],
    i: &mut usize,
    inline: Option<&str>,
    opt: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    *i += 1;
    if *i >= args.len() {
        return Err(format!("argument {opt}: expected one argument"));
    }
    Ok(args[*i].clone())
}

fn parse_usize(value: &str, opt: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|_| format!("argument {opt}: invalid int value: '{value}'"))
}

fn parse_f64(value: &str, opt: &str) -> Result<f64, String> {
    let parsed = value
        .parse::<f64>()
        .map_err(|_| format!("argument {opt}: invalid float value: '{value}'"))?;
    if !parsed.is_finite() {
        return Err(format!("argument {opt}: invalid float value: '{value}'"));
    }
    Ok(parsed)
}

fn parse_run(args: &[String], defaults: &RunDefaults) -> Result<RunArgs, String> {
    let mut positional: Vec<String> = Vec::new();
    let pii_countries = parse_countries(&defaults.pii_countries)
        .map_err(|e| format!("config/default.toml pii_countries: {e}"))?;
    let mut parsed = RunArgs {
        input: String::new(),
        output: String::new(),
        report: None,
        text_key: defaults.text_key.clone(),
        id_key: defaults.id_key.clone(),
        lang: defaults.lang.clone(),
        no_quality: defaults.no_quality,
        exact_dedup: defaults.exact_dedup,
        pii: defaults.pii,
        pii_countries,
        decontam: None,
        decontam_n: defaults.decontam_n,
        decontam_mode: defaults.decontam_mode.clone(),
        decontam_min_matches: defaults.decontam_min_matches,
        decontam_min_fraction: defaults.decontam_min_fraction,
    };
    let mut i = 0usize;
    let mut only_positional = false;
    while i < args.len() {
        let arg = &args[i];
        if only_positional {
            positional.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        let (opt, inline) = split_option(arg);
        match opt {
            "--report" => parsed.report = Some(take_value(args, &mut i, inline, opt)?),
            "--text-key" => parsed.text_key = take_value(args, &mut i, inline, opt)?,
            "--id-key" => parsed.id_key = take_value(args, &mut i, inline, opt)?,
            "--lang" => parsed.lang = take_value(args, &mut i, inline, opt)?,
            "--no-quality" => {
                if inline.is_some() {
                    return Err("argument --no-quality: ignored explicit argument".to_string());
                }
                parsed.no_quality = true;
            }
            "--exact-dedup" => {
                if inline.is_some() {
                    return Err("argument --exact-dedup: ignored explicit argument".to_string());
                }
                parsed.exact_dedup = true;
            }
            "--pii" => {
                if inline.is_some() {
                    return Err("argument --pii: ignored explicit argument".to_string());
                }
                parsed.pii = true;
            }
            "--pii-countries" => {
                let v = take_value(args, &mut i, inline, opt)?;
                parsed.pii_countries =
                    parse_countries(&v).map_err(|e| format!("argument --pii-countries: {e}"))?;
            }
            "--decontam" => parsed.decontam = Some(take_value(args, &mut i, inline, opt)?),
            "--decontam-n" => {
                let v = take_value(args, &mut i, inline, opt)?;
                parsed.decontam_n = parse_usize(&v, opt)?;
                if parsed.decontam_n == 0 {
                    return Err("argument --decontam-n: must be positive".to_string());
                }
            }
            "--decontam-mode" => {
                let v = take_value(args, &mut i, inline, opt)?;
                if v != "drop" && v != "flag" {
                    return Err(format!(
                        "argument --decontam-mode: invalid choice: '{v}' (choose from 'drop', 'flag')"
                    ));
                }
                parsed.decontam_mode = v;
            }
            "--decontam-min-matches" => {
                let v = take_value(args, &mut i, inline, opt)?;
                parsed.decontam_min_matches = parse_usize(&v, opt)?;
            }
            "--decontam-min-fraction" => {
                let v = take_value(args, &mut i, inline, opt)?;
                parsed.decontam_min_fraction = parse_f64(&v, opt)?;
            }
            _ if opt.starts_with('-') && opt != "-" => {
                return Err(format!("unrecognized arguments: {arg}"));
            }
            _ => positional.push(arg.clone()),
        }
        i += 1;
    }
    if positional.len() != 2 {
        if positional.len() < 2 {
            return Err(format!(
                "the following arguments are required: {}",
                if positional.is_empty() {
                    "input, output"
                } else {
                    "output"
                }
            ));
        }
        return Err(format!(
            "unrecognized arguments: {}",
            positional[2..].join(" ")
        ));
    }
    parsed.input = positional.remove(0);
    parsed.output = positional.remove(0);
    Ok(parsed)
}

fn parse_dedup(args: &[String], defaults: &DedupDefaults) -> Result<DedupArgs, String> {
    let mut positional: Vec<String> = Vec::new();
    let mut parsed = DedupArgs {
        input: String::new(),
        output: String::new(),
        report: None,
        text_key: defaults.text_key.clone(),
        id_key: defaults.id_key.clone(),
        threshold: defaults.threshold,
        num_perm: defaults.num_perm,
        ngram: defaults.ngram,
        unit: defaults.unit.clone(),
        seed: defaults.seed,
        verify: defaults.verify,
    };
    let mut i = 0usize;
    let mut only_positional = false;
    while i < args.len() {
        let arg = &args[i];
        if only_positional {
            positional.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        let (opt, inline) = split_option(arg);
        match opt {
            "--report" => parsed.report = Some(take_value(args, &mut i, inline, opt)?),
            "--text-key" => parsed.text_key = take_value(args, &mut i, inline, opt)?,
            "--id-key" => parsed.id_key = take_value(args, &mut i, inline, opt)?,
            "--threshold" => {
                let v = take_value(args, &mut i, inline, opt)?;
                parsed.threshold = parse_f64(&v, opt)?;
            }
            "--num-perm" => {
                let v = take_value(args, &mut i, inline, opt)?;
                parsed.num_perm = parse_usize(&v, opt)?;
            }
            "--ngram" => {
                let v = take_value(args, &mut i, inline, opt)?;
                parsed.ngram = parse_usize(&v, opt)?;
            }
            "--unit" => {
                let v = take_value(args, &mut i, inline, opt)?;
                if v != "word" && v != "char" {
                    return Err(format!(
                        "argument --unit: invalid choice: '{v}' (choose from 'word', 'char')"
                    ));
                }
                parsed.unit = v;
            }
            "--seed" => {
                let v = take_value(args, &mut i, inline, opt)?;
                parsed.seed = v
                    .parse::<u64>()
                    .map_err(|_| format!("argument --seed: invalid int value: '{v}'"))?;
            }
            "--verify" => {
                if inline.is_some() {
                    return Err("argument --verify: ignored explicit argument".to_string());
                }
                parsed.verify = true;
            }
            _ if opt.starts_with('-') && opt != "-" => {
                return Err(format!("unrecognized arguments: {arg}"));
            }
            _ => positional.push(arg.clone()),
        }
        i += 1;
    }
    if positional.len() != 2 {
        if positional.len() < 2 {
            return Err(format!(
                "the following arguments are required: {}",
                if positional.is_empty() {
                    "input, output"
                } else {
                    "output"
                }
            ));
        }
        return Err(format!(
            "unrecognized arguments: {}",
            positional[2..].join(" ")
        ));
    }
    parsed.input = positional.remove(0);
    parsed.output = positional.remove(0);
    Ok(parsed)
}

fn write_json(payload: &JsonValue, path: Option<&str>) -> Result<(), String> {
    let text = to_json_pretty_sorted(payload) + "\n";
    match path {
        None => {
            let stdout = std::io::stdout();
            let mut handle = stdout.lock();
            handle
                .write_all(text.as_bytes())
                .and_then(|_| handle.flush())
                .map_err(|e| format!("failed to write report to stdout: {e}"))
        }
        Some(path) => {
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
}

fn benchmark_texts(path: &str, text_key: &str) -> Result<Vec<String>, String> {
    if path.ends_with(".txt") {
        let content =
            fs::read_to_string(path).map_err(|e| format!("{path}: failed to read file: {e}"))?;
        Ok(content
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .filter(|line| !line.trim().is_empty())
            .map(|line| line.to_string())
            .collect())
    } else {
        let docs = read_jsonl(path, text_key, "id")?;
        Ok(docs.into_iter().map(|d| d.text).collect())
    }
}

fn cmd_run(args: &RunArgs) -> Result<i32, String> {
    let mut steps: Vec<Step> = Vec::new();
    if !args.no_quality {
        let config = load_language_config(&args.lang)?;
        for filter in quality_filters(&config) {
            steps.push(Step::from(filter));
        }
    }
    if args.exact_dedup {
        steps.push(Step::filter(ExactDedupFilter::new()));
    }
    if let Some(path) = &args.decontam {
        let texts = benchmark_texts(path, &args.text_key)?;
        let index = NGramIndex::from_texts(texts.iter().map(|s| s.as_str()), args.decontam_n);
        let policy =
            ContaminationPolicy::new(args.decontam_min_matches, args.decontam_min_fraction);
        let step = decontamination_step(index, &args.decontam_mode, Some(policy))?;
        match step {
            DecontamStep::Drop(filter) => steps.push(Step::filter(filter)),
            DecontamStep::Flag(tagger) => steps.push(Step::transform(tagger)),
        }
    }
    if args.pii {
        steps.push(Step::transform(PIIScrubber::with_countries(
            &args.pii_countries,
        )));
    }
    if steps.is_empty() {
        eprintln!("error: no steps selected");
        return Ok(2);
    }
    let mut pipe = Pipeline::new(steps)?;
    let docs = read_jsonl(&args.input, &args.text_key, &args.id_key)?;
    let out = pipe.run(docs);
    write_jsonl(&out, &args.output, &args.text_key, &args.id_key)?;
    let report = pipe.report();
    write_json(&report, args.report.as_deref())?;
    eprintln!(
        "kept {}/{} documents -> {}",
        pipe.output_docs, pipe.input_docs, args.output
    );
    Ok(0)
}

fn cmd_dedup(args: &DedupArgs) -> Result<i32, String> {
    let cfg = MinHashDedupConfig {
        threshold: args.threshold,
        num_perm: args.num_perm,
        ngram: args.ngram,
        unit: args.unit.clone(),
        seed: args.seed,
        bands: None,
        rows: None,
        verify: args.verify,
    };
    let dd = MinHashDeduplicator::new(cfg)?;
    let docs = read_jsonl(&args.input, &args.text_key, &args.id_key)?;
    let sigs = dd.signatures(docs.iter().map(|d| d.text.as_str()));
    let roots = dd.cluster(&sigs);
    let kept: Vec<Document> = docs
        .iter()
        .enumerate()
        .filter(|(i, _)| roots[*i] == *i)
        .map(|(_, d)| d.clone())
        .collect();
    let n_out = write_jsonl(&kept, &args.output, &args.text_key, &args.id_key)?;
    let clusters: BTreeSet<usize> = roots
        .iter()
        .enumerate()
        .filter(|(i, r)| **r != *i)
        .map(|(_, r)| *r)
        .collect();
    let config_json = JsonValue::Object(vec![
        ("threshold".to_string(), JsonValue::Float(args.threshold)),
        ("num_perm".to_string(), JsonValue::Int(args.num_perm as i64)),
        ("ngram".to_string(), JsonValue::Int(args.ngram as i64)),
        ("unit".to_string(), JsonValue::Str(args.unit.clone())),
        ("seed".to_string(), JsonValue::Int(args.seed as i64)),
        ("hasher".to_string(), JsonValue::Str("blake2b".to_string())),
        ("bands".to_string(), JsonValue::Int(dd.bands as i64)),
        ("rows".to_string(), JsonValue::Int(dd.rows as i64)),
        ("verify".to_string(), JsonValue::Bool(args.verify)),
    ]);
    let report = JsonValue::Object(vec![
        (
            "limpia_version".to_string(),
            JsonValue::Str(LIMPIA_VERSION.to_string()),
        ),
        ("input_docs".to_string(), JsonValue::Int(roots.len() as i64)),
        ("output_docs".to_string(), JsonValue::Int(n_out as i64)),
        (
            "removed".to_string(),
            JsonValue::Int((roots.len() - n_out) as i64),
        ),
        (
            "clusters_with_duplicates".to_string(),
            JsonValue::Int(clusters.len() as i64),
        ),
        ("config".to_string(), config_json),
    ]);
    write_json(&report, args.report.as_deref())?;
    eprintln!(
        "kept {}/{} documents -> {}",
        n_out,
        roots.len(),
        args.output
    );
    Ok(0)
}
