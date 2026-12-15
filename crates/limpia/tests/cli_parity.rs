//! Integration / parity tests driving the compiled `limpia` binary on the
//! bundled examples. Expected values were derived from the Python CLI.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use limpia::io::read_jsonl;
use limpia::json::{parse_json, JsonValue};
use pacn::stream::GzipDecoder;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_limpia")
}

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn decompress_gzip(path: &Path) -> Vec<u8> {
    let raw = fs::read(path).unwrap();
    let mut decoder = GzipDecoder::new();
    let mut out_buf = [0u8; 64 * 1024];
    let mut decoded = Vec::new();
    let mut offset = 0usize;
    loop {
        let input = &raw[offset..];
        let (consumed, written) = decoder.decode(input, &mut out_buf).unwrap();
        offset += consumed;
        decoded.extend_from_slice(&out_buf[..written]);
        if offset == raw.len() && consumed == 0 && written == 0 {
            break;
        }
        assert!(consumed > 0 || written > 0, "decoder made no progress");
    }
    decoder.finish().unwrap();
    decoded
}

fn temp_dir(label: &str) -> PathBuf {
    let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "limpia_cli_parity_{}_{}_{}",
        std::process::id(),
        label,
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin()).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn int(v: &JsonValue, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap()
}

#[test]
fn run_full_pipeline_matches_python_reference() {
    let dir = temp_dir("full");
    let sample = examples_dir().join("sample_es.jsonl");
    let bench = examples_dir().join("benchmark_es.jsonl");
    let out = dir.join("clean.jsonl");
    let report = dir.join("report.json");

    let (code, stdout, stderr) = run_cli(&[
        "run",
        sample.to_str().unwrap(),
        out.to_str().unwrap(),
        "--lang",
        "es",
        "--exact-dedup",
        "--decontam",
        bench.to_str().unwrap(),
        "--pii",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stdout.is_empty());
    assert_eq!(
        stderr.trim(),
        format!("kept 4/9 documents -> {}", out.display())
    );

    let docs = read_jsonl(out.to_str().unwrap(), "text", "id").unwrap();
    let ids: Vec<&str> = docs.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["noticia-1", "noticia-1-editada", "receta", "contacto"]
    );
    let contacto = docs.last().unwrap();
    assert!(contacto.text.contains("<EMAIL>"));
    assert!(contacto.text.contains("<PHONE>"));
    assert!(contacto.text.contains("<RUT>"));
    assert!(contacto.text.contains("12.345.678-9"));

    let raw = fs::read_to_string(&report).unwrap();
    assert!(raw.ends_with('\n'));
    assert!(!raw.contains("timestamp"));
    let payload = parse_json(&raw).unwrap();
    assert_eq!(int(&payload, "input_docs"), 9);
    assert_eq!(int(&payload, "output_docs"), 4);
    assert_eq!(
        payload.get("limpia_version").and_then(|v| v.as_str()),
        Some("0.1.0")
    );

    let steps = payload.get("steps").and_then(|v| v.as_array()).unwrap();
    assert_eq!(steps.len(), 6);
    let gq = &steps[0];
    assert_eq!(
        gq.get("name").and_then(|v| v.as_str()),
        Some("gopher_quality")
    );
    assert_eq!(gq.get("kind").and_then(|v| v.as_str()), Some("filter"));
    assert_eq!(int(gq, "seen"), 9);
    assert_eq!(int(gq, "kept"), 6);
    assert_eq!(int(gq, "removed"), 3);
    assert_eq!(
        gq.get("reasons"),
        Some(
            &parse_json(
                "{\"gopher_quality:too_few_stopwords\": 1, \"gopher_quality:too_few_words\": 2}"
            )
            .unwrap()
        )
    );

    let exact = &steps[3];
    assert_eq!(
        exact.get("name").and_then(|v| v.as_str()),
        Some("exact_dedup")
    );
    assert_eq!(int(exact, "removed"), 1);
    assert_eq!(
        exact.get("reasons"),
        Some(&parse_json("{\"exact_dedup:duplicate\": 1}").unwrap())
    );

    let decontam = &steps[4];
    assert_eq!(
        decontam.get("name").and_then(|v| v.as_str()),
        Some("decontam")
    );
    assert_eq!(int(decontam, "removed"), 1);
    assert_eq!(
        decontam.get("reasons"),
        Some(&parse_json("{\"decontam:contaminated\": 1}").unwrap())
    );

    let pii = &steps[5];
    assert_eq!(pii.get("name").and_then(|v| v.as_str()), Some("pii"));
    assert_eq!(pii.get("kind").and_then(|v| v.as_str()), Some("transform"));
    assert_eq!(int(pii, "modified"), 1);
    assert_eq!(
        pii.get("counters"),
        Some(&parse_json("{\"EMAIL\": 1, \"PHONE\": 1, \"RUT\": 1}").unwrap())
    );

    // Invariants: kept + removed == seen and next seen == prev kept.
    for (i, step) in steps.iter().enumerate() {
        assert_eq!(int(step, "kept") + int(step, "removed"), int(step, "seen"));
        if i > 0 {
            assert_eq!(int(step, "seen"), int(&steps[i - 1], "kept"));
        }
    }

    // Dedup on the cleaned file keeps 3/4 documents.
    let dedup_out = dir.join("dedup.jsonl");
    let dedup_report = dir.join("dedup.json");
    let (code, _, stderr) = run_cli(&[
        "dedup",
        out.to_str().unwrap(),
        dedup_out.to_str().unwrap(),
        "--threshold",
        "0.8",
        "--report",
        dedup_report.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(
        stderr.trim(),
        format!("kept 3/4 documents -> {}", dedup_out.display())
    );
    let kept = read_jsonl(dedup_out.to_str().unwrap(), "text", "id").unwrap();
    let kept_ids: Vec<&str> = kept.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(kept_ids, vec!["noticia-1", "receta", "contacto"]);
    let report = parse_json(&fs::read_to_string(&dedup_report).unwrap()).unwrap();
    assert_eq!(int(&report, "input_docs"), 4);
    assert_eq!(int(&report, "output_docs"), 3);
    assert_eq!(int(&report, "removed"), 1);
    assert_eq!(int(&report, "clusters_with_duplicates"), 1);
    let config = report.get("config").unwrap();
    assert_eq!(int(config, "bands"), 9);
    assert_eq!(int(config, "rows"), 13);
    assert_eq!(
        config.get("hasher").and_then(|v| v.as_str()),
        Some("blake2b")
    );
    assert_eq!(config.get("unit").and_then(|v| v.as_str()), Some("word"));
    assert_eq!(config.get("verify"), Some(&JsonValue::Bool(false)));
    assert_eq!(int(config, "num_perm"), 128);
    assert_eq!(int(config, "ngram"), 5);
}

#[test]
fn report_is_deterministic_and_has_no_timestamps() {
    let sample = examples_dir().join("sample_es.jsonl");
    let bench = examples_dir().join("benchmark_es.jsonl");
    let mut outputs = Vec::new();
    for k in 0..2 {
        let dir = temp_dir(&format!("det{k}"));
        let out = dir.join("clean.jsonl");
        let report = dir.join("report.json");
        let (code, _, stderr) = run_cli(&[
            "run",
            sample.to_str().unwrap(),
            out.to_str().unwrap(),
            "--exact-dedup",
            "--pii",
            "--decontam",
            bench.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "stderr={stderr}");
        outputs.push((fs::read(out).unwrap(), fs::read(report).unwrap()));
    }
    assert_eq!(outputs[0].0, outputs[1].0);
    assert_eq!(outputs[0].1, outputs[1].1);
    let report_text = String::from_utf8(outputs[0].1.clone()).unwrap();
    for word in ["timestamp", "elapsed", "duration", "time"] {
        assert!(!report_text.contains(word), "report contains {word}");
    }
}

#[test]
fn flag_mode_and_cli_errors() {
    let dir = temp_dir("flag");
    let sample = examples_dir().join("sample_es.jsonl");
    let bench = examples_dir().join("benchmark_es.jsonl");
    let out = dir.join("flagged.jsonl");
    let report = dir.join("flag_report.json");
    let (code, _, stderr) = run_cli(&[
        "run",
        sample.to_str().unwrap(),
        out.to_str().unwrap(),
        "--no-quality",
        "--decontam",
        bench.to_str().unwrap(),
        "--decontam-mode",
        "flag",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let docs = read_jsonl(out.to_str().unwrap(), "text", "id").unwrap();
    let flagged: Vec<&str> = docs
        .iter()
        .filter(|d| {
            d.get_metadata("contamination")
                .and_then(|v| v.get("flagged"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        })
        .map(|d| d.id.as_str())
        .collect();
    assert_eq!(flagged, vec!["contaminada"]);

    // Report goes to stdout by default.
    let (code, stdout, _) = run_cli(&[
        "run",
        sample.to_str().unwrap(),
        dir.join("o.jsonl").to_str().unwrap(),
        "--no-quality",
        "--pii",
    ]);
    assert_eq!(code, 0);
    assert_eq!(int(&parse_json(&stdout).unwrap(), "input_docs"), 9);

    let (code, stdout, _) = run_cli(&["--version"]);
    assert_eq!(code, 0);
    assert_eq!(stdout.trim(), "limpia 0.1.0");

    // No steps selected -> exit 2.
    let (code, _, stderr) = run_cli(&[
        "run",
        sample.to_str().unwrap(),
        dir.join("none.jsonl").to_str().unwrap(),
        "--no-quality",
    ]);
    assert_eq!(code, 2);
    assert!(stderr.contains("no steps selected"));

    // Bad args -> clean exit 2, no panic.
    let (code, _, _) = run_cli(&["run", sample.to_str().unwrap(), "x.jsonl", "--bogus"]);
    assert_eq!(code, 2);
    let (code, _, stderr) = run_cli(&[
        "dedup",
        sample.to_str().unwrap(),
        "x.jsonl",
        "--unit",
        "nope",
    ]);
    assert_eq!(code, 2);
    assert!(stderr.contains("invalid choice"));
}

#[test]
fn gzip_cli_matches_plain_and_is_deterministic() {
    let dir = temp_dir("gzip_cli");
    let plain_in = examples_dir().join("sample_es.jsonl");
    let gz_in = fixture_path("sample_es_python.jsonl.gz");
    let bench = examples_dir().join("benchmark_es.jsonl");
    let bench_s = bench.to_str().unwrap();

    let plain_out = dir.join("plain_out.jsonl");
    let plain_report = dir.join("plain_report.json");
    let (code, stdout, stderr) = run_cli(&[
        "run",
        plain_in.to_str().unwrap(),
        plain_out.to_str().unwrap(),
        "--lang",
        "es",
        "--exact-dedup",
        "--decontam",
        bench_s,
        "--pii",
        "--report",
        plain_report.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stdout.is_empty());

    let mut gz_outputs = Vec::new();
    for k in 0..2 {
        let gz_out = dir.join(format!("gz_out_{k}.jsonl.gz"));
        let gz_report = dir.join(format!("gz_report_{k}.json"));
        let (code, stdout, stderr) = run_cli(&[
            "run",
            gz_in.to_str().unwrap(),
            gz_out.to_str().unwrap(),
            "--lang",
            "es",
            "--exact-dedup",
            "--decontam",
            bench_s,
            "--pii",
            "--report",
            gz_report.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "stderr={stderr}");
        assert!(stdout.is_empty());
        assert_eq!(
            stderr.trim(),
            format!("kept 4/9 documents -> {}", gz_out.display())
        );
        assert_eq!(
            fs::read(&gz_report).unwrap(),
            fs::read(&plain_report).unwrap(),
            "report must match plain JSONL run"
        );
        let raw = fs::read(&gz_out).unwrap();
        assert_eq!(&raw[4..8], &[0, 0, 0, 0], "MTIME must be zero");
        assert_eq!(raw[9], 255, "OS must be 255");
        let decompressed = decompress_gzip(&gz_out);
        assert_eq!(
            decompressed,
            fs::read(&plain_out).unwrap(),
            "decompressed JSONL must match plain run"
        );
        assert_eq!(
            read_jsonl(gz_out.to_str().unwrap(), "text", "id").unwrap(),
            read_jsonl(plain_out.to_str().unwrap(), "text", "id").unwrap()
        );
        gz_outputs.push(raw);
    }
    assert_eq!(
        gz_outputs[0], gz_outputs[1],
        "gzip output must be deterministic across runs"
    );
}

#[test]
fn config_defaults_are_loaded_by_cli() {
    let dir = temp_dir("config_defaults");
    let cfg = dir.join("custom.toml");
    fs::write(&cfg, "[run]\npii = true\npii_countries = \"cl\"\n").unwrap();
    let input = examples_dir().join("sample_es.jsonl");
    let out_cfg = dir.join("out_cfg.jsonl");
    let rep_cfg = dir.join("rep_cfg.json");
    let out_flag = dir.join("out_flag.jsonl");
    let rep_flag = dir.join("rep_flag.json");

    let cfg_run = Command::new(bin())
        .env("LIMPIA_CONFIG", &cfg)
        .args([
            "run",
            input.to_str().unwrap(),
            out_cfg.to_str().unwrap(),
            "--report",
            rep_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        cfg_run.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&cfg_run.stderr)
    );

    let (code, stdout, stderr) = run_cli(&[
        "run",
        input.to_str().unwrap(),
        out_flag.to_str().unwrap(),
        "--pii",
        "--report",
        rep_flag.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stdout.is_empty());
    assert_eq!(fs::read(&out_cfg).unwrap(), fs::read(&out_flag).unwrap());
    assert_eq!(fs::read(&rep_cfg).unwrap(), fs::read(&rep_flag).unwrap());
}
