//! Throughput benchmark for MinHash deduplication.
//!
//! Self-contained CLI (std only) that reads either:
//!   * a JSONL file with a `"text"` string field per line, or
//!   * a plain text file with one document per line.
//!
//! Usage:
//!   cargo run --release --bin bench_dedup -- <path> [num_perm] [threshold] [--verify]
//!
//! Prints timing for signature computation and LSH clustering separately,
//! plus docs/s (signature-only and total), cluster count and kept documents.

use std::env;
use std::fs;
use std::process;
use std::time::Instant;

use limpia::dedup::{lsh_clusters, MinHashDedupConfig, MinHashDeduplicator};

fn parse_json_string(s: &str, mut i: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(i).copied()? != b'"' {
        return None;
    }
    i += 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return None;
                    }
                    let code = u32::from_str_radix(&s[i + 1..i + 5], 16).ok()?;
                    i += 4;
                    let ch = char::from_u32(code)?;
                    out.push(ch);
                }
                _ => return None,
            }
            i += 1;
            continue;
        }
        let ch = s[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn extract_text_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find(&needle) {
        let mut i = search_from + rel + needle.len();
        let bytes = line.as_bytes();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) == Some(&b':') {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if let Some((text, _)) = parse_json_string(line, i) {
                return Some(text);
            }
        }
        search_from = search_from + rel + 1;
    }
    None
}

fn load_documents(path: &str) -> Result<Vec<String>, String> {
    let content = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let mut docs = Vec::new();
    for (lineno, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('{') {
            let text = extract_text_field(line, "text")
                .ok_or_else(|| format!("line {}: missing string field \"text\"", lineno + 1))?;
            docs.push(text);
        } else {
            docs.push(raw.to_string());
        }
    }
    Ok(docs)
}

fn usage() -> ! {
    eprintln!("usage: bench_dedup <path.jsonl|path.txt> [num_perm=128] [threshold=0.8] [--verify]");
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let path = &args[0];
    let mut num_perm = 128usize;
    let mut threshold = 0.8f64;
    let mut verify = false;
    let mut positional = 0usize;
    for arg in &args[1..] {
        if arg == "--verify" {
            verify = true;
        } else if arg.starts_with("--") {
            usage();
        } else if positional == 0 {
            num_perm = arg.parse().unwrap_or_else(|_| usage());
            positional += 1;
        } else if positional == 1 {
            threshold = arg.parse().unwrap_or_else(|_| usage());
            positional += 1;
        } else {
            usage();
        }
    }
    let docs = load_documents(path).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        process::exit(1);
    });
    let n = docs.len();
    let total_words: usize = docs.iter().map(|d| d.split_whitespace().count()).sum();

    let config = MinHashDedupConfig {
        threshold,
        num_perm,
        seed: 0,
        verify,
        ..Default::default()
    };
    let dd = MinHashDeduplicator::new(config).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        process::exit(1);
    });

    let t0 = Instant::now();
    let sigs = dd.signatures(docs.iter().map(|s| s.as_str()));
    let sig_secs = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let roots = lsh_clusters(
        &sigs,
        dd.bands,
        dd.rows,
        if dd.config.verify {
            Some(dd.config.threshold)
        } else {
            None
        },
    )
    .unwrap_or_else(|e| {
        eprintln!("error: {e}");
        process::exit(1);
    });
    let cluster_secs = t1.elapsed().as_secs_f64();

    let mut clusters: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for &r in &roots {
        clusters.insert(r);
    }
    let kept = roots.iter().enumerate().filter(|(i, r)| **r == *i).count();
    let total_secs = sig_secs + cluster_secs;

    println!("file: {path}");
    println!(
        "documents: {n} (mean words: {:.1})",
        total_words as f64 / n.max(1) as f64
    );
    println!(
        "bands, rows: ({}, {}) num_perm={} threshold={} verify={}",
        dd.bands, dd.rows, dd.config.num_perm, dd.config.threshold, dd.config.verify
    );
    println!("signature_seconds: {sig_secs:.6}");
    println!("cluster_seconds: {cluster_secs:.6}");
    println!(
        "signature_docs_per_sec: {:.1}",
        n as f64 / sig_secs.max(f64::MIN_POSITIVE)
    );
    println!(
        "docs_per_sec: {:.1}",
        n as f64 / total_secs.max(f64::MIN_POSITIVE)
    );
    println!(
        "words_per_sec: {:.1}",
        total_words as f64 / total_secs.max(f64::MIN_POSITIVE)
    );
    println!("clusters: {} kept: {kept}", clusters.len());
}
