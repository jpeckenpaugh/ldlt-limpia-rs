# ldlt-limpia-rs

A performance-oriented, zero-third-party-dependency Rust port of
[**limpia**](https://github.com/GonzaloFuentes1/limpia) — a small, auditable
toolkit for pretraining-data curation of Spanish and Latin American web text.

Upstream Python project: **<https://github.com/GonzaloFuentes1/limpia>**
(author: Gonzalo Fuentes, MIT licensed).

This repository is the standalone Rust port. It preserves the upstream
behavior and deterministic outputs where applicable, and adds a modular
Latin American PII-scrubbing workspace.

## What it does

- **Quality filters** — Gopher and FineWeb document heuristics with bundled
  threshold configs (`es`, `pt`, `es-fineweb2`, `pt-fineweb2`), provenance in
  YAML, and Spanish/Portuguese typographic adaptations.
- **Deduplication** — exact normalized-text dedup and MinHash LSH
  near-duplicate removal with NumPy-compatible `SeedSequence`/`PCG64`
  permutation generation, so Rust results match Python bit-for-bit.
- **Benchmark decontamination** — hashed word n-gram overlap with `drop` and
  `flag` modes.
- **Modular PII scrubbing**:
  - core engine: `Email`, `IPv4`, phases, deterministic span-overlap resolution
  - `cl`: Chilean RUT (mod-11 check digit) and `+56` phones
  - `br`: CPF, CNPJ, and `+55` phones
  - `ar`: CUIT/CUIL, context-gated DNI, and `+54` phones
  - `pe`: RUC, context-gated DNI, and `+51` phones
  - `co`: NIT, context-gated CC, and `+57` phones
- **Streaming JSONL I/O** — plain `.jsonl` and transparent `.jsonl.gz`
  (via the local [pacn](https://github.com/jpeckenpaugh/ldlt-pacn) crate),
  with deterministic gzip headers (`MTIME=0`).

## Workspace layout

```text
crates/
  limpia/            # CLI (`run`, `dedup`), pipeline, filters, dedup, JSONL I/O
  limpia-pii-core/   # PII engine, phases, overlap resolution, generic rules
  limpia-pii-cl/     # Chile
  limpia-pii-br/     # Brazil
  limpia-pii-ar/     # Argentina
  limpia-pii-pe/     # Peru
  limpia-pii-co/     # Colombia
examples/            # sample corpus and toy benchmark file
```

## Build and test

```sh
cargo test --workspace
cargo build --release --bins
```

Release binaries are written to `target/release/limpia` and
`target/release/bench_dedup`.

### Local dependency note

This repository currently uses local path dependencies on two sibling
projects:

- `../../../ldlt-numrust` — `no_std` NumPy-compatible SeedSequence/PCG64 and
  bounded uint64 sampling
- `../../../ldlt-pacn` — zero-dependency `no_std` compression toolkit

See [`PLAN.md`](PLAN.md) for the pre-publication plan to make those dependencies
portable (published crates, pinned git dependencies, or vendoring) before
pushing to GitHub.

## CLI usage

```sh
# One-pass quality filtering, exact dedup, decontamination, PII, report
target/release/limpia run input.jsonl out.jsonl \
  --lang es --exact-dedup --decontam examples/benchmark_es.jsonl \
  --pii --report report.json

# Transparent gzip input/output
target/release/limpia run input.jsonl.gz out.jsonl.gz \
  --lang es --exact-dedup --pii --report report.json

# Two-pass MinHash LSH near-dedup
target/release/limpia dedup out.jsonl dedup.jsonl \
  --threshold 0.8 --num-perm 128 --report dedup_report.json
```

PII defaults to Chile (`--pii` alone is byte-identical to upstream Chile
behavior). Select countries with comma-separated codes or `all`:

```sh
target/release/limpia run input.jsonl out.jsonl --no-quality --pii \
  --pii-countries all
```

Valid codes: `cl`, `br`, `ar`, `pe`, `co`.

## Verification and performance

See [`EVALS.md`](EVALS.md) for test counts, Python-vs-Rust parity results,
throughput measurements, and PII/gzip design notes. Key results on the 6,009-doc
evaluation corpus:

- Output/report parity with the Python implementation is byte-identical for
  the default pipeline, all four configs, and dedup (including RNG-dependent
  MinHash output).
- Rust pipeline throughput is roughly 6–9× the Python implementation on the
  benchmark machine.

## Upstream and attribution

This is an independent Rust port of
[GonzaloFuentes1/limpia](https://github.com/GonzaloFuentes1/limpia). The
algorithms, thresholds, configs, and Python reference behavior come from that
project; see the upstream README and `CITATION.cff` for the original work and
citations. Both upstream and this port are MIT licensed — see
[`LICENSE`](LICENSE).
