# ldlt-limpia-rs

A zero-third-party-dependency Rust port of
[**limpia**](https://github.com/GonzaloFuentes1/limpia): quality heuristics,
exact and MinHash deduplication, benchmark decontamination, modular PII
scrubbing for all 28 Spanish- and Portuguese-speaking countries, and
deterministic streaming JSONL/gzip I/O.

[![CI](https://github.com/jpeckenpaugh/ldlt-limpia-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/jpeckenpaugh/ldlt-limpia-rs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![crates.io](https://img.shields.io/crates/v/limpia.svg)](https://crates.io/crates/limpia)
[![docs.rs](https://img.shields.io/docsrs/limpia)](https://docs.rs/limpia)
![Rust](https://img.shields.io/badge/rust-2021%20edition-orange.svg)

Upstream Python implementation: **[GonzaloFuentes1/limpia](https://github.com/GonzaloFuentes1/limpia)**.

## What it is

- **Faithful, faster Rust port.** Gopher and FineWeb quality filters, exact and
  MinHash LSH dedup (NumPy-compatible `SeedSequence`/`PCG64` RNG), benchmark
  decontamination, and PII scrubbing — matching upstream Python output and
  reports byte-for-byte for the default pipeline.
- **Spanish and Portuguese data curation.** Four auditable YAML threshold
  configs (`es`, `pt`, `es-fineweb2`, `pt-fineweb2`) with Spanish/Portuguese
  typographic adaptations.
- **Modular worldwide PII packs.** Shared engine (`limpia-pii-core`) plus 28
  country crates covering every sovereign Spanish- and Portuguese-speaking
  country, selectable via `--pii-countries` or `all`. See
  [`docs/PII.md`](docs/PII.md) for the full country/tag matrix.
- **Deterministic streaming I/O.** Plain `.jsonl` and transparent `.jsonl.gz`
  via the published zero-dependency `pacn` crate, with deterministic gzip
  headers (`MTIME=0`) and bounded 64 KiB buffers.
- **Minimal dependency surface, no `unsafe`.** Only the published
  zero-dependency crates `numrust 0.1.0` and `pacn 0.1.0`; PII and workspace
  crates live here.

## Quick start

```sh
cargo test --workspace
cargo build --release --bins

# Curate with filters, exact dedup, decontamination, Chile PII, and a report
target/release/limpia run examples/sample_es.jsonl out/clean.jsonl \
  --lang es --exact-dedup --decontam examples/benchmark_es.jsonl \
  --pii --report out/report.json

# Transparent gzip input/output and all country PII packs
target/release/limpia run input.jsonl.gz out/clean.jsonl.gz \
  --lang es --exact-dedup --pii --pii-countries all --report out/report.json

# Two-pass MinHash LSH near-dedup
target/release/limpia dedup out/clean.jsonl out/dedup.jsonl \
  --threshold 0.8 --num-perm 128 --report out/dedup_report.json
```

See [`docs/USAGE.md`](docs/USAGE.md) for the full CLI, flags, PII country
selection, gzip behavior, and report format.

## Benchmarks and verification

Validated against upstream Python `limpia` on a shared 6,009-document Spanish
corpus (Apple M4 arm64, release build; median of 5 runs). Methodology,
hardware, and reproduction commands are in
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md); parity evidence and full test
results are in [`docs/EVALS.md`](docs/EVALS.md).

| Workload | Python | Optimized Rust | Speedup |
|---|---:|---:|---:|
| `dedup` (threshold 0.8, 128 perms) | 0.657 s — 9,150 docs/s | **0.115 s — 52,300 docs/s** | **5.72×** |
| `run --lang es --exact-dedup --pii` | 0.938 s — 6,403 docs/s | **0.106 s — 56,718 docs/s** | **8.86×** |
| `bench_dedup` signature phase | — | **66,458 docs/s** | — |
| `bench_dedup` total | — | **64,796 docs/s** | — |

Correctness snapshot:

- **408 Rust tests** (`cargo test --workspace`) and **257 Python upstream
  tests** pass, including a CI parity job that runs both CLIs side by side on
  sample, gzip, and generated-corpus fixtures.
- Output JSONL and report JSON are **byte-identical** to Python for all four
  configs, decontamination `flag` mode, default pipeline, and MinHash dedup
  (including RNG-dependent clustering: 3,449/6,009 kept, 55 clusters).
- `.jsonl.gz` archives are deterministic, valid gzip, and decompress to
  byte-identical JSONL/reports; compressed bytes differ from Python zlib
  archives.
- Optimization pass vs the first Rust port: `dedup` 1.97× faster, `run` 7.35×
  faster, signature phase 2.19× faster.

Reproduce:

```sh
cargo test --workspace && cargo build --release --bins
python3 scripts/gen_eval_corpus.py /tmp/limpia-eval/corpus.jsonl
target/release/bench_dedup /tmp/limpia-eval/corpus.jsonl
```

## Documentation

| Doc | Contents |
| --- | --- |
| [Usage](docs/USAGE.md) | full CLI reference, PII country selection, gzip, reports |
| [Evals](docs/EVALS.md) | test counts, Python parity, PII/gzip validation history |
| [Benchmarks](docs/BENCHMARKS.md) | methodology, hardware, throughput tables, reproduction |
| [Architecture](docs/ARCHITECTURE.md) | workspace crates, layout, pipeline, deterministic contracts |
| [PII](docs/PII.md) | all 28 country packs, tags, overlap policy, limitations |
| [Roadmap](docs/ROADMAP.md) | planned work and future PII/performance ideas |
| [Releasing](docs/RELEASING.md) | crates.io/GitHub status, packaging, publish checklist |
| [Changelog](CHANGELOG.md) | release history |

## Project layout

```text
crates/limpia/         CLI (`run`, `dedup`), pipeline, filters, dedup, JSONL/gzip I/O
crates/limpia-pii-core/ PII engine, phases, overlap resolution, email/IP rules
crates/limpia-pii-*/   28 country PII packs (cl, br, ar, pe, co, bo, ec, py, uy, ve,
                       mx, gt, hn, sv, ni, cr, pa, cu, do, es, pt, gq, ao, mz, gw,
                       cv, st, tl)
docs/                  usage, evals, benchmarks, architecture, PII, roadmap, releasing
examples/              sample corpus and toy benchmark file
config/default.toml    runtime CLI defaults (override with LIMPIA_CONFIG)
Dockerfile             multi-stage container build for limpia + bench_dedup
scripts/               eval-corpus generator, parity checks, resumable publisher
```

## Status

Published on crates.io: `limpia 0.1.1`, `limpia-pii-core 0.1.0`, and ten
country packs `limpia-pii-{cl,br,ar,pe,co,bo,ec,py,uy,ve} 0.1.0`. The remaining
18 country packs (`mx, gt, hn, sv, ni, cr, pa, cu, do, es, pt, gq, ao, mz, gw,
cv, st, tl`) and `limpia 0.1.3` are in-repo and awaiting the rate-limited
publish run; the published CLI installs with `cargo install limpia`. See
[`docs/RELEASING.md`](docs/RELEASING.md) for release state/order and
[`docs/PII.md`](docs/PII.md#limitations) for PII scope/ambiguity caveats.

## Upstream and license

This is an independent Rust port of
[GonzaloFuentes1/limpia](https://github.com/GonzaloFuentes1/limpia) by Gonzalo
Fuentes. Algorithms, thresholds, bundled configs, and Python reference behavior
come from that project; see the upstream README and `CITATION.cff` for original
references. Both upstream and this port are **MIT** licensed — see
[`LICENSE`](LICENSE).
