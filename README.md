# ldlt-limpia-rs

A zero-third-party-dependency Rust port of
[**limpia**](https://github.com/GonzaloFuentes1/limpia): quality heuristics,
exact and MinHash deduplication, benchmark decontamination, modular Latin
American PII scrubbing, and deterministic streaming JSONL/gzip I/O for Spanish
and Portuguese web text.

[![CI](https://github.com/jpeckenpaugh/ldlt-limpia-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/jpeckenpaugh/ldlt-limpia-rs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![crates.io](https://img.shields.io/crates/v/limpia.svg)](https://crates.io/crates/limpia)
[![docs.rs](https://img.shields.io/docsrs/limpia)](https://docs.rs/limpia)
![Rust](https://img.shields.io/badge/rust-2021%20edition-orange.svg)

Upstream Python implementation: **[GonzaloFuentes1/limpia](https://github.com/GonzaloFuentes1/limpia)**.

## What it is

- **Faithful, faster Rust port.** Gopher and FineWeb quality filters, exact
  normalized-text dedup, MinHash LSH near-dedup with a `no_std` NumPy
  `SeedSequence`/`PCG64` port, decontamination, and PII scrubbing — matching
  upstream Python output and reports byte-for-byte for the default pipeline.
- **Spanish and Portuguese data curation.** Four bundled threshold configs with
  auditable YAML provenance (`es`, `pt`, `es-fineweb2`, `pt-fineweb2`) and
  typographic adaptations for Spanish and Portuguese web text.
- **Modular Spanish and Portuguese PII packs.** A shared PII engine plus country
  crates for all 28 sovereign Spanish- and Portuguese-speaking countries:
  - **South America (10):** Chile (`RUT`, `+56`), Brazil (`CPF`, `CNPJ`,
    `+55`), Argentina (`CUIT`/`CUIL`, context-gated `DNI`, `+54`), Peru (`RUC`,
    context-gated `DNI`, `+51`), Colombia (`NIT`, context-gated `CC`, `+57`),
    Bolivia (context-gated `CI`/`NIT`, `+591`), Ecuador (check-digit `CEDULA`,
    natural-person `RUC`, `+593`), Paraguay (context-gated `CI`, checksum
    `RUC`, `+595`), Uruguay (context-gated/checksum `CI`, 12-digit `RUT`,
    `+598`), Venezuela (`V`/`E` or context-gated `CI`, checksum `RIF`, `+58`).
  - **Central/North America and the Caribbean (9):** Mexico (`CURP`, `RFC`,
    `+52`), Guatemala (`DPI`/`CUI`, `NIT`, `+502`), Honduras (context-gated
    `DNI`/`RTN`, `+504`), El Salvador (checksum `DUI`/`NIT`, `+503`), Nicaragua
    (context-gated `CI`, `RUC`, `+505`), Costa Rica (`CI`, context-gated
    `DIMEX`, `+506`), Panama (`CI`, context-gated `RUC`, `+507`), Cuba
    (context-gated `CI`, `+53`), Dominican Republic (checksum `CEDULA`/`RNC`,
    `+1 809/829/849`).
  - **Europe/Africa (3):** Spain (checksum `DNI`/`NIE`/`CIF`, `+34`), Portugal
    (checksum `NIF`, context-gated `CC`, `+351`), Equatorial Guinea
    (context-gated `DNI`/`NIF`, `+240`).
  - **Lusophone Africa/Asia (6):** Angola (`BI`, context-gated `NIF`, `+244`),
    Mozambique (context-gated `BI`/`NUIT`, `+258`), Guinea-Bissau
    (context-gated `BI`/`NIF`, `+245`), Cabo Verde (context-gated `BI`/`NIF`,
    `+238`), Sao Tome and Principe (context-gated `BI`/`NIF`, `+239`),
    Timor-Leste (context-gated `BI`/`NIF`, `+670`).
  Optional non-sovereign territories (Puerto Rico, Macau) are not covered.
- **Deterministic streaming I/O.** Plain `.jsonl` and transparent `.jsonl.gz`
  via the published zero-dependency `pacn` crate, with deterministic gzip headers
  (`MTIME=0`) and 64 KiB bounded buffers.
- **Zero third-party crates, no `unsafe`.** External dependencies are the
  published zero-dependency crates `numrust` (0.1.0) and `pacn` (0.1.0);
  the LatAm PII crates are workspace members. See
  [Verification](#benchmarks-and-verification) for measured results.

## Benchmarks and verification

Validated against upstream Python `limpia` on the same 6,009-document Spanish
corpus (Apple M4 arm64, release build; median of 5 runs). Full methodology,
commands, hardware details, and historical optimization results are in
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md); correctness and parity evidence are
in [`docs/EVALS.md`](docs/EVALS.md).

| Workload | Python | Optimized Rust | Speedup |
|---|---:|---:|---:|
| `dedup` (threshold 0.8, 128 perms) | 0.657 s — 9,150 docs/s | **0.115 s — 52,300 docs/s** | **5.72×** |
| `run --lang es --exact-dedup --pii` | 0.938 s — 6,403 docs/s | **0.106 s — 56,718 docs/s** | **8.86×** |
| `bench_dedup` signature phase | — | **66,458 docs/s** | — |
| `bench_dedup` total | — | **64,796 docs/s** | — |

Correctness snapshot:

- **404 Rust tests** (`cargo test --workspace`) and **257 Python upstream
  tests** pass.
- Output JSONL and report JSON are **byte-identical** to Python for all four
  configs, decontamination `flag` mode, default pipeline, and MinHash dedup
  (including RNG-dependent clustering: 3,449/6,009 kept, 55 clusters).
- `.jsonl.gz` archives are deterministic, valid gzip, and decompress to
  byte-identical JSONL/reports; compressed bytes differ from Python zlib
  archives (see [`docs/EVALS.md`](docs/EVALS.md)).
- Optimization pass vs the first Rust port: `dedup` 1.97× faster, `run` 7.35×
  faster, signature phase 2.19× faster ([`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)).

Reproduce locally:

```sh
cargo test --workspace
cargo build --release --bins
python3 scripts/gen_eval_corpus.py /tmp/limpia-eval/corpus.jsonl
target/release/bench_dedup /tmp/limpia-eval/corpus.jsonl
```

## Quick start

Build and test:

```sh
cargo test --workspace
cargo build --release --bins
```

One-pass curation with filters, exact dedup, decontamination, PII, and a report:

```sh
target/release/limpia run examples/sample_es.jsonl out/clean.jsonl \
  --lang es --exact-dedup --decontam examples/benchmark_es.jsonl \
  --pii --report out/report.json
```

Transparent `.jsonl.gz` input/output:

```sh
target/release/limpia run input.jsonl.gz out/clean.jsonl.gz \
  --lang es --exact-dedup --pii --report out/report.json
```

Two-pass MinHash LSH near-dedup:

```sh
target/release/limpia dedup out/clean.jsonl out/dedup.jsonl \
  --threshold 0.8 --num-perm 128 --report out/dedup_report.json
```

PII defaults to Chile (`--pii` alone matches upstream Chile behavior). Select
countries with `--pii-countries` (comma-separated `cl`, `br`, `ar`, `pe`, `co`,
`bo`, `ec`, `py`, `uy`, `ve`, `mx`, `gt`, `hn`, `sv`, `ni`, `cr`, `pa`, `cu`,
`do`, `es`, `pt`, `gq`, `ao`, `mz`, `gw`, `cv`, `st`, `tl`, or `all` for all
28):

```sh
target/release/limpia run input.jsonl out.jsonl --no-quality --pii \
  --pii-countries all --report out/report.json
```

## Documentation

| Doc | Contents |
| --- | --- |
| [Evals](docs/EVALS.md) | test counts, Python-vs-Rust parity, PII and gzip validation, full design notes |
| [Benchmarks](docs/BENCHMARKS.md) | throughput methodology, hardware, Python-vs-Rust and optimization tables, reproduction commands |
| [Architecture](docs/ARCHITECTURE.md) | workspace crates, pipeline data flow, deterministic contracts |
| [PII](docs/PII.md) | country rule packs, tags, CLI flags, overlap resolution, limitations |
| [Roadmap](docs/ROADMAP.md) | planned features, performance ideas, community/packaging work |
| [Releasing](docs/RELEASING.md) | dependency/path strategy, Cargo packaging, CI, pre-publication checklist |

## Project layout

```text
crates/
  limpia/            CLI (`run`, `dedup`), pipeline, filters, dedup, JSONL/gzip I/O
  limpia-pii-core/   PII engine, phases, overlap resolution, email/IP rules
  # South America
  limpia-pii-cl/     Chile: RUT, +56 phones
  limpia-pii-br/     Brazil: CPF, CNPJ, +55 phones
  limpia-pii-ar/     Argentina: CUIT/CUIL, context-gated DNI, +54 phones
  limpia-pii-pe/     Peru: RUC, context-gated DNI, +51 phones
  limpia-pii-co/     Colombia: NIT, context-gated CC, +57 phones
  limpia-pii-bo/     Bolivia: context-gated CI/NIT, +591 phones
  limpia-pii-ec/     Ecuador: checksum CEDULA, natural-person RUC, +593 phones
  limpia-pii-py/     Paraguay: context-gated CI, checksum RUC, +595 phones
  limpia-pii-uy/     Uruguay: context-gated/checksum CI, 12-digit RUT, +598 phones
  limpia-pii-ve/     Venezuela: V/E or context-gated CI, checksum RIF, +58 phones
  # Central/North America and the Caribbean
  limpia-pii-mx/     Mexico: CURP, RFC, +52 phones
  limpia-pii-gt/     Guatemala: DPI/CUI, NIT, +502 phones
  limpia-pii-hn/     Honduras: context-gated DNI/RTN, +504 phones
  limpia-pii-sv/     El Salvador: DUI, NIT, +503 phones
  limpia-pii-ni/     Nicaragua: context-gated CI, RUC, +505 phones
  limpia-pii-cr/     Costa Rica: CI, context-gated DIMEX, +506 phones
  limpia-pii-pa/     Panama: CI, context-gated RUC, +507 phones
  limpia-pii-cu/     Cuba: context-gated CI, +53 phones
  limpia-pii-do/     Dominican Republic: CEDULA, RNC, +1 809/829/849 phones
  # Europe/Africa and Lusophone Africa/Asia
  limpia-pii-es/     Spain: DNI, NIE, CIF, +34 phones
  limpia-pii-pt/     Portugal: NIF, context-gated CC, +351 phones
  limpia-pii-gq/     Equatorial Guinea: context-gated DNI/NIF, +240 phones
  limpia-pii-ao/     Angola: BI, context-gated NIF, +244 phones
  limpia-pii-mz/     Mozambique: context-gated BI/NUIT, +258 phones
  limpia-pii-gw/     Guinea-Bissau: context-gated BI/NIF, +245 phones
  limpia-pii-cv/     Cabo Verde: context-gated BI/NIF, +238 phones
  limpia-pii-st/     Sao Tome and Principe: context-gated BI/NIF, +239 phones
  limpia-pii-tl/     Timor-Leste: context-gated BI/NIF, +670 phones
docs/                evals, benchmarks, architecture, PII, roadmap, releasing
examples/            sample corpus and toy benchmark file
scripts/             reproducible eval-corpus generator
```

## Status and limitations

- Repository: <https://github.com/jpeckenpaugh/ldlt-limpia-rs>. Published on
  crates.io: `limpia 0.1.1`, `limpia-pii-core 0.1.0`, and
  `limpia-pii-{cl,br,ar,pe,co} 0.1.0`. The other 23 country packs
  (`limpia-pii-{bo,ec,py,uy,ve,mx,gt,hn,sv,ni,cr,pa,cu,do,es,pt,gq,ao,mz,gw,cv,st,tl}
  0.1.0`) and `limpia 0.1.3` are in-repo and unreleased (not yet published); see
  [`docs/RELEASING.md`](docs/RELEASING.md). Install the published CLI with
  `cargo install limpia`.
- Compressed `.jsonl.gz` bytes differ from Python zlib archives, though
  decompressed JSONL and reports are byte-identical.
- Ambiguous unlabelled multi-country PII overlaps are left untouched rather
  than guessed; selecting one country or adding a context label disambiguates.
- Names, street addresses, and local phone formats without country codes are
  out of scope for PII scrubbing.

## Upstream and license

This is an independent Rust port of
[GonzaloFuentes1/limpia](https://github.com/GonzaloFuentes1/limpia) by Gonzalo
Fuentes. The algorithms, thresholds, bundled configs, and Python reference
behavior come from that project; see the upstream README and `CITATION.cff` for
the original work and references (Gopher, FineWeb, FineWeb-2, MinHash/LSH, etc.).
Both upstream and this port are **MIT** licensed — see [`LICENSE`](LICENSE).
