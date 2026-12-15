# Architecture

`ldlt-limpia-rs` is a Cargo workspace at the repository root. It is a Rust port
of the upstream Python project
[`GonzaloFuentes1/limpia`](https://github.com/GonzaloFuentes1/limpia), aiming to
reproduce its outputs byte-for-byte while improving throughput.

## Repository layout

```text
crates/limpia/          CLI (`run`, `dedup`), pipeline, filters, dedup, JSONL/gzip I/O
crates/limpia-pii-core/ PII engine, phases, overlap resolution, email/IP rules
crates/limpia-pii-*/    28 country PII packs (see PII.md for the full matrix)
docs/                   usage, evals, benchmarks, architecture, PII, roadmap, releasing
config/default.toml     runtime CLI defaults (overridable via LIMPIA_CONFIG)
examples/               sample corpus and toy benchmark file
scripts/                eval-corpus generator, parity checks, resumable publisher
Dockerfile              multi-stage build of limpia + bench_dedup
```

## Workspace crates

| Crate | Responsibility |
|---|---|
| `limpia` | CLI (`run`, `dedup`), streaming JSONL/`.jsonl.gz` I/O, YAML config loader, quality/repetition filters, exact + MinHash dedup, decontamination, pipeline accounting, and PII integration |
| `limpia-pii-core` | Dependency-free PII engine: phases, match spans, deterministic overlap resolution, `EmailRule`, `Ipv4Rule`, shared scanners/checksum helpers |
| `limpia-pii-{cl,br,ar,pe,co,bo,ec,py,uy,ve}` | South America (10): Chile RUT; Brazil CPF/CNPJ; Argentina CUIT/CUIL + context DNI; Peru RUC + context DNI; Colombia NIT + context CC; Bolivia context CI/NIT; Ecuador checksum CEDULA + RUC; Paraguay context CI + checksum RUC; Uruguay context/checksum CI + RUT; Venezuela V/E or context CI + checksum RIF; all with country-code phones |
| `limpia-pii-{mx,gt,hn,sv,ni,cr,pa,cu,do}` | Central/North America & Caribbean (9): Mexico CURP/RFC; Guatemala DPI/NIT; Honduras context DNI/RTN; El Salvador DUI/NIT; Nicaragua context CI + RUC; Costa Rica CI + context DIMEX; Panama CI + context RUC; Cuba context CI; Dominican Republic CEDULA/RNC; all with country-code phones |
| `limpia-pii-{es,pt,gq}` | Europe/Africa (3): Spain DNI/NIE/CIF; Portugal NIF + context CC; Equatorial Guinea context DNI/NIF; all with country-code phones |
| `limpia-pii-{ao,mz,gw,cv,st,tl}` | Lusophone Africa/Asia (6): Angola BI + context NIF; Mozambique context BI/NUIT; Guinea-Bissau, Cabo Verde, Sao Tome and Principe, Timor-Leste context BI/NIF; all with country-code phones |

Dependencies are the published zero-dependency crates
[numrust](https://github.com/jpeckenpaugh/ldlt-numrust) (`0.1.0`) for
NumPy-compatible RNG and [ldlt-pacn](https://github.com/jpeckenpaugh/ldlt-pacn)
(`pacn 0.1.0`) for gzip. The `limpia-pii-*` workspace crates are consumed via
`path`+`version` (ten country packs — `cl,br,ar,pe,co,bo,ec,py,uy,ve` — are
published at `0.1.0`; the remaining 18 country packs are in-repo `0.1.0`
awaiting release, followed by `limpia 0.1.3`). No third-party crates outside this set
and no `unsafe` code are used. See [`RELEASING.md`](RELEASING.md) for the crates.io publishing order and [`USAGE.md`](USAGE.md) for CLI usage.

## Data flow

`limpia run` passes each `Document { id, text, metadata }` through ordered
steps; filters decide (`check`) and transforms rewrite/report counters (`apply`),
while only the pipeline mutates statistics:

1. `gopher_quality` — word count/length, symbols, bullets, ellipsis, alphabetic
   words, language stopwords.
2. `fineweb_lines` — terminal punctuation, short lines, duplicated line
   characters, optional newline-per-word ratio.
3. `gopher_repetition` — duplicate lines/paragraphs and top/duplicated n-gram
   character fractions.
4. Optional `exact_dedup` — first occurrence of normalized text wins (empty
   normalized text stays a singleton).
5. Optional `decontam` — hashed benchmark word n-grams; drop or flag mode.
6. Optional `pii` — country-selected PII packs replace identifiers with typed
   `<TAG>` markers.

Reports are deterministic JSON with per-step `seen`/`kept`/`removed`/`modified`,
sorted reasons and counters, and no timestamps.

`limpia dedup` performs two passes over the input: compute MinHash signatures
from word 5-gram shingles, choose LSH `(bands, rows)` from the threshold, cluster
with union-find (smallest index root wins), then write representatives. The
permutation RNG is the `numrust` `SeedSequence`/`PCG64` port with NumPy's
`uint64` bounded-integer path, making signatures and cluster decisions
bit-identical to Python.

## Deterministic contracts

- Same input/seed/options produce identical output JSONL and report JSON.
- Exact keys and shingle hashes use BLAKE2b-64 (little-endian 8-byte digest).
- JSON serialization preserves record key order `id`, `text`, metadata.
- Hash maps used for deterministic output are sorted or order-insensitive only.
- `.jsonl.gz` output is a valid gzip stream with `MTIME=0`, `XFL=0`, `OS=255`,
  encoded in fixed 64 KiB chunks; output is deterministic across runs.
- Reports/reasons and PII tag names/ordering match the Python reference for
  the default Chile pack and all four language configs.

## NFKC and case folding

`text.rs` embeds Unicode 15.0 tables so NFKC normalization, case folding,
combining classes, and punctuation/symbol classification match Python's
`unicodedata` close to exactly without external crates. ASCII fast paths avoid
table lookups for common Latin-script text.

## Gzip I/O

`io.rs` uses `pacn::stream::GzipDecoder` / `GzipEncoder` with bounded 64 KiB
buffers. See [`EVALS.md`](EVALS.md) for header handling, concatenated members,
error behavior, and cross-language validation; [`PII.md`](PII.md) covers the
PII subsystem.

## Verification

Workspace tests live beside modules and under `crates/limpia/tests/`:
- `cli_parity.rs` runs the binary against expected Python outputs and gzip
  roundtrips.
- `pii_countries.rs` covers per-country and multi-country CLI behavior.
- Python-generated gzip fixtures live in `crates/limpia/tests/fixtures/`.

See [`EVALS.md`](EVALS.md) for full test counts and parity evidence and
[`BENCHMARKS.md`](BENCHMARKS.md) for throughput results.
