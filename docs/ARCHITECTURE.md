# Architecture

`ldlt-limpia-rs` is a Cargo workspace at the repository root. It is a Rust port
of the upstream Python project
[`GonzaloFuentes1/limpia`](https://github.com/GonzaloFuentes1/limpia), aiming to
reproduce its outputs byte-for-byte while improving throughput.

## Workspace crates

| Crate | Responsibility |
|---|---|
| `limpia` | CLI (`run`, `dedup`), streaming JSONL/`.jsonl.gz` I/O, YAML config loader, quality/repetition filters, exact + MinHash dedup, decontamination, pipeline accounting, and PII integration |
| `limpia-pii-core` | Dependency-free PII engine: phases, match spans, deterministic overlap resolution, `EmailRule`, `Ipv4Rule`, shared scanners/checksum helpers |
| `limpia-pii-cl` | Chile: RUT (mod-11 check digit), `+56` phones |
| `limpia-pii-br` | Brazil: CPF, CNPJ, `+55` phones |
| `limpia-pii-ar` | Argentina: CUIT/CUIL, context-gated DNI, `+54` phones |
| `limpia-pii-pe` | Peru: RUC, context-gated DNI, `+51` phones |
| `limpia-pii-co` | Colombia: NIT, context-gated cédula, `+57` phones |
| `limpia-pii-bo` | Bolivia: context-gated CI/NIT, `+591` phones |
| `limpia-pii-ec` | Ecuador: checksum cédula, natural-person RUC, `+593` phones |
| `limpia-pii-py` | Paraguay: context-gated CI, checksum RUC, `+595` phones |
| `limpia-pii-uy` | Uruguay: context-gated/checksum CI, 12-digit RUT, `+598` phones |
| `limpia-pii-ve` | Venezuela: `V`/`E` or context-gated CI, checksum RIF, `+58` phones |

Dependencies are the published zero-dependency crates
[numrust](https://github.com/jpeckenpaugh/ldlt-numrust) (`0.1.0`) for
NumPy-compatible RNG and [ldlt-pacn](https://github.com/jpeckenpaugh/ldlt-pacn)
(`pacn 0.1.0`) for gzip. The `limpia-pii-*` workspace crates are consumed via
`path`+`version` and are unpublished. No third-party crates outside this set
and no `unsafe` code are used. See [`RELEASING.md`](RELEASING.md) for the
crates.io publishing order.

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
