# Rust port evaluation (Python vs Rust)

Hardware / toolchain: Apple M4 (arm64), macOS, Python 3.12.15, Rust 1.99.1.
Corpus: `/tmp/limpia-eval/corpus.jsonl` (6,009 Spanish JSONL documents, mean 68.2 words/doc).
All timings are wall-clock via `/usr/bin/time -p` on the release binary
(`target/release/limpia`).

## Commands

```sh
# Python tests
.venv/bin/pytest

# Rust tests and release build
cargo test --workspace && cargo build --release --bins

# Parity: full pipeline on examples
.venv/bin/limpia run examples/sample_es.jsonl /tmp/limpia-eval/py/clean.jsonl \
  --lang es --exact-dedup --decontam examples/benchmark_es.jsonl --pii \
  --report /tmp/limpia-eval/py/report.json
target/release/limpia run examples/sample_es.jsonl /tmp/limpia-eval/rs/clean.jsonl \
  --lang es --exact-dedup --decontam examples/benchmark_es.jsonl --pii \
  --report /tmp/limpia-eval/rs/report.json

# Parity: dedup on Python-cleaned sample (3/4 kept)
.venv/bin/limpia dedup /tmp/limpia-eval/py/clean.jsonl \
  /tmp/limpia-eval/py/dedup.jsonl --threshold 0.8 \
  --report /tmp/limpia-eval/py/dedup_report.json
target/release/limpia dedup /tmp/limpia-eval/py/clean.jsonl \
  /tmp/limpia-eval/rs/dedup.jsonl --threshold 0.8 \
  --report /tmp/limpia-eval/rs/dedup_report.json

# Throughput: dedup
/usr/bin/time -p .venv/bin/limpia dedup /tmp/limpia-eval/corpus.jsonl \
  /tmp/limpia-eval/py_dedup.jsonl --threshold 0.8 --num-perm 128 \
  --report /tmp/limpia-eval/py_dedup_report.json
/usr/bin/time -p target/release/limpia dedup /tmp/limpia-eval/corpus.jsonl \
  /tmp/limpia-eval/rs_dedup.jsonl --threshold 0.8 --num-perm 128 \
  --report /tmp/limpia-eval/rs_dedup_report.json

# Throughput: end-to-end pipeline
/usr/bin/time -p .venv/bin/limpia run /tmp/limpia-eval/corpus.jsonl \
  /tmp/limpia-eval/py_run.jsonl --lang es --exact-dedup --pii \
  --report /tmp/limpia-eval/py_run_report.json
/usr/bin/time -p target/release/limpia run /tmp/limpia-eval/corpus.jsonl \
  /tmp/limpia-eval/rs_run.jsonl --lang es --exact-dedup --pii \
  --report /tmp/limpia-eval/rs_run_report.json

# Dedup benchmark binary
target/release/bench_dedup /tmp/limpia-eval/corpus.jsonl
```

## Test results

| Suite | Result |
|---|---|
| Python `.venv/bin/pytest` | 257 passed, 0 failed (2.74 s) |
| Rust `cargo test --workspace` | 144 unit tests + 15 integration tests + 1 doc-test passed, 0 failed (see Phase 2 section for per-crate counts) |
| Rust `cargo build --release` | succeeded (no external dependencies) |

## CLI parity findings

### Example pipeline (`examples/sample_es.jsonl`, 9 docs)

`--lang es --exact-dedup --decontam examples/benchmark_es.jsonl --pii`

- Output JSONL: **byte-identical**.
- Report JSON: **byte-identical**.
- Kept 4/9: `noticia-1`, `noticia-1-editada`, `receta`, `contacto`.
- Reasons: `gopher_quality:too_few_words` 2, `gopher_quality:too_few_stopwords` 1,
  `exact_dedup:duplicate` 1, `decontam:contaminated` 1.
- PII counters: `EMAIL` 1, `PHONE` 1, `RUT` 1; modified 1.

Other configurations on the same sample (same flags, varying `--lang`), each
compared output JSONL + report bytes:

| Config | Output JSONL | Report |
|---|---|---|
| `--lang pt` | identical | identical |
| `--lang es-fineweb2` | identical | identical |
| `--lang pt-fineweb2` | identical | identical |
| `--no-quality --decontam ... --decontam-mode flag` | identical | identical |

### Dedup on the Python-cleaned sample

`limpia dedup clean.jsonl out.jsonl --threshold 0.8`

- Kept 3/4: `noticia-1`, `receta`, `contacto` (removed `noticia-1-editada`).
- Output JSONL: **byte-identical**.
- Report JSON: **byte-identical** (bands 9, rows 13, hasher `blake2b`,
  clusters_with_duplicates 1, removed 1).

### Corpus pipeline (`/tmp/limpia-eval/corpus.jsonl`, 6,009 docs)

`limpia run corpus.jsonl out.jsonl --lang es --exact-dedup --pii`

- Output JSONL: **byte-identical** (2,194/6,009 kept).
- Report JSON: **byte-identical**.
- Counts: gopher_quality kept 3,354/6,009 (too_few_stopwords 1,147,
  too_few_words 1,508); fineweb_lines removed 112; gopher_repetition removed 0;
  exact_dedup removed 1,048; PII modified 485 (EMAIL 469, PHONE 390, RUT 461).

### Corpus dedup (bit-identical after NumPy RNG port)

`limpia dedup corpus.jsonl out.jsonl --threshold 0.8 --num-perm 128`

The Rust MinHasher now uses the `ldlt-numrust` path dependency (a `no_std` port
of NumPy `SeedSequence`/`PCG64` plus `Generator.integers(..., dtype=uint64)`
Lemire bounded sampling). Output JSONL and report JSON are **byte-identical**:

| Metric | Python | Rust |
|---|---:|---:|
| input_docs | 6,009 | 6,009 |
| output_docs (kept) | 3,449 | 3,449 |
| removed | 2,560 | 2,560 |
| clusters_with_duplicates | 55 | 55 |
| bands / rows | 9 / 13 | 9 / 13 |

## Throughput (6,009 docs; median of 3 runs)

| Workload | Python wall (s) | Python docs/s | Rust wall (s) | Rust docs/s | Speedup |
|---|---:|---:|---:|---:|---:|
| `dedup` (threshold 0.8, num_perm 128) | 0.72 (0.72, 0.71, 0.73) | 8,346 | 0.23 (0.23, 0.29, 0.23) | 26,126 | ~3.1x |
| `run --lang es --exact-dedup --pii` | 0.99 (1.01, 0.99, 0.98) | 6,070 | 0.78 (0.78, 0.78, 0.78) | 7,704 | ~1.3x |

`bench_dedup` on the same corpus: signature 0.206 s (29,202 docs/s),
clustering 0.004 s, total 28,689 docs/s; `clusters: 3449 kept: 3449`
(matches Python's 3,449 kept documents).

## Known limitations

- Gzip (`.jsonl.gz`) is supported transparently through the local zero-dependency
  `pacn` path dependency (`../../../../ldlt-pacn`); see the dedicated section
  below. Compressed bytes differ from Python zlib's `.gz` bytes, while
  decompressed JSONL and reports are identical.
- `.txt` benchmark reading and all JSONL output use UTF-8/LF; no timestamps in
  either report format.
- The Rust crate uses local path dependencies on `../../ldlt-numrust` (for the
  NumPy-compatible RNG) and `../../../../ldlt-pacn` (for streaming GZIP); it has
  no external/crates.io dependencies and no `unsafe`.

## Optimization pass

Single-threaded, zero-new-dependency pass; all edits are in `rust/src` and keep
Python parity. Timings below were measured on the same Apple M4 using the
commands above, median of 5 release runs (corpus `/tmp/limpia-eval/corpus.jsonl`,
6,009 docs).

| Workload | Before (s) | After (s) | Speedup |
|---|---:|---:|---:|
| `dedup --threshold 0.8 --num-perm 128` wall | 0.2220 | 0.1127 | 1.97x |
| `run --lang es --exact-dedup --pii` wall | 0.7556 | 0.1028 | 7.35x |
| `bench_dedup` wall | 0.2173 | 0.1113 | 1.95x |
| `bench_dedup` signature phase | 0.1950 | 0.0889 | 2.19x |
| `bench_dedup` signature throughput | 30,808 docs/s | 67,599 docs/s | 2.19x |
| `bench_dedup` clustering phase | 0.00345 | 0.00234 | 1.47x |

`bench_dedup` still reports `clusters: 3449 kept: 3449` (same as Python).

### What changed

- **`text.rs`**: ASCII fast paths for NFKC/casefold/normalize-for-matching;
  skipped Unicode table binary searches for code points that cannot decompose,
  combine or carry a combining class; fused casefold + whitespace/punctuation
  normalization (no intermediate string); borrowing `strip_punctuation`,
  `split_words`, `split_lines` and `split_paragraphs` helpers with no per-token
  / per-line allocations; byte-level line splitting; lowercasing skipped for
  already-lowercase words.
- **`dedup.rs`**: MinHash signature now hashes normalized word/char n-grams
  directly with one reusable buffer instead of building `HashSet<String>`
  shingles and `Vec<String>`s (duplicates do not affect the coordinate-wise
  minimum); Mersenne-prime reduction replaces `% PRIME` in the 128-permutation
  inner loop; internal membership maps use a deterministic fast hasher.
- **`blake2b.rs`**: unrolled all 12 compression rounds with constant message
  indices for full constant folding.
- **`hashing.rs`**: added an internal `FxHasher`/`FastSet`/`FastMap` for
  order-insensitive membership/counting maps (all output ordering still relies
  on sorted/insertion-ordered structures; equality uses full keys).
- **`filters.rs`**: rewrote filter measurements to work on borrowed slices;
  removed per-document `BTreeMap` construction from `Filter::check`; early
  exits follow the original rule order; punctuation-stripped word/token stats
  computed without temporary `Vec<String>`s; repetition n-grams keyed by packed
  12-bit per-document word IDs in `u128` maps/sets (with exact slice-key
  fallback for long/very-vocabulary documents); `duplicate_fractions` and
  top/duplicated n-gram helpers use borrowed slice keys instead of allocating
  a `Vec<&str>` per n-gram.
- **`pii.rs`**: rule-specific mandatory-literal checks (`@`, `-`, `+`, `.`)
  skip impossible per-character rule scans.
- **`json.rs`**: bulk byte scanning in `parse_string` and `write_json_string`
  avoids per-character push loops while preserving escaping and error offsets.

### Correctness validation after the pass

- `cd rust && cargo test`: 75 unit + 3 integration passed, 0 failed.
- `cargo build --release --bins`: succeeded, zero external dependencies added.
- `.venv/bin/pytest`: 257 passed, 0 failed.
- Byte-identical output JSONL + report JSON vs Python for:
  `examples/sample_es.jsonl` with `--lang es`, `pt`, `es-fineweb2`,
  `pt-fineweb2` (`--exact-dedup --decontam examples/benchmark_es.jsonl --pii`),
  and `--no-quality --decontam ... --decontam-mode flag`; full corpus
  `run --lang es --exact-dedup --pii` (2,194/6,009 kept); full corpus
  `dedup --threshold 0.8 --num-perm 128` (3,449/6,009 kept, 55 clusters);
  dedup on the cleaned sample (3/4 kept).

### Remaining bottlenecks / ideas not implemented

- `bench_dedup` signature time is now dominated by normalization (~0.028 s)
  and BLAKE2b hashing of ~391k shingles (~0.044 s), with MinHash reduction
  ~0.017 s. Further gains would need Latin-1/Common-script NFKC fast tables or
  a hand-vectorized BLAKE2b, at higher parity risk.
- `run` is now split roughly between JSONL I/O, gopher quality (~0.03 s),
  gopher repetition (~0.03 s), exact dedup (~0.015 s) and PII (~0.01 s).
  Writing documents directly without cloning into a `JsonValue` tree could
  shave I/O time but requires care with metadata duplicate-key replacement.
- Non-ASCII lowercasing and NFKC still allocate for accented words; a
  borrowed/ASCII+Latin-1 lowercase fast path could reduce allocation churn.
- Gopher repetition computes each configured n-gram size in a separate pass;
  a combined multi-size pass could share key packing, but all 9 sizes already
  run in ~0.03 s on this corpus.

## Multi-country PII expansion (Phase 2)

### Workspace layout

The Rust port is now a Cargo workspace at the repository root with these crates:

| Crate | Responsibility | Rules / tags |
|---|---|---|
| `limpia` | CLI (`run`, `dedup`), filters, transforms, pipeline | PII pipeline integration |
| `limpia-pii-core` | Dependency-free PII engine and generic rules | `EmailRule` (`EMAIL`), `Ipv4Rule` (`IP`) |
| `limpia-pii-cl` | Chile pack | RUT (`RUT`), +56 phones (`PHONE`) |
| `limpia-pii-br` | Brazil pack | CPF (`CPF`), CNPJ (`CNPJ`), +55 phones (`PHONE`) |
| `limpia-pii-ar` | Argentina pack | CUIT/CUIL (`CUIT`/`CUIL`), context-gated DNI (`DNI`), +54 phones (`PHONE`) |
| `limpia-pii-pe` | Peru pack | RUC (`RUC`), context-gated DNI (`DNI`), +51 phones (`PHONE`) |
| `limpia-pii-co` | Colombia pack | NIT (`NIT`), context-gated cédula (`CC`), +57 phones (`PHONE`) |

All crates use only local path dependencies (no external crates, no `unsafe`).
Country packs are registered in requested order between generic email and IPv4;
the core `Scrubber` stably sorts by phase, so effective order is
email -> national IDs (country order) -> phones (country order) -> IPv4.

### CLI flag semantics (`--pii-countries`)

`limpia run` accepts `--pii-countries LIST` (default `cl`):

- Comma-separated codes `cl`, `br`, `ar`, `pe`, `co`, case-insensitive,
  with surrounding whitespace ignored.
- `all` expands to `cl,br,ar,pe,co`.
- Duplicates are deduplicated preserving first-seen order.
- Empty input or unknown codes exit with status 2 and a clear stderr error,
  even when `--pii` is not passed (validation happens at argument parsing).
- Without `--pii`, the option is otherwise inert and no PII step is added.
- `--pii` without `--pii-countries` keeps the legacy Chile default and produces
  byte-identical output/report to Python.

The PII library keeps `scrub(text)` unchanged (Chile defaults, tag order
`EMAIL`, `RUT`, `PHONE`, `IP`) and adds `PiiCountry`, `parse_countries`,
`rules_for`, `scrub_with_countries`, and `PIIScrubber::with_countries` (rules
built once per transform, not per document). `PIIScrubber::default()` remains
Chile-equivalent.

### Test results

| Suite | Result |
|---|---|
| `cargo test --workspace` | 144 unit + 15 integration + 1 doc-test passed, 0 failed |
| `limpia` unit | 74 passed |
| `limpia-pii-core` unit | 20 passed |
| `limpia-pii-cl` unit | 8 passed |
| `limpia-pii-br` unit | 11 passed |
| `limpia-pii-ar` unit | 11 passed |
| `limpia-pii-pe` unit | 11 passed |
| `limpia-pii-co` unit | 9 passed |
| `tests/cli_parity.rs` | 3 passed |
| `tests/pii_countries.rs` | 12 passed (per-country, multi/`all`, context gating, overlap resolution, parsing/errors, inert flag, idempotency, library API) |
| `limpia-pii-core` doc-test | 1 passed |
| `cargo build --release --bins` | succeeded, zero new external dependencies |
| `.venv/bin/pytest -q` | 257 passed, 0 failed |
| `cargo clippy --workspace --all-targets` | completes; no warnings in touched `pii.rs`, `cli.rs`, `tests/pii_countries.rs` or fixed core warnings (remaining warnings are pre-existing in untouched modules) |

### Validation results (default `--pii`, CL compatibility)

- `examples/sample_es.jsonl` with `--lang es|pt|es-fineweb2|pt-fineweb2
  --exact-dedup --decontam examples/benchmark_es.jsonl --pii`: output JSONL
  and report JSON **byte-identical** to Python for all four languages.
- Sample flag mode (`--no-quality --decontam examples/benchmark_es.jsonl
  --decontam-mode flag`, plus `--pii`): output JSONL and report JSON
  **byte-identical**.
- `/tmp/limpia-eval/corpus.jsonl` with `run --lang es --exact-dedup --pii`:
  2,194/6,009 kept; output JSONL and report JSON **byte-identical**;
  PII counters `EMAIL` 469, `PHONE` 390, `RUT` 461.
- Dedup parity on the 2,194 cleaned corpus documents (`--threshold 0.8
  --num-perm 128`): 1,439/2,194 kept, 16 clusters; output JSONL and report
  JSON **byte-identical**.
- Timing sanity (release binary, median of 3 runs on 6,009 docs):
  `run /tmp/limpia-eval/corpus.jsonl ... --lang es --exact-dedup --pii
  --report ...` = **0.10 s** (0.10, 0.10, 0.10), in line with the
  0.103-0.106 s optimized baseline.

## Cross-country overlap resolution follow-up

The multi-country engine now resolves all rules in a single `RulePhase` against
the **same text snapshot** before applying replacements. Phase order remains
sequential and unchanged: `Email` -> `NationalId` -> `Phone` -> `Other` -> `Ip`.

### Overlap policy

Within a phase, candidate matches from every rule are validated (non-empty,
in range, UTF-8 char boundaries), sorted deterministically by
`(start, end, tag, registration order)`, and grouped into connected overlapping
clusters:

1. **Non-overlapping matches** are all applied unchanged (simultaneous
   replacement on the phase snapshot, safe for multibyte text and multiple
   spans).
2. **Same-tag overlap** (e.g. Argentine and Peruvian `DNI` both matching the
   same labelled number): applied once over the covered span, counted once.
3. **Different-tag overlap**: each rule may declare
   `PiiRule::context_labels()` (default empty). If exactly one conflicting tag
   has a rule whose label appears immediately before the span
   (case-insensitive, including accents, allowing only whitespace and
   `:`, `#`, `N°`, `Nº` in the gap), that tag wins. If multiple tags match or
   none does, the cluster is left **unchanged** (precision-first: never guess
   or mislabel). Other non-conflicting clusters in the same phase are still
   scrubbed.

Country ID rule hints:

| Rule | Context labels |
|---|---|
| CL RUT | `rut` |
| BR CPF / CNPJ | `cpf` / `cnpj` |
| AR CUIT/CUIL | `cuit`, `cuil` |
| AR DNI | `dni`, `d.n.i.`, `d.n.i`, `documento nacional de identidad` |
| PE RUC | `ruc` |
| PE DNI | `dni`, `d.n.i.`, `d.n.i`, `documento nacional de identidad` |
| CO NIT | `nit` |
| CO CC | `cc`, `c.c`, `c.c.`, `cedula`, `cédula`, `cedula de ciudadania`, `cédula de ciudadanía` |

Example: `RUC 20123456786` matches both the Peruvian RUC and Argentine CUIL
checks/shapes; the `RUC` hint selects `<RUC>` instead of mislabelling it
`<CUIL>`. A bare unlabelled `20123456786` is valid under both countries and is
left untouched in `--pii-countries all`, but is still scrubbed as `<RUC>` in
`--pii-countries pe` and `<CUIL>` in `--pii-countries ar`.

### Remaining limitations

- Ambiguous unlabelled overlapping spans with different tags are intentionally
  left unchanged in multi-country mode (precision-first); enabling only the
  relevant country or adding an immediate context label resolves them.
- Hints only apply to labels immediately before the span with the gap tokens
  listed above; labels separated by other words do not disambiguate.
- `context_labels` is rule-level: AR CUIT/CUIL shares `cuit`/`cuil` hints, so a
  label selects the AR rule over another country's rule but the emitted
  `CUIT` vs `CUIL` tag is still determined by the identifier prefix.
- Same-tag overlapping clusters replace the union of covered spans once; in
  practice overlapping same-tag country rules (AR/PE DNI) match identical spans.
- Resolution is per phase only; earlier phases still hide replaced text from
  later phases (preserving CL pipeline parity).

### Follow-up validation

- `cd rust && cargo fmt --all && cargo test --workspace`: 144 unit + 15
  integration + 1 doc-test passed, 0 failed.
- `cargo build --release --bins`: succeeded.
- `.venv/bin/pytest -q`: 257 passed, 0 failed.
- Default `--pii` (CL) byte-identical parity vs Python via `cmp` on
  `examples/sample_es.jsonl` for all four configs (`--lang es`, `pt`,
  `es-fineweb2`, `pt-fineweb2`, with `--exact-dedup --decontam
  examples/benchmark_es.jsonl --pii`), and on `/tmp/limpia-eval/corpus.jsonl`
  (`run --lang es --exact-dedup --pii`: 2,194/6,009 kept; output JSONL and
  report JSON identical).
- Cross-country repro (`--pii-countries all`): `Perú RUC <RUC>` (no spurious
  `<CUIL>`), DNI overlaps counted once (`DNI` 2 across AR + PE), and repeated
  runs produce byte-identical output/report.

## Streaming `.jsonl.gz` support (via local `pacn`)

`read_jsonl` and `write_jsonl` transparently support paths ending in `.gz`. The
implementation uses the local zero-dependency, `no_std`, `forbid(unsafe_code)`
`pacn` crate via `pacn = { path = "../../../../ldlt-pacn" }` in
`crates/limpia/Cargo.toml` (no crates.io dependencies, no `unsafe`).

### Read path

- Opens the file with a 64 KiB `BufReader`, feeds `pacn::stream::GzipDecoder`
  in bounded 64 KiB input/output chunks, drains output on every call including
  after input EOF/output backpressure, and calls `finish()` to verify the
  stream ended at a member boundary.
- Accepts Python-generated headers (nonzero MTIME, FNAME, and other optional
  header fields) and concatenated gzip members; decompressed bytes are parsed
  by the same JSONL path as plain `.jsonl` (blank lines skipped, line numbers
  preserved across members, UTF-8 validation, default `<stem>:<line>` ids).
- Corrupt, truncated, non-gzip, or trailing-garbage `.gz` inputs fail closed
  with `"<path>: invalid gzip: ..."` errors (including CRC/size mismatch and
  truncated stream).

### Write path

- Streams through `pacn::stream::GzipEncoder` into a 64 KiB `BufWriter<File>`
  without buffering the whole output in memory. Serialized lines plus `\n` are
  accumulated in a fixed `pending` buffer and flushed to the encoder in exact
  64 KiB uncompressed chunks independent of document boundaries, followed by
  the remainder and a drained `finish()` loop.
- Emits a deterministic header (`MTIME=0`, `XFL=0`, `OS=255`) and deterministic
  fixed-Huffman DEFLATE output. Empty document lists still produce a valid
  empty gzip member. Parent directories are created; failures report
  `"<path>: gzip write failed: ..."` / write/flush errors with the path.
- Compressed bytes are **not** byte-identical to Python zlib-compressed `.gz`
  files (measured sample `.gz`: Python 1,023 bytes vs Rust 1,355 bytes; corpus:
  Python 196,690 bytes vs Rust 174,246 bytes), but both are valid gzip and the
  decompressed JSONL and report are byte-identical. Rust `.gz` output is itself
  byte-identical across runs and machines for the same input.

### Tests and fixtures

- Unit tests in `io.rs` cover `.jsonl.gz` roundtrip with Unicode/Spanish,
  metadata, blank lines and default ids vs plain `.jsonl`; deterministic output
  (byte-identical repeated writes, `MTIME=0`, `XFL=0`, `OS=255`, LF endings,
  multi-chunk input); empty-corpus valid gzip; Python-generated fixtures
  (`tests/fixtures/sample_from_python_named.jsonl.gz` with FNAME + nonzero
  mtime, and `tests/fixtures/concat_members.jsonl.gz` with two members);
  corrupt/truncated/non-gzip/trailing-garbage path errors.
- `tests/cli_parity.rs` runs the compiled binary on Python `.jsonl.gz` input
  (`tests/fixtures/sample_es_python.jsonl.gz`) and `.jsonl.gz` output twice,
  checking report bytes, decompressed output bytes vs the plain `.jsonl` run,
  header fields, and run-to-run determinism.

### Validation results

- `cd rust && cargo fmt --all && cargo test --workspace`: passed, 0 failed
  (79 `limpia` unit tests + 4 `cli_parity` + 12 `pii_countries` + 70 PII pack
  unit tests + 1 doc-test = 166 tests).
- `cargo build --release --bins`: succeeded.
- `.venv/bin/pytest -q`: 257 passed, 0 failed (Python untouched).
- Cross-language gzip, `examples/sample_es.jsonl` via Python `gzip` input with
  all four configs (`--lang es`, `pt`, `es-fineweb2`, `pt-fineweb2`, with
  `--exact-dedup --decontam examples/benchmark_es.jsonl --pii`): Rust output
  decompressed by Python is **byte-identical** to Python's output decompressed
  by Python, and Rust report JSON is **byte-identical** to Python's report.
- Corpus gzip (`/tmp/limpia-eval/corpus.jsonl` compressed by Python `gzip`,
  6,009 docs): Rust on `.jsonl.gz` input produced 1,321,130 decompressed JSONL
  bytes and a report byte-identical to Python on the same input; run-to-run
  `.jsonl.gz` bytes and reports identical; header `MTIME=0`, `XFL=0`, `OS=255`.
- Rust CLI `.jsonl.gz` output decompressed with Python `gzip` equals Rust plain
  output bytes and reports; sample and corpus runs deterministic across repeats.
- Plain `.jsonl` parity vs Python unchanged: sample all four configs plus corpus
  `run --lang es --exact-dedup --pii` (2,194/6,009 kept) output JSONL and report
  **byte-identical**.
- Timing sanity on corpus (6,009 docs, release binary, 3 runs):
  plain `run --lang es --exact-dedup --pii` median ~0.10 s (0.10, 0.10, 0.10);
  `.jsonl.gz` input+output median ~0.11 s (0.12, 0.11, 0.11).

### Limitations

- Reads decode into memory before parsing (the existing `read_jsonl` API returns
  `Vec<Document>`), though gzip decoding itself is incremental with 64 KiB
  buffers; writes are fully streaming and do not buffer the compressed or
  uncompressed file.
- `pacn`'s encoder uses fixed-Huffman greedy LZ77, so compression ratio is
  lower than Python zlib and compressed bytes differ; gzip is format-valid and
  decompressed parity is exact.
- Gzip is selected by the `.gz` suffix only; gzip content with a non-`.gz` name
  is treated as plain JSONL and fails UTF-8/JSON parsing as before.
