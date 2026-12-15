# Usage

`limpia` is the CLI binary built from this workspace. It reads streaming JSONL
(plain `.jsonl` or transparent `.jsonl.gz`) with a configurable `text` field
and carries all other fields through as document metadata.

## Build and install

```sh
cargo test --workspace
cargo build --release --bins
# or, once published:
cargo install limpia
```

Release binaries: `target/release/limpia` and `target/release/bench_dedup`.

## Runtime configuration and container

CLI defaults are stored in [`../config/default.toml`](../config/default.toml)
(`[run]` and `[dedup]` tables covering language, keys, PII country list,
decontamination, and dedup parameters). CLI flags override these values. The
binary searches the current directory and its ancestors for
`config/default.toml`; set `LIMPIA_CONFIG=/path/to/config.toml` to use an
alternate file. If no config file is found, identical built-in defaults apply.

Build and run in the provided container (from the repository root):

```sh
docker build -t ldlt-limpia-rs .
docker run --rm -v "$PWD/out:/app/out" ldlt-limpia-rs run \
  /app/examples/sample_es.jsonl /app/out/clean.jsonl --lang es --pii
```

The image bundles `limpia`, `bench_dedup`, `config/default.toml`, and
`examples/` under `/app`, runs as a non-root user, and uses
`ENTRYPOINT ["limpia"]`.

## `limpia run`

One streaming pass through quality filters, optional exact dedup,
decontamination, and PII scrubbing.

```sh
target/release/limpia run <input> <output> [options]
```

Common options:

| Option | Meaning |
|---|---|
| `--report PATH` | Write deterministic JSON report here (stdout if omitted) |
| `--text-key K` / `--id-key K` | Field names for text and id (default `text` / `id`) |
| `--lang CODE_OR_PATH` | Bundled config `es`, `pt`, `es-fineweb2`, `pt-fineweb2` (default `es`), or a YAML path |
| `--no-quality` | Skip Gopher/FineWeb quality filters |
| `--exact-dedup` | Drop exact normalized-text duplicates (first occurrence wins) |
| `--decontam PATH` | Benchmark texts (`.jsonl` or `.txt`, one item per line) |
| `--decontam-n N` | N-gram size for decontamination (default `13`) |
| `--decontam-mode drop\|flag` | Drop documents or annotate `metadata.contamination` (default `drop`) |
| `--decontam-min-matches N` | Minimum matching n-grams (default `1`) |
| `--decontam-min-fraction F` | Minimum matching fraction (default `0.0`) |
| `--pii` | Enable PII scrubbing |
| `--pii-countries LIST` | Country packs (default `cl`; comma-separated codes or `all`) |

Example:

```sh
target/release/limpia run examples/sample_es.jsonl out/clean.jsonl \
  --lang es --exact-dedup --decontam examples/benchmark_es.jsonl \
  --pii --report out/report.json
```

Progress is printed to stderr (`kept N/M documents -> <output>`); a JSON report
is written to `--report` or stdout.

## PII country selection

`--pii` alone defaults to **Chile** plus generic email/IP scrubbing and remains
byte-identical to upstream Python behavior. `--pii-countries LIST` accepts:

```text
cl, br, ar, pe, co, bo, ec, py, uy, ve,
mx, gt, hn, sv, ni, cr, pa, cu, do,
es, pt, gq, ao, mz, gw, cv, st, tl
```

- `all` enables all 28 country packs.
- Comma-separated, case-insensitive, whitespace-trimmed; duplicates are removed
  preserving first-seen order.
- Invalid or empty lists exit with status `2` and a clear stderr error.
- Without `--pii`, `--pii-countries` is validated but no PII step is added.

```sh
target/release/limpia run input.jsonl out.jsonl --no-quality --pii \
  --pii-countries all --report out/report.json
```

Identifiers are replaced with typed tags such as `<RUT>`, `<CPF>`, `<DNI>`, or
`<PHONE>`; report counters list replacements per tag. See
[`PII.md`](PII.md) for every country's rules/tags, context-gating policy,
overlap resolution, and limitations.

## `limpia dedup`

Two-pass MinHash LSH near-duplicate removal. Pass 1 computes signatures; pass 2
re-reads the input and writes cluster representatives (smallest input index
wins).

```sh
target/release/limpia dedup <input> <output> [options]
```

Options: `--threshold` (default `0.8`), `--num-perm` (`128`), `--ngram` (`5`),
`--unit word|char` (`word`), `--seed` (`0`), `--verify` (exact signature
Jaccard check for candidates), plus `--report`, `--text-key`, `--id-key`.

The MinHash permutation RNG matches NumPy's `default_rng(seed)` (including
`uint64` bounded integer draws), so signatures and cluster decisions are
bit-identical to Python.

## JSONL and gzip I/O

- Input/output paths ending in `.gz` are compressed/decompressed transparently.
- `.jsonl.gz` input supports Python gzip headers (nonzero MTIME/optional fields)
  and concatenated members; corrupt/truncated streams fail closed with path
  errors.
- `.jsonl.gz` output uses pacn's deterministic streaming encoder: header
  `MTIME=0`, `XFL=0`, `OS=255`, fixed 64 KiB input chunks, byte-identical across
  runs for the same input.
- Compressed bytes differ from Python zlib output, but decompressed JSONL and
  reports are byte-identical.
- Blank lines are skipped (line numbers preserved); records missing an id get
  `<stem>:<lineno>`; malformed lines report `path:lineno`.

## Reports

Reports are deterministic JSON (`input_docs`, `output_docs`, per-step
`seen`/`kept`/`removed`/`modified`, sorted reasons and counters, and config for
`dedup`) with no timestamps, so runs can be diffed byte-for-byte. Note that
`limpia_version` currently reports `"0.1.0"` in reports to preserve upstream
Python parity even when the package version is newer (`0.1.3`).

## Benchmarks and parity

See [`BENCHMARKS.md`](BENCHMARKS.md) for throughput methodology and commands,
and [`EVALS.md`](EVALS.md) for Python parity evidence and test counts.
