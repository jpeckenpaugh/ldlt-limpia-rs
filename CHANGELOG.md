# Changelog

Notable changes to `ldlt-limpia-rs`. Format loosely follows Keep a Changelog;
versions use `0.x` while pre-publication.

## [0.1.0] - unreleased (local)

### Added
- Standalone Cargo workspace porting upstream Python `limpia`:
  - Gopher/FineWeb quality filters with bundled YAML configs (`es`, `pt`,
    `es-fineweb2`, `pt-fineweb2`).
  - Exact normalized-text dedup and MinHash LSH near-dedup with NumPy-compatible
    RNG parity via local `ldlt-numrust`.
  - Hashed n-gram benchmark decontamination (drop/flag).
  - Modular PII engine `limpia-pii-core` and country packs `limpia-pii-cl`,
    `limpia-pii-br`, `limpia-pii-ar`, `limpia-pii-pe`, `limpia-pii-co`.
  - Deterministic streaming JSONL and `.jsonl.gz` I/O via local `pacn`.
  - CLI commands `limpia run` and `limpia dedup`, plus `bench_dedup`.
- Parity/verification suite and Python-generated gzip fixtures; documented
  benchmarks, evals, architecture, PII policy, roadmap, and releasing docs.
- Seeded eval-corpus generator `scripts/gen_eval_corpus.py`.

### Notes
- Published to GitHub at <https://github.com/jpeckenpaugh/ldlt-limpia-rs>.
- External dependencies `ldlt-numrust 0.1.0` and `pacn 0.1.0` are on
  crates.io; workspace PII crates remain path+version dependencies pending
  crates.io publication in order.
