# Changelog

Notable changes to `ldlt-limpia-rs`. Format loosely follows Keep a Changelog;
versions use `0.x` while pre-publication.

## [0.1.1] - 2026-12-14

### Changed
- Depend on `numrust 0.1.0` (renamed from `ldlt-numrust`; old crate yanked).
- Updated imports, docs, and repository links to `jpeckenpaugh/ldlt-numrust`.

## [0.1.0] - 2026-12-14

### Added
- Standalone Cargo workspace porting upstream Python `limpia`:
  - Gopher/FineWeb quality filters with bundled YAML configs (`es`, `pt`,
    `es-fineweb2`, `pt-fineweb2`).
  - Exact normalized-text dedup and MinHash LSH near-dedup with NumPy-compatible
    RNG parity via local `numrust`.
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
- Published on crates.io at `0.1.0`: `numrust`, `pacn`, `limpia`,
  `limpia-pii-core`, and `limpia-pii-{cl,br,ar,pe,co}`.
