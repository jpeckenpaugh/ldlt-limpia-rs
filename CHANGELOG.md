# Changelog

Notable changes to `ldlt-limpia-rs`. Format loosely follows Keep a Changelog;
versions use `0.x` while pre-publication.

## [Unreleased] - 0.1.2

### Added
- New South American PII packs: `limpia-pii-bo` (Bolivia: context-gated CI and
  NIT, `+591` phones), `limpia-pii-ec` (Ecuador: checksum `CEDULA`,
  natural-person `RUC`, `+593` phones), `limpia-pii-py` (Paraguay:
  context-gated CI, checksum `RUC`, `+595` phones), `limpia-pii-uy` (Uruguay:
  context-gated/checksum CI, 12-digit `RUT`, `+598` phones), and
  `limpia-pii-ve` (Venezuela: `V`/`E` or context-gated CI, checksum `RIF`,
  `+58` phones).
- CLI `--pii-countries` accepts `bo`, `ec`, `py`, `uy`, `ve`; `all` now covers
  all 10 South American countries.
- Multi-country integration tests for the new packs and a 10-country `all`
  test; docs updated for all 10 packs.

### Changed
- `limpia` bumped to `0.1.2` (unreleased) and depends on the five new country
  crates (path+version). Default Chile `--pii` behavior remains byte-identical.
- Ecuador cédula declares shared `cédula`/`cedula` context hints so all-mode
  overlap with Colombian CC is left untouched rather than mislabeled.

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
