# Changelog

Notable changes to `ldlt-limpia-rs`. Format loosely follows Keep a Changelog;
versions use `0.x` while pre-publication.

## [0.1.3] - 2026-12-15

### Added
- New Central/North America and Caribbean PII packs:
  - `limpia-pii-mx` (Mexico: CURP, RFC incl. generic SAT RFCs, `+52` phones)
  - `limpia-pii-gt` (Guatemala: DPI/CUI, NIT, `+502` phones)
  - `limpia-pii-hn` (Honduras: context-gated DNI/RTN, `+504` phones)
  - `limpia-pii-sv` (El Salvador: checksum DUI/NIT, `+503` phones)
  - `limpia-pii-ni` (Nicaragua: context-gated CI, RUC, `+505` phones)
  - `limpia-pii-cr` (Costa Rica: CI, context-gated DIMEX, `+506` phones)
  - `limpia-pii-pa` (Panama: CI, context-gated RUC, `+507` phones)
  - `limpia-pii-cu` (Cuba: context-gated CI, `+53` phones)
  - `limpia-pii-do` (Dominican Republic: checksum CEDULA/RNC, `+1 809/829/849`
    phones)
- New Europe/Africa PII packs:
  - `limpia-pii-es` (Spain: checksum DNI/NIE/CIF, `+34` phones)
  - `limpia-pii-pt` (Portugal: checksum NIF, context-gated CC, `+351` phones)
  - `limpia-pii-gq` (Equatorial Guinea: context-gated DNI/NIF, `+240` phones)
- New Lusophone Africa/Asia PII packs:
  - `limpia-pii-ao` (Angola: BI, context-gated NIF, `+244` phones)
  - `limpia-pii-mz` (Mozambique: context-gated BI/NUIT, `+258` phones)
  - `limpia-pii-gw` (Guinea-Bissau: context-gated BI/NIF, `+245` phones)
  - `limpia-pii-cv` (Cabo Verde: context-gated BI/CNI, `+238` phones)
  - `limpia-pii-st` (Sao Tome and Principe: context-gated BI/NIF, `+239` phones)
  - `limpia-pii-tl` (Timor-Leste: context-gated BI/NIF/TIN, `+670` mobile phones)
- CLI `--pii-countries` accepts `mx`, `gt`, `hn`, `sv`, `ni`, `cr`, `pa`,
  `cu`, `do`, `es`, `pt`, `gq`, `ao`, `mz`, `gw`, `cv`, `st`, `tl`; `all` now
  covers all 28 Spanish/Portuguese-speaking countries.
- Integration tests for all 18 new packs, 28-country code parsing, a
  comprehensive 28-country `all` tag/counter/idempotency test, and shared-label
  ambiguity coverage.

### Changed
- `limpia` bumped to `0.1.3` (unreleased) and depends on all 18 new country
  crates (path+version). Default Chile `--pii` behavior and legacy `scrub()`
  tag order remain byte-identical to upstream Python.
- Docs updated for all 28 packs, including checksum vs context-gated policy,
  limitations, overlap examples, and release ordering (23 country packs remain
  unpublished at `0.1.0`; `cl/br/ar/pe/co 0.1.0` and `limpia 0.1.1` are the
  published baseline).
- Documentation pass: slimmed `README.md` into a concise landing page, added
  `docs/USAGE.md` (full CLI/PII/gzip/report reference), and synchronized
  architecture, PII, evals, roadmap, benchmarks, and releasing docs with the
  current 28-pack/release state.
- Added `config/default.toml` runtime defaults (loaded by CLI; override with
  `LIMPIA_CONFIG`), `Dockerfile`/`.dockerignore`, `scripts/parity_check.py`,
  and a pinned-upstream Python parity CI job; test job now runs
  `cargo test --all-targets` and locked release build, and a container job
  builds and smoke-tests the Docker image.
- All 28 country packs (`0.1.0`), `limpia-pii-core 0.1.0`, and `limpia 0.1.3`
  are published on crates.io; README/RELEASING status synced accordingly.

## [0.1.2] - 2026-12-14 (unreleased; superseded by 0.1.3)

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
