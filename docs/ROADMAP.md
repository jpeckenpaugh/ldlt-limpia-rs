# Roadmap

Future work and strategic notes for `ldlt-limpia-rs`. For the pre-publication
mechanics (dependency strategy, Cargo packaging, CI), see
[`RELEASING.md`](RELEASING.md).

## Near term

- Publish the 18 remaining country PII crates (`0.1.0`) and `limpia 0.1.3`
  in dependency order using `scripts/publish_release.py` (ten country packs,
  `limpia-pii-core`, and `limpia 0.1.1` are already published); see
  [`RELEASING.md`](RELEASING.md) for the full release sequence.
- Tag the GitHub release after `limpia 0.1.3` is published.
- Keep the pinned CI parity job green against upstream Python `limpia`
  (`scripts/parity_check.py --with-corpus`).
- Keep the benchmark report reproducible: regenerate the seeded corpus with
  `scripts/gen_eval_corpus.py` and refresh
  [`BENCHMARKS.md`](BENCHMARKS.md) when performance-sensitive code changes.

## PII expansion

- **Completed:** all 28 sovereign Spanish- and Portuguese-speaking countries
  now have PII packs selectable via `--pii-countries` / `all`:
  - South America (10): Chile, Brazil, Argentina, Peru, Colombia, Bolivia,
    Ecuador, Paraguay, Uruguay, Venezuela.
  - Central/North America and the Caribbean (9): Mexico, Guatemala, Honduras,
    El Salvador, Nicaragua, Costa Rica, Panama, Cuba, Dominican Republic.
  - Europe/Africa (3): Spain, Portugal, Equatorial Guinea.
  - Lusophone Africa/Asia (6): Angola, Mozambique, Guinea-Bissau, Cabo Verde,
    Sao Tome and Principe, Timor-Leste.
- Remaining optional expansion: non-sovereign territories (Puerto Rico, Macau),
  US Spanish-language identifier/phone formats, and additional identifier types
  or company schemes (e.g. Ecuadorian company/public RUCs, Costa Rican cédula
  jurídica/NITE, Cuban NIT, Guatemalan legacy short NITs), plus new
  authoritative checksum algorithms for currently context-gated packs if
  official specifications become available.
- Consider optional local-format phone rules behind explicit flags with strong
  context requirements (country-code-prefixed rules stay the default for
  precision).
- Improve context matching for labels separated by intervening text if needed,
  without weakening the precision-first ambiguity policy.
- Consider a config file/API for per-country rule toggles and sensitivity
  presets.

## I/O and performance

- Consider streaming JSONL record parsing for gzip input; gzip decoding is
  already incremental with bounded 64 KiB buffers, but `read_jsonl` currently
  returns `Vec<Document>` to mirror the Python API.
- Continue profiling MinHash signature computation (normalization and BLAKE2b
  dominate the optimized path) if further throughput matters; any change must
  preserve bit-for-bit NumPy RNG/hash parity.
- Explore a combined multi-size n-gram repetition pass for the filters.
- Avoid cloning into intermediate `JsonValue` trees on the JSONL write path
  while preserving metadata key-replacement semantics.

## Packaging and community

- Publish the remaining 18 country packs and `limpia 0.1.3` to crates.io/docs.rs
  (dependency strategy is settled: `numrust 0.1.0` and `pacn 0.1.0` are
  published).
- Keep upstream attribution and citation links in the repository README and
  release notes.
- Keep the README concise and landing-page oriented; move detailed usage,
  benchmarks, and release history to `docs/`.
- Keep `README.md` headline benchmark/test numbers and release status in sync
  with `docs/BENCHMARKS.md`, `docs/EVALS.md`, and `docs/RELEASING.md`.
