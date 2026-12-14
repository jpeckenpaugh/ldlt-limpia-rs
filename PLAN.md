# Planning: publishing `ldlt-limpia-rs`

This local repository is set up as a standalone project for the Rust port of
[limpia](https://github.com/GonzaloFuentes1/limpia). Nothing is pushed to any
remote yet.

## Current decisions

- **Repository name:** `ldlt-limpia-rs`.
- **Layout:** Cargo workspace at the repository root (`crates/limpia`,
  `crates/limpia-pii-*`); examples and license copied alongside it.
- **Identity:** clearly positioned as a Rust port of the upstream Python
  `limpia`; README links the upstream repository and credits Gonzalo Fuentes.
- **License:** MIT, preserving the upstream license file.
- **Correctness contract:** byte-identical output JSONL and reports for all
  upstream-supported behaviors (plain JSONL, default Chile PII, all configs,
  decontamination, dedup with NumPy-compatible RNG). `.jsonl.gz` is supported
  for both input/output; compressed bytes are deterministic and valid but not
  byte-identical to Python zlib archives (decompressed output is identical).
- **Tests:** workspace unit/integration tests plus Python parity evals kept
  documented in `EVALS.md`.

## Open dependency decision (required before public push)

The workspace currently depends on two local path crates:

```toml
ldlt-numrust = { path = "../../../ldlt-numrust" }
pacn         = { path = "../../../ldlt-pacn" }
```

These paths work locally under `~/git/` but will not resolve for anyone
cloning the GitHub repository. Before pushing publicly, choose one:

1. **Publish / use versioned crates** — publish `ldlt-numrust` and use the
   published `pacn` crate from crates.io; pin versions in `Cargo.toml`.
2. **Pinned git dependencies** — point both dependencies at their GitHub
   repositories with a `rev = "<commit>"` pin (reproducible but requires
   network access for builds).
3. **Vendor** — copy the minimal required `ldlt-numrust` and `pacn` source into
   this repository (e.g. `vendor/` or workspace crates). Keeps the clone fully
   self-contained and offline-buildable, at the cost of duplicating code and
   needing to track upstream changes.

Recommendation: option 1 if both crates are published/maintained; otherwise
option 3 (vendoring) to preserve the zero-external-dependency and offline-build
story for the port.

## Pre-publication checklist

- [ ] Resolve the `ldlt-numrust` / `pacn` dependency strategy above.
- [ ] Run `cargo fmt --all --check`, `cargo test --workspace`,
      `cargo build --release --bins` from a clean clone with no sibling repos
      required.
- [ ] Review README/EVALS paths and remove machine-specific benchmark paths
      where needed (keep methodology and results).
- [ ] Add CI: format check, workspace tests, release build (and optionally a
      Python parity job using upstream `limpia` at a pinned commit).
- [ ] Add `CHANGELOG.md` and tag `v0.1.0` after the dependency decision.
- [ ] Add repository metadata (`repository`, `homepage`, `description`,
      keywords) in crate manifests where appropriate.
- [ ] Create the GitHub repository and push `main` only after the above.

## Future work

- Expand PII rules (additional LatAm countries, optional local-format phone
  rules behind explicit flags, confidence/context tuning).
- Consider streaming JSONL record parsing for gzip input (currently gzip
  decoding is streaming with bounded buffers, while `read_jsonl` returns
  `Vec<Document>` for parity with the current interface).
- Keep parity tests against upstream Python `limpia` as the reference suite.
- Re-run throughput benchmarks when changing filters, hashing, or I/O.

## Verification run for this local repo

```sh
cargo test --workspace
cargo build --release --bins
```
