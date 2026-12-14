# Releasing and packaging

This document covers what must be done before `ldlt-limpia-rs` is pushed to a
public GitHub remote, packaged as crates, or published to docs.rs. Nothing here
is required to build and test locally, where sibling checkouts under `~/git/`
are available.

## 1. Resolve local path dependencies

`crates/limpia/Cargo.toml` currently has:

```toml
ldlt-numrust = { path = "../../../ldlt-numrust" }
pacn = { path = "../../../ldlt-pacn" }
```

These resolve in the current local layout and keep the dependency graph free of
third-party crates, but they will not work for a fresh clone from GitHub.
Choose one before the first public push:

1. **Versioned crates** — publish `ldlt-numrust` (if not already available) and
   depend on `pacn` / `ldlt-numrust` by version from crates.io.
2. **Pinned git dependencies** — reference each project's repository with a
   fixed `rev = "<commit>"`. Reproducible, but builds need network access.
3. **Vendor** — copy the required `ldlt-numrust` and `pacn` sources into the
   repository (`vendor/` or workspace crates). Best if the port should remain
   fully self-contained and offline-buildable.

Recommendation: option 1 if both crates are published/versioned; otherwise
vendoring (option 3) keeps the zero-third-party-dependency and offline-build
story intact.

## 2. Cargo metadata and packaging

- Package metadata (`repository`, `homepage`, `keywords`, `categories`,
  descriptions) is present in crate manifests; adjust if the GitHub owner or
  repository URL differs from `jpeckenpaugh/ldlt-limpia-rs`.
- Once path dependencies are resolved, dry-run packaging in dependency order:

  ```sh
  cargo package -p limpia-pii-core --allow-dirty
  cargo package -p limpia-pii-cl --allow-dirty
  cargo package -p limpia-pii-br --allow-dirty
  cargo package -p limpia-pii-ar --allow-dirty
  cargo package -p limpia-pii-pe --allow-dirty
  cargo package -p limpia-pii-co --allow-dirty
  cargo package -p limpia --allow-dirty
  ```

  (`limpia` also depends on the two local crates, so publish/version those first
  or vendor as chosen above.)
- Check API docs build cleanly:

  ```sh
  cargo doc --workspace --no-deps
  ```

  docs.rs will build Rustdoc automatically once crates are published; no custom
  documentation site is required. Markdown guides live in `docs/`.
- `cargo install --path crates/limpia` / `cargo install ldlt-limpia-rs` (once
  publishable) is the intended install path for the CLI binary named `limpia`.

## 3. Documentation layout

- `README.md` is the landing page (project overview, quick start, benchmarks/
  evals summary, documentation links, layout, license/attribution).
- `docs/EVALS.md` — correctness/parity evidence and full test results.
- `docs/BENCHMARKS.md` — performance methodology, tables, commands.
- `docs/ARCHITECTURE.md` — crates, pipeline, deterministic contracts.
- `docs/PII.md` — country PII packs, overlap policy, limitations.
- `docs/ROADMAP.md` — future work.
- `docs/RELEASING.md` — this file.

Keep benchmark/eval links in `README.md` updated whenever those documents are
renamed or refreshed. Do not add Livive branding, project banners, or
third-party badges; use only project-relevant badges (CI, license, Rust
version, crates.io/docs.rs after publishing).

## 4. CI

`.github/workflows/ci.yml` runs format check, workspace tests, release build,
and documentation build. **It will only pass on GitHub after section 1 is
resolved** because the workflow does not check out sibling repositories.
Options are to vendor/publish the dependencies or extend the workflow to clone
the pinned sibling repositories.

Suggested optional additions after public release:
- a parity job that checks out upstream Python `limpia` at a pinned commit and
  runs the documented comparison commands;
- benchmark regression tracking (not gating at first);
- `cargo clippy --workspace --all-targets` once existing non-blocking warnings
  are cleaned up.

## 5. Pre-publication checklist

- [ ] Choose and apply dependency strategy (section 1).
- [ ] Verify from a fresh clone (with no sibling `~/git` crates) that
      `cargo test --workspace` and `cargo build --release --bins` pass.
- [ ] Run `cargo fmt --all --check`, `cargo doc --workspace --no-deps`.
- [ ] Confirm README benchmark/eval snapshots match `docs/BENCHMARKS.md` and
      `docs/EVALS.md`.
- [ ] Add `CITATION.cff`/release notes as appropriate; preserve upstream
      attribution to Gonzalo Fuentes / upstream `limpia`.
- [ ] Confirm license: MIT, with upstream `LICENSE` preserved.
- [ ] Create the GitHub repository under your account, push `main`, enable
      Actions, and verify the CI badge URL in README matches the repository.
- [ ] Tag `v0.1.0` and publish crates (optional, after dry-run packaging).
