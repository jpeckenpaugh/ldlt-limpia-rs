# Releasing and packaging

This document covers crates.io publication, packaging, and the pre-release
checklist for `ldlt-limpia-rs`.

## Dependency status

External dependencies are resolved and published on crates.io:

```toml
ldlt-numrust = "0.1.0"
pacn = "0.1.0"
```

- `ldlt-numrust` — <https://github.com/jpeckenpaugh/ldlt-numrust> /
  <https://crates.io/crates/ldlt-numrust> (published 0.1.0)
- `pacn` — <https://github.com/jpeckenpaugh/ldlt-pacn> /
  <https://crates.io/crates/pacn> (published 0.1.0)

The `limpia-pii-*` workspace crates are still unpublished and declared with
both `path` (for local workspace builds) and `version = "0.1.0"` (for
packaging). They must be published in dependency order before `limpia` itself
can be packaged or published:

1. `limpia-pii-core`
2. `limpia-pii-cl`, `limpia-pii-br`, `limpia-pii-ar`, `limpia-pii-pe`,
   `limpia-pii-co`
3. `limpia`

All crate names (`limpia`, `limpia-pii-*`) are currently unregistered on
crates.io.

## Dry-run status

- `cargo publish -p limpia-pii-core --dry-run` ✅ packages, verifies, and
  uploads to the dry-run stage successfully.
- `cargo publish -p <country pack> --dry-run` and
  `cargo publish -p limpia --dry-run` ❌ currently fail with
  `no matching package named limpia-pii-core/limpia-pii-ar found` because Cargo
  resolves published dependencies against the crates.io index; Cargo has no
  way to dry-run a dependent crate against an unpublished local sibling.
- To dry-run the dependent crates, first actually publish
  `limpia-pii-core`, then publish the country packs (or publish them in order
  with checked dry runs where possible), then run `cargo publish -p limpia
  --dry-run`.

Sample package-only check (after manifests have versions):

```sh
cargo package -p limpia-pii-core --allow-dirty
```

## Cargo metadata and packaging

- All crate manifests include `description`, `license = "MIT"`, `repository`,
  `homepage`, `keywords`, and `categories`.
- Build API docs locally with:

  ```sh
  cargo doc --workspace --no-deps
  ```

  docs.rs will build Rustdoc automatically once crates are published; markdown
  guides live in `docs/`.
- After publishing the workspace crates, users can install the CLI with
  `cargo install limpia`.

## Documentation layout

- `README.md` — landing page (overview, quick start, benchmark/eval summary,
  documentation links, layout, license/attribution).
- `docs/EVALS.md` — correctness/parity evidence and test results.
- `docs/BENCHMARKS.md` — performance methodology, tables, commands.
- `docs/ARCHITECTURE.md` — crates, pipeline, deterministic contracts.
- `docs/PII.md` — country PII packs, overlap policy, limitations.
- `docs/ROADMAP.md` — future work.
- `docs/RELEASING.md` — this file.

Keep benchmark/eval links in `README.md` synchronized when those documents
change. Do not add Livive branding, project banners, or unrelated third-party
badges; use only project-relevant badges (CI, license, Rust edition,
crates.io/docs.rs after publishing).

## GitHub repository and CI

Repository: <https://github.com/jpeckenpaugh/ldlt-limpia-rs>.

`.github/workflows/ci.yml` runs format check, workspace tests, release build,
and documentation build. Because `ldlt-numrust` and `pacn` are now fetched from
crates.io, a fresh GitHub checkout resolves those dependencies normally; only
the workspace PII crates remain local path members. Any optional Python parity
job should check out upstream Python `limpia` at a pinned commit in its own
workflow.

## Pre-release checklist

- [x] Push source to GitHub (`jpeckenpaugh/ldlt-limpia-rs`).
- [x] Publish `ldlt-numrust 0.1.0` to GitHub and crates.io.
- [x] Use published `ldlt-numrust 0.1.0` / `pacn 0.1.0` in manifests.
- [x] Add `version` requirements to internal path dependencies.
- [x] Dry-run package `limpia-pii-core` successfully.
- [ ] Publish `limpia-pii-core`, then country packs, then `limpia` (or dry-run
      each dependent immediately after publishing its prerequisites).
- [ ] Run `cargo fmt --all --check`, `cargo doc --workspace --no-deps`.
- [ ] Confirm README benchmark/eval snapshots match `docs/BENCHMARKS.md` and
      `docs/EVALS.md`.
- [ ] Add release notes/tag `v0.1.0`; preserve upstream attribution to Gonzalo
      Fuentes / upstream `limpia` and MIT `LICENSE`.
- [ ] Verify the CI badge URL in README matches the repository and Actions
      pass.
