# Releasing and packaging

This document covers crates.io publication, packaging, and the pre-release
checklist for `ldlt-limpia-rs`.

## Dependency status

External dependencies are resolved and published on crates.io:

```toml
numrust = "0.1.0"
pacn = "0.1.0"
```

- `numrust` — <https://github.com/jpeckenpaugh/ldlt-numrust> /
  <https://crates.io/crates/numrust> (published 0.1.0)
- `pacn` — <https://github.com/jpeckenpaugh/ldlt-pacn> /
  <https://crates.io/crates/pacn> (published 0.1.0)

Published on crates.io: `limpia 0.1.1` (updated to depend on
`numrust 0.1.0`) plus `limpia-pii-core 0.1.0` and
`limpia-pii-{cl,br,ar,pe,co} 0.1.0`. The old `ldlt-numrust 0.1.0` and
`limpia 0.1.0` releases are yanked in favor of the renamed/re-published
versions.

Unpublished / in-repo:

- `limpia-pii-bo`, `limpia-pii-ec`, `limpia-pii-py`, `limpia-pii-uy`,
  `limpia-pii-ve` at `0.1.0` (new South American packs, not yet published).
- `limpia 0.1.2` (unreleased; wires in the five new packs, depends on them via
  path+version).

Publish order when releasing 0.1.2: `limpia-pii-core 0.1.0` (already
published) -> publish all 10 country crates `limpia-pii-{cl,br,ar,pe,co,bo,ec,py,uy,ve}
0.1.0` (existing five already published; publish the new five) -> publish
`limpia 0.1.2`. Do not publish `limpia 0.1.2` before the five new country
crates are available on crates.io.

## Dry-run status

- `cargo publish -p limpia-pii-core --dry-run` passed before publication.
- Dependent crates could not be dry-run against unpublished local siblings;
they were published in dependency order after prerequisites became available
on crates.io. All packages now pass the verification step during `cargo publish`.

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
and documentation build. Because `numrust` and `pacn` are now fetched from
crates.io, a fresh GitHub checkout resolves those dependencies normally; only
the workspace PII crates remain local path members. Any optional Python parity
job should check out upstream Python `limpia` at a pinned commit in its own
workflow.

## Pre-release checklist

- [x] Push source to GitHub (`jpeckenpaugh/ldlt-limpia-rs`).
- [x] Publish `numrust 0.1.0` to crates.io from the `jpeckenpaugh/ldlt-numrust` repo (renamed from crate `ldlt-numrust`).
- [x] Use published `numrust 0.1.0` / `pacn 0.1.0` in manifests; publish `limpia 0.1.1`; yank old `ldlt-numrust 0.1.0` and `limpia 0.1.0`.
- [x] Add `version` requirements to internal path dependencies.
- [x] Dry-run package `limpia-pii-core` successfully.
- [x] Publish `limpia-pii-core`, then country packs, then `limpia` (`0.1.0`).
- [ ] Run `cargo fmt --all --check`, `cargo doc --workspace --no-deps`.
- [ ] Confirm README benchmark/eval snapshots match `docs/BENCHMARKS.md` and
      `docs/EVALS.md`.
- [ ] Add release notes/tag `v0.1.0`; preserve upstream attribution to Gonzalo
      Fuentes / upstream `limpia` and MIT `LICENSE`.
- [ ] Verify the CI badge URL in README matches the repository and Actions
      pass.
