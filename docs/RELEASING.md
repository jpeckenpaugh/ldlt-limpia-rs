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

All workspace crates are published on crates.io at `0.1.0`/`0.1.3`:

- `limpia 0.1.3` (current CLI/library release; `limpia 0.1.1` also remains
  available; obsolete `limpia 0.1.0` is yanked)
- `limpia-pii-core 0.1.0`
- all 28 country packs `limpia-pii-{cl,br,ar,pe,co,bo,ec,py,uy,ve,mx,gt,hn,sv,ni,cr,pa,cu,do,es,pt,gq,ao,mz,gw,cv,st,tl} 0.1.0`
- noted dependencies: `numrust 0.1.0`, `pacn 0.1.0` (obsolete crate
  `ldlt-numrust 0.1.0` is yanked)

The release sequence is complete: `limpia-pii-core` → all country packs →
`limpia 0.1.3`. Future releases follow the same dependency order and can reuse
`scripts/publish_release.py` (update its target list/versions first; it skips
anything already present on crates.io).

## Resumable publish helper

`scripts/publish_release.py` publishes the country crates (`0.1.0`) and then
`limpia 0.1.3` in dependency order. It is a resumable release helper for future
releases as well; against the current published state it simply reports every
target as already published. It queries the crates.io API to skip any
crate/version already published, runs one `cargo publish -p <crate>` at a time,
and handles HTTP 429 rate limits. By default it stops on the first rate limit
and prints the exact UTC retry time and remaining plan; pass `--wait` to sleep
and continue automatically in the same run. Because crates.io allows a burst of
5 new crates then 1 new crate per 10 minutes, expect roughly 3 hours for all 23
new packs.

```sh
python3 scripts/publish_release.py          # stop on rate limit, print next retry time
python3 scripts/publish_release.py --wait   # sleep and continue unattended
```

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

- `README.md` — concise landing page (overview, quick start, benchmark/eval
  snapshot, documentation links, layout summary, status, license/attribution).
- `docs/USAGE.md` — full CLI reference, `config/default.toml`/Docker usage,
  PII country selection, gzip behavior, report format, and `limpia_version`
  parity note.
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

`.github/workflows/ci.yml` has three jobs:

- `test`: format check, `cargo test --workspace`, `cargo test --all-targets`,
  locked release build, and rustdoc.
- `parity`: checks out upstream Python `limpia` at pinned commit
  `e7066e577e06b6d7a9efc2d00c33fe855371540f`, sets up its venv, builds the
  Rust release binary, and runs `scripts/parity_check.py --with-corpus` to
  compare sample configs, flag mode, dedup, Python gzip input, and the
  generated 6,009-doc corpus byte-for-byte.

`numrust` and `pacn` resolve from crates.io; only workspace PII crates remain
local path members. The `Dockerfile` builds the release CLI in a multi-stage
`rust:1.99-bookworm` image and runs as a non-root user on `debian:bookworm-slim`
with `/app/config/default.toml` and `/app/examples` bundled.

## Pre-release checklist

- [x] Push source to GitHub (`jpeckenpaugh/ldlt-limpia-rs`).
- [x] Publish `numrust 0.1.0` to crates.io from the `jpeckenpaugh/ldlt-numrust` repo (renamed from crate `ldlt-numrust`).
- [x] Use published `numrust 0.1.0` / `pacn 0.1.0` in manifests; publish `limpia 0.1.1`; yank old `ldlt-numrust 0.1.0` and `limpia 0.1.0`.
- [x] Add `version` requirements to internal path dependencies.
- [x] Dry-run package `limpia-pii-core` successfully.
- [x] Publish all workspace crates: `limpia-pii-core 0.1.0`, all 28 country
      packs `0.1.0`, and `limpia 0.1.3` (with `numrust 0.1.0` and `pacn 0.1.0`).
- [x] Run `cargo fmt --all --check`, `cargo test --workspace`,
      `cargo doc --workspace --no-deps` (CI green on `main`, with parity job).
- [x] Confirm README benchmark/eval snapshots match `docs/BENCHMARKS.md` and
      `docs/EVALS.md` after the docs sync.
- [ ] Tag the GitHub release `v0.1.3`; preserve upstream attribution to
      Gonzalo Fuentes / upstream `limpia` and MIT `LICENSE`.
- [x] Verify the CI badge URL in README matches the repository and Actions
      pass.
