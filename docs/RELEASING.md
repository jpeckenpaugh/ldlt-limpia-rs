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
`numrust 0.1.0`) plus `limpia-pii-core 0.1.0` and the five original South
American packs `limpia-pii-{cl,br,ar,pe,co} 0.1.0`. The old `ldlt-numrust
0.1.0` and `limpia 0.1.0` releases are yanked in favor of the
renamed/re-published versions. (Verified against the crates.io API at
integration time: `cl/br/ar/pe/co` are published at `0.1.0`; `bo/ec/py/uy/ve`
and the 18 new packs do not yet exist on crates.io.)

Unpublished / in-repo at version `0.1.0`:

- `limpia-pii-{bo,ec,py,uy,ve}` (the remaining five South American packs from
  the 0.1.2 cycle, still unpublished).
- `limpia-pii-{mx,gt,hn,sv,ni,cr,pa,cu,do}` (Mexico, Guatemala, Honduras,
  El Salvador, Nicaragua, Costa Rica, Panama, Cuba, Dominican Republic).
- `limpia-pii-{es,pt,gq}` (Spain, Portugal, Equatorial Guinea).
- `limpia-pii-{ao,mz,gw,cv,st,tl}` (Angola, Mozambique, Guinea-Bissau,
  Cabo Verde, Sao Tome and Principe, Timor-Leste).

That is 23 unpublished country crates at `0.1.0` in addition to the five
already published (`cl,br,ar,pe,co`), for all 28 country packs total. The CLI
and library `limpia 0.1.3` is unreleased (supersedes the in-repo 0.1.2
version, which was never published; it wires in all 28 country packs via
path+version dependencies).

Publish order when releasing 0.1.3: `limpia-pii-core 0.1.0` (already
published) -> publish the 23 unpublished country crates at `0.1.0` in dependency
order (they only depend on `limpia-pii-core 0.1.0`; for example
`limpia-pii-{bo,ec,py,uy,ve,mx,gt,hn,sv,ni,cr,pa,cu,do,es,pt,gq,ao,mz,gw,cv,st,tl}`)
-> publish `limpia 0.1.3`. Do not publish `limpia 0.1.3` before all 23 new
country crates are available on crates.io. The five already-published packs
(`cl,br,ar,pe,co` at `0.1.0`) need no republish unless their code changes.

## Resumable publish helper

`scripts/publish_release.py` publishes the 23 unpublished country crates
(`0.1.0`) and then `limpia 0.1.3`. It queries the crates.io API to skip any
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
- `docs/USAGE.md` — full CLI reference, PII country selection, gzip behavior,
  report format, and `limpia_version` parity note.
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
- [x] Published baseline on crates.io: `limpia-pii-core 0.1.0`,
      `limpia-pii-{cl,br,ar,pe,co} 0.1.0`, and `limpia 0.1.1` (with
      `numrust 0.1.0` and `pacn 0.1.0`).
- [x] Run `cargo fmt --all --check`, `cargo doc --workspace --no-deps` (CI
      green on `main`).
- [x] Confirm README benchmark/eval snapshots match `docs/BENCHMARKS.md` and
      `docs/EVALS.md` after the docs sync.
- [ ] Publish the 23 unpublished `limpia-pii-* 0.1.0` country crates before
      publishing `limpia 0.1.3` (see dependency status above).
- [ ] Tag the GitHub release after publishing `limpia 0.1.3`; preserve upstream
      attribution to Gonzalo Fuentes / upstream `limpia` and MIT `LICENSE`.
- [x] Verify the CI badge URL in README matches the repository and Actions
      pass.
