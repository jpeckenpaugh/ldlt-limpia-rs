# PII scrubbing

PII handling is a modular subsystem of the Rust port. The engine and generic
rules live in `crates/limpia-pii-core`; one crate exists per country:

| Crate | Identifier rules | Tag(s) |
|---|---|---|
| `limpia-pii-core` | email, IPv4 (with label context exclusions) | `EMAIL`, `IP` |
| `limpia-pii-cl` | Chilean RUT (mod-11 check digit), `+56` phones | `RUT`, `PHONE` |
| `limpia-pii-br` | CPF, CNPJ, `+55` phones | `CPF`, `CNPJ`, `PHONE` |
| `limpia-pii-ar` | CUIT/CUIL, context-gated DNI, `+54` phones | `CUIT`, `CUIL`, `DNI`, `PHONE` |
| `limpia-pii-pe` | RUC, context-gated DNI, `+51` phones | `RUC`, `DNI`, `PHONE` |
| `limpia-pii-co` | NIT, context-gated cédula, `+57` phones | `NIT`, `CC`, `PHONE` |

All crates are dependency-free, `#![forbid(unsafe_code)]`, and use hand-written
scanners rather than a regex crate, matching the Python implementation's
semantics.

## Rule engine

- Each rule implements `PiiRule`: `name()`, `phase()`, `tags()`,
  `find(text, &mut Vec<PiiMatch>)`, and optional `context_labels()`.
- Rules run in stable phase order: `Email → NationalId → Phone → Other → Ip`.
  Each phase sees the previous phase's replaced text, preserving legacy Chile
  behavior.
- Within a phase, all rules inspect the same text snapshot; candidate spans are
  validated, sorted deterministically, deduplicated, and grouped into
  overlapping clusters.
  - Non-overlapping clusters are all applied.
  - Same-tag overlaps are replaced/counted once.
  - Different-tag overlaps prefer the rule whose context label appears directly
    before the span; if still ambiguous, the span is left unchanged
    (precision-first).
- Replacement tags are `<<TAG>>`-style strings such as `<RUT>`; counters are
  reported per tag with deterministic sorting.

## CLI

`--pii` alone defaults to Chile + generic email/IP and remains byte-identical
to upstream Python `limpia`. Add `--pii-countries LIST`:

- Codes: `cl`, `br`, `ar`, `pe`, `co` (comma-separated, case-insensitive,
  whitespace trimmed).
- `all` expands to `cl,br,ar,pe,co`; duplicates are removed preserving
  first-seen order.
- Empty or unknown lists fail with exit code 2 and a clear stderr error.
- Without `--pii`, the country list is validated but no PII step is added.

Example:

```sh
target/release/limpia run in.jsonl out.jsonl --no-quality --pii \
  --pii-countries all --report report.json
```

## Context-gated rules

Bare 7–10 digit identifiers without checksums are too collision-prone with
prices and dates. Argentine/Peruvian DNI and Colombian CC are therefore matched
only with an immediate explicit label such as `DNI`, `D.N.I.`, `Cédula`,
`C.C.`, or `Documento Nacional de Identidad`, allowing small gaps (`:`, `#`,
`N°`, `Nº`, whitespace).

## Overlap examples

- `RUC 20123456786` matches both a Peruvian RUC and an Argentine CUIL shape;
  the `RUC` label selects `<RUC>` instead of mislabeling it `<CUIL>`.
- A bare `20123456786` is ambiguous under `--pii-countries all` and is left
  untouched; selecting only `--pii-countries pe` scrubs it as `<RUC>`, and
  `--pii-countries ar` scrubs it as `<CUIL>`.
- Overlapping AR and PE `DNI` rules share the same tag, so a labelled number is
  replaced and counted once.

## Limitations

- Ambiguous unlabelled overlaps across countries are intentionally preserved.
- Hints only disambiguate labels immediately preceding the span with supported
  gap tokens.
- AR CUIT/CUIL shares context hints; the emitted tag is decided by prefix.
- Names, street addresses, and local phone formats without country codes are
  out of scope.
- See [`EVALS.md`](EVALS.md) for full overlap policy, validation results and
  per-country test coverage.
