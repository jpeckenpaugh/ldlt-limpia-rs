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
| `limpia-pii-bo` | context-gated CI, context-gated NIT, `+591` phones | `CI`, `NIT`, `PHONE` |
| `limpia-pii-ec` | checksum-validated cédula, natural-person RUC, `+593` phones | `CEDULA`, `RUC`, `PHONE` |
| `limpia-pii-py` | context-gated CI, checksum-validated RUC, `+595` phones | `CI`, `RUC`, `PHONE` |
| `limpia-pii-uy` | context-gated + checksum CI, 12-digit RUT, `+598` phones | `CI`, `RUT`, `PHONE` |
| `limpia-pii-ve` | `V`/`E`-prefixed or context-gated CI, checksum RIF, `+58` phones | `CI`, `RIF`, `PHONE` |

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

- Codes: `cl`, `br`, `ar`, `pe`, `co`, `bo`, `ec`, `py`, `uy`, `ve`
  (comma-separated, case-insensitive, whitespace trimmed).
- `all` expands to `cl,br,ar,pe,co,bo,ec,py,uy,ve` (all 10 countries);
  duplicates are removed preserving first-seen order.
- Empty or unknown lists fail with exit code 2 and a clear stderr error.
- Without `--pii`, the country list is validated but no PII step is added.

Example:

```sh
target/release/limpia run in.jsonl out.jsonl --no-quality --pii \
  --pii-countries all --report report.json
```

## Context-gated rules

Bare 7–10 digit identifiers without checksums are too collision-prone with
prices and dates. Argentine/Peruvian DNI, Colombian CC, Bolivian CI/NIT,
Paraguayan CI, and Uruguayan CI are therefore matched only with an immediate
explicit label such as `DNI`, `D.N.I.`, `Cédula`, `C.C.`, `CI`, `C.I.`, `NIT`,
or `Documento Nacional de Identidad`, allowing small gaps (`:`, `#`, `N°`,
`Nº`, whitespace). Venezuelan CI additionally accepts an explicit `V`/`E`
prefix without a label. Unlabelled numbers are left untouched.

## South American rule details

- **Bolivia (`bo`)**: CI is 7–8 plain or dot-grouped digits (`12.345.678`,
  `1.234.567`) gated on `CI`/`C.I.`/`Cédula`; NIT is 7–10 plain digits gated on
  `NIT` (no checksum or grouped form); phones are `+591`/`(+591)` plus 8
  national digits starting `2`–`4` (landline) or `6`/`7` (mobile).
- **Ecuador (`ec`)**: cédula is 10 digits (plain or `DDDDDDDDD-D`) validated
  with the official mod-10 algorithm, province `01`–`24`, and natural-person
  third digit `0`–`5`; RUC is the conservative 13-digit natural-person form
  (valid cédula + non-`000` 3-digit establishment suffix); phones are
  `+593`/`(+593)` plus 9 mobile digits starting `9` or 8 landline digits
  starting `2`–`7`. Company/public RUCs with other schemes are out of scope.
- **Paraguay (`py`)**: CI is 7–8 plain or dot-grouped digits gated on an
  explicit label; RUC is 7–9 digits (hyphenated `BASE-DV` or plain) validated
  with the DNIT modulo-11 check digit (weights 2–11), rejecting all-identical
  bases; phones are `+595`/`(+595)` plus 9 mobile digits starting `9` or 8
  landline digits starting `2`–`7`.
- **Uruguay (`uy`)**: CI is 7–8 digits plain or grouped, gated on a label and
  validated with the mod-10 weights `2,9,8,7,6,3,4`; RUT is 12 digits with
  prefix `01`–`22`, non-zero 6-digit sequence, `001` suffix, and DGI mod-11
  check digit, accepted plain or hyphen/dot-grouped (`21-100342-001-7`);
  phones are `+598`/`(+598)` plus 8 national digits starting `2`–`9`.
- **Venezuela (`ve`)**: CI accepts `V`/`E`-prefixed 6–9 digit forms
  (`V-12.345.678`, `E-1.234.567`) or context-labelled unprefixed forms, with
  RIF overlap disambiguated by context; RIF is `J`/`V`/`E`/`P`/`G` + 8 digits +
  SENIAT mod-11 check digit, plain or formatted (`J-07013380-5`); phones are
  `+58`/`(+58)` plus 10 national digits starting `2` (landline) or `4` (mobile).

## Overlap examples

- `RUC 20123456786` matches both a Peruvian RUC and an Argentine CUIL shape;
  the `RUC` label selects `<RUC>` instead of mislabeling it `<CUIL>`.
- A bare `20123456786` is ambiguous under `--pii-countries all` and is left
  untouched; selecting only `--pii-countries pe` scrubs it as `<RUC>`, and
  `--pii-countries ar` scrubs it as `<CUIL>`.
- Overlapping AR and PE `DNI` rules share the same tag, so a labelled number is
  replaced and counted once. Likewise BO, PY and VE labelled `CI` overlaps
  share the `CI` tag and count once.
- A labelled `Cédula 1710034065` overlaps both Ecuador's checksum-validated
  `CEDULA` rule and Colombia's context-gated `CC` rule. In `--pii-countries
  all` it is left untouched (precision-first) rather than mislabeled as `CC`;
  use `--pii-countries ec` or omit the ambiguous label to scrub it as
  `<CEDULA>`.

## Limitations

- Ambiguous unlabelled (or label-colliding) overlaps across countries are
  intentionally preserved (e.g. EC `CEDULA` vs CO `CC` for a labelled
  `Cédula`).
- Hints only disambiguate labels immediately preceding the span with supported
  gap tokens.
- AR CUIT/CUIL shares context hints; the emitted tag is decided by prefix.
- Names, street addresses, and local phone formats without country codes are
  out of scope.
- See [`EVALS.md`](EVALS.md) for full overlap policy, validation results and
  per-country test coverage.
