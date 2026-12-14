# PII scrubbing

PII handling is a modular subsystem of the Rust port. The engine and generic
rules live in `crates/limpia-pii-core`; one crate exists per country, covering
all 28 sovereign Spanish- and Portuguese-speaking countries. Optional
non-sovereign territories (Puerto Rico, Macau) are not covered.

| Crate | Region | Identifier rules | Tag(s) |
|---|---|---|---|
| `limpia-pii-core` | — | email, IPv4 (with label context exclusions) | `EMAIL`, `IP` |
| `limpia-pii-cl` | South America | Chilean RUT (mod-11 check digit), `+56` phones | `RUT`, `PHONE` |
| `limpia-pii-br` | South America | CPF, CNPJ, `+55` phones | `CPF`, `CNPJ`, `PHONE` |
| `limpia-pii-ar` | South America | CUIT/CUIL, context-gated DNI, `+54` phones | `CUIT`, `CUIL`, `DNI`, `PHONE` |
| `limpia-pii-pe` | South America | RUC, context-gated DNI, `+51` phones | `RUC`, `DNI`, `PHONE` |
| `limpia-pii-co` | South America | NIT, context-gated cédula, `+57` phones | `NIT`, `CC`, `PHONE` |
| `limpia-pii-bo` | South America | context-gated CI, context-gated NIT, `+591` phones | `CI`, `NIT`, `PHONE` |
| `limpia-pii-ec` | South America | checksum-validated cédula, natural-person RUC, `+593` phones | `CEDULA`, `RUC`, `PHONE` |
| `limpia-pii-py` | South America | context-gated CI, checksum-validated RUC, `+595` phones | `CI`, `RUC`, `PHONE` |
| `limpia-pii-uy` | South America | context-gated + checksum CI, 12-digit RUT, `+598` phones | `CI`, `RUT`, `PHONE` |
| `limpia-pii-ve` | South America | `V`/`E`-prefixed or context-gated CI, checksum RIF, `+58` phones | `CI`, `RIF`, `PHONE` |
| `limpia-pii-mx` | Central/North America | CURP (mod-10 check), RFC (SAT mod-11 check; generic `XAXX`/`XEXX` recognized), `+52` phones | `CURP`, `RFC`, `PHONE` |
| `limpia-pii-gt` | Central/North America | DPI/CUI (13 digits, community mod-11 check), NIT (SAT mod-11 check char), `+502` phones | `DPI`, `NIT`, `PHONE` |
| `limpia-pii-hn` | Central/North America | context-gated DNI, context-gated RTN, `+504` phones | `DNI`, `RTN`, `PHONE` |
| `limpia-pii-sv` | Central/North America | DUI (RNPN mod-10 check), NIT (DGII mod-11 check), `+503` phones | `DUI`, `NIT`, `PHONE` |
| `limpia-pii-ni` | Central/North America | context-gated CI, RUC (letter-prefix unlabelled; cédula-style label-gated), `+505` phones | `CI`, `RUC`, `PHONE` |
| `limpia-pii-cr` | Central/North America | CI (hyphenated unlabelled; plain label-gated), context-gated DIMEX, `+506` phones | `CI`, `DIMEX`, `PHONE` |
| `limpia-pii-pa` | Central/North America | CI (hyphenated unlabelled; plain label-gated), context-gated RUC, `+507` phones | `CI`, `RUC`, `PHONE` |
| `limpia-pii-cu` | Caribbean | context-gated CI (calendar-date/century validated), `+53` phones | `CI`, `PHONE` |
| `limpia-pii-do` | Caribbean | CEDULA (Luhn mod-10), RNC (DGII mod-11), `+1 809/829/849` phones | `CEDULA`, `RNC`, `PHONE` |
| `limpia-pii-es` | Europe | DNI (mod-23 letter), NIE (mod-23 letter), CIF (AEAT mod-10), `+34` phones | `DNI`, `NIE`, `CIF`, `PHONE` |
| `limpia-pii-pt` | Europe | NIF (mod-11 check), context-gated CC, `+351` phones | `NIF`, `CC`, `PHONE` |
| `limpia-pii-gq` | Africa | context-gated DNI, context-gated NIF, `+240` phones | `DNI`, `NIF`, `PHONE` |
| `limpia-pii-ao` | Lusophone Africa | BI (strict 14-char structure, unlabelled), context-gated NIF, `+244` phones | `BI`, `NIF`, `PHONE` |
| `limpia-pii-mz` | Lusophone Africa | context-gated BI, context-gated NUIT, `+258` phones | `BI`, `NUIT`, `PHONE` |
| `limpia-pii-gw` | Lusophone Africa | context-gated BI, context-gated NIF, `+245` phones | `BI`, `NIF`, `PHONE` |
| `limpia-pii-cv` | Lusophone Africa | context-gated BI/CNI, context-gated NIF, `+238` phones | `BI`, `NIF`, `PHONE` |
| `limpia-pii-st` | Lusophone Africa | context-gated BI, context-gated NIF, `+239` phones | `BI`, `NIF`, `PHONE` |
| `limpia-pii-tl` | Lusophone Asia | context-gated BI, context-gated NIF/TIN, `+670` mobile phones | `BI`, `NIF`, `PHONE` |

All crates are dependency-free, `#![forbid(unsafe_code)]`, and use hand-written
scanners rather than a regex crate, matching the Python implementation's
semantics. Emitted tags across the workspace are `EMAIL`, `IP`, `PHONE` plus
`RUT`, `CPF`, `CNPJ`, `CUIT`, `CUIL`, `DNI`, `RUC`, `NIT`, `CC`, `CI`,
`CEDULA`, `RIF`, `CURP`, `RFC`, `DPI`, `RTN`, `DUI`, `DIMEX`, `RNC`, `NIE`,
`CIF`, `NIF`, `NUIT`, and `BI`.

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

- Codes (all 28, comma-separated, case-insensitive, whitespace trimmed):
  `cl, br, ar, pe, co, bo, ec, py, uy, ve, mx, gt, hn, sv, ni, cr, pa, cu, do,
  es, pt, gq, ao, mz, gw, cv, st, tl`.
- `all` expands to all 28 in that canonical order (existing 10 South American
  packs first, then the 18 new packs); duplicates are removed preserving
  first-seen order.
- Empty or unknown lists fail with exit code 2 and a clear stderr error.
- Without `--pii`, the country list is validated but no PII step is added.

Example:

```sh
target/release/limpia run in.jsonl out.jsonl --no-quality --pii \
  --pii-countries all --report report.json
```

## Context-gated rules

Bare short numeric identifiers without verifiable checksums are too
collision-prone with prices and dates. Context-gated rules require an immediate
explicit label such as `DNI`, `D.N.I.`, `Cédula`, `C.C.`, `CI`, `C.I.`,
`NIT`, `RUC`, `RTN`, `BI`, `NIF`, `NUIT`, `CC`, `Cartão de Cidadão`, or
`Documento Nacional de Identidad`, allowing small gaps (`:`, `#`, `N°`, `Nº`,
whitespace). The new context-gated packs are:

- **Honduras (`hn`)**: `DNI` (13 digits plain or `4-4-5` grouped) and `RTN`
  (14 digits plain or `4-4-6` grouped) require explicit labels; no reliable
  public checksum is documented.
- **Nicaragua (`ni`)**: cédula (13 plain digits, `XXX-XXXXXX-XXXX`, optional
  trailing check letter) requires a `CI`/`Cédula` label because the check
  letter/municipality tables are unofficial. RUC accepts the unlabelled
  `J`/`N`/`R`/`E` + 13-digit form; the cédula-based 14-character form requires
  a `RUC` label.
- **Costa Rica (`cr`)**: hyphenated `X-XXXX-XXXX` cédula is accepted
  unlabelled; plain 9-digit cédula requires `CI`/`Cédula`. DIMEX (11–12 digits)
  always requires `DIMEX`, `Residencia`, `Residente`, `Cédula de Residencia`, or
  `Documento de Identidad Migratorio`.
- **Panama (`pa`)**: canonical hyphenated cédula (`8-123-4567`) is accepted
  unlabelled; plain 7–10 digit cédula and all RUC forms require explicit
  `CI`/`Cédula` or `RUC` labels respectively (no unverified DGI checksum).
- **Cuba (`cu`)**: 11-digit CI validates an encoded calendar date and century
  code but no control digit is published, so it is label-gated; a Cuban NIT
  rule is intentionally omitted due to weak public format documentation.
- **Equatorial Guinea (`gq`)**: DNI (8–10 digits) and NIF (8–12 alphanumeric
  characters with at least one digit) are format-only and label-gated.
- **Portugal (`pt`)**: CC (`12345678 9 ZZ4` / `123456789ZZ4`) is format-only
  and requires `CC`/`Cartão de Cidadão`; the NIF checksum is validated.
- **Angola (`ao`)**: BI's strict 14-character structure (9 digits + 2 uppercase
  letters + 3 digits) is matched unlabelled; NIF requires a `NIF` label (10
  digits, or the same BI structure labelled `NIF` because a citizen's NIF is
  their BI number).
- **Mozambique (`mz`)**: BI (12 digits + uppercase letter, or 13 digits) and
  NUIT (9 digits plain or `NNN NNN NNN`) are label-gated; no unverified
  checksum is invented.
- **Guinea-Bissau (`gw`)**, **Cabo Verde (`cv`)**, **Sao Tome and Principe
  (`st`)**, **Timor-Leste (`tl`)**: BI and NIF rules are all label- and
  format-gated with no invented checksum. Accepted BI shapes: GN 9 digits; CV
  13-character CNI `YYYYMMDDSAAAC` (`F`/`M`) or legacy 9 digits; ST 5–9 digits;
  TL 9–12 digits. NIF shapes: GN 9 digits; CV 9 digits (plain or `XXX XXX XXX`);
  ST 9 digits; TL 7–8 digits.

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

## Central/North America and Caribbean rule details

- **Mexico (`mx`)**: CURP is 18 characters validated for structure (initials,
  birth date, sex, state, internal consonants, homoclave/century) and the
  RENAP mod-10 check digit. RFC is 12 or 13 characters plain or grouped
  (`XXXX ###### XXX` / `XXX-######-XXX`), validated for date and SAT mod-11
  check digit; the two generic SAT RFCs (`XAXX010101000`, `XEXX010101000`) are
  recognized. Phones are `+52`/`(+52)` plus exactly 10 national digits starting
  `2`–`9`.
- **Guatemala (`gt`)**: DPI/CUI is 13 digits (8-digit correlative + check digit
  + 2-digit department `01`–`22` + 2-digit municipality), plain or `4-5-4`
  grouped, using the community RENAP mod-11 check algorithm (no official RENAP
  verifier is published). NIT uses the SAT mod-11 check character (`0`–`9` or
  `K`) on 7–10 digit bodies (shorter legacy FEL bodies excluded for precision).
  Phones are `+502`/`(+502)` plus 8 national digits starting `2`–`7`.
- **El Salvador (`sv`)**: DUI is 9 digits (`12345678-4` or plain) with the RNPN
  mod-10 check; NIT is 14 digits (`0614-050707-104-8` or plain) with the DGII
  mod-11 check (two correlative branches, first digit `0`/`1`/`9`). Phones are
  `+503`/`(+503)` plus 8 national digits starting `2`–`7`. A 9-digit DUI used as
  a natural-person NIT is emitted as `DUI`; checksums verify mathematical
  consistency, not issuance.
- **Dominican Republic (`do`)**: cédula is 11 digits formatted
  `001-1234567-3` or plain with the Luhn mod-10 check (all-identical strings
  rejected); RNC is 9 digits formatted `1-01-85014-2` or plain with the DGII
  mod-11 check and remainder 0/1 special cases. Phones are `+1`/`(+1)` + 10
  NANP digits whose area code is `809`, `829`, or `849`. Historic genuine
  checksum exceptions are intentionally left untouched (false negatives over
  false positives).

## Europe rule details

- **Spain (`es`)**: DNI is 8 digits + official mod-23 letter (plain,
  dot-grouped, or one `-`/space before the letter); NIE is `X`/`Y`/`Z` + 7
  digits + mod-23 letter (legacy leading-zero form excluded); CIF is a
  legal-entity key (`A`–`H`, `J`, `N`, `P`–`S`, `U`–`W`) + 7 digits + AEAT
  mod-10 control character (natural-person `K`/`L`/`M`/`X`/`Y`/`Z` excluded).
  Phones are `+34`/`(+34)` plus exactly 9 national digits starting `6`–`9`.
- **Portugal (`pt`)**: NIF is 9 digits (plain or consistently grouped
  `123 456 789` / `123.456.789` / `123-456-789`) with the mod-11 check, valid
  prefixes `1,2,3,5,6,7,8,9` and non-resident `45`; CC is context-gated (no
  checksum). Phones are `+351`/`(+351)` plus 9 national digits starting `2`/`3`
  (landline) or `9` (mobile).

## Lusophone Africa and Asia rule details

- **Angola (`ao`)**: BI is 14 characters (9 digits + 2 uppercase ASCII letters
  + 3 digits), accepted unlabelled on strict structure; NIF is label-gated
  (10 digits, or the BI structure tagged `NIF` under a `NIF` label). Phones are
  `+244`/`(+244)` plus 9 national digits starting `2` (landline) or `9`
  (mobile).
- **Mozambique (`mz`)**: BI is label-gated 12 digits + uppercase letter or 13
  digits; NUIT is label-gated 9 digits plain or `NNN NNN NNN`. Phones are
  `+258`/`(+258)` plus 9 national digits starting `2` (landline) or `8`
  (mobile).
- **Guinea-Bissau (`gw`)**: BI/NIF are label-gated 9 digits. Phones are
  `+245`/`(+245)` plus either 9 national digits starting `4`/`9` or legacy
  7-digit numbers starting `3`–`7`/`9`.
- **Cabo Verde (`cv`)**: BI/CNI is label-gated 13-character `YYYYMMDDSAAAC`
  (`F`/`M` sex marker) or legacy 9 digits; NIF is label-gated 9 digits plain or
  `XXX XXX XXX`. Phones are `+238`/`(+238)` plus exactly 7 national digits.
- **Sao Tome and Principe (`st`)**: BI is label-gated 5–9 digits; NIF is
  label-gated 9 digits. Phones are `+239`/`(+239)` plus exactly 7 national
  digits.
- **Timor-Leste (`tl`)**: BI is label-gated 9–12 digits; NIF/TIN is
  label-gated 7 or 8 digits. Phones are `+670`/`(+670)` plus exactly 8 national
  digits (mobile); 7-digit fixed lines are intentionally out of scope.

## Overlap examples

- `RUC 20123456786` matches both a Peruvian RUC and an Argentine CUIL shape;
  the `RUC` label selects `<RUC>` instead of mislabeling it `<CUIL>`.
- A bare `20123456786` is ambiguous under `--pii-countries all` and is left
  untouched; selecting only `--pii-countries pe` scrubs it as `<RUC>`, and
  `--pii-countries ar` scrubs it as `<CUIL>`.
- Overlapping AR and PE `DNI` rules share the same tag, so a labelled number is
  replaced and counted once. Likewise BO, PY and VE labelled `CI` overlaps
  share the `CI` tag and count once.
- A labelled `Cédula 1710034065` overlaps Ecuador's checksum-validated
  `CEDULA` rule, Colombia's context-gated `CC` rule, and Panama's plain `CI`
  rule. In `--pii-countries all` it is left untouched (precision-first) rather
  than mislabeled; use `--pii-countries ec` or omit the ambiguous label to
  scrub it as `<CEDULA>`.
- `Cédula 12345678` matches GQ `DNI`, PA `CI`, and CO `CC` with shared
  `Cédula` hints, so `all` leaves it untouched; single-country
  `gq`/`pa`/`co` scrubs it as `<DNI>`/`<CI>`/`<CC>` respectively.
- `Cédula 1234567890101` overlaps HN `DNI`, GT `DPI`, and NI `CI` (all with
  shared `Cédula` labels); `all` leaves it untouched, while an explicit
  `DNI 1234567890101` disambiguates HN `DNI` from GT `DPI` and scrubs as
  `<DNI>`.
- CR and PA share the `CI` tag for `X-XXXX-XXXX` cédulas, so
  `Cédula 1-1234-5678` is scrubbed once as `<CI>` in all-mode.
- NIF labels are shared by PT/GQ/AO/GW/CV/ST/TL and all emit the same `NIF`
  tag, so overlapping 9-digit NIFs count once; BI overlaps across GW/CV/ST/TL
  likewise share the `BI` tag and count once.

## Limitations

- Ambiguous unlabelled (or label-colliding) overlaps across countries are
  intentionally preserved (e.g. `Cédula` collisions between EC `CEDULA`, CO
  `CC`, GQ/HN `DNI`, PA/CR/NI `CI`, and GT `DPI`).
- Hints only disambiguate labels immediately preceding the span with supported
  gap tokens.
- AR CUIT/CUIL shares context hints; the emitted tag is decided by prefix.
- Phone rules require the international country code prefix; national-only
  local formats, names, and street addresses are out of scope.
- Checksum-validated identifiers verify mathematical consistency only, not
  that an identifier was actually issued. Several new packs intentionally omit
  checksums where no authoritative public algorithm exists and are context-
  gated instead.
- Some documented exceptions/scopes remain out of bounds: Ecuador
  company/public RUCs, Costa Rican cédula jurídica/NITE, Cuban NIT, legacy
  shorter Guatemalan NIT bodies, legacy leading-zero Spanish NIE, Timor-Leste
  7-digit fixed lines, and historic genuine Dominican checksum exceptions.
- See [`EVALS.md`](EVALS.md) for full overlap policy, validation results and
  per-country test coverage.
