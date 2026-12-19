# Changelog

All notable changes to the `corim` and `corim-macros` crates are documented
in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [SemVer](https://semver.org/spec/v2.0.0.html)
with an explicit compatibility policy: 0.2.x may include breaking source and
wire changes while pre-1.0; only the 0.1.x maintenance line guarantees backward
compatibility.

## [Unreleased]

### Encoding compatibility notice (0.2.x)

New CBOR output now uses RFC 8949 §4.2.1 core deterministic encoding:
lexicographic encoded-key ordering (not length-first) and the shortest exact
float width. Signed zero and the integer/float distinction are retained.
Binary64 NaN identity remains binary64 per the explicit §4.2.2 policy.
This intentionally changes some newly encoded bytes within 0.2.x; only 0.1.x
has a backward-compatibility commitment. Decoding still accepts non-preferred
CBOR, and original protected-header/payload byte strings are never normalized
when verifying or re-encoding existing signed envelopes.

### Fixed

- Direct `Value` bridges share preferred float-width selection with the encoder
  when checking wire-size limits. Compact-float trees at the exact input limit
  no longer reject due to binary64 overcounting; one-byte-over inputs still fail.
- Make `CoseX509` private with `single` and checked `chain` factories.
  Every value has a mandatory first certificate; `end_entity()` is infallible.
  Enum construction/pattern matching and the short-lived optional leaf API
  must migrate. Raw header boundaries still reject invalid certificate arrays.
- Enforce `deny.toml` in CI with pinned cargo-deny 0.19.0 and Rust 1.99.0.
  Update the locked serde_json version to 1.0.157 to resolve existing advisories,
  without adding ignores. Independent CI gates now enforce `--locked`.
- Enforce RFC 9360 §2 `COSE_X509` cardinality for `x5chain` and `x5bag`
  in protected and unprotected Sign1/Sign headers. Arrays with fewer than two
  certificates reject on decode/validation; use `CoseX509::single` for one.
  The checked private representation eliminates manually constructed empty
  chains instead of relying on downstream serialization checks.
- Expose `CoseX509::from_value` for checked certificate discovery from raw
  unprotected header values. Certificates remain opaque; decoding does not
  authenticate signatures or validate certificate trust.

### Changed

- Upgrade the base wire model to draft-ietf-rats-corim-12. Add COSE_Sign
  multi-signature envelopes (tag 98) alongside unchanged Sign1-specific APIs.
  Generic document outcomes now expose `SignedEnvelope::Sign1` / `Sign`;
  callers must handle both variants.
- Replace the growing `FlagsMap` struct with a typed `Flag`-keyed map and
  `get`/`insert`/`remove`/`iter` accessors. Preserve all extension flag paths
  and reject unknown required flags in core/first-party comparisons instead of
  allowing them to disappear during decoding. Known wire encodings are unchanged.
  Rust field/literal construction must migrate to the map API.
- Replace editor-draft `number` / `NumberMatcher` with `integer` /
  `IntegerMatcher` at key 17 and `float` / `FloatMatcher` at key 20. Numeric
  domains never cross-match; mixed-domain wire data at key 17 is rejected.
  Reject NaN, infinite float-range bounds, all-null ranges and reversed bounds,
  including the existing integer-range field. Range/set matchers are restricted
  to conditions rather than assertions.
- Apply attribute-path containment for measurement matching, including missing
  flag attributes and unknown-extension comparison rules. Preserve optional
  tag-version absence rather than assigning a draft-12 protocol default.
- Validate all multi-signature headers/windows with shared resource budgets,
  exact framing and original protected bytes. First-signature creator identity
  and algorithm agree with the body; no missing-header inheritance is assumed.
  Add the external-signing multi-signature builder and RFC 9052 `Signature` TBS.
  Cryptographic verification and creator-authority policy remain caller-owned.
- CLI validation, diagnostics, EDN, readable/lossless conversion, generation,
  baseline comparison and extraction support both signed formats. Reports and
  comparisons include secondary signer headers; `extract --header
  --signature-index N` selects an indexed signature header. Readable commented
  authoring and lossless raw-envelope preservation retain separate contracts.
  CLI `sign prepare/finalize` continues to create Sign1 envelopes; multi-signature
  signing is available through the library builder.

### Fixed

- Conditional-endorsement conditions validate complete measurements, including
  nonempty digest lists, while retaining valid condition matchers.
- Non-aborting diagnostics report typed measurement decoding failures
  (including malformed flags) and continue inspecting subsequent measurements,
  rather than silently treating rejected typed data as diagnostically valid.

## [0.2.1] — 2026-10-23

**Crates:** `corim` and `corim-macros` v0.2.1. `corim-cli` follows the
workspace version but is not published. Consumer MSRV remains Rust 1.85.

### Migration notice

**This release intentionally includes source-breaking changes despite its patch
version.** Applications upgrading from 0.2.0 must review the following changes:

- Handle the `Result` returned by `baseline::compare`, `compare_headers`, and
  `match_reference_values_with_profile`. Update custom `Profile` validation
  hooks to return diagnostic results.
- Read decoded protected headers through `protected()` and original bytes
  through `protected_header_bytes()`. Use `CoseSign1Corim::from_parts` or the
  signing builder instead of constructing or editing independent header fields.
- Construct `MeasurementValuesMap`, `ProtectedCorimHeaderMap`, and `CwtClaims`
  through defaults, constructors, or builders, then assign fields; external
  struct literals are no longer supported.
- Use `CoseLabel` keys for protected-header extensions, `ClaimKey` keys for
  `CwtClaims::extra`, and `NumericDate` for CWT expiration/not-before fields.
  Existing integer builder calls still work.
- Handle CLI exit **4** for incomplete validation; baseline mismatch retains
  exit **3** precedence. Partial generation and validated extraction do not
  write output.
- Library JSON and CBOR-valued report fields now use the typed lossless codec.
  Readable, commented CLI templates remain the default; use
  `convert --lossless` explicitly for raw interchange.
- URI fields now encode with CBOR tag 32. Legacy bare-text URIs still decode,
  and original signed protected bytes are preserved.

The separate 0.1.4 maintenance release preserves the existing 0.1 public types
and normal wire output; it does not adopt these source/API changes.

### Changed

- **Explicit document-validation coverage.** `document::validate` handles
  signed/unsigned inputs with one parser budget and a `ValidationContext`.
  Read-only outcomes report time checks, registered-profile checks, unknown tag
  content and document-level compatibility forms. Existing validation functions
  retain their compatibility contracts. No API authenticates signatures.
  CLI partial validation now exits **4**, including skipped clocks and unknown
  profiles. Generation and `extract --validate` refuse partial output before
  writing; baseline mismatch remains exit **3** even when coverage is partial.
- **Protected-header ownership.** Decoded envelopes expose `protected()` and
  `protected_header_bytes()` instead of independently mutable public fields.
  `CoseSign1Corim::from_parts` derives the decoded header from original bytes;
  signing builders remain the path for new protected headers.
- **Distinct authoring and interchange JSON.** Readable named-field templates,
  decoded CoMID content, profile aliases and `$comment` / `"//"` annotations
  remain the default authoring interface. Shipped templates retain their
  original commented form. `convert --lossless`, library JSON helpers and
  CBOR-valued report fields use a strict typed-tree codec preserving integer
  ranges, every float bit, byte-string identity, tags and map-entry pairs.
  Generation and JSON baselines recognize either format without parser
  fallback; mixed forms are errors. Lossless conversion retains full signed
  envelopes; readable signed conversion projects the unsigned payload with
  informational header metadata. Both paths retain bounded parsing/output and
  document validation safeguards. Ordinary report metadata stays native JSON.
- **Wire-model evolution.** `MeasurementValuesMap`,
  `ProtectedCorimHeaderMap` and `CwtClaims` are non-exhaustive. Construct them
  through defaults/constructors/builders rather than external struct literals.
  Exact numeric comparison is shared below timestamp and measurement domains.
- **One baseline comparison interpretation.** Exact reservation and reported
  differences use a single private prepared projection, preserving typed
  identity, multiset, float-bit and ordered-series rules without a generic DSL.
- **Reproducible release packaging.** Release gates use locked dependencies
  and pinned Rust/Cargo; verified archives and checksums are retained before
  authentication. Publication still requires exact archive-checksum agreement
  and detects repackaging drift.

### Fixed

- **Lossless protected-header comparison and reporting.** Text COSE labels
  and fractional CWT `exp` / `nbf` values now survive decoding and re-encoding,
  so baseline comparisons no longer silently report a match after they change.
  Protected-header bytes remain unchanged for signature verification.
  **Source compatibility:** `ProtectedCorimHeaderMap::extra` now uses
  `CoseLabel` (`Int` / `Text`) keys, and `CwtClaims::exp` / `nbf` now use
  `NumericDate` (`Int` / `Float`). Existing integer builder calls remain valid;
  direct field assignments and map access must use `.into()` or typed variants.
  CLI JSON header/CWT extensions use lossless map nodes, preventing same-looking
  integer and text labels from colliding.
- **Nested CBOR map keys caused exponential re-encoding work.** The encoder
  now writes the key bytes already cached for sorting instead of recursively
  encoding each key twice. This also protects baseline header and payload
  conversions. Encoded bytes and the existing map-key ordering are unchanged.
- **CLI validation could report success for invalid or incomplete documents.**
  `validate` now reuses library validation for signed/unsigned inputs and
  baselines, including CoTL and registered-profile checks. Invalid attached
  payloads, expired signed headers, detached envelopes and hash-only documents
  cannot report ordinary validation success. JSON failures are structured.
  `--skip-expiry` remains available as explicit partial validation:
  runs exit 4 with `valid: null` and `time_validated: false`; structural and
  profile failures still exit 2. Inspection commands retain their behavior.
  Empty documents exit 2; input and baseline filesystem failures exit 1, with
  JSON errors preserved. CoSWID-only and CoTL-only documents are supported;
  the additive `decode_and_validate_document_at_with_limits` API validates
  them without changing legacy APIs' CoMID prerequisite. Present-null validity
  fields are rejected before typed decoding, including with `--skip-expiry`.
  JSON template conversion also rejects malformed present timestamps rather
  than silently omitting them. Baseline comparisons containing unsupported
  non-CoMID tags now exit 2 instead of claiming a match for unexamined content;
  ordinary tag-only validation remains supported. Oversized target input exits
  2, consistently with oversized baselines; inspection exit codes are unchanged.
- **Reference-value appraisal accepted partial matches and returned reference
  constraints as evidence.** Core and profile-aware matching now require every
  reference measurement to match within a single evidence claim, then return
  that claim's complete measurement list in evidence order. Exact SVN conditions
  no longer match minimum-SVN evidence; minimum-to-minimum SVN comparisons use
  equality, per draft-ietf-rats-corim-11 §8.2.4.4.5.3. Public signatures and
  types are unchanged, but callers receive corrected matching results.
- **CoRIM `uri` values used a nonconformant bare-text encoding.** Profile
  identifiers, locator hrefs, signer URIs, and entity registration IDs now
  encode as `#6.32(tstr)` per RFC 8610 Appendix D. Decoders continue to accept
  legacy bare text emitted by older versions, and `--diagnose` reports legacy
  bare profile identifiers as warnings. This changes the encoded bytes of
  documents containing URI values.
- **Azure profile failed to compile without `std`.** The `profile-azure`
  feature now imports `String` through the crate's `alloc` prelude. CI
  checks every first-party profile combination without default features
  on Rust 1.85, stable, and nightly.
- **Ambiguous duplicate map keys.** Schema maps now reject repeated
  integer/text labels instead of silently overwriting values, including
  skipped extension keys, optional null fields, integrity-register IDs,
  and COSE header maps. Metadata and CoSWID duplicates cannot become
  successful opaque fallbacks. Generic `Value` decoding still preserves
  every pair for inspection.
- **Typed/extension serialization collisions.** Generated map serializers
  and CWT claim serializers reject extension keys reserved for modeled
  fields. Protected headers reject extras that collide with emitted
  fields, while retaining existing raw-metadata compatibility behavior.
- **Narrow flat-CWT compatibility exception.** Protected-header decoding
  permits exactly one of each disjoint pair, in either order: key 1
  integer algorithm/text issuer; key 2 array crit/text subject; key 4
  byte-string kid/numeric expiry; key 5 byte-string IV/numeric not-before.
  Repeated roles, int/float time duplicates, other mixtures, and third
  occurrences are rejected. This is a decode-only legacy exception, not
  standard-compliant CBOR. Typed header serialization uses nested CWT
  claims; envelope re-encoding still preserves original protected bytes.
- **CBOR input-triggered panics.** Byte/text strings with overflowing
  declared lengths now return a decode error, and map keys containing
  integers outside the CBOR range return an encode error instead of
  panicking. Valid encodings and public API signatures are unchanged.
- **Baseline comparison skipped CoRIM and CoMID metadata.** `compare`
  only looked at `profile`, `corim-id`, and the triples, so a changed
  `rim-validity`, `entities`, or `dependent-rims`, or a changed CoMID
  `tag-version` / `language` / `entities` / `linked-tags`, was silently
  omitted from the report — despite the docs claiming validity and
  entities were reported. These are now compared and surfaced as value
  differences (they legitimately change when a document is re-issued;
  `tag-version` in particular is bumped on every re-issue).
- **`--baseline` text output flooded the terminal.** A differing
  `x5chain` printed the full certificate hex (~10 KB). Long values are
  now elided in the text report; `--format json` still carries them in
  full.
- **Baseline comparison skipped TCG bare-tag CoMIDs.** Supported bare
  byte-string entries now use the same compatibility-aware CoMID decoder
  as other consumers, so digest and structural changes are reported
  instead of silently treating both documents as identical.

### Added

- **Fallible, identity-aware baseline comparison.** `baseline::compare` and
  `compare_headers` now return `Result<ConformanceReport, ValidationError>`;
  callers must handle errors before inspecting conformance. Payloads undergo
  bounded structural validation; unsupported tags and conversion failures no
  longer disappear from successful reports. UUIDs and repeated keyed entries
  use typed, one-to-one pairing with exact matches reserved first. Register
  and digest identities, key representations and algorithms, range forms,
  bound presence and matcher cardinality are structural. Matcher sets ignore
  order. Unknown measurement/header/CWT extensions compare recursively by
  CBOR shape, ignoring map order but retaining array order and multiplicity.
  Non-finite numeric report values preserve their IEEE bits in JSON. The CLI
  uses the fallible APIs. Supported TCG CoMIDs remain accepted; clock, profile
  and trust checks remain separate from comparison.
  Exact reservation follows the comparison rules for nested unordered fields
  and float bits, avoiding false differences for reordered duplicate identities,
  NaN payloads and signed zero. All keyed typed collections, extension maps and
  matcher sets use indexed key/value matching; unkeyed measurements pair directly
  by position. Exact keys are prepared before matching, avoiding repeated full
  comparisons and temporary reports during reservation.
- **Strict signed-document validation alongside tolerant inspection.**
  `decode_and_validate_signed_corim_at` and its limits-aware variant check
  COSE slot types, the exact payload media type, CWT and metadata time windows,
  and agreement between metadata and flat/nested CWT claims. They validate
  original fractional CWT times without truncation during comparison, preserve
  protected-header bytes, and share one parser budget across envelope, header,
  metadata, payload and tag bodies. Missing detached payloads, hash envelopes
  without separate authenticated-preimage handling, and opaque CoSWID fallback
  content cannot produce a successful validation result. Existing decode and
  payload-validation APIs retain their 0.2.x behavior. These new APIs perform
  no cryptographic, certificate, critical-header or profile-specific validation.
- **Generic measurement matchers from the 2026-10-07 CoRIM editor's draft.**
  Keys 16-19 now have typed boolean, number, text, and byte-string fields.
  Numeric ranges use tag 565; numeric/text/byte sets use tag 566 and require
  at least two entries. Bare values match exactly; range/set observations do
  not match. Numeric matching preserves integer precision, treats NaN as
  non-matching, and supports infinities. Reversed and NaN-bounded ranges are
  rejected. Appraisal, diagnostics, baseline reporting, CDDL and CLI templates
  support the fields. JSON uses explicit representations for byte strings,
  large integers and non-finite floats rather than losing their types.
  **Source compatibility:** `MeasurementValuesMap` is non-exhaustive; initialize
  it with `Default::default()` and assign the desired fields, including
  `r#bool`, `number`, `text`, and `bytes`.
  Move keys 16-19 out of `extra_entries` into the typed fields; extras collisions
  are rejected. Existing encodings are unchanged when the new fields are absent.
  This is targeted editor-draft support, not a complete migration from draft-11.
- **Static profile semantics in validation and diagnose.** Registered Azure,
  PSA, and Intel profiles now reject malformed profile-defined reference
  values during document validation and before appraisal. The non-aborting
  diagnose pass also reports registered-profile reference-triple,
  reference-measurement, and attestation-key-triple errors at their CBOR
  paths while continuing to collect other issues. Unregistered profiles
  remain forward-compatible and skip these semantic checks.
- **Arm CCA endorsements profile and profile-aware validation.** The
  `profile-cca` feature implements Platform and Realm validation and appraisal
  for `draft-ydb-rats-cca-endorsements-04`, including environment linkage,
  measurement cardinality and shape constraints, ROTPK grouping, masked
  configuration matching, and CPAK RFC 7468 / SubjectPublicKeyInfo validation.
  New `decode_and_validate*_with_registry` APIs apply registered profile
  constraints during decoding; the CLI uses the same validation path for
  `validate` and `generate`. **Breaking:** profile validation hooks return
  diagnostic `Result`s, and `match_reference_values_with_profile` now returns
  `Result<Vec<CorroboratedClaim>, ValidationError>`.
- **Explicit exact and prefix CBOR decoding.** `cbor::decode_exact` rejects
  trailing bytes; `cbor::decode_prefix` returns the decoded item and a
  borrowed, unparsed remainder. Both have limits-aware variants and
  shared-session equivalents. Legacy `decode` / `decode_with_limits`
  retain first-item behavior in 0.2.x, with documentation recommending
  migration; no compiler deprecation warnings are added.
- **Single-item document framing.** CoRIM envelopes, protected headers,
  metadata, payloads, and tag bodies now reject trailing CBOR data,
  including through TCG compatibility and CLI/diagnostic paths. Framing
  failures cannot become successful opaque-content fallbacks. Signatures,
  certificates, hash payloads, and unknown extension byte strings remain
  opaque. `check_document_framing` is an inspection preflight, not a
  replacement for semantic validation; `check_decode_limits` remains
  resource-only.
- **Bounded CBOR decoding.** `DecodeLimits` defaults to 16 MiB per input,
  64 enclosing arrays/maps/tags, 1,000,000 aggregate decoded values, and
  2,000,000 entries per collection. Depth and collection ceilings cannot
  be raised; trusted callers may adjust byte/value budgets. Existing
  decoding APIs now use these defaults; previously accepted oversized or
  excessively nested inputs are rejected.
- **Explicit shared decode sessions.** `cbor::decode_with_limits` and
  `DecodeSession` provide additive resource control without changing
  `CborCodec` requirements. Failed syntax attempts consume their actual
  value budget; resource failures remain fatal for the session. Signed,
  unsigned, protected-header, and payload limits-aware entry points share
  budgets across their embedded CBOR. Generic Serde decoding does not
  propagate custom limits into arbitrary nested `Deserialize` calls;
  use the document/header entry points for those operations.
- **Bounded CLI reads and diagnostics.** File/stdin inputs are read with
  a 16 MiB cap. Diagnostic and EDN embedded decodes share resource budgets;
  limit failures cannot silently become successful opaque-byte fallbacks.
  Declared hash-envelope payloads remain opaque digests, not CBOR.
- **`extract --header`.** Extracts the COSE protected header instead of the
  payload — the exact `bstr` contents that go into `Sig_structure1`, so the
  bytes can be re-verified. `--header --json` emits the decoded header using
  the same renderer as `validate -f json`. Both work on **detached**
  envelopes, where the header is the only thing the envelope carries and
  payload extraction necessarily fails.
- **`convert` accepts a signed CoRIM.** It previously rejected `#6.18`
  input (`convert its payload instead`), forcing a manual `extract` step.
  The embedded payload is now converted directly; detached (nil) payloads
  are still refused, since the unsigned document travels separately. For
  signed input the emitted template also carries an informational
  `protected-header` object describing the COSE envelope; `generate`
  ignores it, so the round trip stays byte-identical.
- **Extra CWT claims are reported.** `validate` now renders the CWT
  `exp` / `nbf` claims and every additional claim in the protected
  header's CWT-Claims map, in both the text view and (as
  `cwt_claims_extra`) `-f json`. Previously even captured claims such as
  `iat` were invisible. In JSON the claims are namespaced by key type
  (`cwt_claims_extra.int` / `.text`), so an integer key and a same-looking
  text key cannot collide on one JSON object key.
- **`validate -f json` reports the signed envelope.** The JSON report
  previously omitted the COSE_Sign1 envelope entirely, so a signed CoRIM
  produced the same output as an unsigned one and the protected-header
  details were only visible in the text renderer. JSON now carries a
  `signed` object with the protected header (`alg`/`alg_id`,
  `content_type`, CWT `issuer`/`subject`, `corim-meta` `signer_name`, and
  the `kid` / `x5chain` / `x5t` presence flags), the unprotected header,
  payload, signature sizes,   and `signature_verified: false`. Detached signed CoRIMs return structured
  JSON validation errors because their payload is unavailable. Use
  `extract --header --json` to inspect their protected header.
- **Protected-header baseline comparison.** `corim::baseline::compare_headers`
  compares two signed CoRIMs' COSE protected headers, and
  `ConformanceReport::merge` combines a payload report with a header
  report. `validate --baseline` now compares protected headers when both
  the baseline and the target are signed and carry complete attached
  payloads. The library can compare separately decoded headers, including
  those from detached envelopes, but this is not complete document validation.
  Structural
  header fields (`alg`, `content-type`, hash-envelope mode, CWT `iss`,
  and the presence of `corim-meta` / `CWT-Claims` / `kid` / `x5chain` /
  `x5bag` / `x5t` / `x5u`) must match; signer name, `sub`, timestamps,
  and certificate bytes are reported as value differences. The CLI notes
  the detected format of each file and what was compared. The signed-CoRIM
  `validate` view now also prints the CWT `Subject` and the `corim-meta`
  signer name.
- **`corim::baseline` structural conformance.** A new library module
  compares a candidate `CorimMap` against a known-good baseline and
  reports the delta as a `ConformanceReport`: `structural_mismatches`
  (a field the baseline requires is missing, is unexpected, or changed
  type/discriminant) versus `value_differences` (the structure matches
  but a digest, SVN, flag, or other measured value differs). The
  structure/value boundary follows draft-ietf-rats-corim-11 §8.2.4.4:
  environments, mkeys, attribute presence, digest algorithms, and
  authorities are structural; measured bytes and scalars are values.
  All nine triple kinds are covered, including conditional-endorsement
  and conditional-endorsement-series.
- **`validate --baseline <FILE>` CLI check.** Verifies a generated
  CoRIM is structurally identical to a reference CoRIM (JSON, CBOR, or
  signed CBOR — auto-detected and itself validated first), so a missing
  or mistyped field is caught at generation time. Exit code `0` when
  conformant (value-only differences allowed), `3` on a structural
  mismatch. `--format json` emits a machine-readable diff.
- **CLI signed-CoRIM commands.** `extract` pulls the embedded unsigned
  CoRIM payload out of a `#6.18` COSE_Sign1 signed CoRIM. A new `sign`
  group provides `sign prepare` (emit a staging envelope + raw
  `Sig_structure1` to-be-signed bytes from an unsigned CoRIM, a signer
  name, and a DER/PEM certificate chain) and `sign finalize` (inject an
  externally computed signature). The tool performs no cryptography;
  `validate` on a signed CoRIM now notes the signature is not verified.
- **`SignedCorimBuilder::x5chain` / `kid` / `x5t` setters** — attach the
  RFC 9360 X.509 protected-header fields directly instead of via
  `add_protected`.

### Fixed

- **Text-keyed CWT claims were silently dropped.** The CWT-Claims map is
  keyed by `int / tstr`, but `CwtClaims::extra` was `BTreeMap<i64, Value>`
  and the decoder skipped every non-integer key, so a claim such as the
  `"svn"` carried by Azure SOC-MANA CoRIMs was lost. **Breaking:** `extra`
  is now `BTreeMap<ClaimKey, Value>`, where the new
  `ClaimKey` enum is either `Int(i64)` or `Text(String)`. Migrate by
  wrapping existing integer keys: `extra.insert(ClaimKey::Int(6), …)`.
- **JSON round-trip drops CBOR epoch tag (`#6.1`).** `to_json` flattened
  a tagged epoch-time value to a bare integer, which `from_json` could
  not recover as a tag. Harmless for typed `validity` fields (re-tagged
  on encode) but lossy for opaque values such as a profile
  `mval-extension` timestamp. Tag 1 now uses the same
  `{"__cbor_tag": 1, "__cbor_value": n}` envelope as every other opaque
  tag, so the value round-trips faithfully.

## [0.2.0] — 2026-07-30

**Crates:** [`corim`](https://crates.io/crates/corim) v0.2.0, [`corim-macros`](https://crates.io/crates/corim-macros) v0.2.0
**MSRV:** Rust 1.85

Tracks [draft-ietf-rats-corim-11](https://www.ietf.org/archive/id/draft-ietf-rats-corim-11.html)
(previously draft-10). The structural delta between -10 and -11 is confined
to the CDDL (Appendix A); the Reference Verifier chapter was renumbered from
§9 to §8 and rewritten as prose without affecting the wire format.

### Changed (breaking)

- **Triple record / field renames to draft-11 terminology.** These are
  positional CBOR array elements, so the wire format is byte-identical to
  draft-10 — only Rust symbol names (and the CLI prose / template field
  names) change:
  - `DomainDependencyTriple` → `TrustDependencyTriple`
    (`domain-dependency-triple-record` → `trust-dependency-triple-record`).
  - `CesCondition` → `CesCommonCondition`, and
    `ConditionalEndorsementSeriesTriple::condition()` →
    `common_condition()` (CES element `condition` → `common-condition`).
  - `ConditionalSeriesRecord::selection()` → `condition()`
    (`conditional-series-record` element `selection` → `condition`).
  - `BuilderError::UnanchoredConditionMeasurement` `triple_kind` value
    `"conditional-endorsement-series-selection"` →
    `"conditional-endorsement-series-condition"`.
  - CLI `generate` / `convert` prose field names updated accordingly
    (`common-condition`, `condition`); bundled templates were migrated.
- **`corim-locator-map.thumbprint` array form is now non-empty**
  (`eatmc.digest / [+ eatmc.digest]`). The decoder already rejected empty
  arrays; the CDDL and docs now match.

### Added

- **`is-runtime-updatable` flag** (`flags-map` key 10) — new optional
  `FlagsMap::is_runtime_updatable` field and the
  `FLAG_KEY_IS_RUNTIME_UPDATABLE` constant.
- **Arm PSA CoRIM profile** under the new `profile-psa` feature —
  `corim::profile::psa` with `PsaProfile`, implementing the
  `psa-cert-num` (`measurement-values-map` key 100) extension from
  draft-ietf-rats-corim-11 (profile URI `tag:arm.com,2025:psa#1.0.0`).
  Provides format validation (`is_valid_cert_num`), `--diagnose`
  labelling, JSON template aliasing, and exact-match appraisal. The
  `psa-cert-num-type` regexp constraint is added to the bundled
  `cddl/corim.cddl`.
- **CLI registration of the PSA profile** under a default-on `psa`
  feature, so `generate` resolves the `psa-cert-num` alias, `convert`
  emits it, and `validate --diagnose` labels `measurement-values-map`
  key 100.

### Changed (docs)

- Spec references bumped draft-10 → draft-11 throughout; IANA registry
  section numbers shifted §12.x → §11.x.
- `validate.rs` appraisal citations remapped from draft-10 §9.x to
  draft-11 §8.2.x (the restructured Reference Verifier).

### Note

- `corim-cli` is bumped to 0.2.0 in lockstep but is **not published**.

## [0.1.3] — 2026-06-10

**Crates:** [`corim`](https://crates.io/crates/corim) v0.1.3, [`corim-macros`](https://crates.io/crates/corim-macros) v0.1.3
**MSRV:** Rust 1.85

### Changed (breaking, profile-intel feature)

- **Intel CoRIM profile aligned with draft -07** (was -03). v07 reworks
  the CBOR wire format for operator-shaped reference values:
  - New CBOR tags `#6.60020` (`tagged-exp-digest-{member,not-member}`)
    and `#6.60021` (`tagged-exp-tstr-{member,not-member}`); v03
    overloaded tag `#6.60010` for these shapes.
  - `op.eq=0` is now an explicit operator code.
  - Removed: `op.subset=8`, `op.superset=9`, `op.disjoint=10`, and the
    overloaded `mask-eq` 3-element form on tag `#6.60010`.
  - Removed measurement key `tee.instance-id` (-77); use the new
    `tee.platform-instance-id` (-101) per v07 §8.3.6.
  - Removed measurement key `tee.epoch` (-90).
  - SVN-typed extension keys (`tee.isvsvn`, `tee.tcb-eval-num`,
    `tee.tcb-comp-svn`) now also accept base-CoRIM `tagged-int-range`
    (`#6.564`) and `tagged-min-svn` (`#6.553`).
  - `tee.tcbdate` (-72) now accepts RFC 9581 `etime` (`#6.1001`),
    `duration` (`#6.1002`), and `period` (`#6.1003`).

  Affected public API in [`corim::profile::intel`](corim/src/profile/intel/mod.rs):
  - Added: `TAG_INTEL_SET_DIGEST_EXPRESSION`,
    `TAG_INTEL_SET_TSTR_EXPRESSION`, `MVAL_TEE_PLATFORM_INSTANCE_ID`,
    `Expression::SetOfDigests`, `Expression::SetOfTstr`,
    `Expression::IntRange`, `Expression::MinSvn`,
    `Expression::MaskedRawValue`, `NumericOp::Eq`,
    `Expression::is_intel_expression_tag`.
  - Removed: `MVAL_TEE_INSTANCE_ID`, `MVAL_TEE_EPOCH`, `SetOfSetOp`,
    `Expression::Mask`, `Expression::SetOfSet`, `Expression::Tdate`,
    `Expression::Epoch`, and the corresponding
    `ExpressionDecodeError::{EpochGraceOutOfRange, SetOfSetMemberNotArray,
    TdateNotText}` variants.

### Added (profile-intel feature)

- **Mask-aware comparison for `tagged-masked-raw-value` (`#6.563`)** —
  `tee.attributes` and `tee.miscselect` references that use the masked
  raw-value form are now matched as `(evidence & mask) == (value & mask)`
  rather than falling through to bare CBOR equality. Evidence may be
  encoded as bare `bstr` (`~tagged-bytes`) or `#6.560(bstr)`
  (`tagged-bytes`). See `profile::intel::Expression::MaskedRawValue`.
- **`tee.tcbdate` (-72) normalized comparison across encodings** —
  the five point-in-time encodings (`tdate` text, `#6.0(tdate)`,
  bare `time` int/float, `#6.1(time)`, RFC 9581 `#6.1001(etime)`) and
  the interval form `#6.1003(period)` are now normalized to a common
  representation before equality is decided, so producers and
  verifiers that pick different encodings of the same instant still
  match. Period references additionally support the natural
  "instant ∈ [lo, hi]" check. See `profile::intel::tcbdate`.

### Added (builder)

- **`strict_links` now anchors condition measurements** in addition to
  condition envs. When opted-in via
  [`ComidBuilder::strict_links(true)`](corim/src/builder.rs), the
  builder lint now verifies that every selection-side measurement on a
  conditional-endorsement-series, endorsed, or conditional-endorsement
  triple structurally equals some measurement on a reference triple
  for the *same* env. Three new check sites: CES `condition.claims_list`,
  per-record CES `selection`, and CE
  `stateful-environment-record.measurements`. Endorsement/addition
  lists (the "add value" side) are intentionally not anchored.
  Failures continue to surface as
  [`BuilderError::UnanchoredConditionEnv`](corim/src/error.rs);
  default behavior (`strict_links` off) is unchanged.

### Fixed

- **`no_std` interop with `serde/std`** —
  [`cbor::minimal_backend::value_de::Error`](corim/src/cbor/minimal_backend/value_de.rs),
  [`cbor::minimal_backend::value_ser::Error`](corim/src/cbor/minimal_backend/value_ser.rs),
  and
  [`profile::intel::ExpressionDecodeError`](corim/src/profile/intel/expression.rs)
  now implement `core::error::Error` unconditionally (previously gated
  behind `#[cfg(feature = "std")]`). Downstream workspaces that built
  `corim` with `--no-default-features` while a sibling crate enabled
  `serde/std` saw 14 trait-bound errors because serde unifies its
  `std` feature on and activates the `Error: StdError` supertrait
  bound. `core::error::Error` was stabilized in Rust 1.81 and is the
  same trait item as `std::error::Error` under `feature = "std"`, so
  no behavior change for existing `std` consumers.

### Notes

- `corim-cli` is bumped to 0.1.3 in lockstep but is **not published**
  to crates.io (`publish = false`). New CLI capability this release:
  - `--edn` flag — render the input as CBOR Extended Diagnostic
    Notation (RFC 8949 §8) with the RFC 8610 §G.4 `<<...>>`
    embedded-CBOR shorthand applied at well-known CoRIM positions
    (`#6.505` / `#6.506` / `#6.508` tag payloads; the protected
    header and attached payload of a `#6.18` COSE_Sign1; the `corim-meta`
    bstr inside a protected header). Runs on the *original* bytes
    with no TCG-compat peeling, so the wire format is shown as-is;
    embedded-CBOR decode failures fall back to a raw `h'...'` literal.
    Mutually exclusive with `--diagnose`.
  - `print_triples` display now expands both conditional triple
    kinds (CES claims-list + per-record selection/addition; CE
    conditions/endorsements) and the catch-all extras map.
- No breaking changes to existing public APIs outside the
  `profile-intel` feature (the v07 profile changes were already
  recorded above and are gated). The `strict_links` extension and the
  `no_std` fix are additive / behavior-preserving for existing users.

## [0.1.2] — 2026-06-01

**Crates:** [`corim`](https://crates.io/crates/corim) v0.1.2, [`corim-macros`](https://crates.io/crates/corim-macros) v0.1.2
**MSRV:** Rust 1.85

### Added

- **Profile framework** ([`corim::profile`](corim/src/profile.rs)) —
  pluggable extension points for CoRIM profiles that introduce
  non-core CBOR tags, profile-specific match semantics, or extra
  measurement-value fields:
  - New [`Profile`](corim/src/profile.rs) trait with measurement matching,
    diagnostic rendering, and JSON alias hooks.
  - [`ProfileRegistry`](corim/src/profile.rs) dispatches by
    `ProfileChoice` (URI or OID).
  - [`MatchContext`](corim/src/profile.rs) carries appraisal-time
    facts such as the current epoch for time-based expressions.
  - [`validate::match_reference_values_with_profile`](corim/src/validate.rs)
    and the other `_with_profile` APIs are generic over
    `P: ?Sized + Profile` so trait objects work out of the box.
  - [`validate::core_fields_match`](corim/src/validate.rs) is now
    public so profile implementations can compose core matching
    with their own extra-field logic.
  - The `diagnose` walker descends into `measurement-values-map`
    and consults the registered `Profile` for unknown keys.
- **Intel CoRIM profile** under the new `profile-intel` feature —
  was previously a separate `corim-profile-intel` crate; folded
  back into `corim` so that profile plug-ins ship without extra
  workspace setup. Adds:
  - [`profile::intel::IntelProfile`](corim/src/profile/intel/mod.rs)
    (OID `2.16.840.1.113741.1.16.1`).
  - Operator-based [`match_measurement`](corim/src/profile/intel/mod.rs)
    with the Intel-defined comparators.
  - [`profile::intel::expression`](corim/src/profile/intel/expression.rs)
    decoder for the `#6.60010` tagged expression form, including
    `tdate` (epoch-based) expressions evaluated against
    `MatchContext`.
- **Environment catalog on `ComidBuilder`** — opt-in build-time mechanism
  for sharing one `EnvironmentMap` across multiple triples in a CoMID:
  - `ComidBuilder::declare_env(label, env) -> Result<EnvRef, _>` registers
    an env under a unique label and returns an opaque, builder-scoped handle.
  - Nine new `add_*_for(impl Into<EnvSpec>, ...)` methods covering all
    triple kinds — reference, endorsed, identity, attest-key, dependency,
    membership, coswid, conditional-endorsement-series, and
    conditional-endorsement. Each accepts either an inline
    `EnvironmentMap` or an `EnvRef`. Refs are resolved to inline envs at
    `build()` time; wire format is unchanged.
  - `add_conditional_endorsement_series_for(condition_env, claims_list, authorized_by, series)`
    and `add_conditional_endorsement_for(conditions, endorsements)` take
    env-specs for the nested condition env(s) and assemble the wire-type
    internally, so the by-ref equivalence guarantee extends to
    conditional triples — the most common case where one env must be
    structurally shared with a reference triple.
  - New `BuilderError` variants: `DuplicateEnvLabel` and
    `RefFromOtherBuilder`. Refs from one builder used on another fail
    deterministically rather than silently aliasing.
- **`ComidBuilder::strict_links(bool)`** — opt-in builder-side lint that
  rejects conditional-endorsement-series, endorsed, and
  conditional-endorsement triples whose condition `EnvironmentMap` does
  not structurally equal any reference-triple env in the same CoMID.
  Surfaces as the new
  [`BuilderError::UnanchoredConditionEnv`](corim/src/error.rs) variant.
  Default is unchanged (no cross-triple checks); wire format is
  unaffected.
- **`#[cbor(extras = "field")]` derive attribute** in
  [`corim-macros`](corim-macros) — declarative CDDL extension-socket
  support. Unknown integer-keyed map entries are collected into the
  named `BTreeMap<i64, Value>` field on deserialize and re-emitted
  on serialize, preserving forward-compatibility for
  `$$*-extension` group sockets.
- **Exported `CWT_CLAIM_*` constants** — `CWT_CLAIM_ISS`,
  `CWT_CLAIM_SUB`, `CWT_CLAIM_EXP`, `CWT_CLAIM_NBF`, `CWT_CLAIM_IAT`
  are now `pub` and re-exported from
  [`corim::types::signed`](corim/src/types/signed/mod.rs), matching
  the existing `COSE_HEADER_*` exports. Lets external signer /
  verifier tooling use the named keys instead of hard-coding the
  integer claim numbers.

### Changed

- The standalone `corim-profile-intel` crate was removed; its
  contents now live in `corim` behind the `profile-intel` feature.
  Downstream users should switch from
  `corim-profile-intel = "..."` to
  `corim = { version = "0.1.2", features = ["profile-intel"] }`.

### Internal

- Pre-commit hook gained a rustdoc gate
  (`RUSTDOCFLAGS=-D warnings cargo doc --no-deps`), matching the CI
  Documentation job. Documented in [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Test files reorganized by topic (`display_tests.rs`,
  `builder_tests.rs`, `cbor_value_tests.rs`,
  `json_value_conv_tests.rs`, `cbor_tag_choice_de_tests.rs`,
  `signed_corim_tests.rs`, `validate_tests.rs`); the legacy
  `coverage_*_tests.rs` files were removed once their cases moved
  to behavior-named files.

### Notes

- `corim-cli` is bumped to 0.1.2 in lockstep but is **not
  published** to crates.io (`publish = false`).
- No breaking changes to existing public APIs. The `profile-intel`
  feature is additive; the env catalog and `strict_links` lint are
  opt-in.

## [0.1.1] — 2026-05-04

**Crates:** [`corim`](https://crates.io/crates/corim) v0.1.1, [`corim-macros`](https://crates.io/crates/corim-macros) v0.1.1
**MSRV:** Rust 1.85

### Added

- **TCG / NVIDIA decode interop** ([`corim::compat`](corim/src/compat.rs)) — decode-only relaxations
  that allow parsing real-world signed CoRIMs produced against the pre-PR-#337
  IETF draft and the TCG Endorsement spec, notably NVIDIA NIC firmware
  CoRIMs:
  - `peel_tcg_wrappers` strips legacy outer `#6.500` / `#6.502` tags.
  - `wrap_bare_corim_map` synthesizes a `#6.501` header for bare
    `corim-map` payloads.
  - `decode_comid_from_tcg_bstr` accepts both the spec-correct
    `#6.506(bstr .cbor map)` shape and the TCG-style
    `#6.506(map)` / bare-map shapes.
  - New `ConciseTagChoice::BareBstr` variant carries unwrapped `bstr`
    `tags[]` entries seen in the wild. Encoders always emit `#6.506(bstr)`.
- **Diagnose pass** (`corim::diagnose`, CLI `--diagnose`) — non-aborting
  structural inspector that reports issues without rejecting the document.
  Surfaces TCG wrapper warnings inline at the relevant CBOR paths.
- **`as_comid()`** on `ConciseTagChoice` — convenience accessor for
  extracting the inner CoMID tag.
- **`CborTagChoice` derive** in `corim-macros` — declarative codegen for
  type-choice enums (`int / text / #6.N(...)`), replacing five blocks of
  hand-written serde. Supports `#[cbor(tag = N)]`, `#[cbor(tag = N, text)]`
  for tagged-text variants, and `#[cbor(catch_bare_bytes)]` for the
  TCG bare-bstr fallback. Migrated: `ClassIdChoice`, `TagIdChoice`,
  `GroupIdChoice`, `MeasuredElement`, `CryptoKey`, `InstanceIdChoice`.
- **Better fixed-size byte error messages** — derive macro now reports the
  expected size on length mismatch.
- **`deny.toml`** — workspace policy enforcing the zero-CBOR-deps invariant
  and a tight allowlist of licenses.
- **MSRV** — `rust-version = "1.85"` is now declared on `corim` and
  `corim-macros`.

### Changed

- **Internal refactor:** `types::signed.rs` (~1.6k lines) split into
  `types::signed/{algorithm, x509, cwt, header, envelope, builder, mod}.rs`.
  No public API surface change — all re-exports under `types::signed::*`
  are preserved.
- **CLI signed-CoRIM display** structured by COSE_Sign1 sections;
  `--show-raw` flag fixed.
- **`CoseAlgorithm`** doc-text corrected: deprecated variants are
  intentionally **not** annotated with `#[deprecated]` so that downstream
  code parsing real-world ES256/EdDSA-signed CoRIMs does not emit
  warnings. Use `is_deprecated()` to check at runtime.

### Fixed

- Coverage-test bug where `signed_corim_coverage_tests` did not exercise
  the path it claimed to cover.

### Notes

- `corim-cli` is bumped to 0.1.1 in lockstep but is **not published** to
  crates.io (`publish = false`). It remains a local development tool.
- No breaking API changes. The `signed` module split and the
  `CborTagChoice` migration preserve all previously-exported symbols.

---

## [0.1.0] — 2026-04-17

**Crates:** [`corim`](https://crates.io/crates/corim) v0.1.0, [`corim-macros`](https://crates.io/crates/corim-macros) v0.1.0
**Spec:** [draft-ietf-rats-corim-10](https://www.ietf.org/archive/id/draft-ietf-rats-corim-10.html)

### Overview

Initial release of the CoRIM (Concise Reference Integrity Manifest) Rust crate — a CBOR-native implementation of draft-ietf-rats-corim-10 for Remote Attestation (RATS) Endorsements and Reference Values.

## Highlights

### Full CDDL Coverage
- `corim-map`, `concise-mid-tag` (CoMID), `concise-tl-tag` (CoTL)
- All 9 triple types: reference, endorsed, identity, attest-key, domain dependency/membership, CoSWID, conditional endorsement, conditional endorsement series
- `measurement-values-map` with all fields (digests, SVN, flags, raw-value, MAC/IP addresses, integrity registers, int-range, crypto keys)
- CoSWID structured types per RFC 9393 with co-constraint validation

### Signed CoRIM (`#6.18`)
- Decode, validate, and construct `COSE_Sign1-corim` structures per §4.2
- Attached and detached payload modes
- No cryptographic dependency — emits RFC 9052 `Sig_structure1` TBS blob for external signing
- Protected header extraction: `corim-meta`, `CWT-Claims` (RFC 8392/9597), hash-envelope fields
- X.509 certificate chain parsing per RFC 9360 (`x5chain`, `x5t`, `x5bag`, `x5u`, `kid`)
- `CoseAlgorithm` enum with RFC 9864 fully-specified identifiers (ESP256, Ed25519, etc.) and deprecated polymorphic variants (ES256, EdDSA) marked accordingly

### Zero-Dependency CBOR
- Built-in minimal CBOR encoder/decoder
- Deterministic encoding per RFC 8949 §4.2.1 (canonical map key sorting)
- No external CBOR library required
- `CborCodec` trait for future backend extensibility

### Builder API
- `ComidBuilder`, `CotlBuilder`, `CorimBuilder`, `SignedCorimBuilder`
- Fluent interface with compile-time and runtime constraint validation
- `#[must_use]` on all builders

### Validation & Appraisal
- Reference value matching (§9.3)
- Conditional endorsement series application (§9.3.4)
- Environment/measurement/SVN/digest comparison per §9.4

### `no_std` Support
- `#![no_std]` + `alloc` when `std` feature is disabled
- `std` feature (default-on) adds `SystemTime`-based validation
- `json` feature adds `serde_json` support (implies `std`)

### Interop Relaxations (Decode-Only)
- Bare (untagged) 16-byte `bstr` accepted as UUID in all type-choices
- Text digest algorithm identifiers accepted per CDDL (`alg: int / text`)
- Flat CWT claims in protected header (keys 1/2/4/5 at top level)
- Tolerant `corim-meta` decode (malformed inner CBOR stored as raw bytes)
- Tolerant COSE_Sign1 elements for non-standard envelopes
- `non-empty<M>` correctly accepts maps with only extension keys

### Derive Macros (`corim-macros`)
- `CborSerialize` / `CborDeserialize` for integer-keyed CBOR maps
- Compile-time key ordering and duplicate validation (RFC 8949 §4.2.1)
- `#[cbor(key, optional, tag, non_empty)]` attributes
- Unknown keys silently skipped for forward compatibility

### CLI Tool (`corim-cli`)
- Validates and inspects unsigned (tag 501) and signed (tag 18) CoRIM documents
- Auto-detects format
- Text and JSON output modes
- Displays COSE header info (algorithm, signer, X.509 chain, signature size)

## Stats

| Metric | Value |
|--------|-------|
| Tests | 631 |
| Library source lines | ~8,900 |
| Test source lines | ~8,900 |
| Source files | 25 |
| Clippy warnings | 0 |
| `unsafe` blocks | 0 |
| Dependencies (no features) | 3 (serde, thiserror, corim-macros) |
| Dependencies (+json) | 4 (+serde_json) |

## Compliance

| Feature | Status |
|---------|--------|
| CoMID (§5) `#6.506` | ✅ |
| CoTL (§6) `#6.508` | ✅ |
| CoSWID (RFC 9393) `#6.505` | ✅ (core subset) |
| Signed CoRIM (§4.2) `#6.18` | ✅ |
| X.509 headers (RFC 9360) | ✅ |
| COSE algorithms (RFC 9864) | ✅ |
| `no_std` + `alloc` | ✅ |
| CDDL extension sockets | ❌ (unknown keys skipped) |

## Known Limitations

- CDDL extension sockets (`$$*-extension`) are not modeled; unknown keys are silently skipped for forward compatibility
- `Digest` stores text algorithm IDs as `alg = -1`; full text-alg support deferred to struct redesign
- Float encoding always uses float64 (CoRIM rarely uses floats)
- No indefinite-length CBOR encoding (rejected on decode; CoRIM uses definite only)
- Cryptographic signature verification is not performed — the caller must verify externally

## Release Pattern

- **Tag:** `v0.1.0`
- **Branch:** `release/v0.1.0` — frozen snapshot of published code
- **Future releases:** Bump version in both `Cargo.toml` files, tag `vX.Y.Z`, create `release/vX.Y.Z` branch

## Links

- [crates.io/crates/corim](https://crates.io/crates/corim)
- [crates.io/crates/corim-macros](https://crates.io/crates/corim-macros)
- [docs.rs/corim](https://docs.rs/corim)
- [GitHub: Azure/corim](https://github.com/Azure/corim)
