# CoRIM Crate — Copilot Instructions

This document describes the code patterns and conventions used throughout the
`corim` Rust crate. Follow these rules when generating or modifying code to
ensure consistency across the codebase.

## Working principles (read first)

These principles govern *how* changes are made, not *what* the code looks
like. They take precedence over the style rules below when in conflict.

### 1. Strategic vs tactical roles

The user is the strategic designer. The assistant is the tactical
programmer. For any decision with more than one viable answer (API shape,
module boundary, error-type design, behavior in an underspecified case),
present 2–3 options with concrete trade-offs and **stop**. Do not pick
unilaterally and ship. Wait for the user to choose.

Tactical decisions (variable names, internal helper structure, which
serde method to call) belong to the assistant and do not need approval.

### 2. Small commits, TDD-first for bugs

When fixing a bug, write the failing regression test as its own commit
(`test: add failing test for <bug>`) before the fix commit
(`fix: <thing>`). The Phase 2 ueid/uuid CBOR-bstr bug is the canonical
example: it was caught only because a sanity-check test happened to
fail; doing this deliberately would have produced a clear two-commit
story instead of a 1190-line single commit.

For new features, prefer a sequence of small commits over a single
sweeping one. The rate of feedback is the speed limit.

### 3. Do not write planning/audit/release-notes markdown reflexively

For ephemeral planning within a session, use the todo-list tool — it
does not pollute the repo. Only commit a markdown doc when:
- the user explicitly requests it, or
- there is a concrete downstream consumer (CHANGELOG.md for releases,
  ARCHITECTURE.md for onboarding) and the user has agreed to maintain it.

Past anti-patterns to avoid: `PLAN.md`, `PLAN_v020.md`, `PLANv020.md`,
per-task audit summaries, `RELEASE_NOTES_v0.x.x.md` files. These get
written, become stale, and have to be deleted.

### 4. Grill-me before high-ambiguity work

For any feature that touches the public API, the wire format, or
introduces a new abstraction, ask clarifying questions until a shared
understanding exists *before* writing code. Topics worth grilling on:
which RFC section governs the choice, what the encode/decode invariants
are, who the downstream consumer is, what the error-handling contract
is. Stop when the user signals "enough — go".

For trivial changes (renaming, formatting, fixing a clippy warning,
adding a test for an existing behavior), skip grilling and act.

### 5. Re-check the parent decision when adding a leaf

When adding the Nth field/variant/method to an existing type, pause and
ask whether the type is still the right boundary. The X.509 header
fields added to `ProtectedCorimHeaderMap` are an example of *not* doing
this — five fields and 200 lines of serde were tacked on without
revisiting whether the struct should split.

Trigger phrase: *"this is the Nth optional field on this type. Should
the type still be one type?"*

### 6. Per-change design check (Beck)

Every non-trivial change should answer in its commit message or PR
description: **did this leave the design better, worse, or unchanged?**

- "Better" — reduced duplication, removed dead code, tightened a
  boundary, eliminated a sentinel value.
- "Worse" — added a field to a god module, special-cased a caller,
  introduced a new way to do something that already had a way.
- "Unchanged" — pure bug fix, doc fix, test addition.

If the answer is "worse", flag it and propose follow-up.

### 7. No coverage-driven tests

Do not write tests whose primary purpose is to push a coverage number.
Do not create `coverage_*_tests.rs` files. New tests come from behavior,
contracts, invariants, or reproduced bugs.
The unit/mock/behavior decisions made when writing a test must be
deliberate, not derived from "this line is uncovered".

### 8. Prefer enforceable feedback over agent judgment

Use the following order when choosing how to prevent a class of mistakes.
It is a preference for stronger evidence, not a requirement to deploy every
technique for every change. Choose the simplest mechanism that checks the
actual requirement; get agreement before adding tools or changing public APIs.

1. **Codebase shape:** make the right thing easy. Prefer types, checked
   constructors and refinement-style wrappers that make illegal states
   unrepresentable. Refactor toward deep modules with clear ownership and
   boundaries rather than exposing internal state or adding parallel paths.
   For repo-wide structural changes, use syntax-aware refactoring/codemods,
   not textual find-and-replace. Remove proven dead code; obtain migration
   approval before deleting public or intentionally supported legacy APIs.
2. **Static analysis:** use Rust type checking, rustfmt and Clippy before
   relying on review. Where recurring errors warrant it, propose focused
   custom lints, architecture/import-boundary and dependency checks, or
   dead-code/unused-export checks. Public reachability is not proof of use;
   do not delete exports based only on compiler silence or search results.
3. **Behavioral tests:** favor integration/end-to-end and contract tests at
   the real public/wire/CLI boundary. Use unit tests for isolated algorithms,
   not as a substitute for end-to-end behavior. Use reviewed golden/expect
   snapshots for stable output, properties/fuzzing for codec invariants,
   differential/model-based tests for independent oracles, and targeted
   mutation testing to check whether tests detect the intended bug.
   Keep counterexamples and seeds; do not blindly regenerate golden outputs.
4. **Formal methods:** consider small TLA+ state models, Lean/Coq proofs,
   Z3/SMT checks or executable contracts when an important invariant needs
   stronger evidence than examples. State assumptions and the link to the
   real implementation; a model or bounded solver run is not a proof of
   code it does not cover. Do not add a proof toolchain without a concrete
   property and agreed maintenance cost.
5. **Runtime evidence:** enforce fallible boundary checks and internal
   invariants without adding input-triggerable panics. For stateful failures,
   consider deterministic simulation, record/replay and reproducible traces.
   Observability, feature flags and canaries belong at applicable host/service
   boundaries; preserve this library's `no_std` and no-crypto contracts and
   never log secret material or whole attestation documents by default.
6. **Feedback loop:** keep CI gates fast, reproducible and usable by agents.
   Use locked dependencies, pinned action code and explicit toolchain inputs;
   distinguish rolling compatibility jobs from pinned release builds.
   Prefer focused local checks before full gates, reusable hermetic fixtures,
   and isolated/mocked publication tests. Never assume a shared host is a
   sandbox. Describe eval/gate failures and retain actionable evidence.
7. **Agent judgment:** reserve rules, skills, prompts and code review for
   trade-offs, specification ambiguity and gaps not decided by the tools.
   For a recurring review finding, propose moving prevention earlier in this
   hierarchy instead of adding another prose-only warning.

When reviewing, distinguish reproduced defects, unenforced contracts and
optional investments. Cite the boundary, evidence and recommended prevention;
do not equate absence of fuzzing, formal proofs or tracing with a defect.
Report which checks ran and their scope; do not claim guarantees from a
green coverage percentage or from a successful model alone.

---

## Project overview

A Rust implementation of Concise Reference Integrity Manifest (CoRIM) per
[draft-ietf-rats-corim-12](https://www.ietf.org/archive/id/draft-ietf-rats-corim-12.html).
Three crates in a workspace: `corim` (library), `corim-macros` (proc-macro
derives), `corim-cli` (CLI tool). Zero external CBOR dependencies — uses an
in-house minimal encoder/decoder.

## Specification references

- **Primary spec**: draft-ietf-rats-corim-12 (CoRIM, CoMID, CoTL)
- **CBOR**: RFC 8949 (STD 94). Distinguish core deterministic encoding
  (§4.2.1) from length-first map ordering (§4.2.3). Encode map keys
  lexicographically by their encoded bytes and floats at the shortest exact
  width. Preserve signed zero and binary64 NaN identity (§4.2.2); never replace
  float values with integers. Independent RFC vectors, not round trips alone,
  establish the encoding contract. Original signed byte strings remain opaque.
  The approved 0.2.x migration may change newly encoded bytes; only 0.1.x
  carries a backward-compatibility commitment.
- **COSE**: RFC 9052 (STD 96), COSE_Sign1 and COSE_Sign (§4)
- **CoSWID**: RFC 9393
- **CWT Claims**: RFC 8392 / RFC 9597
- **COSE Hash Envelope**: RFC 9995

Use [RFC_REFERENCES.md](../RFC_REFERENCES.md) for implemented scope and
[README.md](../README.md) for current public-API migration guidance.

Always cite the specific RFC/draft section in doc-comments and constant
definitions (e.g., `/// Per RFC 9052 §4.4`).

## Named constants — no magic numbers

Every numeric literal that corresponds to a wire-format key, tag number, or
protocol value MUST be defined as a named constant with a doc-comment citing
its source.

### CBOR tag constants (`types/tags.rs`)

All CBOR tag numbers from the CoRIM/CoMID/CoSWID registries live in
`types/tags.rs`. Use `pub const TAG_*: u64` naming. These are imported via
`use super::tags::*` throughout `types/`.

```rust
/// `tagged-unsigned-corim-map` = `#6.501(unsigned-corim-map)`.
pub const TAG_CORIM: u64 = 501;
```

### CDDL map key constants (`types/tags.rs`)

Integer keys for CBOR map fields (e.g., `&(id: 0)`) use module-level
constants in `tags.rs`, grouped by map type with comments matching the IANA
registry section.

```rust
// CoRIM Map keys (§11.3)
pub const CORIM_KEY_ID: i64 = 0;
pub const CORIM_KEY_TAGS: i64 = 1;
```

### COSE / CWT constants (`types/signed/`)

COSE header labels live in `signed/header.rs` and `signed/x509.rs`; CWT
claim keys live in `signed/cwt.rs`, re-exported by `signed/mod.rs`.
COSE headers are `pub const COSE_HEADER_*: i64`; CWT keys are
`pub const CWT_CLAIM_*: i64`. Keep their namespaces distinct despite
overlapping numeric values.
String protocol constants use descriptive names:

```rust
pub const COSE_HEADER_ALG: i64 = 1;       // RFC 9052
pub const CWT_CLAIM_ISS: i64 = 1;         // RFC 8392 §4
pub const CORIM_CONTENT_TYPE: &str = "application/rim+cbor";
const SIG_STRUCTURE1_CONTEXT: &str = "Signature1";  // RFC 9052 §4.4
```

### Where NOT to use constants

Simple structural values like array lengths in match guards (e.g.,
`a.len() == 4` for the 4-element COSE_Sign1 array) are acceptable as inline
literals when the error message immediately explains the expectation.

## Integer safety — no `as` casts for narrowing

**NEVER** use `as i64`, `as u64`, `as usize`, or `as i128` for narrowing
conversions. These silently truncate.

### Required pattern

```rust
// ✅ Correct: returns an error on overflow
let key = i64::try_from(*n).map_err(|_| serde::de::Error::custom("out of range"))?;

// ❌ WRONG: silent truncation
let key = *n as i64;
```

### Widening casts

Widening casts (`i64 as i128`, `u64 as i128`) are acceptable since they
cannot lose data. Comment them when not obvious.

### Float-to-integer conversions

Always validate range before casting:

```rust
let n = *f;
if n.is_nan() || n.is_infinite() || n < (i64::MIN as f64) || n > (i64::MAX as f64) {
    return Err("out of range".into());
}
Ok(n as i64)
```

## Serde patterns for CBOR types

### Derive macros for CBOR maps

Structs that map to CDDL `{ ... }` maps use `CborSerialize`/`CborDeserialize`
derives with `#[cbor(key = N)]` attributes. Keys MUST be in ascending order.
Ascending modeled keys are a source-layout convention, not a substitute for
testing the encoder's full integer/text/compound-key ordering contract.

```rust
#[derive(CborSerialize, CborDeserialize)]
pub struct CorimMap {
    #[cbor(key = 0)]
    pub id: CorimId,
    #[cbor(key = 1)]
    pub tags: Vec<ConciseTagChoice>,
    #[cbor(key = 2, optional)]
    pub dependent_rims: Option<Vec<CorimLocator>>,
}
```

### Hand-written serde for type-choice enums

Type-choice enums (CDDL `int / text / ...`) need hand-written `Serialize`
and `Deserialize` impls that go through `Value` for tag dispatch:

```rust
impl<'de> Deserialize<'de> for MyTypeChoice {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let val = Value::deserialize(d)?;
        match val {
            Value::Text(t) => Ok(Self::Text(t)),
            Value::Tag(TAG_FOO, inner) => { /* ... */ }
            _ => Err(serde::de::Error::custom("expected ...")),
        }
    }
}
```

Every `match` MUST have a catch-all `_ => Err(...)` arm. Never silently
accept unexpected input.

### Hand-written serde for CBOR maps (`signed/header.rs` pattern)

When a map has dynamic/extensible keys (e.g., COSE headers, CWT claims),
use hand-written serde with `Value::Map` iteration and named constant
matching:

```rust
for (k, v) in map {
    let key = match &k {
        Value::Integer(n) => i64::try_from(*n)
            .map_err(|_| serde::de::Error::custom("key out of range"))?,
        _ => continue,  // skip non-integer keys
    };
    match key {
        COSE_HEADER_ALG => { /* ... */ }
        COSE_HEADER_CONTENT_TYPE => { /* ... */ }
        _ => { extra.insert(key, v); }  // forward-compat
    }
}
```

Unknown keys MUST be skipped (or stored in an extras map) for forward
compatibility, never rejected.

## Error handling

### Error types

Four error enums in `error.rs`, all `#[non_exhaustive]`:
- `EncodeError` — CBOR serialization failures
- `DecodeError` — CBOR deserialization / structural failures
- `BuilderError` — builder API misuse (with `#[from] EncodeError`)
- `ValidationError` — RFC constraint violations

### When to use `String` vs typed enum variants

Use a **typed enum variant** (with structured fields) when callers are
expected to match on the specific failure condition programmatically:

```rust
// ✅ Caller can match: "was it expired or not-yet-valid?"
ValidationError::Expired
ValidationError::PayloadTooLarge { size, max }
DecodeError::UnexpectedTag { expected, found }
```

Use a **`String`-carrying variant** when the message is diagnostic-only
(not matched on), or when wrapping heterogeneous upstream error types:

```rust
// ✅ Wraps serde/io errors — caller only needs "decode failed"
DecodeError::Deserialization(String)

// ✅ Wraps 20+ Validate impls — caller only needs "validation failed"
ValidationError::Invalid(String)

// ✅ Many distinct one-off structural violations in COSE decode
DecodeError::InvalidStructure(String)
```

Do NOT add a new typed variant for every possible error message. Only
promote a `String` to a typed variant when there is a concrete caller
that needs to match on it. This follows the same pattern as
`std::io::Error::new(ErrorKind::Other, msg)`.

### `Validate` trait returns `String`

`Validate::valid()` returns `Result<(), String>` deliberately. The trait
is implemented by 20+ types, each with different constraints. A single
shared error enum would be unmaintainable; per-type error enums would
break trait-object usage. The `String` return is bridged to
`ValidationError::Invalid(String)` at the public API boundary.

### Rules

- Fallible public operations return `Result`; optional absence uses `Option`,
  while infallible accessors/predicates return their values directly.
  No `panic!`, `unwrap()`, or
  `expect()` in non-test code unless provably safe (guarded by a prior
  length check — document with a comment).
- Serde impls use `serde::de::Error::custom(...)` / `serde::ser::Error::custom(...)`.
- Never use `unreachable!()` unless the preceding match arm already
  confirmed the variant (document with a comment).

## Type design rules

### `#[non_exhaustive]` on all public enums

Every public enum MUST have `#[non_exhaustive]` for semver safety.

### `#[must_use]` on all builder structs

Every builder struct (including `MultiSignedCorimBuilder`) MUST have
`#[must_use]`.

### Derive traits

All public types derive `Clone, Debug, PartialEq` at minimum. Add `Eq`
when the type contains no floats. Add `Default` where semantically
meaningful.

### Validate trait

Types with RFC-defined constraints implement `Validate`:

```rust
impl Validate for MyType {
    fn valid(&self) -> Result<(), String> {
        if self.required_field.is_none() {
            return Err("required_field must be present".into());
        }
        Ok(())
    }
}
```

## Builder pattern

Builders use a fluent API with `mut self` → `Self` for infallible setters,
and `Result<Self, BuilderError>` for fallible ones. The terminal `build()`
method validates all constraints. `build_bytes()` combines `build()` +
CBOR encoding.

For `SignedCorimBuilder`, the terminal methods are:
- `to_be_signed(&mut self, external_aad)` — emits the RFC 9052 TBS blob
- `build_with_signature(self, signature)` — attached payload mode
- `build_detached_with_signature(self, signature)` — detached (nil) payload

The builder caches the protected header bytes after the first
`to_be_signed()` call. Any setter that modifies the protected header MUST
set `self.cached_protected_bytes = None`.

## Signed CoRIM patterns (`types/signed/`)

### Architecture: no crypto dependency

The crate parses, validates, and constructs `#6.18(COSE_Sign1-corim)` and
`#6.98(COSE_Sign-corim)`
structures but does NOT perform cryptographic signature operations. The
caller:
1. Calls `to_be_signed()` / `to_be_signed_detached()` to get TBS bytes
2. Signs TBS externally with their crypto library
3. Calls `build_with_signature()` / `build_detached_with_signature()`

### Protected header bytes preservation

Protected state is private: use `protected()` and `protected_header_bytes()`.
These exact bytes go into the RFC 9052 TBS. Multi-signature TBS includes
both body and indexed signer protected bytes. NEVER re-encode them for
verification. Generic document consumers match `SignedEnvelope::{Sign1, Sign}`;
Sign1-specific APIs remain available without assuming tag 98 is tag 18.

X.509 arrays require at least two certificates; use `CoseX509::single` for
one certificate and checked `CoseX509::chain` for arrays. Private first/rest
storage makes empty sequences unrepresentable; `end_entity()` is infallible.
Raw header values use the
checked `CoseX509::from_value` decoder. Validate modeled labels even when
supplied through raw extras or the unprotected bucket. Diagnostics collect
each error; strict validation may fail fast.

### Attached vs detached payload

- `payload: Option<Vec<u8>>` — `Some` for attached, `None` for detached (nil)
- `to_be_signed()` — errors on detached envelopes (directs caller to use
  `to_be_signed_detached()`)
- `to_be_signed_detached(payload, aad)` — works for both modes (payload
  parameter takes precedence)
- `is_detached()` — convenience predicate

### COSE bstr-wrapped fields

`corim-meta` (key 8) is `bstr .cbor corim-meta-map` — it is CBOR-encoded
*inside* a CBOR byte string. On serialize, encode the inner map to bytes
first, then serialize as `Value::Bytes`. On deserialize, extract the byte
string, then decode the inner CBOR.

`CWT-Claims` (key 15) is directly a CBOR map (NOT bstr-wrapped). Use
`cbor::value::from_value()` to deserialize from the `Value` tree.

### Validation rules for protected header (§4.2.2.1)

1. `alg` (key 1) MUST be present
2. At least one of `corim-meta` (key 8) or `CWT-Claims` (key 15) MUST be
   present (the meta-group constraint)
3. Inline mode: `content-type` (key 3) MUST be present
4. Hash-envelope mode: `payload_preimage_content_type` (key 259) MUST be
   present
5. When both `corim-meta` and `CWT-Claims` are present:
   `signer-name` == `iss` (§4.2.2.1 consistency)

## File organization

```
corim/src/
  lib.rs              — crate root, Validate trait, doc examples
  error.rs            — 4 error enums (#[non_exhaustive])
  builder.rs          — ComidBuilder, CotlBuilder, CorimBuilder
  validate.rs         — decode_and_validate, matching, appraisal
  cbor/               — CBOR engine + serde bridge
  types/
    mod.rs            — module decls + selective re-exports
    tags.rs           — ALL RFC constants (CBOR tags, map keys, roles)
    common.rs         — type-choice enums, CborTime, EntityMap, etc.
    corim.rs          — CorimMap, ConciseTagChoice, CorimLocator, etc.
    comid.rs          — ComidTag (thin wrapper)
    environment.rs    — ClassMap, EnvironmentMap
    measurement.rs    — SvnChoice, Digest, measurement maps, etc.
    flags.rs          — typed Flag-keyed map preserving extension paths
    matcher.rs        — separate integer/float and other primitive matchers
    triples.rs        — 9 triple types, TriplesMap
    coswid.rs         — ConciseSwidTag, SwidEntity, SwidLink
    signed/           — Sign1/Sign envelopes, headers, claims, builders, validation
  json/               — optional JSON conversion (feature-gated)
```

## Testing conventions

- Library integration tests live in `corim/tests/*.rs`; CLI end-to-end tests
  live in `corim-cli/tests/*.rs`. Reuse `scripts/tests/` for workflow contracts.
- Name test files by feature: `signed_corim_tests.rs`, `cddl_conformance_tests.rs`
- Every `Deserialize` error path needs a negative test
- Builder tests cover all constraint violations
- Round-trip tests: encode → decode → assert equality
- Use `cbor::encode` / `cbor::decode` directly, not through serde
- Test helpers (e.g., `build_sample_corim_bytes()`) are defined as
  `fn` at the top of each test file, not in the library

## Documentation style

- Module-level `//!` doc with CDDL excerpt in ` ```text ``` ` block
- Every public type/function has `///` doc-comment
- Struct fields get `///` doc citing the CDDL key name and index
- Use `[`backtick-links`]` for cross-references within the crate
- RFC section references use `§N.N` format (e.g., `§4.2.1`)

## Security audit checklist (for new code)

When adding new types or serde impls, verify:

1. ☐ Zero `as` narrowing casts — all use `try_from`
2. ☐ Zero `unwrap()` / `expect()` / `panic!()` in non-test code
   (unless provably safe with comment)
3. ☐ Zero `unsafe` blocks
4. ☐ Every `Deserialize` match has `_ => Err(...)` catch-all
5. ☐ All integer map keys use named constants
6. ☐ All string protocol values use named constants
7. ☐ `#[non_exhaustive]` on every public enum
8. ☐ `#[must_use]` on every builder struct
9. ☐ `Validate` impl covers all MUST/SHOULD constraints
10. ☐ Payload size checked against `MAX_PAYLOAD_SIZE` before decode
11. ☐ Forward-compatible: unknown map keys skipped, not rejected
12. ☐ Float-to-int conversions validate range (NaN, infinity, overflow)

## `no_std` support

The `corim` library crate supports `#![no_std]` with `alloc`.

### Feature gates

- `std` (default) — enables `SystemTime`-based validation, `std::error::Error` impls
- `json` — implies `std`, adds `serde_json` support
- No default features = `no_std` + `alloc` only

### `nostd_prelude` pattern

Every source file in `corim/src/` imports `use crate::nostd_prelude::*;`
which re-exports `String`, `Vec`, `Box`, `BTreeMap`, `ToString`, `ToOwned`
from `alloc`. This avoids per-file `use alloc::*` imports.

### CBOR encoder/decoder

The CBOR engine uses `&mut Vec<u8>` for encoding (not `impl Write`) and
`SliceReader` for decoding (not `impl Read`). No `std::io` dependency.

### `SystemTime` gating

`decode_and_validate()` and `decode_and_validate_full()` use
`SystemTime::now()` and are gated behind `#[cfg(feature = "std")]`.
The `_at` variants that take an explicit timestamp always work.

## Decode interop relaxations

The decoder accepts several encodings beyond strict CDDL for
interoperability with real-world producers:

### Bare (untagged) UUIDs

The CDDL defines `uuid-type = bytes .size 16` (bare) and
`tagged-uuid-type = #6.37(uuid-type)` (tagged). Some type-choices
like `$tag-id-type-choice` and `$corim-id-type-choice` accept bare
`uuid-type`. Others like `$class-id-type-choice` strictly require
`tagged-uuid-type`. Our decoder accepts bare 16-byte `bstr` as UUID
in ALL type-choices for interop, even where the CDDL says tagged-only.

This relaxation is **decode-only** — encoding always uses CBOR tag 37.

### Text digest algorithm identifiers

The CDDL says `eatmc.digest = [alg: int / text, val: bytes]`. The
`Digest` struct stores the algorithm in a `DigestAlg` type-choice enum
(`DigestAlg::Int(i64)` / `DigestAlg::Text(String)`), so both integer
and text algorithm identifiers are first-class and round-trip on encode
and decode. There is no `alg = -1` sentinel.

### Flat CWT claims in protected header

Real-world producers place CWT claims (keys 1/2/4/5) directly in the
protected header map instead of nesting under key 15. The decoder
type-dispatches: key 1 as `Integer` → `alg`, key 1 as `Text` → CWT
`iss`, and synthesizes a `CwtClaims` struct from flat fields.

### Non-empty with extension keys only

The CDDL `non-empty<M>` constraint means "at least one entry". Maps
with only extension keys (e.g., key 10001 for profile-specific data)
satisfy this constraint. The derive macro tracks `__had_any_entry`
to correctly handle maps where all known fields are `None` but
extension keys were present.
### Legacy outer CBOR tags `#6.500` / `#6.502`

Early CoRIM drafts and the TCG Endorsement specification wrap the
CoRIM in `#6.500(#6.502(#6.18(...)))` (signed) or `#6.500(#6.501(...))`
(unsigned). Tags 500 and 502 were dropped from the IETF draft in
[PR #337][p337] / [issue #333][i333], merged 2025-01-22, but real-world
producers still emit them — notably NVIDIA NIC firmware CoRIMs (see
([`corim/tests/fixtures/nvidia_cx7_tcg_wrapped.cbor`](../corim/tests/fixtures/nvidia_cx7_tcg_wrapped.cbor)).

NVIDIA documents this wire format explicitly in
["NVIDIA Device Attestation and CoRIM-based Reference Measurement
Sharing v5.0 — CoRIM Structure"][nv-corim] (last updated 2026-03-05),
where their published CDDL still uses the pre-PR-#337 shape:

```cddl
corim = #6.500(corim-type-choice)
$corim-type-choice /= #6.501(corim-map)
$corim-type-choice /= #6.502(signed-corim)
```

This is therefore a *documented*, *intentional* divergence from the
IETF draft, not a producer bug — there is no NVIDIA migration path
without coordinated NIC firmware updates across deployed fleets.
Accepting the wrappers on decode is the only way to interoperate.

[`crate::compat::peel_tcg_wrappers`](../corim/src/compat.rs) strips
these wrappers transparently before strict decode. Both
`validate::decode_and_validate*` and `types::signed::decode_signed_corim`
call it at their top. Constants live in `types/tags.rs` as
`TAG_LEGACY_TOP` (500) and `TAG_LEGACY_SIGNED` (502).

The CLI prints a one-line `note:` to stderr when peeling occurred.
The `--diagnose` walker emits a `[warn ]` issue at `$` and recurses
into the inner value so the user gets full diagnostics.

This relaxation is **decode-only** — `SignedCorimBuilder` and
`CorimBuilder` always emit draft-11 wire format (no `#6.500`, no
`#6.502`). Builder tests and round-trip tests verify this.

#### Bare (untagged) `corim-map` payload

The pre-PR-#337 CDDL allowed `payload: bstr .cbor (tagged-corim-map /
corim-map)` because the outer `#6.502` provided context. The IETF
draft-11 requires `tagged-corim-map = #6.501(corim-map)`, but
TCG-style producers (including NVIDIA) still emit the bare form.

[`crate::compat::wrap_bare_corim_map`](../corim/src/compat.rs) prefixes
the synthetic `#6.501` tag header (3 bytes: `0xD9 0x01 0xF5`) onto
inputs that start with a definite-length CBOR map header
(`0xA0..=0xBB`). It runs inside `validate::decode_and_validate_full_impl`
right after `peel_tcg_wrappers`, so both relaxations chain naturally.

The `--diagnose` walker emits a `[warn ]` issue at `$.payload`
explaining the divergence and recurses into the inner map.

This relaxation is **decode-only** — encoders always emit `#6.501`.

#### Bare (untagged) `bstr` `tags[]` entries

The IETF CDDL requires every entry in the unsigned-corim-map's `tags[]`
array to be a tagged item: `#6.505(bstr)` (CoSWID), `#6.506(bstr)`
(CoMID), or `#6.508(bstr)` (CoTL). TCG-style producers (notably
NVIDIA NIC firmware CoRIMs) emit each entry as a **bare** `bstr`,
relying on the historical outer `#6.500` / `#6.502` envelope for
disambiguation.

The `ConciseTagChoice` enum has a [`BareBstr(Vec<u8>)`][cb] variant
that accepts these on decode. The strict `validate.rs` path routes
`BareBstr` entries through [`compat::decode_comid_from_tcg_bstr`][dc],
which itself accepts both NVIDIA's swapped nesting (the inner bytes
are `#6.506(map)` rather than the spec's `#6.506(bstr .cbor map)`)
and the bare-map nesting.

Reference oracle: `cocli@v0.0.1-compat` (NVIDIA's recommended tool,
per [their docs][nv-tools]) accepts the same shape via the older
`Tag = []byte` representation in `corim` package commit
[`0bbdd6c78526`][cocli-corim], which predates the `{Number, Content}`
struct refactor. Our explicit `BareBstr` variant is the type-safe
equivalent.

This relaxation is **decode-only** — encoders always emit `#6.506(bstr)`.
The variant is `#[non_exhaustive]`-friendly: it cannot be constructed
from outside the crate, so callers cannot accidentally use it on the
encode path.

[cb]: ../corim/src/types/corim.rs
[dc]: ../corim/src/compat.rs
[nv-tools]: https://docs.nvidia.com/networking/display/dpunicattestation/Tools-and-Utilities
[cocli-corim]: https://github.com/veraison/corim/tree/0bbdd6c78526

#### Tag-32 wrapping on URIs (RFC 8949 §3.4.5.3)

RFC 8610 Appendix D defines the CDDL `uri` control type as
`#6.32(tstr)`. CoRIM profile identifiers, locator hrefs, signer URIs,
and entity registration IDs therefore encode with tag 32. Their
decoders also accept legacy bare `text` emitted by older versions of
this crate and other producers; this tolerance is decode-only.

[p337]: https://github.com/ietf-rats-wg/draft-ietf-rats-corim/pull/337
[i333]: https://github.com/ietf-rats-wg/draft-ietf-rats-corim/issues/333
[nv-corim]: https://docs.nvidia.com/networking/display/dpunicattestation/corim-structure
[nv-sdk]: https://github.com/NVIDIA/attestation-sdk
[nv-rim-todo]: https://github.com/NVIDIA/attestation-sdk/blob/main/nv-attestation-sdk-cpp/src/rim.cpp#L574