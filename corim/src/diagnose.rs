// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Diagnostic decoder — best-effort inspection of a CoRIM document.
//!
//! # Stability
//!
//! **This module is a debugging aid, not part of the spec-conformance API.**
//! The shapes of [`DecodeReport`](crate::diagnose::DecodeReport),
//! [`DecodeIssue`](crate::diagnose::DecodeIssue),
//! [`Severity`](crate::diagnose::Severity), and
//! [`EnvelopeKind`](crate::diagnose::EnvelopeKind) may change between minor
//! versions without a deprecation cycle. Production decode/validate code
//! should use [`crate::validate::decode_and_validate`] or, for registered
//! profile semantics, [`crate::validate::decode_and_validate_with_registry`]
//! instead.
//!
//! Unlike [`crate::validate::decode_and_validate`], the functions in this
//! module do **not** abort on the first error. They walk the CBOR tree as
//! a generic [`Value`](crate::cbor::value::Value) and emit a
//! [`DecodeReport`](crate::diagnose::DecodeReport) containing every
//! structural problem they recognize, with a path expression, the expected
//! shape, and what was actually found. When the document names a registered
//! profile, profile semantic validation errors are collected in the same
//! report rather than aborting the walk.
//!
//! Coverage (current scope, draft-ietf-rats-corim-11):
//!
//! - Top-level envelope: tag `#6.18` (signed) or tag `#6.501` (unsigned)
//! - `COSE_Sign1-corim` 4-element array (`protected`, `unprotected`, `payload`,
//!   `signature`) — types of each element
//! - `protected-corim-header-map` — every known key, including the
//!   `bstr .cbor corim-meta-map` constraint on key 8 and the
//!   inline-vs-hash-envelope mode requirements (§4.2.1)
//! - `unsigned-corim-map` — `id`/`tags`/`profile`/`rim-validity`/`entities` types
//! - `tags[]` — top-level tag dispatch (`#6.505` CoSWID, `#6.506` CoMID,
//!   `#6.508` CoTL), including CoMID environments, triples, and measurements
//! - Registered-profile semantic validation for reference measurements,
//!   reference triples, and attestation-key triples
//!
//! # Example
//!
//! ```no_run
//! let bytes = std::fs::read("some.corim").unwrap();
//! let report = corim::diagnose::inspect(&bytes, &corim::profile::ProfileRegistry::new());
//! print!("{}", report);
//! ```

use crate::cbor;
use crate::cbor::value::{Tagged, Value};
use crate::nostd_prelude::*;
use crate::profile::{Profile, ProfileRegistry};
use crate::types::corim::ProfileChoice;
use crate::types::measurement::MeasurementMap;
use crate::types::signed::{
    CORIM_CONTENT_TYPE, COSE_HEADER_ALG, COSE_HEADER_CONTENT_TYPE, COSE_HEADER_CORIM_META,
    COSE_HEADER_CWT_CLAIMS, COSE_HEADER_KID, COSE_HEADER_PAYLOAD_HASH_ALG,
    COSE_HEADER_PAYLOAD_LOCATION, COSE_HEADER_PAYLOAD_PREIMAGE_CT, COSE_HEADER_X5BAG,
    COSE_HEADER_X5CHAIN, COSE_HEADER_X5T, COSE_HEADER_X5U,
};
use crate::types::tags::{
    CLASS_KEY_CLASS_ID, CLASS_KEY_INDEX, CLASS_KEY_LAYER, CLASS_KEY_MODEL, CLASS_KEY_VENDOR,
    COMID_KEY_ENTITIES, COMID_KEY_LANGUAGE, COMID_KEY_LINKED_TAGS, COMID_KEY_TAG_IDENTITY,
    COMID_KEY_TRIPLES, CORIM_KEY_DEPENDENT_RIMS, CORIM_KEY_ENTITIES, CORIM_KEY_ID,
    CORIM_KEY_PROFILE, CORIM_KEY_RIM_VALIDITY, CORIM_KEY_TAGS, ENV_KEY_CLASS, ENV_KEY_GROUP,
    ENV_KEY_INSTANCE, MEAS_KEY_AUTHORIZED_BY, MEAS_KEY_MKEY, MEAS_KEY_MVAL, MVAL_KEY_CRYPTOKEYS,
    MVAL_KEY_DIGESTS, MVAL_KEY_FLAGS, MVAL_KEY_INTEGRITY_REGISTERS, MVAL_KEY_INT_RANGE,
    MVAL_KEY_IP_ADDR, MVAL_KEY_MAC_ADDR, MVAL_KEY_NAME, MVAL_KEY_RAW_VALUE,
    MVAL_KEY_RAW_VALUE_MASK_DEPRECATED, MVAL_KEY_SERIAL_NUMBER, MVAL_KEY_SVN, MVAL_KEY_UEID,
    MVAL_KEY_UUID, MVAL_KEY_VERSION, TAG_COMID, TAG_CORIM, TAG_COSWID, TAG_COTL, TAG_LEGACY_SIGNED,
    TAG_LEGACY_TOP, TAG_OID, TAG_SIGNED_CORIM, TAG_URI, TAG_UUID, TRIPLES_KEY_ATTEST_KEY,
    TRIPLES_KEY_COND_ENDORSEMENT, TRIPLES_KEY_COND_ENDORSEMENT_SERIES, TRIPLES_KEY_COSWID,
    TRIPLES_KEY_DEPENDENCY, TRIPLES_KEY_ENDORSED, TRIPLES_KEY_IDENTITY, TRIPLES_KEY_MEMBERSHIP,
    TRIPLES_KEY_REFERENCE,
};
use crate::types::triples::{AttestKeyTriple, ReferenceTriple};
use crate::Validate;

use core::fmt;

// ===========================================================================
// Public types
// ===========================================================================

/// Severity of a decoding diagnostic.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// A violation that prevents strict decoding or profile validation.
    Error,
    /// A spec-level concern (e.g. SHOULD violation) that does not prevent decoding.
    Warning,
    /// Informational — typically used to confirm a section was recognized.
    Info,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Error => f.write_str("error"),
            Severity::Warning => f.write_str("warn "),
            Severity::Info => f.write_str("ok   "),
        }
    }
}

/// One issue or recognized section discovered during inspection.
///
/// Field layout is **unstable**; access via the [`severity`](Self::severity),
/// [`path`](Self::path), [`message`](Self::message), and [`hint`](Self::hint)
/// accessors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeIssue {
    pub(crate) severity: Severity,
    pub(crate) path: String,
    pub(crate) message: String,
    pub(crate) hint: Option<&'static str>,
}

impl DecodeIssue {
    /// Severity of this diagnostic.
    pub fn severity(&self) -> Severity {
        self.severity
    }
    /// JSON-pointer-like path within the CBOR document (e.g. `$.protected.8`).
    pub fn path(&self) -> &str {
        &self.path
    }
    /// Short description of the finding.
    pub fn message(&self) -> &str {
        &self.message
    }
    /// Optional remediation hint for the producer.
    pub fn hint(&self) -> Option<&'static str> {
        self.hint
    }
}

/// Result of [`inspect`] — a flat list of issues plus the detected envelope kind.
///
/// Field layout is **unstable**; access via [`issues`](Self::issues),
/// [`envelope`](Self::envelope), [`error_count`](Self::error_count), and
/// [`warning_count`](Self::warning_count).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeReport {
    pub(crate) issues: Vec<DecodeIssue>,
    pub(crate) envelope: EnvelopeKind,
}

/// What the top-level CBOR tag indicates.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EnvelopeKind {
    #[default]
    Unknown,
    /// `#6.18(...)` — COSE_Sign1-corim.
    Signed,
    /// `#6.501(...)` — tagged-unsigned-corim-map.
    Unsigned,
}

impl DecodeReport {
    /// All issues in walk order (errors, warnings, and informational entries).
    pub fn issues(&self) -> &[DecodeIssue] {
        &self.issues
    }
    /// What the top-level CBOR tag indicated.
    pub fn envelope(&self) -> EnvelopeKind {
        self.envelope
    }
    /// Number of `Error`-severity issues.
    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .count()
    }
    /// Number of `Warning`-severity issues.
    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Warning)
            .count()
    }
}

impl fmt::Display for DecodeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.envelope {
            EnvelopeKind::Signed => "signed CoRIM (tag 18)",
            EnvelopeKind::Unsigned => "unsigned CoRIM (tag 501)",
            EnvelopeKind::Unknown => "unrecognized envelope",
        };
        writeln!(f, "Diagnose: {}", kind)?;
        for issue in &self.issues {
            writeln!(f, "  [{}] {}", issue.severity, issue.path)?;
            writeln!(f, "         {}", issue.message)?;
            if let Some(hint) = issue.hint {
                writeln!(f, "         hint: {}", hint)?;
            }
        }
        writeln!(
            f,
            "Summary: {} error(s), {} warning(s)",
            self.error_count(),
            self.warning_count()
        )?;
        Ok(())
    }
}

// ===========================================================================
// Inspector — accumulator with helpers
// ===========================================================================

struct Inspector<'a> {
    report: DecodeReport,
    budget: cbor::DecodeBudget,
    /// Registry of all profile implementations available for lookup.
    profiles: &'a ProfileRegistry,
    /// Profile resolved from the manifest's `corim-map.profile` field —
    /// `Some` if the field was present AND the registry knows that
    /// identifier. Used to label profile-defined extension keys and
    /// run profile semantic validation.
    current_profile: Option<&'a dyn Profile>,
    hash_payload: bool,
}

impl<'a> Inspector<'a> {
    fn new(profiles: &'a ProfileRegistry) -> Self {
        Self {
            report: DecodeReport::default(),
            budget: cbor::DecodeBudget::default(),
            profiles,
            current_profile: None,
            hash_payload: false,
        }
    }

    fn err(&mut self, path: impl Into<String>, msg: impl Into<String>) {
        self.report.issues.push(DecodeIssue {
            severity: Severity::Error,
            path: path.into(),
            message: msg.into(),
            hint: None,
        });
    }

    fn err_hint(&mut self, path: impl Into<String>, msg: impl Into<String>, hint: &'static str) {
        self.report.issues.push(DecodeIssue {
            severity: Severity::Error,
            path: path.into(),
            message: msg.into(),
            hint: Some(hint),
        });
    }

    fn warn(&mut self, path: impl Into<String>, msg: impl Into<String>) {
        self.report.issues.push(DecodeIssue {
            severity: Severity::Warning,
            path: path.into(),
            message: msg.into(),
            hint: None,
        });
    }

    fn info(&mut self, path: impl Into<String>, msg: impl Into<String>) {
        self.report.issues.push(DecodeIssue {
            severity: Severity::Info,
            path: path.into(),
            message: msg.into(),
            hint: None,
        });
    }
}

/// Brief human name for a [`Value`] kind, used in error messages.
fn value_kind(v: &Value) -> &'static str {
    match v {
        Value::Integer(_) => "integer",
        Value::Bytes(_) => "bytes",
        Value::Text(_) => "text",
        Value::Array(_) => "array",
        Value::Map(_) => "map",
        Value::Tag(_, _) => "tag",
        Value::Bool(_) => "bool",
        Value::Null => "null",
        Value::Float(_) => "float",
    }
}

// ===========================================================================
// Public entrypoint
// ===========================================================================

/// Inspect a CBOR-encoded CoRIM document and return a diagnostic report.
///
/// This walks the document as a generic [`Value`] tree (see [module-level
/// docs][self] for coverage) and never aborts on the first error — every
/// recognizable structural or profile-semantic problem is appended to the
/// [`DecodeReport`].
///
/// If the manifest's `corim-map.profile` field names a registered
/// [`Profile`], the walker uses [`Profile::diagnose_mval_entry`] to label
/// profile-defined measurement keys and invokes the profile's reference-
/// measurement, reference-triple, and attestation-key-triple validation
/// hooks. Semantic failures are emitted as error-severity issues while the
/// walk continues. Pass `&ProfileRegistry::new()` to perform structural
/// inspection without profile-specific labels or validation.
pub fn inspect(bytes: &[u8], profiles: &ProfileRegistry) -> DecodeReport {
    let mut ins = Inspector::new(profiles);

    // Resource failures terminate inspection; do not turn them into opaque
    // payload fallbacks or reset budgets for each embedded CBOR item.
    if let Err(e) = crate::validate::check_document_framing(bytes, &cbor::DecodeLimits::default()) {
        ins.err("$", e.to_string());
        return ins.report;
    }

    if bytes.is_empty() {
        ins.err("$", "input is empty");
        return ins.report;
    }

    // First decode as a generic Value so we can inspect the top-level tag
    // without committing to any schema.
    let top: Value = match ins.budget.decode_value_exact(bytes) {
        Ok(v) => v,
        Err(e) => {
            ins.err("$", format!("not valid CBOR: {}", e));
            return ins.report;
        }
    };

    match top {
        Value::Tag(outer_tag @ (TAG_LEGACY_TOP | TAG_LEGACY_SIGNED), inner) => {
            // Producer used a legacy outer wrapper (TCG Endorsement spec /
            // early CoRIM drafts / NVIDIA NIC firmware). Warn and recurse
            // into the inner value so the user still gets full diagnostics.
            ins.warn(
                "$",
                format!(
                    "found legacy outer tag #6.{} — dropped from IETF draft-10 (PR #337, Jan 2025); \
still emitted by the TCG Endorsement spec and some real-world producers (e.g. NVIDIA). \
The library accepts these on decode; encode always uses draft-11 tags.",
                    outer_tag
                ),
            );
            inspect_top_value(&mut ins, *inner);
        }
        other => inspect_top_value(&mut ins, other),
    }

    if let Err(e) = ins.budget.check() {
        ins.err("$", e.to_string());
    }
    ins.report
}

/// Dispatch on the top-level (post-peel) [`Value`] of a CoRIM document.
fn inspect_top_value(ins: &mut Inspector<'_>, top: Value) {
    match top {
        Value::Tag(
            tag @ (TAG_SIGNED_CORIM | crate::types::tags::TAG_MULTI_SIGNED_CORIM),
            inner,
        ) => {
            ins.report.envelope = EnvelopeKind::Signed;
            ins.info("$", format!("recognized CBOR tag {} (signed-corim)", tag));
            if tag == TAG_SIGNED_CORIM {
                inspect_cose_sign1(ins, *inner);
            } else {
                inspect_cose_sign(ins, *inner);
            }
        }
        Value::Tag(TAG_CORIM, inner) => {
            ins.report.envelope = EnvelopeKind::Unsigned;
            ins.info(
                "$",
                format!(
                    "recognized CBOR tag {} (tagged-unsigned-corim-map)",
                    TAG_CORIM
                ),
            );
            inspect_corim_map(ins, "$", *inner);
        }
        Value::Tag(TAG_LEGACY_TOP, inner) | Value::Tag(TAG_LEGACY_SIGNED, inner) => {
            // Nested legacy wrapper (e.g. NVIDIA emits 500(502(18(...)))).
            // Recurse silently — the outermost was already warned about.
            inspect_top_value(ins, *inner);
        }
        Value::Tag(t, _) => {
            ins.err(
                "$",
                format!(
                    "expected CBOR tag {} (unsigned-corim) or {} (signed-corim), found tag {}",
                    TAG_CORIM, TAG_SIGNED_CORIM, t
                ),
            );
        }
        other => {
            ins.err(
                "$",
                format!(
                    "expected a CBOR-tagged value (#6.{} or #6.{}), found bare {}",
                    TAG_CORIM,
                    TAG_SIGNED_CORIM,
                    value_kind(&other)
                ),
            );
        }
    }
}

// ===========================================================================
// COSE_Sign1-corim envelope (RFC 9052 §4.2)
// ===========================================================================

fn inspect_cose_sign1(ins: &mut Inspector<'_>, v: Value) {
    let arr = match v {
        Value::Array(a) => a,
        other => {
            ins.err_hint(
                "$",
                format!(
                    "COSE_Sign1 must be a 4-element array, found {}",
                    value_kind(&other)
                ),
                "RFC 9052 §4: COSE_Sign1 = [protected, unprotected, payload, signature]",
            );
            return;
        }
    };

    if arr.len() != 4 {
        ins.err_hint(
            "$",
            format!("COSE_Sign1 array has {} element(s), expected 4", arr.len()),
            "RFC 9052 §4: COSE_Sign1 = [protected, unprotected, payload, signature]",
        );
        // Continue with as many elements as we have.
    }

    let mut it = arr.into_iter();
    if let Some(protected) = it.next() {
        inspect_cose_protected(ins, "$.protected", protected);
    }
    if let Some(unprotected) = it.next() {
        inspect_cose_unprotected(ins, "$.unprotected", unprotected);
    }
    if let Some(payload) = it.next() {
        inspect_cose_payload(ins, payload);
    }
    if let Some(signature) = it.next() {
        inspect_cose_signature(ins, "$.signature", signature);
    }
}

fn inspect_cose_sign(ins: &mut Inspector<'_>, value: Value) {
    let Value::Array(parts) = value else {
        ins.err("$", "COSE_Sign must be a four-element array");
        return;
    };
    if parts.len() != 4 {
        ins.err("$", "COSE_Sign requires four elements");
    }
    let mut parts = parts.into_iter();
    let body_header = parts
        .next()
        .and_then(|header| inspect_cose_protected(ins, "$.protected", header));
    if let Some(header) = parts.next() {
        inspect_cose_unprotected(ins, "$.unprotected", header);
    }
    if let Some(payload) = parts.next() {
        inspect_cose_payload(ins, payload);
    }
    match parts.next() {
        Some(Value::Array(signatures)) if !signatures.is_empty() => {
            for (index, signature) in signatures.into_iter().enumerate() {
                let path = format!("$.signatures[{index}]");
                let Value::Array(fields) = signature else {
                    ins.err(&path, "signature entry must be an array");
                    continue;
                };
                if fields.len() != 3 {
                    ins.err(&path, "signature entry requires three elements");
                }
                let mut fields = fields.into_iter();
                if let Some(header) = fields.next() {
                    let body_hash = ins.hash_payload;
                    let signer = inspect_cose_protected(ins, &format!("{path}.protected"), header);
                    ins.hash_payload = body_hash;
                    if let (Some(body), Some(signer)) = (&body_header, signer) {
                        if let Err(error) = signer.check_against(body, index) {
                            ins.err(&path, error);
                        }
                    }
                }
                if let Some(header) = fields.next() {
                    inspect_cose_unprotected(ins, &format!("{path}.unprotected"), header);
                }
                if let Some(signature) = fields.next() {
                    inspect_cose_signature(ins, &format!("{path}.signature"), signature);
                }
            }
        }
        _ => ins.err(
            "$.signatures",
            "COSE_Sign requires a non-empty signature array",
        ),
    }
}

fn inspect_cose_protected(
    ins: &mut Inspector<'_>,
    path: &str,
    v: Value,
) -> Option<crate::types::signed::multi::HeaderIdentity> {
    let bytes = match v {
        Value::Bytes(b) => b,
        other => {
            ins.err_hint(
                path,
                format!(
                    "protected header must be a byte string (bstr .cbor protected-corim-header-map), found {}",
                    value_kind(&other)
                ),
                "RFC 9052 §4: protected MUST be `bstr .cbor header_map`",
            );
            return None;
        }
    };

    if bytes.is_empty() {
        ins.err(
            path,
            "protected header byte string is empty (must encode a non-empty CBOR map)",
        );
        return None;
    }

    let inner: Value = match ins.budget.decode_value_exact(&bytes) {
        Ok(v) => v,
        Err(e) => {
            ins.err(
                path,
                format!("inner CBOR of protected header is not valid: {}", e),
            );
            return None;
        }
    };

    if let Value::Map(fields) = &inner {
        ins.hash_payload = fields.iter().any(|(k, _)| {
            k == &Value::Integer(i128::from(
                crate::types::signed::COSE_HEADER_PAYLOAD_HASH_ALG,
            ))
        });
    }
    inspect_protected_header_map(ins, path, inner)
}

fn inspect_cose_unprotected(ins: &mut Inspector<'_>, path: &str, v: Value) {
    match v {
        Value::Map(entries) => {
            for (label, value) in &entries {
                let Value::Integer(label) = label else {
                    continue;
                };
                if *label == i128::from(COSE_HEADER_X5BAG)
                    || *label == i128::from(COSE_HEADER_X5CHAIN)
                {
                    if let Err(error) = crate::types::signed::CoseX509::from_value(value.clone()) {
                        ins.err(format!("{path}.{label}"), error.to_string());
                    }
                }
            }
            // Unprotected header is `* cose-label => cose-value`. We don't
            // type-check individual entries.
            ins.info(
                path,
                "unprotected header is a CBOR map (contents not inspected)",
            );
        }
        other => ins.err(
            path,
            format!(
                "unprotected header must be a CBOR map, found {}",
                value_kind(&other)
            ),
        ),
    }
}

fn inspect_cose_payload(ins: &mut Inspector<'_>, v: Value) {
    if ins.hash_payload && matches!(&v, Value::Bytes(_)) {
        ins.info(
            "$.payload",
            "hash-envelope digest (opaque bytes; not decoded as CBOR)",
        );
        return;
    }
    match v {
        Value::Null => {
            ins.info(
                "$.payload",
                "payload is nil (detached or hash-envelope mode)",
            );
        }
        Value::Bytes(b) => {
            if b.is_empty() {
                ins.warn("$.payload", "payload byte string is empty");
                return;
            }
            // The payload is `bstr .cbor tagged-unsigned-corim-map / hash-envelope-digest`.
            // Try decoding as CBOR first; if it parses as #6.501, walk it.
            match ins.budget.decode_value_exact(&b) {
                Ok(Value::Tag(TAG_CORIM, inner)) => {
                    ins.info(
                        "$.payload",
                        format!(
                            "payload decodes as #6.{}(unsigned-corim-map) ({} bytes)",
                            TAG_CORIM,
                            b.len()
                        ),
                    );
                    inspect_corim_map(ins, "$.payload", *inner);
                }
                Ok(Value::Tag(t, _)) => {
                    ins.err_hint(
                        "$.payload",
                        format!(
                            "payload CBOR is tagged #6.{}; expected #6.{} (tagged-unsigned-corim-map)",
                            t, TAG_CORIM
                        ),
                        "If this is a hash-envelope, payload should be raw digest bytes (no CBOR wrapping)",
                    );
                }
                Ok(Value::Map(m)) => {
                    // Bare `corim-map` payload — TCG-style untagged form.
                    // The library accepts this via `compat::wrap_bare_corim_map`,
                    // so this is informational, not a warning.
                    ins.warn(
                        "$.payload",
                        format!(
                            "payload is a bare CBOR map (not #6.{}-tagged) — TCG-style untagged corim-map. \
The library accepts this on decode; encoders always emit the tag.",
                            TAG_CORIM
                        ),
                    );
                    // Recurse into the map so the user gets full diagnostics.
                    inspect_corim_map(ins, "$.payload", Value::Map(m));
                }
                Ok(other) => {
                    // Could be a hash-envelope digest (raw bytes that happen to be valid CBOR).
                    ins.warn(
                        "$.payload",
                        format!(
                            "payload bytes parse as bare CBOR {} (not tagged); could be a hash-envelope digest or malformed payload",
                            value_kind(&other)
                        ),
                    );
                }
                Err(_) => {
                    // Likely a raw digest in hash-envelope mode.
                    ins.info(
                        "$.payload",
                        format!(
                            "payload is {} bytes that do not parse as CBOR; treated as hash-envelope digest",
                            b.len()
                        ),
                    );
                }
            }
        }
        other => ins.err(
            "$.payload",
            format!(
                "payload must be a byte string or nil, found {}",
                value_kind(&other)
            ),
        ),
    }
}

fn inspect_cose_signature(ins: &mut Inspector<'_>, path: &str, v: Value) {
    match v {
        Value::Bytes(b) => {
            if b.is_empty() {
                ins.err(path, "signature byte string is empty");
            } else {
                ins.info(path, format!("signature is {} bytes", b.len()));
            }
        }
        other => ins.err(
            path,
            format!(
                "signature must be a byte string, found {}",
                value_kind(&other)
            ),
        ),
    }
}

// ===========================================================================
// protected-corim-header-map  (§4.2.1)
// ===========================================================================

fn inspect_protected_header_map(
    ins: &mut Inspector<'_>,
    base: &str,
    v: Value,
) -> Option<crate::types::signed::multi::HeaderIdentity> {
    let map = match v {
        Value::Map(m) => m,
        other => {
            ins.err(
                base,
                format!(
                    "protected header inner CBOR must be a map, found {}",
                    value_kind(&other)
                ),
            );
            return None;
        }
    };

    let mut have_alg = false;
    let mut have_corim_meta = false;
    let mut have_cwt_claims = false;
    let mut have_content_type = false;
    let mut have_payload_preimage_ct = false;
    let mut have_cwt_iss_flat = false;
    let mut identity = crate::types::signed::multi::HeaderIdentity::default();

    for (k, val) in map {
        let key = match &k {
            Value::Integer(n) => match i64::try_from(*n) {
                Ok(k) => k,
                Err(_) => {
                    ins.info(
                        format!("{base}[{n}]"),
                        format!(
                            "integer label {n} is a valid COSE header label (value not inspected)"
                        ),
                    );
                    continue;
                }
            },
            Value::Text(label) => {
                ins.info(
                    format!("{base}[{label:?}]"),
                    format!(
                        "text label {label:?} is a valid COSE header label (value not inspected)"
                    ),
                );
                continue;
            }
            other => {
                ins.warn(
                    base,
                    format!(
                        "invalid COSE header key ({}); RFC 9052 §1.5 requires int or tstr",
                        value_kind(other)
                    ),
                );
                continue;
            }
        };

        let path = format!("{base}.{}", key);

        match key {
            COSE_HEADER_ALG => match &val {
                Value::Integer(alg) => {
                    have_alg = true;
                    match i64::try_from(*alg) {
                        Ok(alg) => identity.alg = Some(alg),
                        Err(_) => {
                            ins.err(path.clone(), "alg is outside the supported integer range")
                        }
                    }
                }
                Value::Text(issuer) => {
                    have_cwt_iss_flat = true;
                    identity.flat_issuer = Some(issuer.clone());
                    ins.warn(
                        path,
                        "legacy CWT issuer is carried flat alongside alg at key 1",
                    );
                }
                _ => ins.err(
                    path,
                    format!(
                        "alg (key 1) must be int or legacy flat issuer text, found {}",
                        value_kind(&val)
                    ),
                ),
            },
            COSE_HEADER_CONTENT_TYPE => match val {
                Value::Text(t) => {
                    have_content_type = true;
                    if t != CORIM_CONTENT_TYPE {
                        ins.warn(
                            path,
                            format!(
                                "content-type (key 3) is {:?}, expected {:?}",
                                t, CORIM_CONTENT_TYPE
                            ),
                        );
                    }
                }
                Value::Integer(_) => {
                    have_content_type = true;
                    ins.warn(
                        path,
                        "content-type (key 3) is an integer (CoAP content-format); CoRIM §4.2.1 requires the tstr form",
                    );
                }
                _ => ins.err(
                    path,
                    format!(
                        "content-type (key 3) must be tstr, found {}",
                        value_kind(&val)
                    ),
                ),
            },
            COSE_HEADER_KID => match val {
                Value::Bytes(kid) => {
                    ins.info(
                        path,
                        format!(
                            "kid (key 4) is a {}-byte bstr; protected placement is permitted by RFC 9052 §3",
                            kid.len()
                        ),
                    );
                }
                Value::Text(_) => {
                    // CWT iss carried flat — common producer pattern.
                    have_cwt_iss_flat = true;
                    ins.info(
                        path,
                        "key 4 is a tstr — interpreted as CWT iss claim placed flat in protected header",
                    );
                }
                _ => ins.err(
                    path,
                    format!(
                        "key 4 must be bstr (kid) or tstr (CWT iss), found {}",
                        value_kind(&val)
                    ),
                ),
            },
            COSE_HEADER_CORIM_META => match val {
                Value::Bytes(b) => {
                    have_corim_meta = true;
                    match ins.budget.decode_value_exact(&b) {
                        Ok(Value::Map(map)) => {
                            identity.metadata_issuer = map.iter().find_map(|(key, value)| {
                                if *key
                                    != Value::Integer(i128::from(
                                        crate::types::tags::META_KEY_SIGNER,
                                    ))
                                {
                                    return None;
                                }
                                let Value::Map(signer) = value else {
                                    return None;
                                };
                                signer.iter().find_map(|(key, value)| match value {
                                    Value::Text(name)
                                        if *key
                                            == Value::Integer(i128::from(
                                                crate::types::tags::SIGNER_KEY_NAME,
                                            )) =>
                                    {
                                        Some(name.clone())
                                    }
                                    _ => None,
                                })
                            });
                            ins.info(
                                path,
                                format!(
                                    "corim-meta (key 8) decoded as bstr .cbor map ({} bytes)",
                                    b.len()
                                ),
                            );
                        }
                        Ok(other) => ins.err(
                            path,
                            format!(
                                "corim-meta (key 8) byte-string contents are CBOR {}, expected map",
                                value_kind(&other)
                            ),
                        ),
                        Err(e) => ins.err(
                            path,
                            format!("corim-meta (key 8) inner CBOR did not parse: {}", e),
                        ),
                    }
                }
                Value::Map(_) => {
                    ins.err_hint(
                        path,
                        "corim-meta (key 8) is a bare CBOR map, but the spec requires `bstr .cbor corim-meta-map` (a byte string wrapping the CBOR-encoded map)",
                        "Producer should encode the corim-meta-map to bytes, then store those bytes as a CBOR byte string at key 8",
                    );
                }
                _ => ins.err(
                    path,
                    format!(
                        "corim-meta (key 8) must be a byte string wrapping a CBOR map, found {}",
                        value_kind(&val)
                    ),
                ),
            },
            COSE_HEADER_CWT_CLAIMS => match val {
                Value::Map(claims) => {
                    have_cwt_claims = true;
                    identity.cwt_issuer = claims.iter().find_map(|(key, value)| match value {
                        Value::Text(issuer)
                            if *key
                                == Value::Integer(i128::from(
                                    crate::types::signed::CWT_CLAIM_ISS,
                                )) =>
                        {
                            Some(issuer.clone())
                        }
                        _ => None,
                    });
                    ins.info(path, "CWT-Claims (key 15) is a CBOR map");
                }
                _ => ins.err(
                    path,
                    format!(
                        "CWT-Claims (key 15) must be a map, found {}",
                        value_kind(&val)
                    ),
                ),
            },
            COSE_HEADER_PAYLOAD_HASH_ALG => {
                identity.hash_payload = true;
                if !matches!(val, Value::Integer(_)) {
                    ins.err(
                        path,
                        format!(
                            "payload_hash_alg (key 258) must be int, found {}",
                            value_kind(&val)
                        ),
                    );
                }
            }
            COSE_HEADER_PAYLOAD_PREIMAGE_CT => match val {
                Value::Text(_) => have_payload_preimage_ct = true,
                _ => ins.err(
                    path,
                    format!(
                        "payload_preimage_content_type (key 259) must be tstr, found {}",
                        value_kind(&val)
                    ),
                ),
            },
            COSE_HEADER_PAYLOAD_LOCATION => {
                if !matches!(val, Value::Text(_)) {
                    ins.err(
                        path,
                        format!(
                            "payload_location (key 260) must be tstr, found {}",
                            value_kind(&val)
                        ),
                    );
                }
            }
            COSE_HEADER_X5BAG | COSE_HEADER_X5CHAIN => {
                if let Err(error) = crate::types::signed::CoseX509::from_value(val) {
                    ins.err(path, error.to_string());
                }
            }
            COSE_HEADER_X5T => {
                if !matches!(val, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "x5t (key 34) must be a [hashAlg, hashValue] array, found {}",
                            value_kind(&val)
                        ),
                    );
                }
            }
            COSE_HEADER_X5U => {
                if !matches!(val, Value::Text(_)) {
                    ins.err(
                        path,
                        format!(
                            "x5u (key 35) must be tstr (URI), found {}",
                            value_kind(&val)
                        ),
                    );
                }
            }
            _ => {
                ins.info(
                    path,
                    format!("unrecognized header key {} (passed through as extra)", key),
                );
            }
        }
    }

    // §4.2.1 structural rules.
    if !have_alg {
        ins.err(base, "missing required key 1 (alg)");
    }
    let inline_mode = have_content_type;
    let hash_envelope_mode = have_payload_preimage_ct;
    if !inline_mode && !hash_envelope_mode {
        ins.err_hint(
            base,
            "missing both content-type (key 3, inline mode) and payload_preimage_content_type (key 259, hash-envelope mode)",
            "draft-ietf-rats-corim-11 §4.2.1 requires exactly one of these",
        );
    } else if inline_mode && hash_envelope_mode {
        ins.warn(
            base,
            "both content-type (key 3) and payload_preimage_content_type (key 259) are present; pick one mode",
        );
    }
    if !have_corim_meta && !have_cwt_claims && !have_cwt_iss_flat {
        ins.err_hint(
            base,
            "meta-group violation: at least one of corim-meta (key 8) or CWT-Claims (key 15) must be present",
            "draft-ietf-rats-corim-11 §4.2.1 meta-group: ((corim-meta-identity, ?cwt-claims-identity) // cwt-claims-identity)",
        );
    }
    Some(identity)
}

// ===========================================================================
// unsigned-corim-map  (§4.1)
// ===========================================================================

fn inspect_corim_map(ins: &mut Inspector<'_>, base_path: &str, v: Value) {
    let map = match v {
        Value::Map(m) => m,
        other => {
            ins.err(
                base_path,
                format!(
                    "tagged-unsigned-corim-map inner value must be a map, found {}",
                    value_kind(&other)
                ),
            );
            return;
        }
    };

    let mut have_id = false;
    let mut have_tags = false;
    let mut tags_value: Option<Value> = None;

    for (k, val) in map {
        let key = match &k {
            Value::Integer(n) => match i64::try_from(*n) {
                Ok(v) => v,
                Err(_) => {
                    ins.warn(
                        base_path,
                        format!("corim-map key {} out of i64 range; skipped", n),
                    );
                    continue;
                }
            },
            other => {
                ins.warn(
                    base_path,
                    format!(
                        "corim-map has non-integer key ({}); ignored",
                        value_kind(other)
                    ),
                );
                continue;
            }
        };

        let path = format!("{}.{}", base_path, key);

        match key {
            CORIM_KEY_ID => {
                have_id = true;
                match val {
                    Value::Text(_) => {}
                    Value::Bytes(b) if b.len() == 16 => {} // bare uuid (interop)
                    Value::Tag(TAG_UUID, inner) => match *inner {
                        Value::Bytes(b) if b.len() == 16 => {}
                        other => ins.err(
                            path,
                            format!(
                                "id (key 0) tagged-uuid inner must be 16-byte bstr, found {} of len {}",
                                value_kind(&other),
                                if let Value::Bytes(ref b) = other { b.len() } else { 0 }
                            ),
                        ),
                    },
                    other => ins.err(
                        path,
                        format!(
                            "id (key 0) must be tstr or (tagged-)uuid-type, found {}",
                            value_kind(&other)
                        ),
                    ),
                }
            }
            CORIM_KEY_TAGS => {
                have_tags = true;
                tags_value = Some(val);
            }
            CORIM_KEY_DEPENDENT_RIMS => {
                if !matches!(val, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "dependent-rims (key 2) must be array of corim-locator-map, found {}",
                            value_kind(&val)
                        ),
                    );
                }
            }
            CORIM_KEY_PROFILE => match val {
                Value::Text(ref s) => {
                    ins.warn(
                        path.clone(),
                        "legacy untagged profile URI; conformant encoding is #6.32(tstr)",
                    );
                    select_profile_uri(ins, &path, s);
                }
                Value::Tag(TAG_URI, ref inner) => {
                    if let Value::Text(ref s) = **inner {
                        select_profile_uri(ins, &path, s);
                    } else {
                        ins.err(
                            path,
                            format!(
                                "profile (key 3) URI tag #6.{} must wrap tstr, found {}",
                                TAG_URI,
                                value_kind(inner)
                            ),
                        );
                    }
                }
                Value::Tag(TAG_OID, ref inner) => {
                    if let Value::Bytes(ref b) = **inner {
                        let id = ProfileChoice::Oid(b.clone());
                        if let Some(p) = ins.profiles.get(&id) {
                            ins.current_profile = Some(p);
                            ins.info(
                                path.clone(),
                                format!(
                                    "profile (key 3) OID matched registered profile ({} bytes)",
                                    b.len()
                                ),
                            );
                        }
                    } else {
                        ins.err(
                            path.clone(),
                            format!(
                                "profile (key 3) tagged-oid inner must be bstr, found {}",
                                value_kind(inner)
                            ),
                        );
                    }
                }
                _ => ins.err(
                    path,
                    format!(
                        "profile (key 3) must be uri (#6.{}(tstr)) or tagged-oid-type, found {}",
                        TAG_URI,
                        value_kind(&val)
                    ),
                ),
            },
            CORIM_KEY_RIM_VALIDITY => {
                if !matches!(val, Value::Map(_)) {
                    ins.err(
                        path,
                        format!(
                            "rim-validity (key 4) must be a validity-map, found {}",
                            value_kind(&val)
                        ),
                    );
                }
            }
            CORIM_KEY_ENTITIES => {
                if !matches!(val, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "entities (key 5) must be array of corim-entity-map, found {}",
                            value_kind(&val)
                        ),
                    );
                }
            }
            _ => {
                ins.info(
                    path,
                    format!("unrecognized corim-map key {} (extension)", key),
                );
            }
        }
    }

    if !have_id {
        ins.err(base_path, "missing required key 0 (id)");
    }
    if !have_tags {
        ins.err(base_path, "missing required key 1 (tags)");
    }

    if let Some(v) = tags_value {
        inspect_tags_array(ins, &format!("{}.1", base_path), v);
    }
}

fn select_profile_uri(ins: &mut Inspector<'_>, path: &str, uri: &str) {
    let id = ProfileChoice::Uri(uri.into());
    if let Some(profile) = ins.profiles.get(&id) {
        ins.current_profile = Some(profile);
        ins.info(
            path,
            format!("profile (key 3) URI matched registered profile: {uri}"),
        );
    }
}

// ===========================================================================
// tags[] — top-level tag dispatch only (no recursion into inner CBOR)
// ===========================================================================

fn inspect_tags_array(ins: &mut Inspector<'_>, base_path: &str, v: Value) {
    let arr = match v {
        Value::Array(a) => a,
        other => {
            ins.err(
                base_path,
                format!(
                    "tags (key 1) must be a non-empty array, found {}",
                    value_kind(&other)
                ),
            );
            return;
        }
    };

    if arr.is_empty() {
        ins.err(
            base_path,
            "tags array is empty (CDDL requires at least one)",
        );
        return;
    }

    for (i, tag) in arr.into_iter().enumerate() {
        let path = format!("{}[{}]", base_path, i);
        match tag {
            Value::Tag(TAG_COMID, inner) => match *inner {
                Value::Bytes(b) => {
                    ins.info(
                        path.clone(),
                        format!(
                            "tagged-concise-mid-tag (#6.{}), {} bytes inner CBOR",
                            TAG_COMID,
                            b.len()
                        ),
                    );
                    inspect_comid_bytes(ins, &path, &b);
                }
                other => ins.err(
                    path,
                    format!(
                        "#6.{} (CoMID) inner must be bstr .cbor concise-mid-tag, found {}",
                        TAG_COMID,
                        value_kind(&other)
                    ),
                ),
            },
            Value::Tag(TAG_COSWID, inner) => match *inner {
                Value::Bytes(b) => ins.info(
                    path,
                    format!(
                        "tagged-concise-swid-tag (#6.{}), {} bytes inner CBOR",
                        TAG_COSWID,
                        b.len()
                    ),
                ),
                other => ins.err(
                    path,
                    format!(
                        "#6.{} (CoSWID) inner must be bstr .cbor concise-swid-tag, found {}",
                        TAG_COSWID,
                        value_kind(&other)
                    ),
                ),
            },
            Value::Tag(TAG_COTL, inner) => match *inner {
                Value::Bytes(b) => ins.info(
                    path,
                    format!(
                        "tagged-concise-tl-tag (#6.{}), {} bytes inner CBOR",
                        TAG_COTL,
                        b.len()
                    ),
                ),
                other => ins.err(
                    path,
                    format!(
                        "#6.{} (CoTL) inner must be bstr .cbor concise-tl-tag, found {}",
                        TAG_COTL,
                        value_kind(&other)
                    ),
                ),
            },
            Value::Tag(t, _) => ins.warn(
                path,
                format!(
                    "tag #6.{} is not a recognized CoRIM tag type ({}/{}/{} expected)",
                    t, TAG_COSWID, TAG_COMID, TAG_COTL
                ),
            ),
            Value::Bytes(b) => {
                ins.warn(
                    path.clone(),
                    format!(
                        "tags[] entry is a bare bstr ({} bytes), not the spec-required \
#6.{}/{}/{}-tagged form. The library accepts this as a TCG-style interop \
relaxation and routes it through `compat::decode_comid_from_tcg_bstr`.",
                        b.len(),
                        TAG_COSWID,
                        TAG_COMID,
                        TAG_COTL
                    ),
                );
                inspect_comid_bytes(ins, &path, &b);
            }
            other => ins.err(
                path,
                format!(
                    "tags[] entry must be a CBOR-tagged item or a bare bstr, found {}",
                    value_kind(&other)
                ),
            ),
        }
    }
}

// ===========================================================================
// CoMID descent — walks the inner CBOR of a #6.506 / bare-bstr tags[] entry
// ===========================================================================

/// Decode the inner bytes of a CoMID tag and walk its `concise-mid-tag` map.
///
/// Accepts both the spec form (bytes contain a CBOR map) and the TCG-style
/// interop relaxation where the bytes contain a `#6.506`-tagged map (see
/// `compat::decode_comid_from_tcg_bstr`).
fn inspect_comid_bytes(ins: &mut Inspector<'_>, base_path: &str, bytes: &[u8]) {
    let val: Value = match ins.budget.decode_value_exact(bytes) {
        Ok(v) => v,
        Err(e) => {
            ins.err(base_path, format!("CoMID inner CBOR is not valid: {}", e));
            return;
        }
    };

    // Peel the legacy outer #6.506 tag if a TCG-style producer wrapped twice.
    let map_val = match val {
        Value::Tag(TAG_COMID, inner) => {
            ins.warn(
                base_path,
                format!(
                    "CoMID inner is double-wrapped: #6.{} around the map (TCG-style)",
                    TAG_COMID
                ),
            );
            *inner
        }
        other => other,
    };

    let map = match map_val {
        Value::Map(m) => m,
        other => {
            ins.err(
                base_path,
                format!(
                    "concise-mid-tag must be a map, found {}",
                    value_kind(&other)
                ),
            );
            return;
        }
    };

    let mut have_tag_identity = false;
    let mut have_triples = false;
    let mut triples_value: Option<Value> = None;

    for (k, v) in map {
        let key = match &k {
            Value::Integer(n) => match i64::try_from(*n) {
                Ok(v) => v,
                Err(_) => {
                    ins.warn(
                        base_path,
                        format!("concise-mid-tag key {} out of i64 range; skipped", n),
                    );
                    continue;
                }
            },
            other => {
                ins.warn(
                    base_path,
                    format!(
                        "concise-mid-tag has non-integer key ({}); ignored",
                        value_kind(other)
                    ),
                );
                continue;
            }
        };

        let path = format!("{}.{}", base_path, key);
        match key {
            COMID_KEY_LANGUAGE => {
                if !matches!(v, Value::Text(_)) {
                    ins.err(
                        path,
                        format!("language (key 0) must be tstr, found {}", value_kind(&v)),
                    );
                }
            }
            COMID_KEY_TAG_IDENTITY => {
                have_tag_identity = true;
                if !matches!(v, Value::Map(_)) {
                    ins.err(
                        path,
                        format!(
                            "tag-identity (key 1) must be a tag-identity-map, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            COMID_KEY_ENTITIES => {
                if !matches!(v, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "entities (key 2) must be array of comid-entity-map, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            COMID_KEY_LINKED_TAGS => {
                if !matches!(v, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "linked-tags (key 3) must be array of linked-tag-map, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            COMID_KEY_TRIPLES => {
                have_triples = true;
                triples_value = Some(v);
            }
            _ => {
                ins.info(
                    path,
                    format!("unrecognized concise-mid-tag key {} (extension)", key),
                );
            }
        }
    }

    if !have_tag_identity {
        ins.err(base_path, "missing required key 1 (tag-identity)");
    }
    if !have_triples {
        ins.err(base_path, "missing required key 4 (triples)");
    }

    if let Some(v) = triples_value {
        inspect_triples_map(ins, &format!("{}.4", base_path), v);
    }
}

// ===========================================================================
// triples-map (CoMID key 4)
// ===========================================================================

/// Brief human label for each triple type key, used in info messages.
fn triple_kind_label(key: i64) -> &'static str {
    match key {
        TRIPLES_KEY_REFERENCE => "reference-triples",
        TRIPLES_KEY_ENDORSED => "endorsed-triples",
        TRIPLES_KEY_IDENTITY => "identity-triples",
        TRIPLES_KEY_ATTEST_KEY => "attest-key-triples",
        TRIPLES_KEY_DEPENDENCY => "dependency-triples",
        TRIPLES_KEY_MEMBERSHIP => "membership-triples",
        TRIPLES_KEY_COSWID => "coswid-triples",
        TRIPLES_KEY_COND_ENDORSEMENT_SERIES => "conditional-endorsement-series-triples",
        TRIPLES_KEY_COND_ENDORSEMENT => "conditional-endorsement-triples",
        _ => "unknown-triples",
    }
}

fn inspect_triples_map(ins: &mut Inspector<'_>, base_path: &str, v: Value) {
    let map = match v {
        Value::Map(m) => m,
        other => {
            ins.err(
                base_path,
                format!(
                    "triples (key 4) must be a triples-map, found {}",
                    value_kind(&other)
                ),
            );
            return;
        }
    };

    let mut had_any = false;

    for (k, v) in map {
        let key = match &k {
            Value::Integer(n) => match i64::try_from(*n) {
                Ok(v) => v,
                Err(_) => {
                    ins.warn(
                        base_path,
                        format!("triples-map key {} out of i64 range; skipped", n),
                    );
                    continue;
                }
            },
            other => {
                ins.warn(
                    base_path,
                    format!(
                        "triples-map has non-integer key ({}); ignored",
                        value_kind(other)
                    ),
                );
                continue;
            }
        };

        had_any = true;
        let path = format!("{}.{}", base_path, key);

        match key {
            TRIPLES_KEY_REFERENCE | TRIPLES_KEY_ENDORSED => {
                // [+ (environment-map, [+ measurement-map])]
                inspect_env_measurements_triples(ins, &path, v, key, triple_kind_label(key));
            }
            TRIPLES_KEY_IDENTITY | TRIPLES_KEY_ATTEST_KEY => {
                // [+ (environment-map, [+ $crypto-key-type-choice], ? conditions)]
                inspect_env_keylist_triples(ins, &path, v, key, triple_kind_label(key));
            }
            TRIPLES_KEY_DEPENDENCY | TRIPLES_KEY_MEMBERSHIP => {
                // [+ (environment-map, [+ environment-map])] — no measurements
                if !matches!(v, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "{} (key {}) must be array, found {}",
                            triple_kind_label(key),
                            key,
                            value_kind(&v)
                        ),
                    );
                }
            }
            TRIPLES_KEY_COSWID => {
                // [+ (environment-map, [+ tag-id-type-choice])] — no measurements
                if !matches!(v, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "coswid-triples (key 6) must be array, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            TRIPLES_KEY_COND_ENDORSEMENT_SERIES | TRIPLES_KEY_COND_ENDORSEMENT => {
                if let Value::Array(records) = v {
                    for (index, record) in records.into_iter().enumerate() {
                        // Typed validation distinguishes condition matchers from
                        // bare endorsement assertions (draft-12 §5.1.4.9).
                        let result = if key == TRIPLES_KEY_COND_ENDORSEMENT_SERIES {
                            cbor::from_parsed_value::<
                                crate::types::ConditionalEndorsementSeriesTriple,
                            >(record)
                            .map_err(|error| error.to_string())
                            .and_then(|triple| triple.valid())
                        } else {
                            cbor::from_parsed_value::<crate::types::ConditionalEndorsementTriple>(
                                record,
                            )
                            .map_err(|error| error.to_string())
                            .and_then(|triple| triple.valid())
                        };
                        if let Err(error) = result {
                            ins.err(format!("{path}[{index}]"), error);
                        }
                    }
                } else {
                    ins.err(
                        path,
                        format!(
                            "{} (key {}) must be array, found {}",
                            triple_kind_label(key),
                            key,
                            value_kind(&v)
                        ),
                    );
                }
            }
            _ => {
                ins.info(
                    path,
                    format!("unrecognized triples-map key {} (extension)", key),
                );
            }
        }
    }

    if !had_any {
        ins.err(base_path, "triples-map must contain at least one entry");
    }
}

/// Walk a triple type whose CDDL shape is `[+ (environment-map, [+ measurement-map])]`
/// (reference, endorsed, identity, attest-key).
fn inspect_env_measurements_triples(
    ins: &mut Inspector<'_>,
    base_path: &str,
    v: Value,
    triple_key: i64,
    kind: &str,
) {
    let arr = match v {
        Value::Array(a) => a,
        other => {
            ins.err(
                base_path,
                format!(
                    "{} must be a non-empty array of triple-records, found {}",
                    kind,
                    value_kind(&other)
                ),
            );
            return;
        }
    };
    if arr.is_empty() {
        ins.err(base_path, format!("{} array is empty", kind));
        return;
    }

    for (i, triple) in arr.into_iter().enumerate() {
        let tpath = format!("{}[{}]", base_path, i);
        let typed_triple = if triple_key == TRIPLES_KEY_REFERENCE {
            cbor::value::from_value::<ReferenceTriple>(&triple).ok()
        } else {
            None
        };
        if let Some(triple) = typed_triple.as_ref() {
            inspect_profile_reference_triple(ins, &tpath, triple);
        }
        let pair = match triple {
            Value::Array(a) => a,
            other => {
                ins.err(
                    tpath,
                    format!(
                        "{} record must be a 2-element array [env, [+ meas]], found {}",
                        kind,
                        value_kind(&other)
                    ),
                );
                continue;
            }
        };
        if pair.len() != 2 {
            ins.err(
                tpath.clone(),
                format!(
                    "{} record must be a 2-element array [env, [+ meas]], found {} elements",
                    kind,
                    pair.len()
                ),
            );
            continue;
        }
        // The `pair.len() != 2` guard above guarantees exactly two elements,
        // so this destructure is infallible.
        let [env, meas] = match <[Value; 2]>::try_from(pair) {
            Ok(pair) => pair,
            Err(_) => continue,
        };

        inspect_environment_map(ins, &format!("{}.env", tpath), env);

        let meas_path = format!("{}.measurements", tpath);
        match meas {
            Value::Array(ms) => {
                if ms.is_empty() {
                    ins.err(meas_path, "measurements list is empty");
                } else {
                    for (j, m) in ms.into_iter().enumerate() {
                        let path = format!("{}[{}]", meas_path, j);
                        let typed_measurement = match cbor::value::from_value::<MeasurementMap>(&m)
                        {
                            Ok(measurement) => {
                                if let Err(error) = measurement.mval.valid_assertion() {
                                    ins.err(&path, error);
                                }
                                Some(measurement)
                            }
                            Err(error) => {
                                ins.err(&path, format!("measurement decoding failed: {error}"));
                                None
                            }
                        };
                        inspect_measurement_map(ins, &path, m);
                        if triple_key == TRIPLES_KEY_REFERENCE {
                            if let Some(measurement) = typed_measurement.as_ref() {
                                inspect_profile_reference_measurement(ins, &path, measurement);
                            }
                        }
                    }
                }
            }
            other => ins.err(
                meas_path,
                format!(
                    "measurements must be array of measurement-map, found {}",
                    value_kind(&other)
                ),
            ),
        }
    }
}

/// Walk a triple type whose CDDL shape is
/// `[+ (environment-map, [+ $crypto-key-type-choice], ? conditions)]`
/// (identity, attest-key). The second element is a non-empty key-list, not
/// a measurement list, and an optional third element carries conditions.
fn inspect_env_keylist_triples(
    ins: &mut Inspector<'_>,
    base_path: &str,
    v: Value,
    triple_key: i64,
    kind: &str,
) {
    let arr = match v {
        Value::Array(a) => a,
        other => {
            ins.err(
                base_path,
                format!(
                    "{} must be a non-empty array of triple-records, found {}",
                    kind,
                    value_kind(&other)
                ),
            );
            return;
        }
    };
    if arr.is_empty() {
        ins.err(base_path, format!("{} array is empty", kind));
        return;
    }

    for (i, triple) in arr.into_iter().enumerate() {
        let tpath = format!("{}[{}]", base_path, i);
        let typed_triple = if triple_key == TRIPLES_KEY_ATTEST_KEY {
            cbor::value::from_value::<AttestKeyTriple>(&triple).ok()
        } else {
            None
        };
        let mut record = match triple {
            Value::Array(a) => a,
            other => {
                ins.err(
                    tpath,
                    format!(
                        "{} record must be a [env, [+ key], ? conditions] array, found {}",
                        kind,
                        value_kind(&other)
                    ),
                );
                continue;
            }
        };
        if record.len() < 2 || record.len() > 3 {
            ins.err(
                tpath.clone(),
                format!(
                    "{} record must have 2 or 3 elements [env, [+ key], ? conditions], found {}",
                    kind,
                    record.len()
                ),
            );
            continue;
        }

        // Optional third element (conditions map).
        let conditions = if record.len() == 3 {
            Some(record.remove(2))
        } else {
            None
        };
        // record now holds exactly [env, key-list].
        let keys = record.remove(1);
        let env = record.remove(0);

        inspect_environment_map(ins, &format!("{}.env", tpath), env);

        let keys_path = format!("{}.keys", tpath);
        match keys {
            Value::Array(ks) => {
                if ks.is_empty() {
                    ins.err(keys_path, "key-list is empty");
                }
                // $crypto-key-type-choice entries are tagged/text values;
                // matching the shallow validation used elsewhere in the
                // walker, we only check the outer list shape.
            }
            other => ins.err(
                keys_path,
                format!(
                    "key-list must be array of $crypto-key-type-choice, found {}",
                    value_kind(&other)
                ),
            ),
        }

        if let Some(conds) = conditions {
            match conds {
                Value::Map(m) if m.is_empty() => ins.err(
                    format!("{}.conditions", tpath),
                    "conditions must be a non-empty map".to_string(),
                ),
                Value::Map(_) => {}
                other => ins.err(
                    format!("{}.conditions", tpath),
                    format!("conditions must be a map, found {}", value_kind(&other)),
                ),
            }
        }

        if let Some(triple) = typed_triple.as_ref() {
            inspect_profile_attest_key_triple(ins, &tpath, triple);
        }
    }
}

fn inspect_profile_reference_triple(
    ins: &mut Inspector<'_>,
    base_path: &str,
    triple: &ReferenceTriple,
) {
    let issue = {
        let Some(profile) = ins.current_profile else {
            return;
        };
        profile
            .validate_reference_triple(triple)
            .err()
            .map(|error| (profile.identifier().to_string(), error))
    };
    if let Some((profile_id, error)) = issue {
        ins.err(base_path, format!("profile {profile_id}: {error}"));
    }
}

fn inspect_profile_reference_measurement(
    ins: &mut Inspector<'_>,
    base_path: &str,
    measurement: &MeasurementMap,
) {
    let issue = {
        let Some(profile) = ins.current_profile else {
            return;
        };
        profile
            .validate_reference_measurement(measurement)
            .err()
            .map(|error| (profile.identifier().to_string(), error))
    };
    if let Some((profile_id, error)) = issue {
        ins.err(base_path, format!("profile {profile_id}: {error}"));
    }
}

fn inspect_profile_attest_key_triple(
    ins: &mut Inspector<'_>,
    base_path: &str,
    triple: &AttestKeyTriple,
) {
    let issue = {
        let Some(profile) = ins.current_profile else {
            return;
        };
        profile
            .validate_attest_key_triple(triple)
            .err()
            .map(|error| (profile.identifier().to_string(), error))
    };
    if let Some((profile_id, error)) = issue {
        ins.err(base_path, format!("profile {profile_id}: {error}"));
    }
}

// ===========================================================================
// environment-map / class-map
// ===========================================================================

fn inspect_environment_map(ins: &mut Inspector<'_>, base_path: &str, v: Value) {
    let map = match v {
        Value::Map(m) => m,
        other => {
            ins.err(
                base_path,
                format!(
                    "environment-map must be a map, found {}",
                    value_kind(&other)
                ),
            );
            return;
        }
    };

    let mut had_any = false;
    for (k, v) in map {
        let key = match &k {
            Value::Integer(n) => match i64::try_from(*n) {
                Ok(v) => v,
                Err(_) => continue,
            },
            _ => continue,
        };
        had_any = true;
        let path = format!("{}.{}", base_path, key);
        match key {
            ENV_KEY_CLASS => inspect_class_map(ins, &path, v),
            ENV_KEY_INSTANCE | ENV_KEY_GROUP => {
                // Type-choice values; just confirm they are present.
            }
            _ => ins.info(
                path,
                format!("unrecognized environment-map key {} (extension)", key),
            ),
        }
    }

    if !had_any {
        ins.err(
            base_path,
            "environment-map must have at least one of class/instance/group",
        );
    }
}

fn inspect_class_map(ins: &mut Inspector<'_>, base_path: &str, v: Value) {
    let map = match v {
        Value::Map(m) => m,
        other => {
            ins.err(
                base_path,
                format!("class-map must be a map, found {}", value_kind(&other)),
            );
            return;
        }
    };

    let mut had_any = false;
    for (k, v) in map {
        let key = match &k {
            Value::Integer(n) => match i64::try_from(*n) {
                Ok(v) => v,
                Err(_) => continue,
            },
            _ => continue,
        };
        had_any = true;
        let path = format!("{}.{}", base_path, key);
        match key {
            CLASS_KEY_CLASS_ID => {}
            CLASS_KEY_VENDOR | CLASS_KEY_MODEL => {
                if !matches!(v, Value::Text(_)) {
                    ins.err(
                        path,
                        format!(
                            "class-map key {} (vendor/model) must be tstr, found {}",
                            key,
                            value_kind(&v)
                        ),
                    );
                }
            }
            CLASS_KEY_LAYER | CLASS_KEY_INDEX => {
                if !matches!(v, Value::Integer(_)) {
                    ins.err(
                        path,
                        format!(
                            "class-map key {} (layer/index) must be uint, found {}",
                            key,
                            value_kind(&v)
                        ),
                    );
                }
            }
            _ => ins.info(
                path,
                format!("unrecognized class-map key {} (extension)", key),
            ),
        }
    }

    if !had_any {
        ins.err(base_path, "class-map must not be empty");
    }
}

// ===========================================================================
// measurement-map
// ===========================================================================

fn inspect_measurement_map(ins: &mut Inspector<'_>, base_path: &str, v: Value) {
    let map = match v {
        Value::Map(m) => m,
        other => {
            ins.err(
                base_path,
                format!(
                    "measurement-map must be a map, found {}",
                    value_kind(&other)
                ),
            );
            return;
        }
    };

    let mut have_mval = false;
    for (k, v) in map {
        let key = match &k {
            Value::Integer(n) => match i64::try_from(*n) {
                Ok(v) => v,
                Err(_) => continue,
            },
            _ => continue,
        };
        let path = format!("{}.{}", base_path, key);
        match key {
            MEAS_KEY_MKEY => {
                // mkey is $measured-element-type-choice (int / tstr / oid / uuid)
            }
            MEAS_KEY_MVAL => {
                have_mval = true;
                inspect_measurement_values_map(ins, &path, v);
            }
            MEAS_KEY_AUTHORIZED_BY => {
                if !matches!(v, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "authorized-by (key 2) must be array of $crypto-key-type-choice, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            _ => ins.info(
                path,
                format!("unrecognized measurement-map key {} (extension)", key),
            ),
        }
    }

    if !have_mval {
        ins.err(base_path, "missing required key 1 (mval)");
    }
}

// ===========================================================================
// measurement-values-map — calls Profile::diagnose_mval_entry for extras
// ===========================================================================

fn inspect_measurement_values_map(ins: &mut Inspector<'_>, base_path: &str, v: Value) {
    use crate::types::matcher::{BytesMatcher, FloatMatcher, IntegerMatcher, TextMatcher};
    use crate::types::tags::{
        MVAL_KEY_BOOL, MVAL_KEY_BYTES, MVAL_KEY_FLOAT, MVAL_KEY_INTEGER, MVAL_KEY_TEXT,
    };
    let map = match v {
        Value::Map(m) => m,
        other => {
            ins.err(
                base_path,
                format!(
                    "measurement-values-map must be a map, found {}",
                    value_kind(&other)
                ),
            );
            return;
        }
    };

    let mut had_any = false;
    for (k, v) in map {
        let key = match &k {
            Value::Integer(n) => match i64::try_from(*n) {
                Ok(v) => v,
                Err(_) => {
                    ins.warn(
                        base_path,
                        format!("mval key {} out of i64 range; skipped", n),
                    );
                    continue;
                }
            },
            other => {
                ins.warn(
                    base_path,
                    format!("mval has non-integer key ({}); ignored", value_kind(other)),
                );
                continue;
            }
        };
        had_any = true;
        let path = format!("{}{{{}}}", base_path, key);
        match key {
            MVAL_KEY_VERSION => {
                if !matches!(v, Value::Map(_)) {
                    ins.err(
                        path,
                        format!(
                            "version (key 0) must be a version-map, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_SVN => {
                if !matches!(v, Value::Integer(_) | Value::Tag(_, _)) {
                    ins.err(
                        path,
                        format!(
                            "svn (key 1) must be uint or tagged-svn/min-svn, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_DIGESTS => {
                if !matches!(v, Value::Array(_)) {
                    ins.err(
                        path,
                        format!(
                            "digests (key 2) must be array of digest, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_FLAGS => {
                if !matches!(v, Value::Map(_)) {
                    ins.err(
                        path,
                        format!("flags (key 3) must be flags-map, found {}", value_kind(&v)),
                    );
                }
            }
            MVAL_KEY_RAW_VALUE => {
                if !matches!(v, Value::Bytes(_) | Value::Tag(_, _)) {
                    ins.err(
                        path,
                        format!(
                            "raw-value (key 4) must be bstr or tagged-raw-value, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_RAW_VALUE_MASK_DEPRECATED => {
                ins.warn(
                    path,
                    "raw-value-mask (key 5) is deprecated — use tagged-masked-raw-value instead",
                );
            }
            MVAL_KEY_MAC_ADDR | MVAL_KEY_IP_ADDR => {
                if !matches!(v, Value::Bytes(_)) {
                    ins.err(
                        path,
                        format!(
                            "{} (key {}) must be bstr, found {}",
                            if key == MVAL_KEY_MAC_ADDR {
                                "mac-addr"
                            } else {
                                "ip-addr"
                            },
                            key,
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_SERIAL_NUMBER | MVAL_KEY_NAME => {
                if !matches!(v, Value::Text(_)) {
                    ins.err(
                        path,
                        format!(
                            "{} (key {}) must be tstr, found {}",
                            if key == MVAL_KEY_SERIAL_NUMBER {
                                "serial-number"
                            } else {
                                "name"
                            },
                            key,
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_UEID => {
                if !matches!(v, Value::Bytes(_)) {
                    ins.err(
                        path,
                        format!(
                            "ueid (key 9) must be bstr (7-33 bytes), found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_UUID => {
                let ok = match &v {
                    Value::Bytes(b) => b.len() == 16,
                    Value::Tag(TAG_UUID, inner) => {
                        matches!(inner.as_ref(), Value::Bytes(b) if b.len() == 16)
                    }
                    _ => false,
                };
                if !ok {
                    ins.err(
                        path,
                        format!(
                            "uuid (key 10) must be 16-byte bstr or #6.{}(16-byte bstr), found {}",
                            TAG_UUID,
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_CRYPTOKEYS => {
                if !matches!(v, Value::Array(_)) {
                    ins.err(
                        path,
                        format!("cryptokeys (key 13) must be array of $crypto-key-type-choice, found {}", value_kind(&v)),
                    );
                }
            }
            MVAL_KEY_INTEGRITY_REGISTERS => {
                if !matches!(v, Value::Map(_)) {
                    ins.err(
                        path,
                        format!(
                            "integrity-registers (key 14) must be a map, found {}",
                            value_kind(&v)
                        ),
                    );
                }
            }
            MVAL_KEY_INT_RANGE => {
                if let Err(error) =
                    crate::cbor::from_parsed_value::<crate::types::IntRangeChoice>(v)
                {
                    ins.err(path, format!("int-range (key 15): {error}"));
                }
            }
            MVAL_KEY_BOOL | MVAL_KEY_INTEGER | MVAL_KEY_FLOAT | MVAL_KEY_TEXT | MVAL_KEY_BYTES => {
                let (name, result) = match key {
                    MVAL_KEY_BOOL => (
                        "bool",
                        crate::cbor::from_parsed_value::<bool>(v).map(|_| ()),
                    ),
                    MVAL_KEY_INTEGER => (
                        "integer",
                        crate::cbor::from_parsed_value::<IntegerMatcher>(v).map(|_| ()),
                    ),
                    MVAL_KEY_FLOAT => (
                        "float",
                        crate::cbor::from_parsed_value::<FloatMatcher>(v).map(|_| ()),
                    ),
                    MVAL_KEY_TEXT => (
                        "text",
                        crate::cbor::from_parsed_value::<TextMatcher>(v).map(|_| ()),
                    ),
                    _ => (
                        "bytes",
                        crate::cbor::from_parsed_value::<BytesMatcher>(v).map(|_| ()),
                    ),
                };
                if let Err(error) = result {
                    ins.err(path, format!("{name} matcher: {error}"));
                }
            }
            _ => {
                // Profile-defined extension key. Ask the resolved profile
                // (if any) for a human-readable label.
                let label = ins
                    .current_profile
                    .and_then(|p| p.diagnose_mval_entry(key, &v));
                match label {
                    Some(s) => ins.info(path, s),
                    None => ins.info(path, format!("extension key {}", key)),
                }
            }
        }
    }

    if !had_any {
        ins.err(
            base_path,
            "measurement-values-map must have at least one entry",
        );
    }
}

// ===========================================================================
// (no-op marker)
// ===========================================================================

// Suppress unused-import warning of Tagged in no-std builds.
#[allow(dead_code)]
fn _unused_tagged_marker(_t: Tagged<()>) {}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::encode;

    /// Test-only convenience: call [`inspect`] with an empty registry.
    fn inspect(bytes: &[u8]) -> DecodeReport {
        super::inspect(bytes, &ProfileRegistry::new())
    }

    /// Build a structurally-valid minimal `concise-mid-tag` map for the
    /// expanded diagnose walker:
    /// - key 1 (tag-identity): `{ 0: "test-tag" }`
    /// - key 4 (triples): one reference-triples entry with one env + one
    ///   measurement carrying a name field
    fn minimal_valid_comid_map() -> Value {
        let env = Value::Map(vec![(
            Value::Integer(0), // env.class
            Value::Map(vec![(
                Value::Integer(1), // class.vendor
                Value::Text("ACME".into()),
            )]),
        )]);
        let meas = Value::Map(vec![(
            Value::Integer(1), // measurement.mval
            Value::Map(vec![(
                Value::Integer(11), // mval.name
                Value::Text("widget".into()),
            )]),
        )]);
        let ref_triples = Value::Array(vec![Value::Array(vec![env, Value::Array(vec![meas])])]);
        Value::Map(vec![
            (
                Value::Integer(1), // tag-identity
                Value::Map(vec![(Value::Integer(0), Value::Text("test-tag".into()))]),
            ),
            (
                Value::Integer(4), // triples
                Value::Map(vec![(Value::Integer(0), ref_triples)]),
            ),
        ])
    }

    fn empty_report_has_envelope(bytes: &[u8], kind: EnvelopeKind) {
        let r = inspect(bytes);
        assert_eq!(r.envelope, kind);
    }

    #[test]
    fn empty_input_reports_error() {
        let r = inspect(&[]);
        assert_eq!(r.envelope, EnvelopeKind::Unknown);
        assert!(r.error_count() >= 1);
    }

    #[test]
    fn unknown_top_tag_reports_error() {
        // #6.999(0)
        let bytes = encode(&Tagged::new(999u64, Value::Integer(0))).unwrap();
        let r = inspect(&bytes);
        assert_eq!(r.envelope, EnvelopeKind::Unknown);
        assert!(r.issues.iter().any(|i| i.severity == Severity::Error));
    }

    #[test]
    fn signed_envelope_recognized_even_when_payload_missing_inner_decode() {
        // Build a #6.18([protected_bytes, {}, nil, sig]) where protected encodes
        // a map missing alg and meta-group — diagnose should still classify
        // the envelope and report multiple issues without aborting.
        let protected_inner = Value::Map(vec![(
            Value::Integer(3),
            Value::Text(CORIM_CONTENT_TYPE.into()),
        )]);
        let protected_bytes = encode(&protected_inner).unwrap();
        let arr = Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(vec![]),
            Value::Null,
            Value::Bytes(vec![0x55; 64]),
        ]);
        let bytes = encode(&Tagged::new(TAG_SIGNED_CORIM, arr)).unwrap();
        empty_report_has_envelope(&bytes, EnvelopeKind::Signed);
        let r = inspect(&bytes);
        // Must flag missing alg AND missing meta-group, both as errors.
        assert!(r
            .issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.message.contains("alg")));
        assert!(r
            .issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.message.contains("meta-group")));
    }

    fn signed_corim_with_protected_entries(entries: Vec<(Value, Value)>) -> Vec<u8> {
        let mut protected_entries = vec![
            (Value::Integer(COSE_HEADER_ALG.into()), Value::Integer(-35)),
            (
                Value::Integer(COSE_HEADER_CONTENT_TYPE.into()),
                Value::Text(CORIM_CONTENT_TYPE.into()),
            ),
            (
                Value::Integer(COSE_HEADER_CORIM_META.into()),
                Value::Bytes(encode(&Value::Map(vec![])).unwrap()),
            ),
        ];
        protected_entries.extend(entries);
        let protected_bytes = encode(&Value::Map(protected_entries)).unwrap();
        let envelope = Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(vec![]),
            Value::Null,
            Value::Bytes(vec![0x55; 64]),
        ]);
        encode(&Tagged::new(TAG_SIGNED_CORIM, envelope)).unwrap()
    }

    #[test]
    fn protected_kid_is_accepted_without_warning() {
        let bytes = signed_corim_with_protected_entries(vec![(
            Value::Integer(COSE_HEADER_KID.into()),
            Value::Bytes(vec![0xA5; 8]),
        )]);

        let report = inspect(&bytes);

        assert_eq!(report.warning_count(), 0, "issues: {:#?}", report.issues);
        let kid = report
            .issues
            .iter()
            .find(|issue| issue.path == "$.protected.4")
            .expect("expected a diagnostic entry for kid");
        assert_eq!(kid.severity, Severity::Info);
        assert!(kid.message.contains("permitted"));
    }

    #[test]
    fn protected_text_header_label_is_accepted_without_warning() {
        let label = "tee.refresh-uri";
        let bytes = signed_corim_with_protected_entries(vec![(
            Value::Text(label.into()),
            Value::Text("https://example.com/refresh".into()),
        )]);

        let report = inspect(&bytes);

        assert_eq!(report.warning_count(), 0, "issues: {:#?}", report.issues);
        let private_label = report
            .issues
            .iter()
            .find(|issue| issue.path.contains(label))
            .expect("expected a diagnostic entry for the text label");
        assert_eq!(private_label.severity, Severity::Info);
        assert!(private_label.message.contains("valid COSE header label"));
    }

    #[test]
    fn protected_integer_labels_outside_i64_are_accepted_without_warning() {
        let max_cbor_uint = i128::from(u64::MAX);
        let min_cbor_nint = -1 - max_cbor_uint;

        for label in [max_cbor_uint, min_cbor_nint] {
            let bytes = signed_corim_with_protected_entries(vec![(
                Value::Integer(label),
                Value::Text("private value".into()),
            )]);

            let report = inspect(&bytes);

            assert_eq!(report.warning_count(), 0, "issues: {:#?}", report.issues);
            let private_label = report
                .issues
                .iter()
                .find(|issue| issue.path == format!("$.protected[{label}]"))
                .expect("expected a diagnostic entry for the integer label");
            assert_eq!(private_label.severity, Severity::Info);
            assert!(private_label.message.contains("valid COSE header label"));
        }
    }

    #[test]
    fn corim_meta_as_bare_map_is_flagged_with_hint() {
        // Reproduce the producer bug from data/sample_qtd_identity_corim.cbor:
        // key 8 carries a CBOR map directly, instead of bstr .cbor map.
        let protected_inner = Value::Map(vec![
            (Value::Integer(1), Value::Integer(-35)),
            (Value::Integer(3), Value::Text(CORIM_CONTENT_TYPE.into())),
            (
                Value::Integer(8),
                Value::Map(vec![(
                    Value::Integer(0),
                    Value::Map(vec![(Value::Integer(0), Value::Text("Intel".into()))]),
                )]),
            ),
        ]);
        let protected_bytes = encode(&protected_inner).unwrap();
        let arr = Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(vec![]),
            Value::Null,
            Value::Bytes(vec![0x00; 32]),
        ]);
        let bytes = encode(&Tagged::new(TAG_SIGNED_CORIM, arr)).unwrap();
        let r = inspect(&bytes);
        let bad = r
            .issues
            .iter()
            .find(|i| i.path == "$.protected.8" && i.severity == Severity::Error)
            .expect("expected an Error at $.protected.8");
        assert!(bad.message.contains("bare CBOR map"));
        assert!(bad.hint.is_some());
    }

    #[test]
    fn unsigned_corim_with_one_comid_tag_reports_no_errors() {
        // Build a minimal valid #6.501(corim-map) with one CoMID tag.
        let comid_bytes = encode(&minimal_valid_comid_map()).unwrap();
        let corim_inner = Value::Map(vec![
            (Value::Integer(0), Value::Text("my-id".into())),
            (
                Value::Integer(1),
                Value::Array(vec![Value::Tag(
                    TAG_COMID,
                    Box::new(Value::Bytes(comid_bytes)),
                )]),
            ),
        ]);
        let bytes = encode(&Tagged::new(TAG_CORIM, corim_inner)).unwrap();
        let r = inspect(&bytes);
        assert_eq!(r.envelope, EnvelopeKind::Unsigned);
        assert_eq!(r.error_count(), 0, "issues: {:#?}", r.issues);
    }

    #[test]
    fn cose_sign1_wrong_arity_is_reported_but_decoding_continues() {
        let arr = Value::Array(vec![Value::Bytes(vec![]), Value::Map(vec![])]);
        let bytes = encode(&Tagged::new(TAG_SIGNED_CORIM, arr)).unwrap();
        let r = inspect(&bytes);
        assert!(r
            .issues
            .iter()
            .any(|i| i.message.contains("4") && i.severity == Severity::Error));
        // Element 0 (empty protected bstr) should still be inspected.
        assert!(r.issues.iter().any(|i| i.path == "$.protected"));
    }

    #[test]
    fn legacy_500_wrapper_warns_and_recurses() {
        // #6.500(#6.501({...minimal corim...}))
        let comid_bytes = encode(&minimal_valid_comid_map()).unwrap();
        let corim_inner = Value::Map(vec![
            (Value::Integer(0), Value::Text("my-id".into())),
            (
                Value::Integer(1),
                Value::Array(vec![Value::Tag(
                    TAG_COMID,
                    Box::new(Value::Bytes(comid_bytes)),
                )]),
            ),
        ]);
        let corim_tagged = Value::Tag(TAG_CORIM, Box::new(corim_inner));
        let bytes = encode(&Tagged::new(TAG_LEGACY_TOP, corim_tagged)).unwrap();
        let r = inspect(&bytes);
        // Envelope should be recognized as Unsigned (we recursed past 500).
        assert_eq!(r.envelope, EnvelopeKind::Unsigned);
        // A warning about the legacy tag must be present.
        let warned = r
            .issues
            .iter()
            .find(|i| i.severity == Severity::Warning && i.message.contains("legacy"))
            .expect("expected a legacy-tag warning");
        assert!(warned.message.contains("500"));
        assert_eq!(r.error_count(), 0, "issues: {:#?}", r.issues);
    }

    #[test]
    fn nested_500_502_18_envelope_is_recognized_as_signed() {
        // The NVIDIA shape: #6.500(#6.502(#6.18([prot, {}, nil, sig])))
        let protected_inner = Value::Map(vec![
            (Value::Integer(1), Value::Integer(-7)),
            (Value::Integer(3), Value::Text(CORIM_CONTENT_TYPE.into())),
            (
                Value::Integer(8),
                Value::Bytes(encode(&Value::Map(vec![])).unwrap()),
            ),
        ]);
        let protected_bytes = encode(&protected_inner).unwrap();
        let cose = Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(vec![]),
            Value::Null,
            Value::Bytes(vec![0xAA; 64]),
        ]);
        let cose_tagged = Value::Tag(TAG_SIGNED_CORIM, Box::new(cose));
        let inner502 = Value::Tag(TAG_LEGACY_SIGNED, Box::new(cose_tagged));
        let bytes = encode(&Tagged::new(TAG_LEGACY_TOP, inner502)).unwrap();
        let r = inspect(&bytes);
        assert_eq!(r.envelope, EnvelopeKind::Signed);
        // Outer warning present, inner cose-sign1 shape OK.
        assert!(r
            .issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("legacy")));
    }
}
