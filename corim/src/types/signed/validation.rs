//! Strict structural and temporal signed-document validation.
//!
//! Per draft-ietf-rats-corim-12 §4.2 and RFC 9052 §4.
//! These APIs do not authenticate signatures, certificates, or hash preimages.
//! Use the existing decode APIs for tolerant inspection of incomplete documents.
//!
//! ```no_run
//! use corim::types::signed::decode_and_validate_signed_corim_at;
//! # let envelope_bytes: &[u8] = &[];
//! let (envelope, payload) = decode_and_validate_signed_corim_at(
//!     envelope_bytes, None, 1_800_000_000,
//! )?;
//! let to_be_signed = envelope.to_be_signed(&[])?;
//! // Authenticate to_be_signed and envelope.signature externally before use.
//! assert!(!payload.comids.is_empty());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use super::{
    CoseSign1Corim, NumericDate, ProtectedCorimHeaderMap, CORIM_CONTENT_TYPE,
    COSE_HEADER_CONTENT_TYPE, COSE_HEADER_CORIM_META, COSE_HEADER_CWT_CLAIMS,
    COSE_HEADER_PAYLOAD_HASH_ALG, COSE_HEADER_PAYLOAD_PREIMAGE_CT, CWT_CLAIM_EXP, CWT_CLAIM_ISS,
    CWT_CLAIM_NBF, CWT_CLAIM_SUB,
};
use crate::cbor::{self, value::Value, DecodeLimits};
use crate::nostd_prelude::*;
use crate::types::tags::TAG_SIGNED_CORIM;
use crate::validate::ValidatedCorim;
use crate::{Validate, ValidationError};
use alloc::collections::BTreeSet;

/// Decode and validate a complete signed document with an explicit clock.
///
/// Per draft-ietf-rats-corim-12 §4.2, RFC 9052 §4 and RFC 8392
/// Sections 3, 4.4 and 4.5. Checks COSE slot shapes, exact media type, header
/// time windows and CWT/metadata agreement, then validates the inline CoRIM.
/// Protected and unprotected label sets must be disjoint (RFC 9052 Section 3).
/// CWT `exp` is exclusive; CoRIM validity `not-after` is inclusive. Fractional
/// CWT times are checked without truncating their fractional precision.
/// The returned envelope retains exact protected bytes and fractional CWT
/// timestamps. Use the raw bytes for signature work.
///
/// Supply `detached_payload` for a nil payload. If also supplied for an attached
/// envelope, it must equal the attached bytes. Missing detached payloads and
/// hash-envelope digests are errors, never successful partial validation.
/// Legacy TCG wrapper compatibility is retained; unknown header fields may be
/// skipped by the existing typed representation.
/// Opaque CoSWID fallback content is rejected because it was not validated.
///
/// **No signature, certificate, critical-header processing, or hash verification
/// is performed.** The caller must authenticate the same envelope/payload using
/// its own policy and cryptography. Profile-specific validation is not performed.
/// Existing inspection and payload-validation APIs remain available unchanged.
pub fn decode_and_validate_signed_corim_at(
    bytes: &[u8],
    detached_payload: Option<&[u8]>,
    now_epoch_secs: i64,
) -> Result<(CoseSign1Corim, ValidatedCorim), ValidationError> {
    decode_and_validate_signed_corim_at_with_limits(
        bytes,
        detached_payload,
        now_epoch_secs,
        &DecodeLimits::default(),
    )
}

/// Strict validation with shared parser limits (RFC 8949 Section 10).
///
/// Envelope, protected header, metadata, selected payload and tag bodies share
/// one aggregate budget. No budget reset or redundant CBOR parse is performed.
/// Known embedded framing, duplicate-key and resource failures are detected
/// before header semantic or temporal failures (RFC 8949 §3, §5.6 and §10).
/// Has the same non-cryptographic contract as [`decode_and_validate_signed_corim_at`].
pub fn decode_and_validate_signed_corim_at_with_limits(
    bytes: &[u8],
    detached_payload: Option<&[u8]>,
    now_epoch_secs: i64,
    limits: &DecodeLimits,
) -> Result<(CoseSign1Corim, ValidatedCorim), ValidationError> {
    decode_and_validate_signed_corim_impl(bytes, detached_payload, Some(now_epoch_secs), limits)
}

/// Strict structural validation without clock comparisons (partial validation).
///
/// Media types, complete payload, header consistency, numeric time shapes and
/// interval ordering still apply. Only current-time checks are skipped. Callers
/// must explicitly report that temporal validity was not checked. No cryptographic
/// or profile-specific checks are performed (RFC 9334 Section 8).
pub fn decode_and_validate_signed_corim_structure_with_limits(
    bytes: &[u8],
    detached_payload: Option<&[u8]>,
    limits: &DecodeLimits,
) -> Result<(CoseSign1Corim, ValidatedCorim), ValidationError> {
    decode_and_validate_signed_corim_impl(bytes, detached_payload, None, limits)
}

fn decode_and_validate_signed_corim_impl(
    bytes: &[u8],
    detached_payload: Option<&[u8]>,
    now_epoch_secs: Option<i64>,
    limits: &DecodeLimits,
) -> Result<(CoseSign1Corim, ValidatedCorim), ValidationError> {
    let mut budget = cbor::DecodeBudget::new(limits)?;
    let value = budget.decode_value_exact(bytes)?;
    let validated = validate_parsed_signed(value, detached_payload, now_epoch_secs, &mut budget)?;
    Ok((validated.envelope, validated.payload))
}

pub(crate) struct ValidatedSignedDocument {
    pub envelope: CoseSign1Corim,
    pub payload: ValidatedCorim,
    pub used_flat_cwt: bool,
}

pub(crate) fn validate_parsed_signed(
    value: Value,
    detached_payload: Option<&[u8]>,
    now_epoch_secs: Option<i64>,
    budget: &mut cbor::DecodeBudget,
) -> Result<ValidatedSignedDocument, ValidationError> {
    let value = crate::compat::peel_value(value);
    let Value::Tag(TAG_SIGNED_CORIM, inner) = value else {
        return Err(invalid("expected signed CoRIM tag 18"));
    };
    let Value::Array(parts) = *inner else {
        return Err(invalid("COSE_Sign1 must be an array"));
    };
    for part in &parts {
        cbor::map_keys::check(part)?;
    }
    let [protected, unprotected, payload, signature]: [Value; 4] = parts
        .try_into()
        .map_err(|_| invalid("COSE_Sign1 must have four elements"))?;
    let Value::Bytes(protected_header_bytes) = protected else {
        return Err(invalid("COSE protected header must be bstr"));
    };
    let Value::Map(unprotected) = unprotected else {
        return Err(invalid("COSE unprotected header must be a map"));
    };
    let payload = match payload {
        Value::Bytes(bytes) => Some(bytes),
        Value::Null => None,
        _ => return Err(invalid("COSE payload must be bstr or nil")),
    };
    let Value::Bytes(signature) = signature else {
        return Err(invalid("COSE signature must be bstr"));
    };
    let (header, prepared_metadata) = prepare_header(&protected_header_bytes, budget)?;
    let Value::Map(fields) = &header else {
        return Err(invalid("protected header must be a map"));
    };
    // Declared hash payloads remain opaque; every known CBOR body is prepared
    // before semantic/time checks, then consumed without a second parse.
    let prepared_payload = if field(fields, COSE_HEADER_PAYLOAD_HASH_ALG).is_some() {
        None
    } else {
        let selected = match (&payload, detached_payload) {
            (Some(attached), Some(detached)) if attached.as_slice() != detached => {
                return Err(invalid("supplied payload differs from attached payload"));
            }
            (Some(attached), _) => attached.as_slice(),
            (None, Some(detached)) => detached,
            (None, None) => {
                return Err(invalid(
                    "detached payload is required for complete validation",
                ))
            }
        };
        let value = budget.decode_value_exact(selected)?;
        Some(crate::validate::prepare_parsed_corim(value, budget)?)
    };
    let (protected, used_flat_cwt) = validate_header(
        header,
        prepared_metadata,
        &unprotected,
        now_epoch_secs,
        budget,
    )?;
    if protected.is_hash_envelope() {
        return Err(invalid(
            "hash-envelope requires an authenticated preimage; digest is not an inline CoRIM",
        ));
    }
    let prepared_payload =
        prepared_payload.ok_or_else(|| invalid("missing prepared inline payload"))?;
    let validated = crate::validate::validate_prepared_corim(prepared_payload, now_epoch_secs)?;
    validated.corim.valid().map_err(ValidationError::Invalid)?;
    if validated.coswid_opaque_count != 0 {
        return Err(invalid(
            "strict validation cannot validate opaque CoSWID content",
        ));
    }
    let signed = CoseSign1Corim::from_decoded_parts(
        protected_header_bytes,
        protected,
        unprotected,
        payload,
        signature,
    );
    Ok(ValidatedSignedDocument {
        envelope: signed,
        payload: validated,
        used_flat_cwt,
    })
}

pub(crate) fn prepare_header(
    bytes: &[u8],
    budget: &mut cbor::DecodeBudget,
) -> Result<(Value, Option<Value>), crate::DecodeError> {
    let header = budget.decode_value_exact(bytes)?;
    cbor::map_keys::check_header(&header)?;
    let metadata = match &header {
        Value::Map(fields) => match field(fields, COSE_HEADER_CORIM_META) {
            Some(Value::Bytes(bytes)) => {
                let metadata = budget.decode_value_exact(bytes)?;
                cbor::map_keys::check(&metadata)?;
                Some(metadata)
            }
            _ => None,
        },
        _ => None,
    };
    Ok((header, metadata))
}

pub(crate) fn validate_header(
    header: Value,
    prepared_metadata: Option<Value>,
    unprotected: &[(Value, Value)],
    now_epoch_secs: Option<i64>,
    budget: &mut cbor::DecodeBudget,
) -> Result<(ProtectedCorimHeaderMap, bool), ValidationError> {
    let Value::Map(fields) = &header else {
        return Err(invalid("protected header must be a map"));
    };
    let metadata_present = field(fields, COSE_HEADER_CORIM_META).is_some();
    super::x509::check_x509_headers(unprotected)?;
    header_labels(unprotected)?;
    header_labels(fields)?;
    disjoint_header_labels(fields, unprotected)?;
    let window = original_claims(fields)?;
    check_window(window.not_before, window.expires, now_epoch_secs, true)?;
    let mut nested_error = None;
    let protected = ProtectedCorimHeaderMap::from_value_with_metadata::<serde::de::value::Error>(
        header,
        budget,
        &mut nested_error,
        true,
        prepared_metadata,
    );
    budget.check()?;
    if let Some(error) = nested_error {
        return Err(error.into());
    }
    let protected = protected.map_err(|error| invalid(&error.to_string()))?;
    protected.valid().map_err(ValidationError::Invalid)?;
    let (content_type, label) = if protected.is_hash_envelope() {
        (
            protected.payload_preimage_content_type.as_deref(),
            COSE_HEADER_PAYLOAD_PREIMAGE_CT,
        )
    } else {
        (protected.content_type.as_deref(), COSE_HEADER_CONTENT_TYPE)
    };
    if content_type != Some(CORIM_CONTENT_TYPE) {
        return Err(invalid(&format!(
            "header {label} must be {CORIM_CONTENT_TYPE}"
        )));
    }
    if metadata_present && protected.corim_meta.is_none() {
        return Err(invalid("corim-meta must be a valid encoded metadata map"));
    }
    if let Some(meta) = &protected.corim_meta {
        let (not_before, not_after) =
            meta.signature_validity
                .as_ref()
                .map_or((None, None), |validity| {
                    (
                        validity
                            .not_before
                            .map(|value| NumericDate::Int(value.epoch_secs())),
                        Some(NumericDate::Int(validity.not_after.epoch_secs())),
                    )
                });
        if protected.cwt_claims.is_some()
            && (!same_time(window.not_before, not_before)?
                || !same_time(window.expires, not_after)?)
        {
            return Err(invalid(
                "CWT nbf/exp must agree with corim-meta signature-validity",
            ));
        }
        check_window(not_before, not_after, now_epoch_secs, false)?;
    }
    Ok((protected, window.used_flat))
}

fn invalid(message: &str) -> ValidationError {
    ValidationError::Invalid(message.into())
}

fn field(fields: &[(Value, Value)], key: i64) -> Option<&Value> {
    fields
        .iter()
        .find(|(label, _)| *label == Value::Integer(key.into()))
        .map(|(_, value)| value)
}

fn header_labels(fields: &[(Value, Value)]) -> Result<(), ValidationError> {
    if fields
        .iter()
        .any(|(key, _)| !matches!(key, Value::Integer(_) | Value::Text(_)))
    {
        return Err(invalid("COSE header labels must be integer or text"));
    }
    Ok(())
}

fn disjoint_header_labels(
    protected: &[(Value, Value)],
    unprotected: &[(Value, Value)],
) -> Result<(), ValidationError> {
    let mut integers = BTreeSet::new();
    let mut texts = BTreeSet::new();
    for (label, _) in unprotected {
        match label {
            Value::Integer(label) => {
                integers.insert(*label);
            }
            Value::Text(label) => {
                texts.insert(label.as_str());
            }
            _ => {}
        }
    }
    for (label, _) in protected {
        let overlaps = match label {
            Value::Integer(label) => integers.contains(label),
            Value::Text(label) => texts.contains(label.as_str()),
            _ => false,
        };
        if overlaps {
            return Err(invalid(&format!(
                "COSE header label {label:?} appears in both protected and unprotected maps"
            )));
        }
    }
    Ok(())
}

fn timestamp(value: &Value) -> Result<NumericDate, ValidationError> {
    NumericDate::from_value(value).map_err(ValidationError::Invalid)
}

fn same_time(
    left: Option<NumericDate>,
    right: Option<NumericDate>,
) -> Result<bool, ValidationError> {
    match (left, right) {
        (None, None) => Ok(true),
        (Some(left), Some(right)) => {
            Ok(left.numeric_cmp(&right).map_err(ValidationError::Invalid)?
                == core::cmp::Ordering::Equal)
        }
        _ => Ok(false),
    }
}

fn check_window(
    min: Option<NumericDate>,
    max: Option<NumericDate>,
    now: Option<i64>,
    exclusive_end: bool,
) -> Result<(), ValidationError> {
    use core::cmp::Ordering;
    if let (Some(min), Some(max)) = (min, max) {
        match min.numeric_cmp(&max).map_err(ValidationError::Invalid)? {
            Ordering::Greater => return Err(invalid("validity minimum exceeds maximum")),
            Ordering::Equal if exclusive_end => {
                return Err(invalid("CWT validity interval is empty"))
            }
            _ => {}
        }
    }
    let Some(now) = now else {
        return Ok(());
    };
    let clock = NumericDate::Int(now);
    if let Some(min) = min {
        if clock.numeric_cmp(&min).map_err(ValidationError::Invalid)? == Ordering::Less {
            return Err(ValidationError::NotYetValid);
        }
    }
    if let Some(max) = max {
        let ordering = clock.numeric_cmp(&max).map_err(ValidationError::Invalid)?;
        if ordering == Ordering::Greater || exclusive_end && ordering == Ordering::Equal {
            return Err(ValidationError::Expired);
        }
    }
    Ok(())
}

struct ClaimWindow {
    not_before: Option<NumericDate>,
    expires: Option<NumericDate>,
    used_flat: bool,
}

fn original_claims(fields: &[(Value, Value)]) -> Result<ClaimWindow, ValidationError> {
    let mut flat_issuer = None;
    let mut flat_subject = None;
    let mut flat_nbf = None;
    let mut flat_exp = None;
    for (key, value) in fields {
        match (key, value) {
            (Value::Integer(key), Value::Text(text)) if *key == i128::from(CWT_CLAIM_ISS) => {
                flat_issuer = Some(text)
            }
            (Value::Integer(key), Value::Text(text)) if *key == i128::from(CWT_CLAIM_SUB) => {
                flat_subject = Some(text)
            }
            (Value::Integer(key), Value::Integer(_) | Value::Float(_))
                if *key == i128::from(CWT_CLAIM_NBF) =>
            {
                flat_nbf = Some(timestamp(value)?)
            }
            (Value::Integer(key), Value::Integer(_) | Value::Float(_))
                if *key == i128::from(CWT_CLAIM_EXP) =>
            {
                flat_exp = Some(timestamp(value)?)
            }
            _ => {}
        }
    }
    let used_flat =
        flat_issuer.is_some() || flat_subject.is_some() || flat_nbf.is_some() || flat_exp.is_some();
    if let Some(nested) = field(fields, COSE_HEADER_CWT_CLAIMS) {
        let Value::Map(claims) = nested else {
            return Err(invalid("CWT-Claims must be a map"));
        };
        let nbf = field(claims, CWT_CLAIM_NBF).map(timestamp).transpose()?;
        let exp = field(claims, CWT_CLAIM_EXP).map(timestamp).transpose()?;
        for (flat, key) in [(flat_issuer, CWT_CLAIM_ISS), (flat_subject, CWT_CLAIM_SUB)] {
            if let Some(flat) = flat {
                if field(claims, key) != Some(&Value::Text(flat.clone())) {
                    return Err(invalid("flat and nested CWT identity claims disagree"));
                }
            }
        }
        if flat_nbf.is_some() && !same_time(flat_nbf, nbf)?
            || flat_exp.is_some() && !same_time(flat_exp, exp)?
        {
            return Err(invalid("flat and nested CWT time claims disagree"));
        }
        Ok(ClaimWindow {
            not_before: nbf,
            expires: exp,
            used_flat,
        })
    } else {
        if flat_issuer.is_none()
            && (flat_subject.is_some() || flat_nbf.is_some() || flat_exp.is_some())
        {
            return Err(invalid("flat CWT claims require an issuer"));
        }
        Ok(ClaimWindow {
            not_before: flat_nbf,
            expires: flat_exp,
            used_flat,
        })
    }
}
