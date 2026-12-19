// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! X.509 COSE header parameters per [RFC 9360](https://www.rfc-editor.org/rfc/rfc9360.html).
//!
//! Defines the wire-level types used by the protected COSE_Sign1 header for
//! certificate-based key discovery: `kid`, `x5bag`, `x5chain`, `x5t`, `x5u`.
//! No PKI parsing is performed; certificates are stored as raw DER bytes.

#[allow(unused_imports)]
use crate::nostd_prelude::*;

use super::super::measurement::DigestAlg;
use crate::cbor::value::Value;

// ===================================================================
// X.509 COSE Header Parameters (RFC 9360)
// ===================================================================

/// COSE header: `kid` (key 4) — Key identifier.
pub const COSE_HEADER_KID: i64 = 4;
/// COSE header: `x5bag` (key 32) — Unordered bag of X.509 certificates.
pub const COSE_HEADER_X5BAG: i64 = 32;
/// COSE header: `x5chain` (key 33) — Ordered chain of X.509 certificates.
pub const COSE_HEADER_X5CHAIN: i64 = 33;
/// COSE header: `x5t` (key 34) — Hash of an X.509 certificate.
pub const COSE_HEADER_X5T: i64 = 34;
/// COSE header: `x5u` (key 35) — URI pointing to an X.509 certificate.
pub const COSE_HEADER_X5U: i64 = 35;

/// X.509 certificate chain or single certificate per RFC 9360.
///
/// ```text
/// COSE_X509 = bstr / [ 2*certs: bstr ]
/// ```
///
/// Each `bstr` contains DER-encoded X.509 certificate bytes.
/// For `x5chain`, certificates are ordered: end-entity first, then issuer chain.
/// For `x5bag`, the order is unspecified. Use [`Self::single`] or the checked
/// [`Self::chain`] constructor; callers cannot create an empty sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoseX509 {
    first: Vec<u8>,
    rest: Vec<Vec<u8>>,
}

impl CoseX509 {
    /// Create the bare single-certificate form (RFC 9360 §2).
    ///
    /// Certificate bytes remain opaque; this does not check DER or trust.
    pub fn single(certificate: Vec<u8>) -> Self {
        Self {
            first: certificate,
            rest: Vec::new(),
        }
    }

    /// Create an array of at least two certificates (RFC 9360 §2).
    ///
    /// Empty and one-element inputs reject; use [`Self::single`] for one.
    /// Private storage keeps an empty certificate sequence unrepresentable.
    ///
    /// ```compile_fail
    /// use corim::types::signed::CoseX509;
    /// let invalid = CoseX509 { first: vec![], rest: vec![] };
    /// ```
    pub fn chain(certificates: Vec<Vec<u8>>) -> Result<Self, crate::DecodeError> {
        if certificates.len() < 2 {
            return Err(crate::DecodeError::InvalidStructure(
                "COSE_X509 array requires at least two certificates (RFC 9360 §2)".into(),
            ));
        }
        let mut certificates = certificates.into_iter();
        let first = certificates.next().ok_or_else(|| {
            crate::DecodeError::InvalidStructure("COSE_X509 requires a certificate".into())
        })?;
        Ok(Self {
            first,
            rest: certificates.collect(),
        })
    }

    /// Return all certificates as borrowed byte slices.
    pub fn certs(&self) -> Vec<&[u8]> {
        core::iter::once(self.first.as_slice())
            .chain(self.rest.iter().map(Vec::as_slice))
            .collect()
    }

    /// Return the first certificate; a certificate is present by construction.
    /// For an unordered `x5bag`, this does not establish a leaf identity.
    pub fn end_entity(&self) -> &[u8] {
        &self.first
    }

    /// Emit the checked `bstr / [2* bstr]` shape (RFC 9360 §2).
    pub fn to_value(&self) -> Value {
        if self.rest.is_empty() {
            Value::Bytes(self.first.clone())
        } else {
            Value::Array(
                core::iter::once(&self.first)
                    .chain(&self.rest)
                    .map(|certificate| Value::Bytes(certificate.clone()))
                    .collect(),
            )
        }
    }

    /// Decode `COSE_X509 = bstr / [2* bstr]` from either header bucket (RFC 9360 §2).
    /// Certificates remain opaque bytes; no certificate or trust verification occurs.
    pub fn from_value(value: Value) -> Result<Self, crate::DecodeError> {
        match value {
            Value::Bytes(bytes) => Ok(Self::single(bytes)),
            Value::Array(entries) => {
                if entries.len() < 2 {
                    return Err(crate::DecodeError::InvalidStructure(
                        "COSE_X509 array requires at least two certificates (RFC 9360 §2)".into(),
                    ));
                }
                let certificates = entries
                    .into_iter()
                    .map(|entry| match entry {
                        Value::Bytes(bytes) => Ok(bytes),
                        _ => Err(crate::DecodeError::InvalidStructure(
                            "x5chain/x5bag cert must be bstr".into(),
                        )),
                    })
                    .collect::<Result<_, _>>()?;
                Self::chain(certificates)
            }
            _ => Err(crate::DecodeError::InvalidStructure(
                "COSE_X509 must be bstr or array of bstr".into(),
            )),
        }
    }
}

impl crate::Validate for CoseX509 {
    fn valid(&self) -> Result<(), String> {
        Ok(())
    }
}

/// X.509 certificate thumbprint per RFC 9360.
///
/// ```text
/// COSE_CertHash = [ hashAlg: (int / tstr), hashValue: bstr ]
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoseCertHash {
    /// Hash algorithm identifier (integer from COSE Algorithms registry, or text).
    pub hash_alg: DigestAlg,
    /// The hash value computed over the DER-encoded certificate.
    pub hash_value: Vec<u8>,
}

/// Deserialize a `Value` into a `CoseX509` (bstr or array of bstr).
pub(super) fn deserialize_cose_x509<E: serde::de::Error>(v: Value) -> Result<CoseX509, E> {
    CoseX509::from_value(v).map_err(E::custom)
}

pub(crate) fn check_x509_headers(headers: &[(Value, Value)]) -> Result<(), crate::DecodeError> {
    for (label, value) in headers {
        if matches!(label, Value::Integer(label) if
            *label == i128::from(COSE_HEADER_X5CHAIN) || *label == i128::from(COSE_HEADER_X5BAG))
        {
            CoseX509::from_value(value.clone())?;
        }
    }
    Ok(())
}

/// Deserialize a `Value` into a `CoseCertHash` ([hashAlg, hashValue]).
pub(super) fn deserialize_cose_cert_hash<E: serde::de::Error>(v: Value) -> Result<CoseCertHash, E> {
    let arr = match v {
        Value::Array(a) if a.len() == 2 => a,
        _ => return Err(E::custom("COSE_CertHash must be [hashAlg, hashValue]")),
    };
    // The guard above guarantees `arr.len() == 2`, so the destructure is
    // infallible; the `map_err` is only to satisfy the type checker.
    let [alg_val, value_val] = <[Value; 2]>::try_from(arr)
        .map_err(|_| E::custom("COSE_CertHash must be [hashAlg, hashValue]"))?;
    let hash_alg = match alg_val {
        Value::Integer(n) => {
            DigestAlg::Int(i64::try_from(n).map_err(|_| E::custom("x5t hashAlg out of range"))?)
        }
        Value::Text(t) => DigestAlg::Text(t),
        _ => return Err(E::custom("x5t hashAlg must be int or text")),
    };
    let hash_value = match value_val {
        Value::Bytes(b) => b,
        _ => return Err(E::custom("x5t hashValue must be bstr")),
    };
    Ok(CoseCertHash {
        hash_alg,
        hash_value,
    })
}
