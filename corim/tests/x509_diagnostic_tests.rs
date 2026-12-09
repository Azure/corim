use corim::cbor::{self, value::Value};
use corim::diagnose::{inspect, Severity};
use corim::profile::ProfileRegistry;
use corim::types::signed::*;
use corim::types::tags::{TAG_MULTI_SIGNED_CORIM, TAG_SIGNED_CORIM};

#[test]
fn diagnostics_collect_each_malformed_unprotected_certificate_header() {
    let protected = cbor::encode(
        &ProtectedCorimHeaderMapBuilder::new(CoseAlgorithm::Esp256)
            .content_type(CORIM_CONTENT_TYPE)
            .cwt_claims(CwtClaims::new("issuer"))
            .build(),
    )
    .unwrap();
    let invalid = Value::Map(vec![
        (
            Value::Integer(i128::from(COSE_HEADER_X5BAG)),
            Value::Array(vec![]),
        ),
        (
            Value::Integer(i128::from(COSE_HEADER_X5CHAIN)),
            Value::Array(vec![]),
        ),
    ]);
    for (tag, signer_headers) in [
        (TAG_SIGNED_CORIM, false),
        (TAG_MULTI_SIGNED_CORIM, false),
        (TAG_MULTI_SIGNED_CORIM, true),
    ] {
        let signature = if tag == TAG_SIGNED_CORIM {
            Value::Bytes(vec![1])
        } else {
            Value::Array(vec![Value::Array(vec![
                Value::Bytes(protected.clone()),
                if signer_headers {
                    invalid.clone()
                } else {
                    Value::Map(vec![])
                },
                Value::Bytes(vec![1]),
            ])])
        };
        let bytes = cbor::encode(&Value::Tag(
            tag,
            Box::new(Value::Array(vec![
                Value::Bytes(protected.clone()),
                if signer_headers {
                    Value::Map(vec![])
                } else {
                    invalid.clone()
                },
                Value::Null,
                signature,
            ])),
        ))
        .unwrap();
        let report = inspect(&bytes, &ProfileRegistry::new());
        let base = if signer_headers {
            "$.signatures[0].unprotected"
        } else {
            "$.unprotected"
        };
        for label in [COSE_HEADER_X5BAG, COSE_HEADER_X5CHAIN] {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|issue| issue.severity() == Severity::Error
                        && issue.path() == format!("{base}.{label}")
                        && issue.message().contains("at least two")),
                "{report}"
            );
        }
        assert!(
            report
                .issues()
                .iter()
                .any(|issue| issue.path().ends_with(".signature")),
            "{report}"
        );
    }
}
