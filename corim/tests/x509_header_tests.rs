use corim::builder::{ComidBuilder, CorimBuilder};
use corim::cbor::{self, value::Value};
use corim::document::{self, TimeCheck, ValidationContext};
use corim::profile::ProfileRegistry;
use corim::types::signed::*;
use corim::types::tags;
use corim::types::{
    CorimId, EnvironmentMap, MeasurementMap, MeasurementValuesMap, ReferenceTriple, SvnChoice,
    TagIdChoice,
};

fn header() -> ProtectedCorimHeaderMap {
    ProtectedCorimHeaderMapBuilder::new(CoseAlgorithm::Esp256)
        .content_type(CORIM_CONTENT_TYPE)
        .cwt_claims(CwtClaims::new("issuer"))
        .build()
}
fn payload() -> Vec<u8> {
    let mut values = MeasurementValuesMap::default();
    values.svn = Some(SvnChoice::ExactValue(1));
    let comid = ComidBuilder::new(TagIdChoice::Text("x509".into()))
        .add_reference_triple(ReferenceTriple::new(
            EnvironmentMap::for_class("vendor", "model"),
            vec![MeasurementMap {
                mkey: None,
                mval: values,
                authorized_by: None,
            }],
        ))
        .build()
        .unwrap();
    CorimBuilder::new(CorimId::Text("x509".into()))
        .add_comid_tag(comid)
        .unwrap()
        .build_bytes()
        .unwrap()
}
fn wire(label: i64, value: Value, protected: bool, multi: bool) -> Vec<u8> {
    let mut headers: Value = cbor::value::to_value(&header()).unwrap();
    let mut unprotected = vec![];
    if protected {
        let Value::Map(entries) = &mut headers else {
            panic!("header")
        };
        entries.push((Value::Integer(i128::from(label)), value));
    } else {
        unprotected.push((Value::Integer(i128::from(label)), value));
    }
    let bytes = cbor::encode(&headers).unwrap();
    let signature = if multi {
        Value::Array(vec![Value::Array(vec![
            Value::Bytes(bytes.clone()),
            Value::Map(vec![]),
            Value::Bytes(vec![1]),
        ])])
    } else {
        Value::Bytes(vec![1])
    };
    cbor::encode(&Value::Tag(
        if multi {
            tags::TAG_MULTI_SIGNED_CORIM
        } else {
            tags::TAG_SIGNED_CORIM
        },
        Box::new(Value::Array(vec![
            Value::Bytes(bytes),
            Value::Map(unprotected),
            Value::Bytes(payload()),
            signature,
        ])),
    ))
    .unwrap()
}

#[test]
fn short_x509_arrays_reject_in_both_header_buckets_and_envelopes() {
    let registry = ProfileRegistry::new();
    let context = ValidationContext::new(TimeCheck::At(0), &registry);
    for label in [COSE_HEADER_X5CHAIN, COSE_HEADER_X5BAG] {
        for protected in [false, true] {
            for multi in [false, true] {
                for length in [0, 1, 2] {
                    let value = Value::Array(vec![Value::Bytes(vec![0x30]); length]);
                    let bytes = wire(label, value, protected, multi);
                    assert_eq!(
                        document::validate(&bytes, &context).is_ok(),
                        length >= 2,
                        "label={label} protected={protected} multi={multi} length={length}"
                    );
                    assert_eq!(decode_signed_envelope(&bytes).is_ok(), length >= 2);
                }
                let bytes = wire(label, Value::Bytes(vec![0x30]), protected, multi);
                assert!(document::validate(&bytes, &context).is_ok());
            }
        }
    }
}

#[test]
fn builders_reject_manually_constructed_short_chains() {
    for length in [0, 1] {
        let chain = CoseX509::Chain(vec![vec![0x30]; length]);
        assert!(SignedCorimBuilder::new(CoseAlgorithm::Esp256, payload())
            .set_cwt_claims(CwtClaims::new("issuer"))
            .x5chain(chain.clone())
            .build_with_signature(vec![1])
            .is_err());
        let mut protected = header();
        protected.x5bag = Some(chain);
        assert!(cbor::encode(&protected).is_err());
        assert!(corim::Validate::valid(&protected).is_err());
    }
}

#[test]
fn manually_constructed_empty_chain_has_no_leaf_instead_of_panicking() {
    let chain = CoseX509::Chain(vec![]);
    assert!(std::panic::catch_unwind(|| chain.end_entity()).is_ok());
    assert_eq!(chain.end_entity(), None);
    assert_eq!(CoseX509::Single(vec![0x30]).end_entity(), Some(&[0x30][..]));
}

#[test]
fn public_value_decoder_handles_unprotected_certificates_and_rejects_wrong_shapes() {
    for value in [
        Value::Null,
        Value::Array(vec![]),
        Value::Array(vec![Value::Bytes(vec![0x30])]),
        Value::Array(vec![Value::Bytes(vec![0x30]), Value::Text("bad".into())]),
    ] {
        assert!(CoseX509::from_value(value).is_err());
    }
    assert_eq!(
        CoseX509::from_value(Value::Bytes(vec![0x30])).unwrap(),
        CoseX509::Single(vec![0x30])
    );
    let bytes = wire(
        COSE_HEADER_X5CHAIN,
        Value::Array(vec![Value::Bytes(vec![0x30]); 2]),
        false,
        false,
    );
    let signed = decode_signed_corim(&bytes).unwrap();
    let value = signed
        .unprotected
        .iter()
        .find(|(key, _)| *key == Value::Integer(i128::from(COSE_HEADER_X5CHAIN)))
        .unwrap()
        .1
        .clone();
    assert_eq!(
        CoseX509::from_value(value).unwrap().end_entity(),
        Some(&[0x30][..])
    );
}

#[test]
fn diagnostics_reject_short_arrays_and_multi_signer_unprotected_headers_are_checked() {
    for protected in [false, true] {
        let bytes = wire(COSE_HEADER_X5CHAIN, Value::Array(vec![]), protected, false);
        assert!(corim::diagnose::inspect(&bytes, &ProfileRegistry::new()).error_count() > 0);
    }

    let mut value: Value = cbor::decode_exact(&wire(
        COSE_HEADER_X5CHAIN,
        Value::Bytes(vec![0x30]),
        true,
        true,
    ))
    .unwrap();
    let Value::Tag(_, inner) = &mut value else {
        panic!("tag")
    };
    let Value::Array(parts) = inner.as_mut() else {
        panic!("parts")
    };
    let Value::Array(signatures) = &mut parts[3] else {
        panic!("signatures")
    };
    let Value::Array(signature) = &mut signatures[0] else {
        panic!("signature")
    };
    signature[1] = Value::Map(vec![(
        Value::Integer(i128::from(COSE_HEADER_X5BAG)),
        Value::Array(vec![]),
    )]);
    let bytes = cbor::encode(&value).unwrap();
    assert!(decode_multi_signed_corim(&bytes).is_err());
    assert!(corim::diagnose::inspect(&bytes, &ProfileRegistry::new()).error_count() > 0);
}

#[test]
fn explicit_parts_and_mutated_unprotected_headers_cannot_serialize_short_arrays() {
    let unprotected = vec![(
        Value::Integer(i128::from(COSE_HEADER_X5CHAIN)),
        Value::Array(vec![]),
    )];
    let header = cbor::encode(&header()).unwrap();
    assert!(CoseSign1Corim::from_parts(
        header.clone(),
        unprotected.clone(),
        Some(payload()),
        vec![1]
    )
    .is_err());
    assert!(CoseSignature::from_parts(header, unprotected.clone(), vec![1]).is_err());
    let mut signed = decode_signed_corim(&wire(
        COSE_HEADER_X5CHAIN,
        Value::Bytes(vec![0x30]),
        true,
        false,
    ))
    .unwrap();
    signed.unprotected = unprotected.clone();
    assert!(encode_signed_corim(&signed).is_err());
    let mut multi = decode_multi_signed_corim(&wire(
        COSE_HEADER_X5CHAIN,
        Value::Bytes(vec![0x30]),
        true,
        true,
    ))
    .unwrap();
    multi.unprotected = unprotected;
    assert!(encode_multi_signed_corim(&multi).is_err());
}

#[test]
fn raw_protected_certificate_extras_obey_the_same_cardinality_as_typed_fields() {
    for label in [COSE_HEADER_X5CHAIN, COSE_HEADER_X5BAG] {
        for value in [
            Value::Array(vec![]),
            Value::Array(vec![Value::Bytes(vec![0x30])]),
            Value::Array(vec![Value::Bytes(vec![0x30]), Value::Null]),
        ] {
            let mut protected = header();
            protected.extra.insert(CoseLabel::Int(label), value.clone());
            assert!(corim::Validate::valid(&protected).is_err());
            assert!(cbor::encode(&protected).is_err());
            assert!(SignedCorimBuilder::new(CoseAlgorithm::Esp256, payload())
                .set_cwt_claims(CwtClaims::new("issuer"))
                .add_protected(label, value)
                .build_with_signature(vec![1])
                .is_err());
        }
        for value in [
            Value::Bytes(vec![0x30]),
            Value::Array(vec![Value::Bytes(vec![0x30]); 2]),
        ] {
            let mut protected = header();
            protected.extra.insert(CoseLabel::Int(label), value);
            assert!(corim::Validate::valid(&protected).is_ok());
            assert!(ProtectedCorimHeaderMap::decode_with_limits(
                &cbor::encode(&protected).unwrap(),
                &cbor::DecodeLimits::default(),
            )
            .is_ok());
        }
        let mut protected = header();
        protected
            .extra
            .insert(CoseLabel::Text(label.to_string()), Value::Array(vec![]));
        assert!(corim::Validate::valid(&protected).is_ok());
        assert!(cbor::encode(&protected).is_ok());
    }
}
