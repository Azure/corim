use corim::builder::{ComidBuilder, CorimBuilder};
use corim::cbor::{self, value::Value};
use corim::document::{self, TimeCheck, ValidationContext};
use corim::profile::ProfileRegistry;
use corim::types::{
    CorimId, EnvironmentMap, MeasurementMap, MeasurementValuesMap, ReferenceTriple,
    SvnChoice, TagIdChoice,
};
use corim::types::tags;
use corim::types::signed::*;

fn header() -> ProtectedCorimHeaderMap {
    ProtectedCorimHeaderMapBuilder::new(CoseAlgorithm::Esp256)
        .content_type(CORIM_CONTENT_TYPE).cwt_claims(CwtClaims::new("issuer")).build()
}
fn payload() -> Vec<u8> {
    let mut values = MeasurementValuesMap::default();
    values.svn = Some(SvnChoice::ExactValue(1));
    let comid = ComidBuilder::new(TagIdChoice::Text("x509".into()))
        .add_reference_triple(ReferenceTriple::new(
            EnvironmentMap::for_class("vendor", "model"),
            vec![MeasurementMap { mkey: None, mval: values, authorized_by: None }],
        )).build().unwrap();
    CorimBuilder::new(CorimId::Text("x509".into())).add_comid_tag(comid).unwrap().build_bytes().unwrap()
}
fn wire(label: i64, value: Value, protected: bool, multi: bool) -> Vec<u8> {
    let mut headers: Value = cbor::value::to_value(&header()).unwrap();
    let mut unprotected = vec![];
    if protected {
        let Value::Map(entries) = &mut headers else { panic!("header") };
        entries.push((Value::Integer(i128::from(label)), value));
    } else {
        unprotected.push((Value::Integer(i128::from(label)), value));
    }
    let bytes = cbor::encode(&headers).unwrap();
    let signature = if multi {
        Value::Array(vec![Value::Array(vec![
            Value::Bytes(bytes.clone()), Value::Map(vec![]), Value::Bytes(vec![1]),
        ])])
    } else { Value::Bytes(vec![1]) };
    cbor::encode(&Value::Tag(if multi { tags::TAG_MULTI_SIGNED_CORIM } else { tags::TAG_SIGNED_CORIM },
        Box::new(Value::Array(vec![Value::Bytes(bytes), Value::Map(unprotected), Value::Bytes(payload()), signature])))).unwrap()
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
                    assert_eq!(document::validate(&bytes, &context).is_ok(), length >= 2,
                        "label={label} protected={protected} multi={multi} length={length}");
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
            .set_cwt_claims(CwtClaims::new("issuer")).x5chain(chain.clone())
            .build_with_signature(vec![1]).is_err());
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
}
