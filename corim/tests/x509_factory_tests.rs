// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use corim::cbor::value::Value;
use corim::types::signed::CoseX509;

#[test]
fn certificate_factories_make_wire_cardinality_an_invariant() {
    assert!(CoseX509::chain(vec![]).is_err());
    assert!(CoseX509::chain(vec![vec![0x30]]).is_err());
    let single = CoseX509::single(vec![0x30]);
    assert_eq!(single.end_entity(), &[0x30]);
    assert_eq!(single.to_value(), Value::Bytes(vec![0x30]));
    let chain = CoseX509::chain(vec![vec![0x30], vec![0x31]]).unwrap();
    assert_eq!(chain.end_entity(), &[0x30]);
    assert_eq!(chain.certs(), vec![&[0x30][..], &[0x31][..]]);
    assert_eq!(
        chain.to_value(),
        Value::Array(vec![Value::Bytes(vec![0x30]), Value::Bytes(vec![0x31]),])
    );
    for certificate in [single, chain] {
        assert_eq!(
            CoseX509::from_value(certificate.to_value()).unwrap(),
            certificate
        );
    }
}
