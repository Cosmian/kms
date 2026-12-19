//! Known-answer tests: vectors generated with 1.0.0 (curve25519-dalek 4.1.3)
//! must be reproduced byte for byte, since Covercrypt persists these keys.

use cosmian_crypto_core::{
    bytes_ser_de::Serializable,
    reexport::rand_core::SeedableRng,
    traits::{Seedable, NIKE},
    CsRng, Secret,
};
use cosmian_rust_curve25519_provider::{R25519Scalar, R25519};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn nike_vectors_match_v1_0_0() {
    let mut rng = CsRng::from_seed([7u8; 32]);
    let (sk1, pk1) = R25519::keygen(&mut rng).expect("keygen 1");
    let (sk2, pk2) = R25519::keygen(&mut rng).expect("keygen 2");
    let ss = R25519::shared_secret(&sk1, &pk2).expect("shared secret 1");
    let ss2 = R25519::shared_secret(&sk2, &pk1).expect("shared secret 2");

    assert_eq!(
        hex(&sk1.serialize().expect("serialization")),
        "76a08a852248c6ce5d94c8e60dfdbdec5ec18fc896e8ab3208e2bbffe5a09e09"
    );
    assert_eq!(
        hex(&pk1.serialize().expect("serialization")),
        "46dc35b41237542a57d48cb0cf48509ccac0d05f04bacd526fe76d4825d45740"
    );
    assert_eq!(
        hex(&sk2.serialize().expect("serialization")),
        "f27e1e42d395de188cf0d55e063e544642053e655125ba259e4753618d3b1e0a"
    );
    assert_eq!(
        hex(&pk2.serialize().expect("serialization")),
        "8c89d712492fee6848876f3f483be74ac3463368443d3a5129fd70b788860e5f"
    );
    let expected_ss = "58b66f14fb9b24d6f87929841a975e9a9e1610c62d5b7f85b6ac98d32da41b5b";
    assert_eq!(hex(&ss.serialize().expect("serialization")), expected_ss);
    assert_eq!(hex(&ss2.serialize().expect("serialization")), expected_ss);
}

#[test]
fn seeded_scalar_matches_v1_0_0() {
    // 0xff..ff is above the group order, so this exercises the reduction.
    let seed = Secret::<32>::from_unprotected_bytes(&mut [0xffu8; 32]);
    let s = R25519Scalar::from_seed(&seed);
    assert_eq!(
        hex(&s.serialize().expect("serialization")),
        "1c95988d7431ecd670cf7d73f45befc6feffffffffffffffffffffffffffff0f"
    );
}
