//! Known-answer vectors from the Python reference, and interface checks.

use cobalt769::{
    hazmat::{encaps_deterministic, ring_mul},
    *,
};
use std::error::Error as _;

/// One vector file: seed, message, public key, ciphertext, shared secret,
/// certificate, a non-canonical alias of the ciphertext with its rejection
/// secret, and the rejection secret of the all-zero ciphertext.
fn check(mut data: &[u8]) {
    fn take<'a, const L: usize>(data: &mut &'a [u8]) -> &'a [u8; L] {
        let (v, rest) = data.split_at(L);
        *data = rest;
        v.try_into().unwrap()
    }
    let seed = Seed::from_bytes(*take(&mut data));
    let msg = take(&mut data);
    let (pk, sk) = keygen_from_seed(&seed);
    assert_eq!(pk.as_bytes(), take(&mut data));
    assert_eq!(PublicKey::try_from(&pk.as_bytes()[..]).as_ref(), Ok(&pk));
    let (ct, ss) = encaps_deterministic(&pk, msg);
    assert_eq!(ct.as_bytes(), take(&mut data));
    assert_eq!(ss.as_bytes(), take(&mut data));
    assert_eq!(decaps(&sk, &ct), ss);
    assert_eq!(&sk.certificate_numerator(), take(&mut data));
    let alias = Ciphertext::from_bytes(*take(&mut data));
    assert_eq!(decaps(&sk, &alias).as_bytes(), take(&mut data));
    let zero = Ciphertext::from_bytes([0; CT_BYTES]);
    assert_eq!(decaps(&sk, &zero).as_bytes(), take(&mut data));
    assert!(data.is_empty());
    assert_eq!(
        Ciphertext::try_from(&ct.as_bytes()[1..]),
        Err(Error::InvalidCiphertextLength)
    );
}

#[test]
fn counting_seed() {
    check(include_bytes!("vectors/0.bin"))
}

#[test]
fn zero_seed() {
    check(include_bytes!("vectors/1.bin"))
}

#[test]
fn ones_seed() {
    check(include_bytes!("vectors/2.bin"))
}

#[test]
fn retry_seed() {
    check(include_bytes!("vectors/3.bin"));
}

#[test]
fn all_zero_public_key_is_rejected() {
    let zero = [0u8; PK_BYTES];
    assert_eq!(
        PublicKey::from_bytes(zero),
        Err(Error::InvalidPublicKeyEncoding)
    );
    assert_eq!(
        PublicKey::try_from(&zero[..]),
        Err(Error::InvalidPublicKeyEncoding)
    );
}

#[test]
fn public_key_boundaries() {
    // 769^769, the smallest non-canonical value.
    let mut bound = [0u8; PK_BYTES];
    bound[0] = 1;
    for _ in 0..N {
        let mut carry = 0;
        for v in &mut bound {
            let a = *v as u32 * Q as u32 + carry;
            *v = a as u8;
            carry = a >> 8;
        }
        assert_eq!(carry, 0);
    }
    assert_eq!(
        PublicKey::try_from(&bound[..]),
        Err(Error::InvalidPublicKeyEncoding)
    );
    assert_eq!(
        PublicKey::try_from(&bound[1..]),
        Err(Error::InvalidPublicKeyLength)
    );
    bound[0] -= 1;
    let largest = PublicKey::try_from(&bound[..]).unwrap();
    assert!(encaps(&largest).is_ok());
    let mut one = [0u8; PK_BYTES];
    one[0] = 1;
    assert!(encaps(&PublicKey::from_bytes(one).unwrap()).is_ok());
}

#[test]
fn random_roundtrip_and_implicit_rejection() {
    let seed = Seed::generate().unwrap();
    let (pk, sk) = keygen_from_seed(&seed);
    let (ct, ss) = encaps(&pk).unwrap();
    assert_eq!(decaps(&sk, &ct), ss);
    // The same seed expands to the same key.
    let (pk_again, sk_again) = keygen_from_seed(&Seed::try_from(&seed.as_bytes()[..]).unwrap());
    assert_eq!(pk_again, pk);
    assert_eq!(decaps(&sk_again, &ct), ss);
    for bit in [0, 8 * CT_BYTES / 2, 8 * CT_BYTES - 9] {
        let mut bytes = *ct.as_bytes();
        bytes[bit / 8] ^= 1 << (bit % 8);
        let tampered = Ciphertext::from_bytes(bytes);
        let rejected = decaps(&sk, &tampered);
        assert_ne!(rejected, ss);
        assert_eq!(decaps(&sk, &tampered), rejected);
    }
}

#[test]
fn secrets_do_not_print() {
    let seed = Seed::from_bytes([0x5a; SEED_BYTES]);
    let (pk, sk) = keygen_from_seed(&seed);
    let (ct, ss) = encaps(&pk).unwrap();
    assert_eq!(format!("{seed:?}"), "Seed([REDACTED])");
    assert_eq!(format!("{sk:?}"), "SecretKey([REDACTED])");
    assert_eq!(format!("{ss:?}"), "SharedSecret([REDACTED])");
    assert!(format!("{pk:?}").starts_with("PublicKey("));
    assert!(format!("{ct:?}").starts_with("Ciphertext("));
}

#[test]
fn errors_describe_themselves() {
    for (error, text) in [
        (Error::InvalidPublicKeyLength, "invalid public key length"),
        (
            Error::InvalidPublicKeyEncoding,
            "invalid public key encoding",
        ),
        (Error::InvalidCiphertextLength, "invalid ciphertext length"),
        (Error::InvalidSeedLength, "invalid seed length"),
    ] {
        assert_eq!(error.to_string(), text);
        assert!(error.source().is_none());
    }
    let entropy = Error::from(getrandom::Error::UNSUPPORTED);
    assert!(entropy.source().is_some());
}

#[test]
fn exact_fold() {
    let a = std::array::from_fn(|i| ((i * 377) % 769) as i32);
    let b = std::array::from_fn(|i| ((i * 77) % 361) as i32 - 180);
    let mut raw = [0; 2 * N - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            raw[i + j] += x * y;
        }
    }
    for i in N..2 * N - 1 {
        raw[i - N] += raw[i];
        raw[i - N + 1] += raw[i];
    }
    assert_eq!(ring_mul(&a, &b)[..], raw[..N]);
}

#[test]
#[should_panic(expected = "ring_mul operand out of range")]
fn ring_mul_rejects_wide_operands() {
    ring_mul(&[769; N], &[1; N]);
}
