// Binary fixture parser for a single KEM suite.
use super::suite::*;
use super::suite::hazmat::encaps_deterministic;

/// One vector file: seed, message, public key, ciphertext, shared secret,
/// certificate, a non-canonical alias of the ciphertext with its rejection
/// secret, and the rejection secret of the all-zero ciphertext.
pub(super) fn check(mut data: &[u8]) {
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
