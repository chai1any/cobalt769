use super::{Error, output, run};
use ::cobalt769::{SEED_BYTES, SS_BYTES, Seed, SharedSecret};
use kem::{CT_BYTES, MSG_BYTES, PK_BYTES};
use std::{ffi::c_int, ptr::NonNull};

macro_rules! size_query {
    ($name:ident, $size:expr) => {
        /// Byte length of this field in the suite ABI.
        #[unsafe(export_name = concat!(prefix!(), "_", stringify!($name)))]
        pub extern "C" fn $name() -> usize {
            $size
        }
    };
}
size_query!(pk_bytes, kem::PK_BYTES);
size_query!(ct_bytes, kem::CT_BYTES);
size_query!(seed_bytes, SEED_BYTES);
size_query!(msg_bytes, MSG_BYTES);
size_query!(ss_bytes, SS_BYTES);

/// # Safety
/// All buffers must conform to the header's size, validity and aliasing contract.
#[unsafe(export_name = concat!(prefix!(), "_keygen"))]
pub unsafe extern "C" fn keygen(pk: *mut [u8; PK_BYTES], seed: *mut [u8; SEED_BYTES]) -> c_int {
    run(|| unsafe {
        let (pk, seed) = (output(pk)?, output(seed)?);
        let s = Seed::generate()?;
        let (public, _) = kem::keygen_from_seed(&s);
        pk.write(*public.as_bytes());
        seed.write(*s.as_bytes());
        Ok(())
    })
}
/// # Safety
/// See cobalt769.h for fixed buffer sizes and pointer requirements.
#[unsafe(export_name = concat!(prefix!(), "_keygen_from_seed"))]
pub unsafe extern "C" fn keygen_from_seed(
    seed: *const [u8; SEED_BYTES],
    pk: *mut [u8; PK_BYTES],
) -> c_int {
    run(|| unsafe {
        let seed = seed.as_ref().ok_or(Error::Null)?;
        let pk = output(pk)?;
        pk.write(*kem::keygen_from_seed(&Seed::from_bytes(*seed)).0.as_bytes());
        Ok(())
    })
}

unsafe fn encapsulate(
    pk: *const [u8; PK_BYTES],
    ct: *mut [u8; CT_BYTES],
    ss: *mut [u8; SS_BYTES],
    encrypt: impl FnOnce(&kem::PublicKey) -> Result<(kem::Ciphertext, SharedSecret), ::cobalt769::Error>,
) -> Result<(), Error> {
    unsafe {
        let pk = pk.as_ref().ok_or(Error::Null)?;
        let (ct, ss) = (output(ct)?, output(ss)?);
        let pk = kem::PublicKey::from_bytes(*pk)?;
        let (ciphertext, secret) = encrypt(&pk)?;
        ct.write(*ciphertext.as_bytes());
        ss.write(*secret.as_bytes());
    }
    Ok(())
}
/// # Safety
/// See cobalt769.h for fixed buffer sizes and pointer requirements.
#[unsafe(export_name = concat!(prefix!(), "_encaps"))]
pub unsafe extern "C" fn encaps(
    pk: *const [u8; PK_BYTES],
    ct: *mut [u8; CT_BYTES],
    ss: *mut [u8; SS_BYTES],
) -> c_int {
    run(|| unsafe { encapsulate(pk, ct, ss, kem::encaps) })
}
/// # Safety
/// See cobalt769.h for fixed buffer sizes and pointer requirements.
#[unsafe(export_name = concat!(prefix!(), "_encaps_deterministic"))]
pub unsafe extern "C" fn encaps_deterministic(
    pk: *const [u8; PK_BYTES],
    msg: *const [u8; MSG_BYTES],
    ct: *mut [u8; CT_BYTES],
    ss: *mut [u8; SS_BYTES],
) -> c_int {
    run(|| unsafe {
        let msg = msg.as_ref().ok_or(Error::Null)?;
        encapsulate(pk, ct, ss, |pk| {
            Ok(kem::hazmat::encaps_deterministic(pk, msg))
        })
    })
}

unsafe fn decrypt(
    sk: &kem::SecretKey,
    ct: &[u8; CT_BYTES],
    ss: NonNull<[u8; SS_BYTES]>,
) -> Result<(), Error> {
    let secret = kem::decaps(sk, &kem::Ciphertext::from_bytes(*ct));
    unsafe {
        ss.write(*secret.as_bytes());
    }
    Ok(())
}
/// # Safety
/// See cobalt769.h for fixed buffer sizes and pointer requirements.
#[unsafe(export_name = concat!(prefix!(), "_decaps_from_seed"))]
pub unsafe extern "C" fn decaps_from_seed(
    seed: *const [u8; SEED_BYTES],
    ct: *const [u8; CT_BYTES],
    ss: *mut [u8; SS_BYTES],
) -> c_int {
    run(|| unsafe {
        let seed = seed.as_ref().ok_or(Error::Null)?;
        let ct = ct.as_ref().ok_or(Error::Null)?;
        let ss = output(ss)?;
        decrypt(&kem::keygen_from_seed(&Seed::from_bytes(*seed)).1, ct, ss)
    })
}

// The C header forward-declares this type and exposes only pointers to it.
/// Opaque suite-specific expanded key.
pub struct ExpandedKey(kem::SecretKey);
/// # Safety
/// The output slot must be writable and the seed readable as specified in the header.
#[unsafe(export_name = concat!(prefix!(), "_expand"))]
pub unsafe extern "C" fn expand(
    seed: *const [u8; SEED_BYTES],
    handle: *mut *mut ExpandedKey,
) -> c_int {
    run(|| unsafe {
        let handle = output(handle)?;
        handle.write(std::ptr::null_mut());
        let seed = seed.as_ref().ok_or(Error::Null)?;
        handle.write(Box::into_raw(Box::new(ExpandedKey(
            kem::keygen_from_seed(&Seed::from_bytes(*seed)).1,
        ))));
        Ok(())
    })
}
/// # Safety
/// The handle must be live throughout the call. See header for buffer sizes.
#[unsafe(export_name = concat!(prefix!(), "_decaps_expanded"))]
pub unsafe extern "C" fn decaps_expanded(
    handle: *const ExpandedKey,
    ct: *const [u8; CT_BYTES],
    ss: *mut [u8; SS_BYTES],
) -> c_int {
    run(|| unsafe {
        let key = handle.as_ref().ok_or(Error::Null)?;
        decrypt(&key.0, ct.as_ref().ok_or(Error::Null)?, output(ss)?)
    })
}
/// # Safety
/// Pass each live handle exactly once after all uses have finished.
#[unsafe(export_name = concat!(prefix!(), "_expanded_key_free"))]
pub unsafe extern "C" fn expanded_key_free(handle: *mut ExpandedKey) -> c_int {
    run(|| unsafe {
        if !handle.is_null() {
            drop(Box::from_raw(handle));
        }
        Ok(())
    })
}

/// Encapsulates to an externally supplied, length-delimited public key.
/// # Safety
/// See cobalt769.h. A length mismatch returns before accessing buffers.
#[unsafe(export_name = concat!(prefix!(), "_encaps_checked"))]
pub unsafe extern "C" fn encaps_checked(
    pk: *const [u8; PK_BYTES],
    pk_len: usize,
    ct: *mut [u8; CT_BYTES],
    ct_len: usize,
    ss: *mut [u8; SS_BYTES],
    ss_len: usize,
) -> c_int {
    if (pk_len, ct_len, ss_len) != (PK_BYTES, CT_BYTES, SS_BYTES) {
        return Error::Length as c_int;
    }
    unsafe { encaps(pk, ct, ss) }
}

/// Imports a serialized seed into an initialized, empty handle slot.
/// # Safety
/// See cobalt769.h. A populated slot is preserved.
#[unsafe(export_name = concat!(prefix!(), "_expand_checked"))]
pub unsafe extern "C" fn expand_checked(
    seed: *const [u8; SEED_BYTES],
    seed_len: usize,
    handle: *mut *mut ExpandedKey,
) -> c_int {
    if seed_len != SEED_BYTES {
        return Error::Length as c_int;
    }
    unsafe {
        let Some(slot) = handle.as_ref() else {
            return Error::Null as c_int;
        };
        if !slot.is_null() {
            return Error::Occupied as c_int;
        }
        expand(seed, handle)
    }
}

/// Decapsulates an externally supplied, length-delimited ciphertext.
/// # Safety
/// See cobalt769.h. A length mismatch returns before accessing buffers.
#[unsafe(export_name = concat!(prefix!(), "_decaps_expanded_checked"))]
pub unsafe extern "C" fn decaps_expanded_checked(
    handle: *const ExpandedKey,
    ct: *const [u8; CT_BYTES],
    ct_len: usize,
    ss: *mut [u8; SS_BYTES],
    ss_len: usize,
) -> c_int {
    if (ct_len, ss_len) != (CT_BYTES, SS_BYTES) {
        return Error::Length as c_int;
    }
    unsafe { decaps_expanded(handle, ct, ss) }
}
