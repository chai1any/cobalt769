//! C ABI for Cobalt-769. See include/cobalt769.h for pointer contracts.
use cobalt769::{self as kem, CT_BYTES, MSG_BYTES, PK_BYTES, SEED_BYTES, SS_BYTES};
use std::ffi::{c_char, c_void};
use std::{ffi::c_int, panic::catch_unwind, ptr::NonNull};
use zeroize::Zeroize;

const _: () = assert!(kem::PK_BYTES == 922 && kem::CT_BYTES == 817 && kem::Q2 == 360);
#[cfg(panic = "abort")]
compile_error!("The C ABI requires panic=unwind");

#[derive(Clone, Copy)]
#[repr(i32)]
enum Error {
    Null = -1,
    PublicKey = -2,
    Entropy = -3,
    Panic = -4,
    Length = -5,
    Occupied = -6,
}
impl From<kem::Error> for Error {
    fn from(e: kem::Error) -> Self {
        match e {
            kem::Error::InvalidPublicKeyEncoding => Self::PublicKey,
            kem::Error::Entropy(_) => Self::Entropy,
            kem::Error::InvalidCiphertextLength
            | kem::Error::InvalidSeedLength
            | kem::Error::InvalidPublicKeyLength => Self::Length,
            _ => Self::Panic,
        }
    }
}
fn run(f: impl FnOnce() -> Result<(), Error> + std::panic::UnwindSafe) -> c_int {
    match catch_unwind(f) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e as c_int,
        Err(_) => Error::Panic as c_int,
    }
}
fn output<T>(p: *mut T) -> Result<NonNull<T>, Error> {
    NonNull::new(p).ok_or(Error::Null)
}

macro_rules! size_query {
    ($name:ident, $size:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $name() -> usize {
            $size
        }
    };
}
size_query!(cobalt769_pk_bytes, kem::PK_BYTES);
size_query!(cobalt769_ct_bytes, kem::CT_BYTES);
size_query!(cobalt769_seed_bytes, SEED_BYTES);
size_query!(cobalt769_msg_bytes, MSG_BYTES);
size_query!(cobalt769_ss_bytes, SS_BYTES);

/// Version of the C interface declared in cobalt769.h.
#[unsafe(no_mangle)]
pub extern "C" fn cobalt769_abi_version() -> u32 {
    1
}

/// Static, NUL-terminated description. The caller borrows the string.
#[unsafe(no_mangle)]
pub extern "C" fn cobalt769_strerror(status: c_int) -> *const c_char {
    match status {
        0 => c"success",
        -1 => c"null pointer",
        -2 => c"invalid public key encoding",
        -3 => c"OS entropy source failed",
        -4 => c"internal error",
        -5 => c"invalid length",
        -6 => c"expanded key slot is occupied",
        _ => c"unknown status",
    }
    .as_ptr()
}

/// Clears caller-owned memory.
/// # Safety
/// For nonzero length, buf must identify len writable initialized bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_secure_wipe(buf: *mut c_void, len: usize) {
    if len != 0 && !buf.is_null() {
        unsafe { std::slice::from_raw_parts_mut(buf.cast::<u8>(), len) }.zeroize();
    }
}

/// # Safety
/// All buffers must conform to the header's size, validity and aliasing contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_keygen(
    pk: *mut [u8; PK_BYTES],
    seed: *mut [u8; SEED_BYTES],
) -> c_int {
    run(|| unsafe {
        let (pk, seed) = (output(pk)?, output(seed)?);
        let s = kem::Seed::generate()?;
        let (public, _) = kem::keygen_from_seed(&s);
        pk.write(*public.as_bytes());
        seed.write(*s.as_bytes());
        Ok(())
    })
}
/// # Safety
/// See cobalt769.h for fixed buffer sizes and pointer requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_keygen_from_seed(
    seed: *const [u8; SEED_BYTES],
    pk: *mut [u8; PK_BYTES],
) -> c_int {
    run(|| unsafe {
        let seed = seed.as_ref().ok_or(Error::Null)?;
        let pk = output(pk)?;
        pk.write(
            *kem::keygen_from_seed(&kem::Seed::from_bytes(*seed))
                .0
                .as_bytes(),
        );
        Ok(())
    })
}

unsafe fn encapsulate(
    pk: *const [u8; PK_BYTES],
    ct: *mut [u8; CT_BYTES],
    ss: *mut [u8; SS_BYTES],
    encrypt: impl FnOnce(&kem::PublicKey) -> Result<(kem::Ciphertext, kem::SharedSecret), kem::Error>,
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_encaps(
    pk: *const [u8; PK_BYTES],
    ct: *mut [u8; CT_BYTES],
    ss: *mut [u8; SS_BYTES],
) -> c_int {
    run(|| unsafe { encapsulate(pk, ct, ss, kem::encaps) })
}
/// # Safety
/// See cobalt769.h for fixed buffer sizes and pointer requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_encaps_deterministic(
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_decaps_from_seed(
    seed: *const [u8; SEED_BYTES],
    ct: *const [u8; CT_BYTES],
    ss: *mut [u8; SS_BYTES],
) -> c_int {
    run(|| unsafe {
        let seed = seed.as_ref().ok_or(Error::Null)?;
        let ct = ct.as_ref().ok_or(Error::Null)?;
        let ss = output(ss)?;
        decrypt(
            &kem::keygen_from_seed(&kem::Seed::from_bytes(*seed)).1,
            ct,
            ss,
        )
    })
}

// The C header forward-declares this type and exposes only pointers to it.
pub struct ExpandedKey(kem::SecretKey);
/// # Safety
/// The output slot must be writable and the seed readable as specified in the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_expand(
    seed: *const [u8; SEED_BYTES],
    handle: *mut *mut ExpandedKey,
) -> c_int {
    run(|| unsafe {
        let handle = output(handle)?;
        handle.write(std::ptr::null_mut());
        let seed = seed.as_ref().ok_or(Error::Null)?;
        handle.write(Box::into_raw(Box::new(ExpandedKey(
            kem::keygen_from_seed(&kem::Seed::from_bytes(*seed)).1,
        ))));
        Ok(())
    })
}
/// # Safety
/// The handle must be live throughout the call. See header for buffer sizes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_decaps_expanded(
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_expanded_key_free(handle: *mut ExpandedKey) -> c_int {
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_encaps_checked(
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
    unsafe { cobalt769_encaps(pk, ct, ss) }
}

/// Imports a serialized seed into an initialized, empty handle slot.
/// # Safety
/// See cobalt769.h. A populated slot is preserved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_expand_checked(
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
        cobalt769_expand(seed, handle)
    }
}

/// Decapsulates an externally supplied, length-delimited ciphertext.
/// # Safety
/// See cobalt769.h. A length mismatch returns before accessing buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cobalt769_decaps_expanded_checked(
    handle: *const ExpandedKey,
    ct: *const [u8; CT_BYTES],
    ct_len: usize,
    ss: *mut [u8; SS_BYTES],
    ss_len: usize,
) -> c_int {
    if (ct_len, ss_len) != (CT_BYTES, SS_BYTES) {
        return Error::Length as c_int;
    }
    unsafe { cobalt769_decaps_expanded(handle, ct, ss) }
}
