//! C ABI for the three Cobalt KEM suites. See include/cobalt769.h for pointer contracts.
#![deny(missing_docs)]
use ::cobalt769 as kem;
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

// Each module exports the same operations on its own key and ciphertext types.
macro_rules! suite {
    ($module:ident, $kem:path) => {
        mod $module {
            use $kem as kem;
            macro_rules! prefix {
                () => {
                    stringify!($module)
                };
            }
            include!("suite.rs");
        }
    };
}

suite!(cobalt769, ::cobalt769);
suite!(cobalt769d, ::cobalt769::cobalt769d);
suite!(cobalt1033, ::cobalt769::cobalt1033);
