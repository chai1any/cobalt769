"""Cobalt-769 research KEM. Returned secret bytes are owned by the caller."""
from __future__ import annotations

import ctypes as C
from contextlib import contextmanager
from ctypes.util import find_library
import os
from pathlib import Path
from threading import Condition
from typing import Iterator, NoReturn
from weakref import finalize

__all__ = [
    "PK_BYTES", "CT_BYTES", "SEED_BYTES", "SS_BYTES", "MSG_BYTES",
    "keygen", "keygen_into", "keygen_from_seed", "encaps", "encaps_into", "decaps_from_seed", "ExpandedKey",
]

BytesLike = bytes | bytearray | memoryview
_default = Path(__file__).resolve().parents[1] / "target/release/libcobalt769_ffi.so"
_path = os.environ.get("COBALT769_FFI_LIB")
if not _path:
    _path = str(_default) if _default.is_file() else find_library("cobalt769_ffi")
if not _path:
    raise ImportError("Set COBALT769_FFI_LIB to the Cobalt-769 shared library")
_lib = C.CDLL(_path)


def _bind(name, result, *args):
    fn = getattr(_lib, "cobalt769_" + name)
    fn.argtypes = args
    fn.restype = result
    return fn


try:
    _abi_version = _bind("abi_version", C.c_uint32)()
except AttributeError as exc:
    raise ImportError("Cobalt-769 library has no ABI version") from exc
if _abi_version != 1:
    raise ImportError(f"Expected Cobalt-769 ABI 1, got {_abi_version}")
PK_BYTES, CT_BYTES, SEED_BYTES, SS_BYTES, MSG_BYTES = (
    _bind(name + "_bytes", C.c_size_t)() for name in ("pk", "ct", "seed", "ss", "msg")
)
if (PK_BYTES, CT_BYTES, SEED_BYTES, SS_BYTES, MSG_BYTES) != (922, 817, 48, 32, 33):
    raise ImportError("Incompatible Cobalt-769 library sizes")

_Buf, _Handle = C.POINTER(C.c_char), C.c_void_p
_strerror = _bind("strerror", C.c_char_p, C.c_int)
_wipe = _bind("secure_wipe", None, C.c_void_p, C.c_size_t)
_keygen = _bind("keygen", C.c_int, _Buf, _Buf)
_derive = _bind("keygen_from_seed", C.c_int, _Buf, _Buf)
_encaps = _bind("encaps", C.c_int, _Buf, _Buf, _Buf)
_deterministic = _bind("encaps_deterministic", C.c_int, _Buf, _Buf, _Buf, _Buf)
_decaps = _bind("decaps_from_seed", C.c_int, _Buf, _Buf, _Buf)
_expand = _bind("expand", C.c_int, _Buf, C.POINTER(_Handle))
_expanded = _bind("decaps_expanded", C.c_int, _Handle, _Buf, _Buf)
_free = _bind("expanded_key_free", C.c_int, _Handle)


def _check(code: int) -> None:
    if code:
        error = {-2: ValueError, -3: OSError, -5: ValueError}.get(code, RuntimeError)
        raise error(_strerror(code).decode("ascii"))


@contextmanager
def _buffer(length: int, data: BytesLike | None = None) -> Iterator[C.Array]:
    buf = C.create_string_buffer(length)
    try:
        if data is not None:
            with memoryview(data) as view:
                if view.nbytes != length:
                    raise ValueError(f"expected {length} bytes, got {view.nbytes}")
                if view.c_contiguous:
                    memoryview(buf).cast("B")[:] = view.cast("B")
                else:
                    # Flatten strided views into mutable scratch so it can be cleared.
                    flat = bytearray(view)
                    try:
                        memoryview(buf).cast("B")[:] = flat
                    finally:
                        _wipe((C.c_char * length).from_buffer(flat), length)
        yield buf
    finally:
        _wipe(buf, length)


def _input(data: BytesLike, length: int):
    if data is None:
        raise TypeError("expected a bytes-like input")
    return _buffer(length, data)


def _output(data: bytearray | memoryview, length: int) -> C.Array:
    with memoryview(data) as view:
        if view.readonly or not view.c_contiguous or view.nbytes != length:
            raise ValueError(f"expected a contiguous writable buffer of {length} bytes")
        return (C.c_char * length).from_buffer(view)


def keygen_into(seed: bytearray | memoryview) -> bytes:
    """Write the secret seed into caller-owned storage and return the public key."""
    with _buffer(PK_BYTES) as pk:
        _check(_keygen(pk, _output(seed, SEED_BYTES)))
        return pk.raw


def keygen() -> tuple[bytes, bytes]:
    """Return (public key, secret seed) using OS entropy."""
    with _buffer(PK_BYTES) as pk, _buffer(SEED_BYTES) as seed:
        _check(_keygen(pk, seed))
        return pk.raw, seed.raw


def keygen_from_seed(seed: BytesLike) -> bytes:
    """Derive the public key from a secret seed."""
    with _input(seed, SEED_BYTES) as source, _buffer(PK_BYTES) as pk:
        _check(_derive(source, pk))
        return pk.raw


def encaps_into(pk: BytesLike, shared: bytearray | memoryview) -> bytes:
    """Write the shared secret into caller-owned storage and return the ciphertext."""
    with _input(pk, PK_BYTES) as public, _buffer(CT_BYTES) as ct:
        _check(_encaps(public, ct, _output(shared, SS_BYTES)))
        return ct.raw


def encaps(pk: BytesLike) -> tuple[bytes, bytes]:
    """Return (ciphertext, shared secret) using fresh OS entropy."""
    with _input(pk, PK_BYTES) as public, _buffer(CT_BYTES) as ct, _buffer(SS_BYTES) as ss:
        _check(_encaps(public, ct, ss))
        return ct.raw, ss.raw


def _encaps_derand(pk: BytesLike, randomness: BytesLike) -> tuple[bytes, bytes]:
    """Deterministic encapsulation for test vectors."""
    with _input(pk, PK_BYTES) as public, _input(randomness, MSG_BYTES) as coins:
        with _buffer(CT_BYTES) as ct, _buffer(SS_BYTES) as ss:
            _check(_deterministic(public, coins, ct, ss))
            return ct.raw, ss.raw


def decaps_from_seed(seed: BytesLike, ct: BytesLike) -> bytes:
    """Expand the seed and decapsulate once."""
    with _input(seed, SEED_BYTES) as source, _input(ct, CT_BYTES) as ciphertext:
        with _buffer(SS_BYTES) as ss:
            _check(_decaps(source, ciphertext, ss))
            return ss.raw


class ExpandedKey:
    """Reusable secret key. Concurrent decaps calls may share one open handle."""

    __slots__ = ("_condition", "_handle", "_release", "_closed", "_readers", "__weakref__")

    def __init__(self, seed: BytesLike) -> None:
        if hasattr(self, "_condition"):
            raise RuntimeError("ExpandedKey already initialized")
        self._condition = Condition()
        self._handle = _Handle()
        self._closed = False
        self._readers = 0
        with _input(seed, SEED_BYTES) as source:
            try:
                _check(_expand(source, C.byref(self._handle)))
                self._release = finalize(self, _free, self._handle)
            except BaseException:
                _free(self._handle)
                raise

        # A live daemon reader can outlast interpreter shutdown callbacks.
        self._release.atexit = False

    def __reduce_ex__(self, protocol: int) -> NoReturn:
        raise TypeError("ExpandedKey cannot be copied or serialized")

    def close(self) -> None:
        """Reject new readers, wait for active calls, then release the handle."""
        with self._condition:
            self._closed = True
            self._condition.wait_for(lambda: self._readers == 0)
            if self._release.alive:
                _check(self._release())
                self._handle.value = None

    def decaps(self, ct: BytesLike) -> bytes:
        with _buffer(SS_BYTES) as ss:
            self._decaps(ct, ss)
            return ss.raw

    def decaps_into(self, ct: BytesLike, shared: bytearray | memoryview) -> None:
        """Write the recovered shared secret into caller-owned storage."""
        self._decaps(ct, _output(shared, SS_BYTES))

    def _decaps(self, ct: BytesLike, ss: C.Array) -> None:
        with _input(ct, CT_BYTES) as ciphertext:
            with self._condition:
                if self._closed:
                    raise ValueError("ExpandedKey is closed")
                self._readers += 1
            try:
                _check(_expanded(self._handle, ciphertext, ss))
            finally:
                with self._condition:
                    self._readers -= 1
                    if self._closed and self._readers == 0:
                        self._condition.notify_all()

    def __enter__(self) -> ExpandedKey:
        with self._condition:
            if self._closed:
                raise ValueError("ExpandedKey is closed")
            return self

    def __exit__(self, *exc: object) -> None:
        self.close()
