"""Cobalt research KEMs. Select a suite by name. Returned secret bytes belong to the caller."""
from __future__ import annotations

import ctypes as C
from contextlib import contextmanager
from ctypes.util import find_library
from functools import cache
import os
from pathlib import Path
from threading import Condition
from typing import Iterator, NamedTuple, NoReturn
from weakref import finalize

__all__ = [
    "PK_BYTES", "CT_BYTES", "SEED_BYTES", "SS_BYTES", "MSG_BYTES",
    "suite_sizes", "SuiteSizes",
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


def _bind(name, result, *args, prefix="cobalt769"):
    fn = getattr(_lib, prefix + "_" + name)
    fn.argtypes = args
    fn.restype = result
    return fn


try:
    _abi_version = _bind("abi_version", C.c_uint32)()
except AttributeError as exc:
    raise ImportError("Cobalt-769 library has no ABI version") from exc
if _abi_version != 1:
    raise ImportError(f"Expected Cobalt-769 ABI 1, got {_abi_version}")
class SuiteSizes(NamedTuple):
    """Lengths of the wire fields in bytes."""

    pk: int
    ct: int
    seed: int
    ss: int
    msg: int


_Buf, _Handle = C.POINTER(C.c_char), C.c_void_p
_strerror = _bind("strerror", C.c_char_p, C.c_int)
_wipe = _bind("secure_wipe", None, C.c_void_p, C.c_size_t)


class _Bindings:
    def __init__(self, prefix: str, expected: SuiteSizes):
        self.sizes = SuiteSizes(*(
            _bind(field + "_bytes", C.c_size_t, prefix=prefix)() for field in expected._fields
        ))
        if self.sizes != expected:
            raise ImportError(f"Incompatible {prefix} library sizes")

        def op(name, *args):
            return _bind(name, C.c_int, *args, prefix=prefix)

        self.keygen = op("keygen", _Buf, _Buf)
        self.derive = op("keygen_from_seed", _Buf, _Buf)
        self.encaps = op("encaps", _Buf, _Buf, _Buf)
        self.deterministic = op("encaps_deterministic", _Buf, _Buf, _Buf, _Buf)
        self.decaps = op("decaps_from_seed", _Buf, _Buf, _Buf)
        self.expand = op("expand", _Buf, C.POINTER(_Handle))
        self.expanded = op("decaps_expanded", _Handle, _Buf, _Buf)
        self.free = op("expanded_key_free", _Handle)


_EXPECTED = {
    "cobalt769": SuiteSizes(922, 817, 48, 32, 33),
    "cobalt769d": SuiteSizes(922, 888, 48, 32, 33),
    "cobalt1033": SuiteSizes(1293, 1138, 48, 32, 44),
}


@cache
def _bindings(name: str) -> _Bindings:
    try:
        return _Bindings(name, _EXPECTED[name])
    except AttributeError as exc:
        raise ImportError(f"The loaded Cobalt library lacks support for {name}") from exc


def _suite(name: str) -> _Bindings:
    suffix = name.lower().removeprefix("cobalt").removeprefix("-")
    prefix = "cobalt" + suffix
    if prefix not in _EXPECTED:
        raise ValueError(f"Unknown Cobalt suite {name!r}")
    return _bindings(prefix)


def suite_sizes(suite: str = "cobalt769") -> SuiteSizes:
    """Return the sizes of cobalt769 (default), cobalt769d, or cobalt1033."""
    return _suite(suite).sizes


PK_BYTES, CT_BYTES, SEED_BYTES, SS_BYTES, MSG_BYTES = suite_sizes()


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


def keygen_into(seed: bytearray | memoryview, *, suite: str = "cobalt769") -> bytes:
    """Write the secret seed into caller-owned storage and return the public key."""
    native = _suite(suite)
    with _buffer(native.sizes.pk) as pk:
        _check(native.keygen(pk, _output(seed, SEED_BYTES)))
        return pk.raw


def keygen(*, suite: str = "cobalt769") -> tuple[bytes, bytes]:
    """Return (public key, secret seed) using OS entropy."""
    native = _suite(suite)
    with _buffer(native.sizes.pk) as pk, _buffer(SEED_BYTES) as seed:
        _check(native.keygen(pk, seed))
        return pk.raw, seed.raw


def keygen_from_seed(seed: BytesLike, *, suite: str = "cobalt769") -> bytes:
    """Derive the public key from a secret seed."""
    native = _suite(suite)
    with _input(seed, SEED_BYTES) as source, _buffer(native.sizes.pk) as pk:
        _check(native.derive(source, pk))
        return pk.raw


def encaps_into(pk: BytesLike, shared: bytearray | memoryview, *, suite: str = "cobalt769") -> bytes:
    """Write the shared secret into caller-owned storage and return the ciphertext."""
    native = _suite(suite)
    with _input(pk, native.sizes.pk) as public, _buffer(native.sizes.ct) as ct:
        _check(native.encaps(public, ct, _output(shared, SS_BYTES)))
        return ct.raw


def encaps(pk: BytesLike, *, suite: str = "cobalt769") -> tuple[bytes, bytes]:
    """Return (ciphertext, shared secret) using fresh OS entropy."""
    native = _suite(suite)
    with _input(pk, native.sizes.pk) as public, _buffer(native.sizes.ct) as ct, _buffer(SS_BYTES) as ss:
        _check(native.encaps(public, ct, ss))
        return ct.raw, ss.raw


def _encaps_derand(pk: BytesLike, randomness: BytesLike, *, suite: str = "cobalt769") -> tuple[bytes, bytes]:
    """Deterministic encapsulation for test vectors."""
    native = _suite(suite)
    with _input(pk, native.sizes.pk) as public, _input(randomness, native.sizes.msg) as coins:
        with _buffer(native.sizes.ct) as ct, _buffer(SS_BYTES) as ss:
            _check(native.deterministic(public, coins, ct, ss))
            return ct.raw, ss.raw


def decaps_from_seed(seed: BytesLike, ct: BytesLike, *, suite: str = "cobalt769") -> bytes:
    """Expand the seed and decapsulate once."""
    native = _suite(suite)
    with _input(seed, SEED_BYTES) as source, _input(ct, native.sizes.ct) as ciphertext:
        with _buffer(SS_BYTES) as ss:
            _check(native.decaps(source, ciphertext, ss))
            return ss.raw


class ExpandedKey:
    """Reusable secret key. Concurrent decaps calls may share one open handle."""

    __slots__ = ("_native", "_condition", "_handle", "_release", "_closed", "_readers", "__weakref__")

    def __init__(self, seed: BytesLike, *, suite: str = "cobalt769") -> None:
        if hasattr(self, "_condition"):
            raise RuntimeError("ExpandedKey already initialized")
        self._native = _suite(suite)
        self._condition = Condition()
        self._handle = _Handle()
        self._closed = False
        self._readers = 0
        with _input(seed, SEED_BYTES) as source:
            try:
                _check(self._native.expand(source, C.byref(self._handle)))
                self._release = finalize(self, self._native.free, self._handle)
            except BaseException:
                self._native.free(self._handle)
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
        with _input(ct, self._native.sizes.ct) as ciphertext:
            with self._condition:
                if self._closed:
                    raise ValueError("ExpandedKey is closed")
                self._readers += 1
            try:
                _check(self._native.expanded(self._handle, ciphertext, ss))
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
