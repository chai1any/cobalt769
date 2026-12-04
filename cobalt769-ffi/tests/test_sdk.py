"""Run directly with python3. The reference fixtures are read-only."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from unittest.mock import patch
from pathlib import Path
from statistics import median
import sys
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
import cobalt769 as kem


def check(ok):
    if not ok:
        raise AssertionError("SDK result mismatch")


def rejects(f, *args):
    try:
        f(*args)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def vector(path):
    with path.open("rb") as data:
        seed, msg, pk, ct, ss, _, alias, reject, zero = (
            data.read(n) for n in (48, 33, 922, 817, 32, 64, 817, 32, 32)
        )
        check(not data.read(1))
    check(kem.keygen_from_seed(seed) == pk)
    check(kem._encaps_derand(pk, msg) == (ct, ss))
    with kem.ExpandedKey(seed) as key:
        check(key.decaps(ct) == ss)
        check(key.decaps(alias) == reject)
        check(key.decaps(bytes(817)) == zero)


def error_cleanup(seed):
    scratch = []

    def failed_derive(source, public):
        scratch.extend((source, public))
        return -4

    with patch.object(kem, "_derive", failed_derive):
        try:
            kem.keygen_from_seed(seed)
        except RuntimeError:
            pass
        else:
            raise AssertionError("missing native error")
    check(all(buf.raw == bytes(len(buf)) for buf in scratch))

    with patch.object(kem, "_free", wraps=kem._free) as release:
        with patch.object(kem, "finalize", side_effect=MemoryError):
            try:
                kem.ExpandedKey(seed)
            except MemoryError:
                pass
            else:
                raise AssertionError("missing allocation error")
        release.assert_called_once()


def concurrent_close(seed, ct, ss):
    # Hold two readers immediately before their native calls. close must
    # reject a third reader while keeping the handle live for both originals.
    native = kem._expanded
    ready = Barrier(3, timeout=5)
    resume = Event()
    key = kem.ExpandedKey(seed)

    def held(*args):
        ready.wait()
        check(resume.wait(5))
        return native(*args)

    with patch.object(kem, "_expanded", held), ThreadPoolExecutor(3) as pool:
        readers = [pool.submit(key.decaps, ct) for _ in range(2)]
        try:
            ready.wait()
            closing = pool.submit(key.close)
            with key._condition:
                check(key._condition.wait_for(lambda: key._closed, timeout=2))
            rejects(key.decaps, ct)
            check(not closing.done())
        finally:
            resume.set()
        for reader in readers:
            check(reader.result() == ss)
        closing.result()
    key.close()


def main():
    pk, seed = kem.keygen()
    ct, ss = kem.encaps(pk)
    check(kem.decaps_from_seed(seed, ct) == ss)
    for wrap in (bytes, bytearray, memoryview):
        check(kem.keygen_from_seed(wrap(seed)) == pk)
        fresh, secret = kem.encaps(wrap(pk))
        with kem.ExpandedKey(wrap(seed)) as key:
            check(key.decaps(wrap(fresh)) == secret)
        rejects(kem.encaps, wrap(bytes(kem.PK_BYTES)))
    spaced = bytearray(2 * len(seed))
    spaced[::2] = seed
    check(kem.keygen_from_seed(memoryview(spaced)[::2]) == pk)
    owned_seed = bytearray(kem.SEED_BYTES)
    owned_ss = bytearray(kem.SS_BYTES)
    owned_pk = kem.keygen_into(owned_seed)
    fresh = kem.encaps_into(owned_pk, owned_ss)
    with kem.ExpandedKey(owned_seed) as key:
        recovered = bytearray(kem.SS_BYTES)
        key.decaps_into(fresh, memoryview(recovered))
        check(recovered == owned_ss)
        rejects(key.decaps_into, fresh, bytes(kem.SS_BYTES))
    error_cleanup(seed)
    concurrent_close(seed, ct, ss)
    rejects(kem.encaps, bytes([255]) * kem.PK_BYTES)
    rejects(kem.decaps_from_seed, seed, ct[:-1])
    with kem.ExpandedKey(seed) as key:
        rejects(key.decaps, ct + b'x')
        samples = []
        for i in range(520):
            start = perf_counter_ns()
            got = key.decaps(ct)
            elapsed = perf_counter_ns() - start
            check(got == ss)
            if i >= 20:
                samples.append(elapsed / 1000)
    key.close()
    rejects(key.decaps, ct)
    for i in range(4):
        vector(ROOT.parent / "cobalt769-rs/tests/vectors" / f"{i}.bin")
    print(f"PASS: Python SDK and 4/4 reference vectors; expanded decaps "
          f"median {median(samples):.1f} us, p95 {sorted(samples)[474]:.1f} us (500 calls)")


if __name__ == "__main__":
    main()
