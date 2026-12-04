"""Generate four complete binary vectors from a fixed-suite Python specification."""
import argparse
import importlib.util
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("reference", type=Path)
args = parser.parse_args()
suite = args.reference.stem
directories = {"cobalt769": "", "cobalt769d": "cobalt769d", "cobalt1033": "cobalt1033"}
directory = root / "tests/vectors" / directories[suite]
directory.mkdir(exist_ok=True)
module = importlib.util.spec_from_file_location(suite, args.reference)
spec = importlib.util.module_from_spec(module)
module.loader.exec_module(spec)

retry_seed = 51 if suite == "cobalt1033" else 21
seeds = [bytes(range(48)), bytes(48), bytes([255]) * 48, retry_seed.to_bytes(48, "little")]
for number, seed in enumerate(seeds):
    msg = bytes((i + number) % 256 for i in range(spec.MSG_BYTES))
    pk, sk = spec.keygen(seed)
    if suite in {"cobalt769", "cobalt1033"} and number == 3:
        assert sk["attempts"] > 1, "fourth vector covers seed expansion retry"
    ct, ss = spec.encaps(pk, msg)
    assert spec.decaps(sk, ct) == ss
    alias = (int.from_bytes(ct, "little") + spec.CT_BOUND).to_bytes(spec.CT_BYTES, "little")
    fields = (seed, msg, pk, ct, ss, sk["cert"].to_bytes(64, "little"),
              alias, spec.decaps(sk, alias), spec.decaps(sk, bytes(spec.CT_BYTES)))
    (directory / f"{number}.bin").write_bytes(b"".join(fields))
    print(suite, number, "draws", sk["attempts"], "certificate", sk["cert"], flush=True)
