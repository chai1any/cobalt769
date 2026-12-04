"""Run the supplied Python spec at the crate's Q2 and record complete byte strings."""
import argparse
from pathlib import Path
import re
import types

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("reference", type=Path)
args = parser.parse_args()
q2 = re.search(r"pub const Q2: i32 = (\d+);", (root / "src/lib.rs").read_text())[1]
source, count = re.subn(r"(?m)^Q2 = \d+", "Q2 = " + q2, args.reference.read_text())
assert count == 1
spec = types.ModuleType("reference")
exec(compile(source, str(args.reference), "exec"), spec.__dict__)
for number, seed in enumerate([bytes(range(48)), bytes(48), bytes([255])*48, (21).to_bytes(48, "little")]):
    msg = bytes((i + number) % 256 for i in range(33))
    pk, sk = spec.keygen(seed)
    if number == 3:
        assert sk["attempts"] > 1, "fourth fixture must exercise seed expansion retry"
    ct, ss = spec.encaps(pk, msg)
    assert spec.decaps(sk, ct) == ss
    alias = (int.from_bytes(ct, "little") + spec.CT_BOUND).to_bytes(spec.CT_BYTES, "little")
    path = root / "tests/vectors" / f"{number}.bin"
    path.write_bytes(seed + msg + pk + ct + ss + sk["cert"].to_bytes(64,"little")
                     + alias + spec.decaps(sk, alias) + spec.decaps(sk, bytes(spec.CT_BYTES)))
    print(path.name, "draws", sk["attempts"], "certificate", sk["cert"])
