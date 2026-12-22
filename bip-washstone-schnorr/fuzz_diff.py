#!/usr/bin/env python3
"""Randomized differential vectors: expected result comes from the Python reference verify().
UNAUDITED, AI-GENERATED. Usage: fuzz_diff.py [N per curve] [seed]  -> writes fuzz_vectors.txt"""
import random, sys
from reference import Curve, CURVES
N = int(sys.argv[1]) if len(sys.argv) > 1 else 500
rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
out = []
for name in CURVES:
    c = Curve(name)
    for _ in range(N):
        d = rng.randrange(1, c.n); k = rng.randrange(1, c.n)
        msg = rng.randbytes(32); pub = c.pubkey(d); sig = c.sign(d, msg, k)
        kind = rng.randrange(6)
        if kind == 1:
            i = rng.randrange(len(sig)); sig = sig[:i] + bytes([sig[i] ^ (1 << rng.randrange(8))]) + sig[i+1:]
        elif kind == 2:
            i = 1 + rng.randrange(c.L); pub = pub[:i] + bytes([rng.randrange(256)]) + pub[i+1:]
        elif kind == 3: sig = sig[:c.L] + rng.randbytes(c.M)
        elif kind == 4: sig = rng.randbytes(len(sig))
        elif kind == 5: msg = rng.randbytes(32)
        out.append("%s %s %s %s %d fuzz" % (name, pub.hex(), sig.hex(), msg.hex(), int(c.verify(pub, sig, msg))))
open("fuzz_vectors.txt", "w").write("\n".join(out) + "\n")
print(len(out), "cases,", sum(1 for l in out if l.split()[4] == "1"), "expected valid")
