#!/usr/bin/env python3
"""Generate Washstone test vectors from the (unaudited) Python reference. Output: vectors.txt
Line format: <curve> <pubkey hex> <signature hex> <msg32 hex> <1|0> <comment>"""
import hashlib, random
from reference import Curve, CURVES
rng = random.Random(0x57415348)  # fixed seed => reproducible vectors
out = []
def add(c, pub, sig, msg, ok, note): out.append("%s %s %s %s %d %s" % (c.name, pub.hex(), sig.hex(), msg.hex(), ok, note.replace(" ", "_")))
def flip(b, i, bit=0): b = bytearray(b); b[i] ^= 1 << bit; return bytes(b)
for name in CURVES:
    c = Curve(name)
    ref_ok = 0
    for i in range(24):
        d = rng.randrange(1, c.n); k = rng.randrange(1, c.n)
        msg = hashlib.sha256(b"washstone vector %d" % i).digest()
        pub = c.pubkey(d); sig = c.sign(d, msg, k)
        assert c.verify(pub, sig, msg)
        add(c, pub, sig, msg, 1, "valid_%d" % i)
        if i < 8:
            add(c, pub, flip(sig, rng.randrange(len(sig)), rng.randrange(8)), msg, 0, "sig_bitflip")
            add(c, flip(pub, 1 + rng.randrange(c.L), rng.randrange(8)), sig, msg, 0, "pubkey_bitflip")
            add(c, pub, sig, flip(msg, rng.randrange(32), rng.randrange(8)), 0, "msg_bitflip")
            add(c, bytes([pub[0] ^ 1]) + pub[1:], sig, msg, 0, "pubkey_parity_flipped")
    d, k = 1, 1
    msg = bytes(32); pub = c.pubkey(d); sig = c.sign(d, msg, k)
    add(c, pub, sig, msg, 1, "d=1_k=1"); add(c, pub, sig, bytes(31), 0, "msg_too_short")
    d = c.n - 1; pub = c.pubkey(d); sig = c.sign(d, msg, c.n - 1)
    add(c, pub, sig, msg, 1, "d=n-1_k=n-1")
    # malformed encodings
    add(c, pub, sig[:-1], msg, 0, "sig_too_short"); add(c, pub, sig + b"\0", msg, 0, "sig_too_long")
    add(c, bytes([4]) + pub[1:], sig, msg, 0, "pubkey_prefix_04"); add(c, bytes([2]) + b"\xff" * c.L, sig, msg, 0, "pubkey_x_ge_p")
    add(c, pub[:-1], sig, msg, 0, "pubkey_wrong_size")
    # x with no square root
    x = 1
    while c.lift_x(x) is not None: x += 1
    add(c, bytes([2]) + x.to_bytes(c.L, "big"), sig, msg, 0, "pubkey_x_not_on_curve")
    # s >= n, rx >= p, s == 0, rx == 0
    s_bad = (c.n).to_bytes(c.M, "big"); add(c, pub, sig[:c.L] + s_bad, msg, 0, "s_equals_n")
    add(c, pub, c.p.to_bytes(c.L, "big") + sig[c.L:], msg, 0, "rx_equals_p")
    add(c, pub, sig[:c.L] + bytes(c.M), msg, 0, "s_zero"); add(c, pub, bytes(c.L) + sig[c.L:], msg, 0, "rx_zero")
    # odd-y R must be rejected: negate nonce so R has odd y but same x (signature built by hand)
    d = 12345; k = 777; R = c.mul(k, c.G)
    kk = k if R[1] % 2 == 0 else c.n - k
    msg = hashlib.sha256(b"odd-y").digest(); pub = c.pubkey(d)
    rx = c.mul(kk, c.G)[0].to_bytes(c.L, "big"); e = c.challenge(rx, pub, msg)
    kodd = c.n - kk; s = (kodd + e * d) % c.n   # s built from the "other" nonce: R' = -R has odd y
    add(c, pub, rx + s.to_bytes(c.M, "big"), msg, 0, "R_odd_y")
    # a signature for the other curve's key sizes must not cross-verify
open("vectors.txt", "w").write("\n".join(out) + "\n")
import csv
with open("test-vectors.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["index", "curve", "public key", "message", "signature", "verification result", "comment"])
    for i, line in enumerate(out):
        curve, pub, sig, msg, ok, note = line.split(" ", 5)
        w.writerow([i, curve, pub.upper(), msg.upper(), sig.upper(), "TRUE" if ok == "1" else "FALSE", note.replace("_", " ")])
print(len(out), "vectors,", sum(1 for l in out if l.split()[4] == "1"), "valid")
