#!/usr/bin/env python3
"""
WASHSTONE reference implementation of Schnorr signatures on secp160k1 / secp192k1.

*** UNAUDITED, AI-GENERATED CRYPTOGRAPHY. NOT FOR PROTECTING VALUE. ***
Written by an AI model (Claude) and not reviewed by a cryptographer. It exists to
generate test vectors and to cross-check the C++ implementation. Do not trust it;
get independent scrutiny before relying on any of it.

Scheme (BIP-340 shaped, adapted to byte lengths of each curve):
  pubkey    = SEC1 compressed point: 0x02|0x03 || x        (1 + L bytes)
  signature = R.x (L bytes) || s (M bytes)                  (L + M bytes)
  e         = int(SHA256(tag||tag||R.x||pubkey||msg32)) mod n
  verify    : s < n, R.x < p, R = s*G - e*P has even y and x == R.x
where tag = SHA256("WASHSTONE/<curve>/challenge").
"""
import hashlib, sys

CURVES = {
    "secp160k1": dict(
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFAC73, a=0, b=7,
        gx=0x3B4C382CE37AA192A4019E763036F4F5DD4D7EBB,
        gy=0x938CF935318FDCED6BC28286531733C3F03C4FEE,
        n=0x0100000000000000000001B8FA16DFAB9ACA16B6B3, L=20, M=21),
    "secp192k1": dict(
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFEE37, a=0, b=3,
        gx=0xDB4FF10EC057E9AE26B07D0280B7F4341DA5D1B1EAE06C7D,
        gy=0x9B2F2F6D9C5628A7844163D015BE86344082AA88D95E2F9D,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFE26F2FC170F69466A74DEFD8D, L=24, M=24),
}

class Curve:
    def __init__(self, name):
        self.name = name
        c = CURVES[name]
        self.p, self.a, self.b, self.n, self.L, self.M = c["p"], c["a"], c["b"], c["n"], c["L"], c["M"]
        self.G = (c["gx"], c["gy"])
        self.tag = hashlib.sha256(("WASHSTONE/%s/challenge" % name).encode()).digest()

    def on_curve(self, P):
        if P is None: return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, P, Q):
        if P is None: return Q
        if Q is None: return P
        p = self.p
        if P[0] == Q[0]:
            if (P[1] + Q[1]) % p == 0: return None
            lam = (3 * P[0] * P[0] + self.a) * pow(2 * P[1], -1, p) % p
        else:
            lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
        x = (lam * lam - P[0] - Q[0]) % p
        return (x, (lam * (P[0] - x) - P[1]) % p)

    def mul(self, k, P):
        R = None
        while k:
            if k & 1: R = self.add(R, P)
            P = self.add(P, P); k >>= 1
        return R

    def neg(self, P): return None if P is None else (P[0], (-P[1]) % self.p)

    def lift_x(self, x):
        p = self.p
        if x >= p: return None
        y2 = (x * x * x + self.a * x + self.b) % p
        y = pow(y2, (p + 1) // 4, p)          # p == 3 (mod 4) for both curves
        return (x, y) if y * y % p == y2 else None

    def pubkey(self, d):
        P = self.mul(d, self.G)
        return bytes([2 + (P[1] & 1)]) + P[0].to_bytes(self.L, "big")

    def parse_pub(self, b):
        if len(b) != self.L + 1 or b[0] not in (2, 3): return None
        P = self.lift_x(int.from_bytes(b[1:], "big"))
        if P is None: return None
        return P if (P[1] & 1) == (b[0] & 1) else (P[0], (-P[1]) % self.p)

    def challenge(self, rx, pub, msg):
        h = hashlib.sha256(self.tag + self.tag + rx + pub + msg).digest()
        return int.from_bytes(h, "big") % self.n

    def sign(self, d, msg, k):
        """Deterministic only for test vectors: caller supplies nonce k."""
        assert 0 < d < self.n and 0 < k < self.n and len(msg) == 32
        R = self.mul(k, self.G)
        if R[1] & 1: k = self.n - k; R = self.neg(R)
        pub = self.pubkey(d)
        e = self.challenge(R[0].to_bytes(self.L, "big"), pub, msg)
        s = (k + e * d) % self.n
        return R[0].to_bytes(self.L, "big") + s.to_bytes(self.M, "big")

    def verify(self, pub, sig, msg):
        if len(sig) != self.L + self.M or len(msg) != 32: return False
        P = self.parse_pub(pub)
        if P is None: return False
        rx, s = int.from_bytes(sig[:self.L], "big"), int.from_bytes(sig[self.L:], "big")
        if rx >= self.p or s >= self.n: return False
        e = self.challenge(sig[:self.L], pub, msg)
        R = self.add(self.mul(s, self.G), self.mul(self.n - e, P))
        return R is not None and (R[1] & 1) == 0 and R[0] == rx

if __name__ == "__main__":
    for name in CURVES:
        c = Curve(name)
        assert c.on_curve(c.G) and c.mul(c.n, c.G) is None and c.mul(c.n - 1, c.G) == c.neg(c.G)
        print(name, "params OK: G on curve, n*G = infinity, L=%d M=%d" % (c.L, c.M))
