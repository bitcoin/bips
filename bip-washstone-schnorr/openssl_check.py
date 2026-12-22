import subprocess, hashlib, random, re, sys
from reference import Curve, CURVES
def mr(n, rounds=40):
    if n < 4: return n in (2, 3)
    d, r = n - 1, 0
    while d % 2 == 0: d //= 2; r += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 1); x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True
def sh(*a, inp=None): return subprocess.run(a, input=inp, capture_output=True, check=True).stdout
for name in CURVES:
    c = Curve(name)
    assert mr(c.p) and mr(c.n), "p/n not prime"
    from math import isqrt
    assert abs(c.n - (c.p + 1)) <= 2 * isqrt(c.p) + 1, "Hasse bound"
    ok = 0
    for i in range(25):
        pem = sh("openssl", "ecparam", "-name", name, "-genkey", "-noout")
        txt = sh("openssl", "ec", "-text", "-noout", inp=pem).decode()
        priv = int("".join(re.search(r"priv:\n(.*?)pub:", txt, re.S).group(1).split()).replace(":", ""), 16)
        pub = bytes.fromhex("".join(re.search(r"pub:\n(.*?)ASN1", txt, re.S).group(1).split()).replace(":", ""))
        P = c.mul(priv, c.G)
        assert pub[0] == 4 and int.from_bytes(pub[1:1+c.L],"big") == P[0] and int.from_bytes(pub[1+c.L:],"big") == P[1], "pubkey mismatch"
        # also verify an OpenSSL ECDSA signature with OUR curve arithmetic (independent check of add/mul)
        msg = random.randbytes(40); open("m.bin","wb").write(msg); open("k.pem","wb").write(pem)
        der = sh("openssl","dgst","-sha256","-sign","k.pem","m.bin")
        # parse DER r,s
        i0 = 4 if der[1] & 0x80 == 0 else 5
        rl = der[3]; r = int.from_bytes(der[4:4+rl],"big"); sl = der[5+rl]; s = int.from_bytes(der[6+rl:6+rl+sl],"big")
        z = int.from_bytes(hashlib.sha256(msg).digest(),"big")
        z >>= 256 - c.n.bit_length()
        w = pow(s, -1, c.n); Q = c.add(c.mul(z*w % c.n, c.G), c.mul(r*w % c.n, P))
        assert Q is not None and Q[0] % c.n == r, "ECDSA verify mismatch"
        ok += 1
    print(name, "p,n prime; Hasse OK;", ok, "OpenSSL keys + ECDSA sigs agree with reference arithmetic")
