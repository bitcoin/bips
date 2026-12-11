#!/usr/bin/env python3
"""Reference code for the Big Beautiful Curve (Finney-512) draft BIP.

Plain Python integers, written for clarity, not speed or constant time.
It covers the curve, signing, verification, the output program, the
signature digest and addresses. It does not execute scripts.
"""

import hashlib
import json
import sys

P = (1 << 512) - 314258493
N = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
    "DD2794CDFCF7475FFFE2F922D0C8587E7602D68AA9A8C11986D52C874FA9B077",
    16,
)
GX = 2
GY = int(
    "53BC462C8AF1C5D62098452AC975A06C798D8C3DD42A932A2D374C5AAD56C4B9"
    "8FA5D711260D7E512638B64251CF3B6FCA419413C12543CBDCC79B77896B4DE2",
    16,
)
G = (GX, GY)

assert N.bit_length() == 512
assert (GY * GY - (GX * GX * GX + 7)) % P == 0
assert GY % 2 == 0

WITNESS_VERSION = 3
OP_CHECKSIG = 0xAC
HASH_TYPES = {0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83}


def sha256(data):
    return hashlib.sha256(data).digest()


def tagged_hash256(tag, data):
    t = sha256(tag.encode("utf-8"))
    return sha256(t + t + data)


def tagged_hash512(tag, data):
    t = hashlib.sha512(tag.encode("utf-8")).digest()
    return hashlib.sha512(t + t + data).digest()


def bytes64(x):
    return x.to_bytes(64, "big")


def int_from(b):
    return int.from_bytes(b, "big")


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def point_mul(k, point):
    result = None
    k %= N
    while k:
        if k & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        k >>= 1
    return result


def has_even_y(point):
    return point[1] % 2 == 0


def lift_x(x):
    if x >= P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return (x, y if y % 2 == 0 else P - y)


def pubkey_gen(secret):
    if not 1 <= secret <= N - 1:
        raise ValueError("secret out of range")
    return bytes64(point_mul(secret, G)[0])


def even_secret(secret):
    point = point_mul(secret, G)
    return secret if has_even_y(point) else N - secret


def challenge(rx, pubkey, msg):
    return int_from(tagged_hash512("Finney512/challenge", rx + pubkey + msg)) % N


def nonce(secret, pubkey, msg, aux):
    mask = tagged_hash512("Finney512/aux", aux)
    t = bytes(a ^ b for a, b in zip(bytes64(secret), mask))
    return int_from(tagged_hash512("Finney512/nonce", t + pubkey + msg)) % N


def sign(secret, msg, aux=bytes(64)):
    if len(aux) != 64:
        raise ValueError("aux must be 64 bytes")
    pubkey = pubkey_gen(secret)
    d = even_secret(secret)
    k0 = nonce(d, pubkey, msg, aux)
    if k0 == 0:
        raise ValueError("zero nonce")
    k = k0 if has_even_y(point_mul(k0, G)) else N - k0
    rx = bytes64(point_mul(k, G)[0])
    sig = rx + bytes64((k + challenge(rx, pubkey, msg) * d) % N)
    if not verify(pubkey, msg, sig):
        raise RuntimeError("signing fault")
    return sig


def verify(pubkey, msg, sig):
    if len(pubkey) != 64 or len(sig) != 128:
        return False
    point = lift_x(int_from(pubkey))
    if point is None:
        return False
    r, s = int_from(sig[:64]), int_from(sig[64:])
    if r >= P or s >= N:
        return False
    e = challenge(sig[:64], pubkey, msg)
    R = point_add(point_mul(s, G), point_mul(N - e, point))
    return R is not None and has_even_y(R) and R[0] == r


def odd_nonce_signature(secret, msg):
    """A signature whose R has odd y. Verification must reject it."""
    pubkey = pubkey_gen(secret)
    d = even_secret(secret)
    k = 1
    while has_even_y(point_mul(k, G)):
        k += 1
    rx = bytes64(point_mul(k, G)[0])
    return rx + bytes64((k + challenge(rx, pubkey, msg) * d) % N)


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ser_script(script):
    return compact_size(len(script)) + script


def ser_outpoint(txin):
    return txin["txid"] + txin["index"].to_bytes(4, "little")


def ser_output(txout):
    return txout["amount"].to_bytes(8, "little") + ser_script(txout["script"])


def script_program(witness_script):
    return tagged_hash256("Finney512/Script", witness_script)


def output_script(witness_script):
    return bytes([0x50 + WITNESS_VERSION, 0x20]) + script_program(witness_script)


def sigmsg_prefix(tx, spent, hash_type):
    """BIP 341 transaction data: hash_type, nVersion, nLockTime and sub-hashes."""
    msg = bytes([hash_type])
    msg += tx["version"].to_bytes(4, "little") + tx["locktime"].to_bytes(4, "little")
    if hash_type & 0x80 != 0x80:
        msg += sha256(b"".join(ser_outpoint(i) for i in tx["inputs"]))
        msg += sha256(b"".join(s["amount"].to_bytes(8, "little") for s in spent))
        msg += sha256(b"".join(ser_script(s["script"]) for s in spent))
        msg += sha256(b"".join(i["sequence"].to_bytes(4, "little") for i in tx["inputs"]))
    if hash_type & 3 not in (2, 3):
        msg += sha256(b"".join(ser_output(o) for o in tx["outputs"]))
    return msg


def sigmsg_input(tx, spent, index, hash_type, annex):
    """BIP 341 data about this input and, for SIGHASH_SINGLE, its output."""
    msg = bytes([2 + (annex is not None)])
    if hash_type & 0x80 == 0x80:
        txin = tx["inputs"][index]
        msg += ser_outpoint(txin) + spent[index]["amount"].to_bytes(8, "little")
        msg += ser_script(spent[index]["script"]) + txin["sequence"].to_bytes(4, "little")
    else:
        msg += index.to_bytes(4, "little")
    if annex is not None:
        msg += sha256(ser_script(annex))
    if hash_type & 3 == 3:
        msg += sha256(ser_output(tx["outputs"][index]))
    return msg


def sighash(tx, spent, index, hash_type, witness_script, annex=None, codesep=0xFFFFFFFF):
    if hash_type not in HASH_TYPES:
        raise ValueError("undefined hash_type")
    if hash_type & 3 == 3 and index >= len(tx["outputs"]):
        raise ValueError("SIGHASH_SINGLE without a matching output")
    ext = script_program(witness_script) + b"\x00" + codesep.to_bytes(4, "little")
    msg = sigmsg_prefix(tx, spent, hash_type) + sigmsg_input(tx, spent, index, hash_type, annex)
    return tagged_hash256("Finney512/Sighash", b"\x00" + msg + ext)


CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def to_5bit(data):
    acc, bits, out = 0, 0, []
    for byte in data:
        acc, bits = (acc << 8) | byte, bits + 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits:
        out.append((acc << (5 - bits)) & 31)
    return out


def address(hrp, program):
    data = [WITNESS_VERSION] + to_5bit(program)
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    mod = bech32_polymod(expanded + data + [0] * 6) ^ 0x2BC830A3
    checksum = [(mod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def signature_vectors():
    secret = 2
    pubkey = pubkey_gen(secret)
    msg = b"BBC"
    sig = sign(secret, msg)
    flipped = sig[:-1] + bytes([sig[-1] ^ 1])
    cases = [
        (pubkey, sig, True, "valid; 2*G has odd y, so the signer negates the key"),
        (pubkey, flipped, False, "last byte of s flipped"),
        (pubkey, bytes64(P) + sig[64:], False, "r = p"),
        (pubkey, sig[:64] + bytes64(N), False, "s = n"),
        (pubkey, odd_nonce_signature(secret, msg), False, "R has odd y"),
        (bytes64(0), sig, False, "public key x = 0 is not on the curve"),
        (bytes64(1), sig, False, "public key x = 1 is not on the curve"),
        (bytes64(P), sig, False, "public key x = p is out of range"),
    ]
    out = []
    for pk, s, expected, comment in cases:
        assert verify(pk, msg, s) == expected, comment
        out.append({"pubkey": pk.hex(), "message": msg.hex(), "signature": s.hex(),
                    "valid": expected, "comment": comment})
    return {"secret": bytes64(secret).hex(), "aux": "00" * 64, "cases": out}


def spend_vector(secret, witness_script, txin, txout, hash_type, comment):
    pubkey = pubkey_gen(secret)
    spk = output_script(witness_script)
    tx = {"version": 2, "locktime": 0, "inputs": [txin], "outputs": [txout]}
    spent = [{"amount": 100000, "script": spk}]
    digest = sighash(tx, spent, 0, hash_type, witness_script)
    sig = sign(secret, digest)
    assert verify(pubkey, digest, sig)
    if hash_type:
        sig += bytes([hash_type])
    return {
        "comment": comment,
        "secret": bytes64(secret).hex(),
        "pubkey": pubkey.hex(),
        "witnessScript": witness_script.hex(),
        "program": script_program(witness_script).hex(),
        "scriptPubKey": spk.hex(),
        "address": address("bc", script_program(witness_script)),
        "spent_amount": 100000,
        "tx": {
            "version": 2,
            "locktime": 0,
            "input": {"txid": txin["txid"].hex(), "index": txin["index"],
                      "sequence": txin["sequence"]},
            "output": {"amount": txout["amount"], "script": txout["script"].hex()},
        },
        "hash_type": hash_type,
        "sighash": digest.hex(),
        "witness": [sig.hex(), witness_script.hex()],
    }


def single_key_script(pubkey):
    return bytes([0x40]) + pubkey + bytes([OP_CHECKSIG])


def csv_144_script(pubkey):
    # <144> OP_CHECKSEQUENCEVERIFY OP_DROP <pubkey> OP_CHECKSIG
    # 144 is 0x90, whose top bit would read as a sign bit, so it is pushed as 0x9000.
    return bytes([0x02, 0x90, 0x00, 0xB2, 0x75]) + single_key_script(pubkey)


def spend_vectors():
    txin = {"txid": bytes.fromhex("11" * 32), "index": 0, "sequence": 0xFFFFFFFF}
    txout = {"amount": 90000, "script": bytes.fromhex("0014" + "22" * 20)}
    key1 = single_key_script(pubkey_gen(1))
    csv_in = {"txid": bytes.fromhex("33" * 32), "index": 1, "sequence": 144}
    csv_out = {"amount": 95000, "script": bytes.fromhex("0014" + "44" * 20)}
    return [
        spend_vector(1, key1, txin, txout, 0x00, "single key, SIGHASH_DEFAULT, 128-byte signature"),
        spend_vector(1, key1, txin, txout, 0x83, "single key, ANYONECANPAY|SINGLE, 129-byte signature"),
        spend_vector(3, csv_144_script(pubkey_gen(3)), csv_in, csv_out, 0x00,
                     "relative timelock of 144 blocks, then key 3"),
    ]


def main():
    vectors = {
        "generator": {"x": bytes64(GX).hex(), "y": bytes64(GY).hex()},
        "signatures": signature_vectors(),
        "spends": spend_vectors(),
    }
    json.dump(vectors, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
