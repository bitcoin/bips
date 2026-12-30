"""Reference implementation of the Schnorr signature scheme for
secp521r1 that is specified in bip-schnorr-secp521r1.md.

WARNING: This implementation is for demonstration purposes only and _not_ to
be used in production environments. The code is vulnerable to timing attacks,
for example.

Run this file to check the test vectors in test-vectors.csv and
point-test-vectors.csv.
"""

from typing import Callable, Optional, Tuple
import hashlib
import secrets

p = 2**521 - 1
n = 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
b_coeff = 0x51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00

# Points are tuples of X and Y coordinates and the point at infinity is
# represented by the None keyword.
G = (0xC6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
     0x11839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650)

Point = Tuple[int, int]

def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()

def is_infinite(P: Optional[Point]) -> bool:
    return P is None

def x(P: Point) -> int:
    assert not is_infinite(P)
    return P[0]

def y(P: Point) -> int:
    assert not is_infinite(P)
    return P[1]

def point_add(P1: Optional[Point], P2: Optional[Point]) -> Optional[Point]:
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    if (x(P1) == x(P2)) and (y(P1) != y(P2)):
        return None
    if P1 == P2:
        if y(P1) == 0:
            return None
        lam = ((3 * x(P1) * x(P1) - 3) * pow(2 * y(P1), -1, p)) % p
    else:
        lam = ((y(P2) - y(P1)) * pow(x(P2) - x(P1), -1, p)) % p
    x3 = (lam * lam - x(P1) - x(P2)) % p
    return (x3, (lam * (x(P1) - x3) - y(P1)) % p)

def point_mul(P: Optional[Point], k: int) -> Optional[Point]:
    R = None
    for i in range(521):
        if (k >> i) & 1:
            R = point_add(R, P)
        P = point_add(P, P)
    return R

def point_negate(P: Point) -> Point:
    return (x(P), (p - y(P)) % p)

def int_to_bytes(x: int, length: int) -> bytes:
    return x.to_bytes(length, byteorder="big")

def xor_bytes(b0: bytes, b1: bytes) -> bytes:
    assert len(b0) == len(b1)
    return bytes(x ^ y for (x, y) in zip(b0, b1))

def int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, byteorder="big")

#
# Encodings.
#
# The first byte of every encoding is a header byte with the following bits:
#   Bit 0: bit 520 of the X coordinate of the point
#   Bit 1: the parity of the Y coordinate of the point
#   Bit 2: bit 520 of the scalar
#   Bit 3: set if the encoding contains a point
#   Bit 4: set if the encoding contains a scalar
#

def point_to_bytes(P: Point) -> bytes:
    return bytes([8 + 2 * (y(P) % 2) + (x(P) >> 520)]) + int_to_bytes(x(P) % 2**520, 65)

def scalar_to_bytes(s: int) -> bytes:
    assert 0 <= s < n
    return bytes([16 + 4 * (s >> 520)]) + int_to_bytes(s % 2**520, 65)

def sig_to_bytes(R: Point, s: int) -> bytes:
    R_bytes = point_to_bytes(R)
    s_bytes = scalar_to_bytes(s)
    return bytes([R_bytes[0] + s_bytes[0]]) + R_bytes[1:] + s_bytes[1:]

def point_from_bytes(b: bytes) -> Optional[Point]:
    assert len(b) == 66
    h = b[0]
    if h < 8 or h > 11:
        return None
    u = 2**520 * (h % 2) + int_from_bytes(b[1:66])
    if u >= p:
        return None
    c = (pow(u, 3, p) - 3 * u + b_coeff) % p
    y = pow(c, (p + 1) // 4, p)
    if pow(y, 2, p) != c:
        return None
    return (u, y if y % 2 == (h // 2) % 2 else p - y)

def scalar_from_bytes_checked(b: bytes) -> Optional[int]:
    assert len(b) == 66
    h = b[0]
    if h != 16 and h != 20:
        return None
    s = 2**520 * ((h - 16) // 4) + int_from_bytes(b[1:66])
    if s >= n:
        return None
    return s

def scalar_from_bytes_nonzero_checked(b: bytes) -> Optional[int]:
    s = scalar_from_bytes_checked(b)
    if s is None or s == 0:
        return None
    return s

def sig_from_bytes(b: bytes) -> Optional[Tuple[Point, int]]:
    assert len(b) == 131
    h = b[0]
    if h < 24 or h > 31:
        return None
    R = point_from_bytes(bytes([h & 11]) + b[1:66])
    s = scalar_from_bytes_checked(bytes([h & 20]) + b[66:131])
    if R is None or s is None:
        return None
    return (R, s)

#
# Customizable extendable-output functions.
#
# The nonce derivation uses xsha256. Signers may replace it by another
# customizable extendable-output function, such as cxof_cshake128 or
# cxof_shake128.
#

CXOF = Callable[[str, bytes, int], bytes]

def xsha256(tag: str, msg: bytes, length: int) -> bytes:
    if len(msg) >= 2**32:
        raise ValueError('The input of xsha256 must be shorter than 2^32 bytes.')
    prefix = int_to_bytes(len(msg), 4) + msg
    out = b''.join(tagged_hash(tag, prefix + int_to_bytes(i, 4)) for i in range((length + 31) // 32))
    return out[:length]

def rotl64(a: int, r: int) -> int:
    return ((a << r) | (a >> (64 - r))) % 2**64

def keccak_f1600(state: bytes) -> bytes:
    """The permutation Keccak-f[1600] (FIPS 202, Section 3)."""
    # The lane with coordinates (x, y) is A[x + 5 * y].
    A = [int.from_bytes(state[8 * i:8 * i + 8], byteorder="little") for i in range(25)]
    lfsr = 1
    for _ in range(24):
        # Theta
        C = [A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20] for x in range(5)]
        D = [C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1) for x in range(5)]
        A = [A[i] ^ D[i % 5] for i in range(25)]
        # Rho and Pi
        B = A[:]
        (x, y) = (1, 0)
        for t in range(24):
            (x_new, y_new) = (y, (2 * x + 3 * y) % 5)
            B[x_new + 5 * y_new] = rotl64(A[x + 5 * y], ((t + 1) * (t + 2) // 2) % 64)
            (x, y) = (x_new, y_new)
        # Chi
        A = [B[i] ^ (~B[i - i % 5 + (i + 1) % 5] & B[i - i % 5 + (i + 2) % 5]) for i in range(25)]
        # Iota, whose round constants are generated by a linear feedback shift
        # register
        for j in range(7):
            if lfsr & 1:
                A[0] ^= 1 << (2**j - 1)
            lfsr <<= 1
            if lfsr >> 8:
                lfsr ^= 0x171
    return b''.join(a.to_bytes(8, byteorder="little") for a in A)

def left_encode(x: int) -> bytes:
    length = max(1, (x.bit_length() + 7) // 8)
    return bytes([length]) + int_to_bytes(x, length)

def encode_string(s: bytes) -> bytes:
    return left_encode(8 * len(s)) + s

def cshake128(msg: bytes, length: int, customization: bytes) -> bytes:
    """cSHAKE128 with an empty function name (SP 800-185, Section 3).

    The output length is given in bytes."""
    assert customization != b''
    rate = 168
    # The first block depends only on the customization string (if the latter
    # is not too long).
    data = left_encode(rate) + encode_string(b'') + encode_string(customization)
    data += bytes(-len(data) % rate)
    # The padding consists of the domain separation bits 00, a bit 1, null
    # bits, and a final bit 1. The first and the last byte of the padding can
    # coincide.
    data += msg + b'\x04'
    data += bytes(-len(data) % rate)
    data = data[:-1] + bytes([data[-1] | 0x80])
    state = bytes(200)
    for i in range(0, len(data), rate):
        state = keccak_f1600(xor_bytes(state, data[i:i + rate] + bytes(200 - rate)))
    out = state[:rate]
    while len(out) < length:
        state = keccak_f1600(state)
        out += state[:rate]
    return out[:length]

def cxof_cshake128(tag: str, msg: bytes, length: int) -> bytes:
    return cshake128(msg, length, tag.encode())

def cxof_shake128(tag: str, msg: bytes, length: int) -> bytes:
    """SHAKE128 (FIPS 202) with the tag encoded in the input, for signers that
    have SHAKE128 but not cSHAKE128."""
    tag_bytes = tag.encode()
    if len(tag_bytes) > 167:
        raise ValueError('The tag must not be longer than 167 bytes.')
    # The first 168-byte block depends only on the tag.
    data = int_to_bytes(len(tag_bytes), 1) + tag_bytes + int_to_bytes(0, 167 - len(tag_bytes))
    return hashlib.shake_128(data + msg).digest(length)

# The names of the functions in the column "cXOF" of the test vectors.
cxofs = {
    "xSHA256": xsha256,
    "cSHAKE128": cxof_cshake128,
    "SHAKE128": cxof_shake128,
}

#
# Schnorr signatures.
#

def seckey_to_int(seckey: bytes) -> int:
    if len(seckey) != 66:
        raise ValueError('The secret key must be a 66-byte array.')
    d = scalar_from_bytes_nonzero_checked(seckey)
    if d is None:
        raise ValueError('The secret key must be the encoding of an integer in the range 1..n-1.')
    return d

def schnorr_seckey_gen() -> bytes:
    d = int_from_bytes(secrets.token_bytes(66)) % 2**521
    if d == 0 or d >= n:
        raise RuntimeError('Failure. This happens only with negligible probability.')
    return scalar_to_bytes(d)

def schnorr_pubkey_gen(seckey: bytes) -> bytes:
    d = seckey_to_int(seckey)
    P = point_mul(G, d)
    assert P is not None
    return point_to_bytes(P)

def schnorr_sign(msg: bytes, seckey: bytes, aux_rand: bytes, xof: CXOF = xsha256) -> bytes:
    d = seckey_to_int(seckey)
    if len(aux_rand) != 32:
        raise ValueError('aux_rand must be 32 bytes instead of %i.' % len(aux_rand))
    P = point_mul(G, d)
    assert P is not None
    mask = xof("secp521r1-schnorr/aux", aux_rand + point_to_bytes(P), 66)
    t = xor_bytes(int_to_bytes(d, 66), mask)
    k = int_from_bytes(xof("secp521r1-schnorr/nonce", t + point_to_bytes(P) + msg, 66)) % 2**521
    if k == 0 or k >= n:
        raise RuntimeError('Failure. This happens only with negligible probability.')
    R = point_mul(G, k)
    assert R is not None
    e = int_from_bytes(tagged_hash("secp521r1-schnorr/challenge", point_to_bytes(R) + point_to_bytes(P) + msg))
    sig = sig_to_bytes(R, (k + e * d) % n)
    if not schnorr_verify(msg, point_to_bytes(P), sig):
        raise RuntimeError('The created signature does not pass verification.')
    return sig

def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    if len(pubkey) != 66:
        raise ValueError('The public key must be a 66-byte array.')
    if len(sig) != 131:
        raise ValueError('The signature must be a 131-byte array.')
    P = point_from_bytes(pubkey)
    if P is None:
        return False
    R_s = sig_from_bytes(sig)
    if R_s is None:
        return False
    (R, s) = R_s
    e = int_from_bytes(tagged_hash("secp521r1-schnorr/challenge", point_to_bytes(R) + point_to_bytes(P) + msg))
    if point_mul(G, s) != point_add(R, point_mul(P, e)):
        return False
    return True

#
# The following code is only used to verify the test vectors.
#
import csv
import os
import sys

def fails(f) -> bool:
    """Returns whether f() raises a ValueError, i.e., rejects its input."""
    try:
        f()
    except ValueError:
        return True
    return False

def test_vectors(name, filename, pubkey_gen, sign, verify) -> bool:
    all_passed = True
    with open(os.path.join(sys.path[0], filename), newline='') as csvfile:
        reader = csv.reader(csvfile)
        reader.__next__()
        for row in reader:
            (index, seckey_hex, pubkey_hex, cxof_name, aux_rand_hex, msg_hex, sig_hex, result_str, comment) = row
            msg = bytes.fromhex(msg_hex)
            print('\n%s test vector' % name, ('#' + index).rjust(3, ' ') + ':')
            if pubkey_hex == '':
                # The secret key is invalid: key generation fails, and so does
                # signing with every cXOF.
                seckey = bytes.fromhex(seckey_hex)
                aux_rand = bytes.fromhex(aux_rand_hex)
                if fails(lambda: pubkey_gen(seckey)) and all(fails(lambda: sign(msg, seckey, aux_rand, cxof)) for cxof in cxofs.values()):
                    print(' * Passed invalid secret key test.')
                else:
                    print(' * Failed invalid secret key test.')
                    if comment:
                        print('   Comment:', comment)
                    all_passed = False
                continue
            pubkey = bytes.fromhex(pubkey_hex)
            sig = bytes.fromhex(sig_hex)
            result = result_str == 'TRUE'
            if seckey_hex != '':
                seckey = bytes.fromhex(seckey_hex)
                pubkey_actual = pubkey_gen(seckey)
                if pubkey != pubkey_actual:
                    print(' * Failed key generation.')
                    print('   Expected key:', pubkey.hex().upper())
                    print('     Actual key:', pubkey_actual.hex().upper())
                    all_passed = False
                aux_rand = bytes.fromhex(aux_rand_hex)
                try:
                    sig_actual = sign(msg, seckey, aux_rand, cxofs[cxof_name])
                    if sig == sig_actual:
                        print(' * Passed signing test using %s.' % cxof_name)
                    else:
                        print(' * Failed signing test using %s.' % cxof_name)
                        print('   Expected signature:', sig.hex().upper())
                        print('     Actual signature:', sig_actual.hex().upper())
                        all_passed = False
                except RuntimeError as e:
                    print(' * Signing test raised exception:', e)
                    all_passed = False
            result_actual = verify(msg, pubkey, sig)
            if result == result_actual:
                print(' * Passed verification test.')
            else:
                print(' * Failed verification test.')
                print('   Expected verification result:', result)
                print('     Actual verification result:', result_actual)
                if comment:
                    print('   Comment:', comment)
                all_passed = False
    print()
    if all_passed:
        print('All %s test vectors passed.' % name)
    else:
        print('Some %s test vectors failed.' % name)
    return all_passed

def test_point_vectors(filename) -> bool:
    all_passed = True
    with open(os.path.join(sys.path[0], filename), newline='') as csvfile:
        reader = csv.reader(csvfile)
        reader.__next__()
        for row in reader:
            (index, point_hex, x_hex, y_hex, comment) = row
            point_bytes = bytes.fromhex(point_hex)
            P = point_from_bytes(point_bytes)
            print('\nPoint test vector', ('#' + index).rjust(3, ' ') + ':')
            if x_hex == '':
                passed = P is None
            else:
                passed = (P is not None and x(P) == int(x_hex, 16) and y(P) == int(y_hex, 16)
                          and point_to_bytes(P) == point_bytes)
            if passed:
                print(' * Passed decoding test.')
            else:
                print(' * Failed decoding test.')
                if comment:
                    print('   Comment:', comment)
                all_passed = False
    print()
    if all_passed:
        print('All point test vectors passed.')
    else:
        print('Some point test vectors failed.')
    return all_passed

if __name__ == '__main__':
    all_passed = test_vectors('Schnorr', 'test-vectors.csv', schnorr_pubkey_gen, schnorr_sign, schnorr_verify)
    points_passed = test_point_vectors('point-test-vectors.csv')
    sys.exit(0 if all_passed and points_passed else 1)
