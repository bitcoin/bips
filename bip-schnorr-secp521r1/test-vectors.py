"""Generate the test vectors for the Schnorr signature scheme for secp521r1
specified in bip-schnorr-secp521r1.md.

Usage: python3 test-vectors.py > test-vectors.csv
       python3 test-vectors.py points > point-test-vectors.csv
"""

from collections import namedtuple
import csv
import hashlib
import sys
from reference import *

def bytes32(x):
    return int_to_bytes(x, 32)

def seckey(d):
    return scalar_to_bytes(d)

# Unlike point_to_bytes, sig_to_bytes, and scalar_to_bytes, the following functions do not
# require that x is the X coordinate of a point, or that s and d are less than n.
def raw_seckey_bytes(d):
    assert 0 <= d < 2**521
    return bytes([16 + 4 * (d >> 520)]) + int_to_bytes(d % 2**520, 65)

def raw_point_bytes(x, y_parity):
    assert 0 <= x < 2**521
    return bytes([8 + 2 * y_parity + (x >> 520)]) + int_to_bytes(x % 2**520, 65)

def raw_sig_bytes(R_bytes, s):
    assert len(R_bytes) == 66 and 0 <= s < 2**521
    return bytes([R_bytes[0] + 16 + 4 * (s >> 520)]) + R_bytes[1:] + int_to_bytes(s % 2**520, 65)

# Secret keys, messages, and auxiliary random data are pseudorandom unless a
# test vector needs a special value, and no two test vectors share a
# pseudorandom value. Every such value is derived from a name of its own, so
# adding or removing test vectors does not change the other ones.
rand_names = set()

def rand_bytes(name, length):
    assert name not in rand_names
    rand_names.add(name)
    return hashlib.shake_256(("secp521r1-schnorr/test-vectors/" + name).encode()).digest(length)

def rand_seckey(name):
    d = int_from_bytes(rand_bytes(name + "/secret key", 66)) % 2**521
    assert 0 < d < n
    return seckey(d)

def rand_aux_rand(name, i=0):
    return rand_bytes("%s/aux_rand %d" % (name, i), 32)

def rand_msg(name, length=32):
    return rand_bytes(name + "/message", length)

def is_x_coord(u):
    """Returns whether u is the X coordinate of a point on the curve."""
    return u < p and point_from_bytes(raw_point_bytes(u, 0)) is not None

# The smallest integer that is not the X coordinate of a point on the curve.
x_not_on_curve = 0
while is_x_coord(x_not_on_curve):
    x_not_on_curve += 1

def with_header(b, header):
    return bytes([header]) + b[1:]

#
# Schnorr signatures
#

# Signs with a given nonce. This can be INSECURE and is only INTENDED FOR
# GENERATING TEST VECTORS. If R_bytes is given, it is used instead of the
# encoding of kG.
def insecure_schnorr_sign_fixed_nonce(msg, sk, k, R_bytes=None):
    d = seckey_to_int(sk)
    P = point_mul(G, d)
    if R_bytes is None:
        R_bytes = point_to_bytes(point_mul(G, k))
    e = int_from_bytes(tagged_hash("secp521r1-schnorr/challenge", R_bytes + point_to_bytes(P) + msg))
    return raw_sig_bytes(R_bytes, (k + e * d) % n)

def schnorr_signing_vectors(cxof_name):
    cxof = cxofs[cxof_name]
    vectors = []
    def add_signed(sk, aux_rand, msg, comment=None):
        pubkey = schnorr_pubkey_gen(sk)
        sig = schnorr_sign(msg, sk, aux_rand, cxof)
        assert schnorr_verify(msg, pubkey, sig)
        vectors.append((sk, pubkey, cxof_name, aux_rand, msg, sig, True, comment))

    # The names of the pseudorandom values start with the name of the cXOF, so
    # the test vectors for different cXOFs have different values, except for
    # the special values.
    def name(vector):
        return "%s/%s" % (cxof_name, vector)

    # Small secret keys whose public keys have an even and an odd Y coordinate.
    # The auxiliary random data consists of null bytes, which signers without
    # randomness may use. The message consists of null bytes as well.
    for parity in [0, 1]:
        d = 3
        while y(point_mul(G, d)) & 1 != parity:
            d += 1
        pubkey = schnorr_pubkey_gen(seckey(d))
        assert (pubkey[0] >> 1) & 1 == parity
        add_signed(seckey(d), bytes32(0), bytes32(0), "small secret key, aux_rand and message of null bytes; public key with %s Y coordinate (bit 1 of pk[0] is %d)" % (["even", "odd"][parity], parity))

    # Nothing special.
    for i in [1, 2]:
        v = name("pseudorandom %d" % i)
        add_signed(rand_seckey(v), rand_aux_rand(v), rand_msg(v))

    # The largest secret key, and a message that is as long as a secret key
    # and larger than p and n when interpreted as an integer. The auxiliary
    # random data and the message consist of bytes 0xFF.
    assert seckey(n - 1)[0] == 20
    add_signed(seckey(n - 1), bytes32(2**256 - 1), int_to_bytes(2**528 - 1, 66), "the largest secret key; test fails if msg is reduced modulo p or n")

    # A signature for every valid header byte, i.e., for every combination of
    # bit 520 of x(R), the parity of y(R), and bit 520 of s. The auxiliary
    # random data is the first one of a pseudorandom sequence that gives the
    # header byte, so the nonce is the one of the nonce derivation.
    for header in range(24, 32):
        v = name("sig[0] is %d" % header)
        sk = rand_seckey(v)
        msg = rand_msg(v)
        i = 0
        while True:
            aux_rand = rand_aux_rand(v, i)
            if schnorr_sign(msg, sk, aux_rand, cxof)[0] == header:
                break
            i += 1
        add_signed(sk, aux_rand, msg, "sig[0] is %d: bit 520 of x(R) is %d, y(R) is %s, and bit 520 of s is %d" % (header, header & 1, ["even", "odd"][(header >> 1) & 1], (header >> 2) & 1))

    # Messages of various lengths. cSHAKE128 and SHAKE128 process the input of
    # the nonce derivation in 168-byte blocks, after a first block that has
    # the tag. With a message of 35 bytes, the input leaves space for a single
    # byte of padding in its block. With a message of 36 bytes, it fills the
    # block (66 + 66 + 36 = 168), so the padding is in a block of its own.
    for size in [0, 1, 17, 35, 36, 100]:
        v = name("message of size %d" % size)
        add_signed(rand_seckey(v), rand_aux_rand(v), rand_msg(v, size), "message of size %d" % size)

    # Longer messages. With messages of 123 and 124 bytes, the input of the
    # nonce derivation has 255 and 256 bytes, so its length prefix in xSHA256
    # is 0x000000FF and 0x00000100. The message of 1000 bytes spans several
    # blocks of SHA256, of cSHAKE128, and of SHAKE128.
    for size in [123, 124, 1000]:
        v = name("message of size %d" % size)
        add_signed(rand_seckey(v), rand_aux_rand(v), rand_msg(v, size), "message of size %d (the input of the nonce derivation has %d bytes)" % (size, 132 + size))

    return vectors

# A valid signature for a pseudorandom secret key and message, from which a
# test vector that tests only verification is made.
ValidSignature = namedtuple("ValidSignature", ["sk", "pubkey", "msg", "sig", "R_bytes", "s"])

def rand_valid_signature(name):
    sk = rand_seckey(name)
    msg = rand_msg(name)
    sig = schnorr_sign(msg, sk, rand_aux_rand(name), xsha256)
    (R, s) = sig_from_bytes(sig)
    return ValidSignature(sk, schnorr_pubkey_gen(sk), msg, sig, point_to_bytes(R), s)

def rand_x_not_on_curve(name):
    """Returns a pseudorandom integer below p that is not the X coordinate of a point on the curve."""
    i = 0
    while True:
        u = int_from_bytes(rand_bytes("%s/X %d" % (name, i), 66)) % 2**521
        if u < p and not is_x_coord(u):
            return u
        i += 1

def schnorr_vectors():
    vectors = []
    def add_verify_only(pubkey, msg, sig, result, comment):
        assert schnorr_verify(msg, pubkey, sig) == result
        vectors.append((None, pubkey, None, None, msg, sig, result, comment))

    # Signing vectors, for xSHA256, for cSHAKE128, and for SHAKE128.
    for cxof_name in cxofs:
        vectors += schnorr_signing_vectors(cxof_name)

    # A valid signature with a small x(R). Its nonce is not the one of the
    # nonce derivation, so this test vector tests only verification: the nonce
    # is the first one, counting up from a pseudorandom value, whose X
    # coordinate fits in 512 bits (found by successive additions of G).
    comment = "x(R) is less than 2^512"
    sk = rand_seckey(comment)
    msg = rand_msg(comment)
    k = int_from_bytes(rand_bytes(comment + "/nonce", 66)) % 2**521
    R = point_mul(G, k)
    while x(R).bit_length() > 512:
        k += 1
        R = point_add(R, G)
    assert 0 < k < n
    sig = insecure_schnorr_sign_fixed_nonce(msg, sk, k)
    assert sig[0] & 1 == 0 and sig[1] == 0
    add_verify_only(schnorr_pubkey_gen(sk), msg, sig, True, comment)

    # From here on, all signatures are invalid. Every test vector changes a
    # valid signature of its own: change maps this signature, with its secret
    # key, public key, and message, to the public key, the message, and the
    # signature of the test vector.
    def add_invalid(comment, change):
        (pubkey, msg, sig) = change(rand_valid_signature(comment))
        add_verify_only(pubkey, msg, sig, False, comment)

    add_invalid("wrong message", lambda v: (v.pubkey, bytes32(int_from_bytes(v.msg) ^ 1), v.sig))
    add_invalid("negated public key (bit 1 of pk[0] is flipped)", lambda v: (with_header(v.pubkey, v.pubkey[0] ^ 2), v.msg, v.sig))
    add_invalid("negated s value", lambda v: (v.pubkey, v.msg, raw_sig_bytes(v.R_bytes, n - v.s)))
    add_invalid("negated R (bit 1 of sig[0] is flipped)", lambda v: (v.pubkey, v.msg, with_header(v.sig, v.sig[0] ^ 2)))

    # Invalid X coordinates of the public key. These use a signature that
    # doesn't have anything to do with the public key.
    comment = "public key not on the curve"
    u = rand_x_not_on_curve(comment)
    add_invalid(comment, lambda v: (raw_point_bytes(u, 0), v.msg, v.sig))
    # It's cryptographically impossible to create a test vector that fails if
    # run in an implementation which accepts out of range pubkeys because we
    # can't find a secret key for such a public key and therefore can not
    # create a signature. These test vectors just increase test coverage.
    for parity in [0, 1]:
        add_invalid("X coordinate of public key is equal to the field size, bit 1 of pk[0] is %d" % parity, lambda v: (raw_point_bytes(p, parity), v.msg, v.sig))
    # Invalid header bytes of the public key. The signature is valid if the
    # respective bit is ignored.
    add_invalid("bit 3 of pk[0] (contains a point) is not set", lambda v: (with_header(v.pubkey, v.pubkey[0] ^ 8), v.msg, v.sig))
    for (bit, meaning) in [(2, " (bit 520 of a scalar)"), (4, " (contains a scalar)"), (5, ""), (6, ""), (7, "")]:
        add_invalid("bit %d of pk[0]%s is set" % (bit, meaning), lambda v: (with_header(v.pubkey, v.pubkey[0] | (1 << bit)), v.msg, v.sig))

    # It's cryptographically impossible to create test vectors that fail if
    # run in an implementation which merely misses the following checks on R
    # and s. These test vectors just increase test coverage.
    comment = "x(R) is not an X coordinate on the curve"
    u = rand_x_not_on_curve(comment)
    add_invalid(comment, lambda v: (v.pubkey, v.msg, raw_sig_bytes(raw_point_bytes(u, 0), v.s)))
    add_invalid("x(R) is equal to the field size", lambda v: (v.pubkey, v.msg, raw_sig_bytes(raw_point_bytes(p, 0), v.s)))
    add_invalid("s is equal to the curve order", lambda v: (v.pubkey, v.msg, raw_sig_bytes(v.R_bytes, n)))

    # A nonce of 0. The point at infinity has no encoding. The encoding with X
    # coordinate 0 is the encoding of a point on the curve.
    assert is_x_coord(0)
    add_invalid("k is 0 and x(R) is encoded as 0: sG - eP is infinite, but R is the point with X coordinate 0 and not the point at infinity",
                lambda v: (v.pubkey, v.msg, insecure_schnorr_sign_fixed_nonce(v.msg, v.sk, 0, raw_point_bytes(0, 0))))

    # Invalid header bytes of the signature. The signature is valid if the
    # respective bit is ignored.
    add_invalid("bit 3 of sig[0] (contains a point) is not set", lambda v: (v.pubkey, v.msg, with_header(v.sig, v.sig[0] ^ 8)))
    add_invalid("bit 4 of sig[0] (contains a scalar) is not set", lambda v: (v.pubkey, v.msg, with_header(v.sig, v.sig[0] ^ 16)))
    for bit in [5, 6, 7]:
        add_invalid("bit %d of sig[0] is set" % bit, lambda v: (v.pubkey, v.msg, with_header(v.sig, v.sig[0] | (1 << bit))))

    # Valid header bytes of the signature that don't match x(R) and s.
    add_invalid("bit 520 of x(R) is flipped", lambda v: (v.pubkey, v.msg, with_header(v.sig, v.sig[0] ^ 1)))
    add_invalid("bit 520 of s is flipped", lambda v: (v.pubkey, v.msg, with_header(v.sig, v.sig[0] ^ 4)))

    # Invalid secret keys, for which PubKey and Sign fail, whichever cXOF is
    # used. These vectors have no public key and no signature.
    def add_invalid_seckey(invalid_sk, comment):
        assert len(invalid_sk) == 66 and scalar_from_bytes_nonzero_checked(invalid_sk) is None
        vectors.append((invalid_sk, None, None, rand_aux_rand(comment), rand_msg(comment), None, None, comment))

    add_invalid_seckey(raw_seckey_bytes(0), "secret key is zero")
    add_invalid_seckey(raw_seckey_bytes(n), "secret key is equal to the curve order")
    # Modulo n, this is 1, which is a valid secret key.
    add_invalid_seckey(raw_seckey_bytes(n + 1), "secret key is larger than the curve order (it would be valid if reduced modulo n)")
    add_invalid_seckey(raw_seckey_bytes(2**521 - 1), "secret key is 2^521 - 1, the largest value that can be encoded")
    # Invalid header bytes of the secret key. The secret key is valid if the
    # respective bit is ignored.
    comment = "bit 4 of sk[0] (contains a scalar) is not set"
    sk = rand_seckey(comment)
    add_invalid_seckey(with_header(sk, sk[0] ^ 16), comment)
    for (bit, meaning) in [(0, " (bit 520 of an X coordinate)"), (1, " (parity of a Y coordinate)"), (3, " (contains a point)"), (5, ""), (6, ""), (7, "")]:
        comment = "bit %d of sk[0]%s is set" % (bit, meaning)
        sk = rand_seckey(comment)
        add_invalid_seckey(with_header(sk, sk[0] | (1 << bit)), comment)
    # An object of another type that has the same length.
    comment = "a public key instead of a secret key"
    add_invalid_seckey(schnorr_pubkey_gen(rand_seckey(comment)), comment)

    return vectors

def print_csv(vectors, msg_name):
    def to_hex(b):
        return b.hex().upper() if b is not None else None
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("index", "secret key", "public key", "cXOF", "aux_rand", msg_name, "signature", "verification result", "comment"))
    for (i, (sk, pubkey, cxof_name, aux_rand, msg, sig, result, comment)) in enumerate(vectors):
        result_str = None if result is None else "TRUE" if result else "FALSE"
        writer.writerow((i, to_hex(sk), to_hex(pubkey), cxof_name, to_hex(aux_rand), to_hex(msg), to_hex(sig), result_str, comment))

#
# Point decoding
#

# The points in these vectors have no known discrete logarithm, and the
# invalid encodings would decode to such points if an implementation got the
# range checks wrong, or to points that are not on the curve if it did not
# check the square root. Signature test vectors cannot cover these cases: no
# valid signature can be created for a point without a known discrete
# logarithm, and a signature with a point that is not on the curve fails
# verification even if the point is decoded.
def point_vectors():
    vectors = []

    def add_valid(u, y_parity, comment):
        point_bytes = raw_point_bytes(u, y_parity)
        P = point_from_bytes(point_bytes)
        assert P is not None and x(P) == u and y(P) % 2 == y_parity
        vectors.append((point_bytes, P, comment))

    def add_invalid(point_bytes, comment):
        assert point_from_bytes(point_bytes) is None
        vectors.append((point_bytes, None, comment))

    def root_parity(u):
        """Returns the parity of the square root that point_from_bytes computes."""
        return pow((u**3 - 3 * u + b_coeff) % p, (p + 1) // 4, p) & 1

    parities = ["even", "odd"]

    # Unlike secp256k1, secp521r1 has points with X coordinate 0.
    assert is_x_coord(0) and root_parity(0) == 0
    for parity in [0, 1]:
        add_valid(0, parity, "X is zero and Y is %s" % parities[parity])
    add_invalid(bytes(66), "invalid header")

    # The field size p = 2^521 - 1 is the only 521-bit value that is not a
    # valid X coordinate because it is too large. Modulo p, it is 0, which is a
    # valid X coordinate, so an implementation that reduces X modulo p instead
    # of rejecting it would decode a point.
    for parity in [0, 1]:
        add_invalid(raw_point_bytes(p, parity), "X is equal to the field size (X mod p = 0 would be valid), bit 1 of the header is %d" % parity)

    # The largest valid X coordinate. Unlike for X = 0, the square root that
    # point_from_bytes computes is odd, so the other Y coordinate is even.
    assert is_x_coord(p - 1) and root_parity(p - 1) == 1
    for parity in [0, 1]:
        add_valid(p - 1, parity, "X is p - 1, the largest valid X coordinate, and Y is %s" % parities[parity])

    # The smallest X coordinate with bit 520 set. This bit is in the header
    # byte, and all other bytes are zero.
    assert is_x_coord(2**520)
    for parity in [0, 1]:
        add_valid(2**520, parity, "X is 2^520, whose only set bit is in the header, and Y is %s" % parities[parity])

    # Values below p that are not the X coordinate of a point on the curve,
    # because X^3 - 3X + b is not a square modulo p. An implementation that
    # computes the square root without checking it would decode a point that
    # is not on the curve.
    for parity in [0, 1]:
        add_invalid(raw_point_bytes(x_not_on_curve, parity), "X is %d, the smallest value that is not an X coordinate on the curve, bit 1 of the header is %d" % (x_not_on_curve, parity))
    i = 0
    while is_x_coord(2**520 + i):
        i += 1
    add_invalid(raw_point_bytes(2**520 + i, 0), "X is 2^520 + %d, the smallest value with bit 520 set that is not an X coordinate on the curve" % i)
    i = 1
    while is_x_coord(p - i):
        i += 1
    add_invalid(raw_point_bytes(p - i, 0), "X is p - %d, the largest value below p that is not an X coordinate on the curve" % i)

    return vectors

def print_point_csv(vectors):
    def coord_hex(c):
        return "%0132X" % c
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("index", "encoded point", "X", "Y", "comment"))
    for (i, (point_bytes, P, comment)) in enumerate(vectors):
        if P is None:
            writer.writerow((i, point_bytes.hex().upper(), "", "", comment))
        else:
            writer.writerow((i, point_bytes.hex().upper(), coord_hex(x(P)), coord_hex(y(P)), comment))

if __name__ == '__main__':
    if sys.argv[1:] == []:
        print_csv(schnorr_vectors(), "message")
    elif sys.argv[1:] == ["points"]:
        print_point_csv(point_vectors())
    else:
        sys.exit(__doc__)
