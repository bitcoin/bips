```
  BIP: ?
  Title: Schnorr Signatures for secp521r1
  Authors: Tim Ruffing <me@real-or-random.org>
           Pieter Wuille <bitcoin-dev@wuille.net>
           Olaoluwa Osuntokun <laolu32@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
  Discussion: 2026-12-16: https://delvingbitcoin.org/t/exploring-p-521-for-bitcoin-bip-32-schnorr-and-musig2/3723
```

> [!WARNING]
> **This is a preliminary draft.**
> The specification may still change in incompatible ways.
> Use it at your own risk.

## Abstract

This document proposes a standard for 131-byte Schnorr signatures over the elliptic curve [secp521r1](https://www.secg.org/sec2-v2.pdf), also known as [P-521](https://csrc.nist.gov/pubs/sp/800/186/final).
The scheme is an adaptation of the Schnorr signature scheme for secp256k1 specified in [BIP340](bip-0340.mediawiki).

## Copyright

This document and its auxiliary files are available under [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/) or the [MIT License](https://opensource.org/license/mit), at your choice.

## Motivation

Recent advances in classical cryptanalysis of elliptic curve cryptography have cast doubt on the security of 256-bit curves such as Bitcoin's secp256k1,
which underlies both ECDSA and Schnorr signatures as specified in [BIP340](bip-0340.mediawiki)

This document specifies a Schnorr signature scheme for the 521-bit curve secp521r1,[^curve]
which provides a much larger security margin than secp256k1 to hedge against further cryptanalytic advances.
It keeps the design of BIP340 to a large extent, including the hash function SHA256, so that implementers and protocol designers can reuse their experience with BIP340.
As for BIP340, the security goal is strong unforgeability under chosen message attack (SUF-CMA) at a target security level of 128 bits against classical attacks.[^security-level]
The larger curve does not raise this level, but it provides a margin against advances in attacks on the ECDLP.
Like BIP340, the scheme is not secure against attacks by quantum computers, and the larger curve does not change this.

## Specification

### Overview

This section describes the scheme informally and lists its differences from [BIP340](bip-0340.mediawiki).
The rationale for the design decisions is given in footnotes.
For decisions that are carried over from BIP340 unchanged, see also the Design section of BIP340.

Like BIP340, this document uses Schnorr signatures.[^ecdsa]
A secret key is an integer *d*, and the corresponding public key is the point *P = d⋅G*.
A signature on a message *m* is a pair *(R, s)* of a point *R* and an integer *s*[^variant] that satisfies *s⋅G = R + e⋅P*, where the challenge *e* is a hash of *R*, *P*[^key-prefixing] and *m*.

Apart from the curve and the sizes that follow from it, the scheme differs from BIP340 in the following ways:

- **No x-only.** The encodings of public keys and of the nonce point *R* determine the entire point, rather than only its X coordinate.[^x-only]
- **Header byte.** Public keys, secret keys, and signatures start with a header byte, which holds the bits that do not fit in the remaining bytes[^header-byte] and indicates the type of the object.[^header-type]
- **Short challenge.** As in BIP340, the challenge hash is SHA256.
  But unlike in BIP340, its 256-bit output, which is the challenge *e*, is much shorter than the 521-bit scalars.[^challenge-size][^challenge-128]
- **Nonce derivation.** The nonce derivation uses *xSHA256*, a customizable extendable-output function (cXOF) based on SHA256 that this document introduces, to obtain a 66-byte mask and a 521-bit nonce, and it derives the mask from the public key in addition to the auxiliary random data.
  An extendable-output function has outputs of variable length, and it is customizable if it takes a name that separates domains, like the tag of a tagged hash in BIP340.
- **Tags.** The tags of all hash functions start with *secp521r1-schnorr/*, which separates them from the tags of BIP340.

### Notation

The following conventions are used, with constants as defined for [secp521r1](https://www.secg.org/sec2-v2.pdf).

- Lowercase variables represent integers or byte arrays.
  - The constant *p* refers to the field size, *2<sup>521</sup> - 1*, or *0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF*.
  - The constant *n* refers to the curve order, *0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409*.
  - The constant *b* refers to the curve coefficient *0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00*.
- Uppercase variables refer to points on the curve with equation *y<sup>2</sup> = x<sup>3</sup> - 3x + b* over the integers modulo *p*.
  - *is_infinite(P)* returns whether or not *P* is the point at infinity.
  - *x(P)* and *y(P)* are integers in the range *0..p-1* and refer to the X and Y coordinates of a point *P* (assuming it is not infinity).
  - The constant *G* refers to the base point, for which *x(G) = 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66* and *y(G) = 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650*.
  - Addition of points refers to the usual [elliptic curve group operation](https://en.wikipedia.org/wiki/Elliptic_curve#The_group_law).
  - [Multiplication (⋅) of an integer and a point](https://en.wikipedia.org/wiki/Elliptic_curve_point_multiplication) refers to the repeated application of the group operation.
- Functions and operations:
  - *||* refers to byte array concatenation.
  - *x & y*, where *x* and *y* are non-negative integers, refers to their bitwise and.
  - *x >> i*, where *x* and *i* are non-negative integers, refers to the right shift of *x* by *i* bits, i.e., *floor(x / 2<sup>i</sup>)*.
  - The function *x[i:j]*, where *x* is a byte array and *i, j ≥ 0*, returns a *(j - i)*-byte array with a copy of the *i*-th byte (inclusive) to the *j*-th byte (exclusive) of *x*.
  - The function *int_to_bytes(x, l)*, where *x* and *l* are integers with *0 ≤ x < 2<sup>8l</sup>*, returns the *l*-byte encoding of *x*, most significant byte first.
  - The function *int_from_bytes(x)*, where *x* is a byte array, returns the unsigned integer whose most significant byte first encoding is *x*.
  - The function *len(x)*, where *x* is a byte array, returns the length of *x* in bytes.
  - The function *hash<sub>name</sub>(x)*, where *x* is a byte array, returns the 32-byte hash *SHA256(SHA256(tag) || SHA256(tag) || x)*, where *tag* is the UTF-8 encoding of *name*.

Algorithm *xSHA256<sub>name</sub>(x, l)*:[^mgf1]

- Inputs:
  - The input *x*: a byte array with *len(x) < 2<sup>32</sup>*
  - The output length *l*: an integer in the range *1..2<sup>37</sup>*
- Let *z = int_to_bytes(len(x), 4) || x*.
- For *i = 0, 1, 2, ...*, let *v<sub>i</sub> = hash<sub>name</sub>(z || int_to_bytes(i, 4))*. (Because *l ≤ 2<sup>37</sup>*, at most *2<sup>32</sup>* blocks are needed, so *i* fits in 4 bytes.)
- Return the first *l* bytes of *v<sub>0</sub> || v<sub>1</sub> || v<sub>2</sub> || ...*.

*xSHA256* is a customizable extendable-output function (cXOF), i.e., it has outputs of variable length, and different names give independent functions *xSHA256<sub>name</sub>*.[^xsha256-security][^hkdf]
A name that is used for *xSHA256* must not be used for any other call of *hash*: every block *v<sub>i</sub>* is an output of *hash<sub>name</sub>*, so *xSHA256<sub>name</sub>* and *hash<sub>name</sub>* are not independent.

### Encodings

Public keys, secret keys, and signatures share a common format.
An encoding contains a point, a scalar (an integer in the range *0..n-1*), or both.
It is the concatenation of

- a header byte,
- *int_to_bytes(x(P), 66)[1:66]*, if it contains a point *P*, and
- *int_to_bytes(s, 66)[1:66]*, if it contains a scalar *s*.

The bits of the header byte, starting from the least significant bit, have the following meaning:

| Bit | Value | Meaning |
| --- | --- | --- |
| 0 | 1 | the most significant bit of the X coordinate, *x(P) >> 520* |
| 1 | 2 | the least significant bit of the Y coordinate, *y(P) & 1* |
| 2 | 4 | the most significant bit of the scalar, *s >> 520* |
| 3 | 8 | 1 if the encoding contains a point, 0 otherwise |
| 4 | 16 | 1 if the encoding contains a scalar, 0 otherwise |
| 5 to 7 | 32, 64, 128 | always 0 |

Bits 0 and 1 are 0 if the encoding does not contain a point, and bit 2 is 0 if it does not contain a scalar.
This results in the following types of encodings:

| Type | Contents | Header bits (7 to 0) | Header byte | Length |
| --- | --- | --- | --- | --- |
| Public key | a point *P* | `0000 10yx` | 8 to 11 (*0x08* to *0x0B*) | 66 bytes |
| Secret key | a scalar *d* | `0001 0s00` | 16 or 20 (*0x10* or *0x14*) | 66 bytes |
| Signature | a point *R* and a scalar *s* | `0001 1syx` | 24 to 31 (*0x18* to *0x1F*) | 131 bytes |

In the header bits, *x*, *y*, and *s* stand for bits 0, 1, and 2 as described above.

The following algorithms create the encodings.

Algorithm *point_to_bytes(P)*:

- Inputs:
  - The point *P*: a point for which *not is_infinite(P)*[^infinity]
- Return the 66-byte array *int_to_bytes(8 + 2⋅(y(P) & 1) + (x(P) >> 520), 1) || int_to_bytes(x(P), 66)[1:66]*.

Algorithm *scalar_to_bytes(s)*:

- Inputs:
  - The scalar *s*: an integer in the range *0..n-1*
- Return the 66-byte array *int_to_bytes(16 + 4⋅(s >> 520), 1) || int_to_bytes(s, 66)[1:66]*.

Algorithm *sig_to_bytes(R, s)*:

- Inputs:
  - The point *R*: a point for which *not is_infinite(R)*
  - The scalar *s*: an integer in the range *0..n-1*
- Return the 131-byte array *int_to_bytes(int_from_bytes(point_to_bytes(R)[0:1]) + int_from_bytes(scalar_to_bytes(s)[0:1]), 1) || point_to_bytes(R)[1:66] || scalar_to_bytes(s)[1:66]*.

The following algorithms decode them.
Each of them returns the object that its input encodes, i.e., the object for which the corresponding algorithm above returns this input, and fails if there is no such object.
(*scalar_from_bytes_nonzero_checked* fails for the scalar 0 as well.)
Thus every public key, secret key, and signature has exactly one valid encoding.

Algorithm *point_from_bytes(x)*:[^point-from-bytes]

- Inputs:
  - The array *x*: a 66-byte array
- Let *h = int_from_bytes(x[0:1])*; fail if *h < 8* or *h > 11*.
- Let *u = int_from_bytes(int_to_bytes(h & 1, 1) || x[1:66])*; fail if *u ≥ p*.
- Let *c = u<sup>3</sup> - 3u + b mod p*.
- Let *y = c<sup>(p+1)/4</sup> mod p*.
- Fail if *c ≠ y<sup>2</sup> mod p*.
- Return the unique point *P* such that *x(P) = u* and *y(P) = y* if *y & 1 = (h >> 1) & 1*, or *y(P) = p - y* otherwise.

Algorithm *scalar_from_bytes_checked(x)*:

- Inputs:
  - The array *x*: a 66-byte array
- Let *h = int_from_bytes(x[0:1])*; fail if *h ≠ 16* and *h ≠ 20*.
- Let *s = int_from_bytes(int_to_bytes((h >> 2) & 1, 1) || x[1:66])*; fail if *s ≥ n*.
- Return *s*.

Algorithm *scalar_from_bytes_nonzero_checked(x)*:

- Inputs:
  - The array *x*: a 66-byte array
- Let *s = scalar_from_bytes_checked(x)*; fail if that fails or if *s = 0*.
- Return *s*.

Algorithm *sig_from_bytes(x)*:

- Inputs:
  - The array *x*: a 131-byte array
- Let *h = int_from_bytes(x[0:1])*; fail if *h < 24* or *h > 31*.
- Let *R = point_from_bytes(int_to_bytes(h & 11, 1) || x[1:66])*; fail if that fails. (This keeps bits 0, 1, and 3 of the header byte.)
- Let *s = scalar_from_bytes_checked(int_to_bytes(h & 20, 1) || x[66:131])*; fail if that fails. (This keeps bits 2 and 4 of the header byte.)
- Return *(R, s)*.

### Secret Key Generation

Algorithm *SecKeyGen()*:

- Let *d* be a freshly generated uniformly random integer in the range *0..2<sup>521</sup>-1*.
- Fail if *d = 0* or *d ≥ n*.[^out-of-range]
- Return *scalar_to_bytes(d)*.

A secret key is not simply an array of 66 uniformly random bytes, because its first byte is a header byte.
To obtain *d* from an array *r* of 66 uniformly random bytes, let *d = int_from_bytes(r) mod 2<sup>521</sup>*.

### Public Key Generation

Algorithm *PubKey(sk)*:

- Inputs:
  - The secret key *sk*: a 66-byte array
- Let *d = scalar_from_bytes_nonzero_checked(sk)*; fail if that fails.
- Return *point_to_bytes(d⋅G)*.

The public key *point_to_bytes(P)* contains the same information as the 67-byte compressed encoding of *P* in [SEC 1](https://www.secg.org/sec1-v2.pdf), which consists of the byte *0x02* or *0x03*, depending on the parity of *y(P)*, followed by *int_to_bytes(x(P), 66)*.
To convert a compressed public key to *point_to_bytes(P)*, replace its first two bytes *h<sub>0</sub>* and *h<sub>1</sub>* by the single byte *8 + 2⋅(h<sub>0</sub> & 1) + h<sub>1</sub>*.
To convert *point_to_bytes(P)* to a compressed public key, replace its header byte *h* by the two bytes *2 + ((h >> 1) & 1)* and *h & 1*.

### Default Signing

Algorithm *Sign(sk, m, a)*:[^cost-of-hashing]

- Inputs:
  - The secret key *sk*: a 66-byte array
  - The message *m*: a byte array with *len(m) < 2<sup>32</sup> - 132*[^message-size]
  - Auxiliary random data *a*: a 32-byte array
- Let *d = scalar_from_bytes_nonzero_checked(sk)*; fail if that fails.
- Let *P = d⋅G*.
- Let *mask = xSHA256<sub>secp521r1-schnorr/aux</sub>(a || point_to_bytes(P), 66)*.[^mask][^mask-pubkey][^mask-message]
- Let *t* be the byte-wise xor of *int_to_bytes(d, 66)* and *mask*.
- Let *k = int_from_bytes(xSHA256<sub>secp521r1-schnorr/nonce</sub>(t || point_to_bytes(P) || m, 66)) mod 2<sup>521</sup>*.[^nonce-pubkey][^nonce-dpa]
- Fail if *k = 0* or *k ≥ n*.[^out-of-range][^nonce-range]
- Let *R = k⋅G*.
- Let *e = int_from_bytes(hash<sub>secp521r1-schnorr/challenge</sub>(point_to_bytes(R) || point_to_bytes(P) || m))*.
- Let *s = (k + ed) mod n*.
- Let *sig = sig_to_bytes(R, s)*.
- Fail if *Verify(point_to_bytes(P), m, sig)* (see [Verification](#verification)) fails.[^verify-after-sign]
- Return the signature *sig*.

The auxiliary random data should be fresh randomness generated at signing time, which results in a so-called *synthetic nonce*.
Using unpredictable randomness increases protection against side-channel attacks, and is **recommended whenever available**.[^aux-rand-alternatives]
The nonce is then not deterministic, but the randomness is only supplemental to security:
the normal security properties (excluding side-channel attacks) do not depend on the quality of the signing-time RNG.

### Alternative Signing

Other signing algorithms can produce equally valid signatures.
In particular, the nonce *k* may be generated in other ways, which results in a different but still valid signature (in other words, this is not a *unique* signature scheme).

> [!WARNING]
> **No matter which method is used to generate *k*, the value must be indistinguishable from a fresh uniformly random integer in the range *1..n-1* and must not be even partially predictable for the attacker.**
> If the nonce is derived from the secret key and the message without randomness, this implies that the same inputs must not be used in another context.
> The most reliable way to ensure this is not to reuse the same secret key across different signing schemes.

> [!WARNING]
> **The nonce *k* must have the full size of 521 bits.**
> A nonce that is a 256-bit or 512-bit integer, e.g., the output of SHA256 or SHA512 interpreted as an integer, is not uniformly random in the range *1..n-1*.
> Such nonces allow attacks that recover the secret key from a small number of signatures.

Alternative signing algorithms include the following:

- **Precomputed public key data.**
  In many applications, the public key *point_to_bytes(P)* that corresponds to the secret key is already known when signing.
  Supplying it to the signing algorithm is more efficient than recomputing it from the secret key.
  However, if this optimization is used and the signature verification at the end of the signing algorithm is omitted as well, signers must ensure that the public key is computed correctly and not taken from untrusted sources.
- **Other cXOFs.**
  Signers may replace *xSHA256* by another cXOF for both the mask and the nonce.[^cxof-alternatives]
  For example, they may replace *xSHA256<sub>name</sub>(x, l)* by *cSHAKE128(x, 8⋅l, "", tag)* as defined in [SP 800-185, Section 3](https://csrc.nist.gov/pubs/sp/800/185/final) (the output length is given in bits), i.e., the first *l* bytes of the output of cSHAKE128 for the input *x*, the empty function name, and the customization string *tag*, where *tag* is the UTF-8 encoding of *name*.[^cshake]
  If cSHAKE128 is not available, they may instead use *SHAKE128(int_to_bytes(len(tag), 1) || tag || int_to_bytes(0, 167 - len(tag)) || x, 8⋅l)* as defined in [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final), where *len(tag) ≤ 167*.[^shake]
  The challenge hash is not affected, and verifiers do not need to know the choice.

This document specifies signing by a single signer.
Advanced signing protocols for Schnorr signatures, such as the multisignature protocol MuSig2 ([BIP327](bip-0327.mediawiki)) and the threshold signature protocol FROST ([BIP445](bip-0445.md)), can be adapted to produce valid signatures for this scheme.
However, the security of an adapted protocol does not follow from the security of the original protocol.
In particular, the security proofs of such protocols may assume a challenge hash that maps to the entire scalar group, whereas the challenge in this scheme is a 256-bit integer.[^challenge-size]
At the time of writing, we are not aware of any concrete attack that exploits this difference, but the security proofs need to be adapted before an adapted protocol can be considered secure.
TODO Update this once we have had a closer look at the security proofs of MuSig2, FROST, and other protocols.
TODO Mention some specific examples and how to resolve them, e.g., the black-box reduction of the MuSig2* optimization.

### Verification

Algorithm *Verify(pk, m, sig)*:

- Inputs:
  - The public key *pk*: a 66-byte array
  - The message *m*: a byte array
  - A signature *sig*: a 131-byte array
- Let *P = point_from_bytes(pk)*; fail if that fails.
- Let *(R, s) = sig_from_bytes(sig)*; fail if that fails.
- Let *e = int_from_bytes(hash<sub>secp521r1-schnorr/challenge</sub>(point_to_bytes(R) || point_to_bytes(P) || m))*.[^challenge-range]
- Fail if *s⋅G ≠ R + e⋅P*.
- Return success iff no failure occurred before reaching this point.

The first input of the challenge hash is *point_to_bytes(R)*, whose header byte is between 8 and 11.
It differs from *sig[0:66]*, whose header byte also contains the bits that describe *s*.

For every valid secret key *sk*, message *m*, and auxiliary random data *a* for which *Sign(sk, m, a)* does not fail, *Verify(PubKey(sk), m, Sign(sk, m, a))* succeeds.

### Batch Verification

Algorithm *BatchVerify(pk<sub>1..u</sub>, m<sub>1..u</sub>, sig<sub>1..u</sub>)*:

- Inputs:
  - The number *u* of signatures
  - The public keys *pk<sub>1..u</sub>*: *u* 66-byte arrays
  - The messages *m<sub>1..u</sub>*: *u* byte arrays
  - The signatures *sig<sub>1..u</sub>*: *u* 131-byte arrays
- Generate *u-1* random integers *a<sub>2..u</sub>* in the range *0..2<sup>128</sup>-1*.[^batch-randomizers] They are generated deterministically using a [CSPRNG](https://en.wikipedia.org/wiki/Cryptographically_secure_pseudorandom_number_generator) seeded by a cryptographic hash of all inputs of the algorithm, i.e., *seed = seed_hash(z<sub>1</sub> || ... || z<sub>u</sub>)*, where *z<sub>i</sub> = pk<sub>i</sub> || sig<sub>i</sub> || int_to_bytes(len(m<sub>i</sub>), 8) || m<sub>i</sub>*.[^batch-seed] A safe choice is to instantiate *seed_hash* with SHA256 and use [ChaCha20](https://www.rfc-editor.org/rfc/rfc8439) with key *seed* as a CSPRNG to generate 128-bit integers.
- For *i = 1 .. u*:
  - Let *P<sub>i</sub> = point_from_bytes(pk<sub>i</sub>)*; fail if that fails.
  - Let *(R<sub>i</sub>, s<sub>i</sub>) = sig_from_bytes(sig<sub>i</sub>)*; fail if that fails.
  - Let *e<sub>i</sub> = int_from_bytes(hash<sub>secp521r1-schnorr/challenge</sub>(point_to_bytes(R<sub>i</sub>) || point_to_bytes(P<sub>i</sub>) || m<sub>i</sub>))*.
- Fail if *(s<sub>1</sub> + a<sub>2</sub>s<sub>2</sub> + ... + a<sub>u</sub>s<sub>u</sub>)⋅G ≠ R<sub>1</sub> + a<sub>2</sub>⋅R<sub>2</sub> + ... + a<sub>u</sub>⋅R<sub>u</sub> + e<sub>1</sub>⋅P<sub>1</sub> + (a<sub>2</sub>e<sub>2</sub>)⋅P<sub>2</sub> + ... + (a<sub>u</sub>e<sub>u</sub>)⋅P<sub>u</sub>*.
- Return success iff no failure occurred before reaching this point.

The choice of *seed_hash* and CSPRNG is local to the verifier.
The example above does not prescribe a common sequence of randomizers across implementations.

If all individual signatures are valid (i.e., *Verify* succeeds for them), *BatchVerify* always succeeds.
If at least one signature is invalid, *BatchVerify* succeeds with at most negligible probability.

## Test Vectors and Reference Code

For development and testing purposes, we provide a [collection of test vectors in CSV format](bip-schnorr-secp521r1/test-vectors.csv),
a naive, highly inefficient, and non-constant time [pure Python 3 reference implementation of the signing and verification algorithms](bip-schnorr-secp521r1/reference.py),
and the [script used to generate the test vectors](bip-schnorr-secp521r1/test-vectors.py).
Running the reference implementation checks the test vectors.
It is for demonstration purposes only and must not be used in production environments.

There are signing test vectors for *xSHA256*, for cSHAKE128, and for SHAKE128 with the tag encoded in the input (see [Alternative Signing](#alternative-signing)), and the column "cXOF" contains "xSHA256", "cSHAKE128", or "SHAKE128", respectively.
Signers that do not implement all of them can use the test vectors for the others to test verification.
The columns "secret key", "cXOF", and "aux_rand" are empty in test vectors that test only verification.
The columns "public key", "cXOF", "signature", and "verification result" are empty in test vectors with an invalid secret key, for which *PubKey* fails and *Sign* fails with every cXOF.

Unlike secp256k1, secp521r1 has two points with X coordinate 0, and their encodings are valid.
[Separate test vectors](bip-schnorr-secp521r1/point-test-vectors.csv) check *point_from_bytes* on them and on other edge cases.

## Formal Specifications

There are formal specifications of the algorithms in [Rocq](bip-schnorr-secp521r1/spec/rocq/Secp521r1Schnorr.v) and in [Lean 4](bip-schnorr-secp521r1/spec/lean4/Secp521r1Schnorr.lean), which are translations of the text of this document and follow the algorithms above step by step.
The formal specifications can be used, and are intended to be used, for proving implementations correct and for proving properties of the scheme.
The one in Rocq depends only on the Rocq standard library, and running `make` in its directory checks it against the test vectors, using [faster functions](bip-schnorr-secp521r1/spec/rocq/Fast.v) that are proven equal to its own.
The one in Lean 4 depends only on the Lean core library, and running `lake test` in its directory checks it against the test vectors.

The two formal specifications are [proven equivalent](bip-schnorr-secp521r1/proofs/rocq-lean4-equiv/README.md) through a second form of the Lean 4 one, which can be translated to Rocq: each of its functions is proven, in Lean, to return the same results as the corresponding function of the formal specification in Lean 4, and, in Rocq, to return the same results as the corresponding function of the formal specification in Rocq.

## Acknowledgments

We thank Sebastian Falbesoner, Lloyd Fournier, Yuval Kogman, Jonas Nick, Russell O'Connor, Armin Sabouri, and Yannick Seurin for helpful comments and discussions.

## Rationale and References

[^curve]: **Why secp521r1?**\
    The purpose of the larger curve is not a higher security level.
    The target security level is still 128 bits, as for [BIP340](bip-0340.mediawiki), and the other parts of the scheme are chosen accordingly: for example, SHA256 suffices for the challenge and, after expansion, for the nonce derivation.
    Instead, the larger curve provides a margin against further advances in classical attacks on the ECDLP.
    Generic attacks on the ECDLP, such as Pollard's rho method, take about *2<sup>128</sup>* group operations on secp256k1, but about *2<sup>260</sup>* on secp521r1.

    The margin should be large, because migrating Bitcoin to new cryptography is hard.
    It requires a soft fork, support in wallets and other software, and users who move their coins, so the new scheme should last for a long time.
    For the largest possible margin, this document uses secp521r1, which is the largest standardized elliptic curve of prime order.
    Its curve coefficient *b* was derived from a seed, and [recent discoveries](https://www.anthropic.com/research/ecdsa-curve-origins) revealed how this seed was generated, which makes it very unlikely that the curve was chosen with intentional weaknesses.
    How the base point was chosen is still unknown, but this choice does not affect the hardness of the ECDLP.

    The larger keys and signatures increase the weight of typical transactions by only about 15% to 30%.
    In return, the margin is much larger, unless an attack on the ECDLP is found whose cost grows only slowly with the size of the curve.

[^security-level]: **Why is the security level 128 bits, although the curve has 521 bits?**\
    The security level of a scheme is that of its weakest part, and the curve is the only part of this scheme that is stronger than in [BIP340](bip-0340.mediawiki).[^curve]
    The other parts of the scheme are chosen for a security level of 128 bits:

    - *Challenge hash.* The challenge hash is SHA256, in which collisions can be found with about *2<sup>128</sup>* evaluations. The unforgeability of the scheme itself does not rely on the collision resistance of the challenge hash [[NSW09](http://www.neven.org/papers/schnorr.pdf)], but protocols built on top of the scheme may.[^challenge-128]
    - *Nonce derivation.* *xSHA256* is built from SHA256, whose chaining value has 256 bits, and cSHAKE128 and SHAKE128 have a capacity of 256 bits, so generic attacks that distinguish these functions from a random oracle take about *2<sup>128</sup>* evaluations.[^xsha256-security][^cshake]
    - *Batch verification.* A batch that contains an invalid signature passes *BatchVerify* with probability at most *2<sup>-128</sup>*.[^batch-randomizers]

[^ecdsa]: **Why Schnorr signatures instead of ECDSA?**\
    ECDSA over secp521r1 is standardized, and many mature cryptographic libraries support it, e.g., [BoringSSL](https://boringssl.googlesource.com/boringssl), [Bouncy Castle](https://www.bouncycastle.org/), [RustCrypto](https://github.com/RustCrypto/elliptic-curves/tree/master/p521), and the [crypto module of Node.js](https://nodejs.org/api/crypto.html).
    This suggests that ECDSA is more compatible with existing implementations than Schnorr signatures, but this argument is weak.
    Most wallets need [BIP32](bip-0032.mediawiki) key derivation.
    BIP32 can be implemented on top of the low-level scalar and curve operations of some existing libraries, but with many caveats.
    Implementers who take that path can build Schnorr signatures from the same operations: apart from hashing, signing takes multiplications of the base point and arithmetic modulo *n*, and verification takes two multiplications of points and an addition.
    What remains is the nonce derivation, which requires care but no further operation on the curve.

    ECDSA verification is slower than Schnorr verification.
    Both scalars in the double multiplication of ECDSA verification are 521-bit integers, whereas one of the two scalars in Schnorr verification is the 256-bit challenge.
    Moreover, ECDSA does not support batch verification.
    In the worst case, a block full of ECDSA signatures would thus take much longer to validate than a block full of Schnorr signatures.

    ECDSA has weaker security proofs than Schnorr signatures.
    Its proof in the generic group model [[Bro05](https://doi.org/10.1007/s10623-003-6154-z)] is questionable [[SPMS02](https://doi.org/10.1007/3-540-45708-9_7)].
    This mostly leaves proofs that model the conversion function of ECDSA, which maps the nonce point to an integer, as a programmable bijective random oracle [[FKP16](https://doi.org/10.1145/2976749.2978413)], an idealization that is not particularly convincing.
    In contrast, Schnorr signatures are provably secure in the random oracle model assuming the hardness of the ECDLP.

    Finally, Schnorr signatures are the basis for efficient and simple constructions beyond single-signer signatures.
    These include multisignatures such as MuSig2 ([BIP327](bip-0327.mediawiki)), threshold signatures such as FROST ([BIP445](bip-0445.md)), adaptor signatures, and blind signatures, as discussed in the Applications section of [BIP340](bip-0340.mediawiki).
    (For use with this document, each of these would need a specification for secp521r1.)

[^variant]: **Why signatures *(R, s)* instead of *(e, s)*?**\
    As explained in [BIP340](bip-0340.mediawiki), there are two formulations of Schnorr signatures: signatures *(e, s)*, which reveal the challenge *e*, and signatures *(R, s)*, which reveal the nonce point *R*.
    For secp256k1, the choice was easy: both have the same size, and only *(R, s)* supports batch verification.

    For secp521r1, *(e, s)* signatures would be 33 bytes shorter than *(R, s)* signatures (98 bytes instead of 131 bytes), because *e* has only 256 bits.
    This document nevertheless chooses *(R, s)*, which supports batch verification.
    Schnorr signatures on secp521r1 will be by far the most expensive signatures to verify per byte in a block, so the time to validate a block in the worst case matters more than the size of a signature.
    Batch verification speeds up the validation of blocks that contain many signatures.

[^key-prefixing]: **Why is the public key an input of the challenge hash?**\
    As in [BIP340](bip-0340.mediawiki), this protects against related-key attacks, which matter when keys are derived with additive tweaks such as in [BIP32](bip-0032.mediawiki) unhardened derivation or Taproot.
    It also seems to be a requirement for proving multi-party signing protocols such as MuSig2 and FROST secure.

[^x-only]: **Why are points not encoded by their X coordinate only?**\
    [BIP340](bip-0340.mediawiki) encodes public keys and the nonce point *R* by their X coordinate only, and the Y coordinate is implicitly the even one (*x-only* encoding).
    This saves one byte per point compared to the 33-byte compressed encoding.
    For secp521r1, there is no such saving:
    an X coordinate has 521 bits, so its 66-byte encoding has 7 spare bits, and one of them can hold the parity of the Y coordinate.
    This makes public keys one byte shorter than the 67-byte compressed encoding of *P* in [SEC 1](https://www.secg.org/sec1-v2.pdf), which stores the parity in a separate byte, and signatures 131 bytes rather than 133 bytes.

    Moreover, x-only encoding created complexity that was not anticipated when BIP340 was designed:

    - *Protocol design and engineering.* Because x-only keys stand for the point with even Y coordinate, protocols that derive keys need to negate secret keys and nonces conditionally. For example, the multisignature scheme MuSig2 ([BIP327](bip-0327.mediawiki)) and the threshold signature scheme FROST ([BIP445](bip-0445.md)) each support two tweaking modes, plain tweaking for [BIP32](bip-0032.mediawiki) derivation and x-only tweaking for [BIP341](bip-0341.mediawiki) Taproot.
    - *Choice of format in other protocols.* On secp256k1, there are two kinds of public keys that do not contain the same information: a compressed key determines a point, whereas an x-only key determines it only up to negation. This caused confusion about which kind other protocols should use. For example, a proposal for Lightning gossip messages [[Rus22](https://lists.linuxfoundation.org/pipermail/lightning-dev/2022-February/003470.html)] uses x-only keys, although the size of a key matters much less in gossip messages than on the blockchain. TODO: more citations
    - *Provable security.* TODO: citation (e.g., a FROST security proof that had to be rewritten to cover x-only keys)

    With full points, signers never negate secret keys or nonces, and every public key determines a point.
    The encoding of public keys in this document differs from the compressed encoding of SEC 1, but both contain the same information, and converting between them takes only bit operations (see [Public Key Generation](#public-key-generation)).
    The encoding of the nonce point *R* simply follows the encoding of public keys.

[^header-byte]: **Why is there a header byte?**\
    X coordinates and scalars have 521 bits, which is one bit more than what fits in 65 bytes, so every encoding needs an additional byte.
    A signature contains both an X coordinate and a scalar, but their most significant bits can share one additional byte.
    This makes a signature 131 bytes rather than 132 bytes.

[^header-type]: **Why does the header byte indicate the type of the object?**\
    Because it costs nothing: every encoding needs the header byte anyway, and even in a signature, only 3 of its 8 bits hold bits of the point and the scalar.
    The security of the scheme does not depend on the type bits, but they help detect mistakes.
    Decoding fails for an object of the wrong type, for example, for a secret key that is passed where a public key is expected, although both have the same length.
    The header byte also differs from the first byte of every encoding of a point in [SEC 1](https://www.secg.org/sec1-v2.pdf), which is *0x00*, *0x02*, *0x03*, or *0x04*.

[^challenge-size]: **Is a 256-bit challenge sufficient?**\
    The challenge *e* is the 256-bit output of SHA256, interpreted as an integer, rather than a value in the full range *0..n-1*.
    This makes verification significantly faster, because the scalar *e* in the multiplication *e⋅P* has only 256 bits instead of 521 bits.

    Schnorr signatures with a challenge shorter than the group order are well understood.
    Schnorr's original proposal uses short challenges [[Sch91](http://publikationen.ub.uni-frankfurt.de/opus4/files/4280/schnorr.pdf)].
    The security proofs in the random oracle model [[PS00](https://www.di.ens.fr/~pointche/Documents/Papers/2000_joc.pdf), [KMP16](https://eprint.iacr.org/2016/191)] apply to any challenge space that is large enough, and a 256-bit challenge suffices for the target security level of 128 bits.

    However, some security proofs of advanced signing protocols in the literature, e.g., of MuSig2, assume a challenge hash that maps to the entire scalar group, and it needs to be checked whether they apply to this scheme (see [Alternative Signing](#alternative-signing)).

[^challenge-128]: **Why is the challenge not truncated to 128 bits?**\
    In the generic group model, even a 128-bit challenge suffices for the target security level [[NSW09](http://www.neven.org/papers/schnorr.pdf)].
    However, as explained in [BIP340](bip-0340.mediawiki) (in the discussion of the *(e, s)* variant), finding collisions in a 128-bit hash function is feasible, which complicates the design of protocols in which several mutually distrusting signers produce a single signature.
    A 256-bit challenge avoids this problem.

[^mgf1]: **Why is *xSHA256* constructed in this way?**\
    The mask and the nonce have 66 bytes, but an output of SHA256, the hash function of the challenge, has only 32 bytes.
    *xSHA256* therefore concatenates several outputs of SHA256, so that signers need no other primitive.
    A fixed output length of 66 bytes would suffice for this document.
    The length is nevertheless a parameter, because other standards (e.g., for key derivation) may use *xSHA256* with other output lengths.
    The parameter hardly adds complexity, and it gives *xSHA256* the interface of standardized extendable-output functions such as cSHAKE128, which signers may use instead (see [Alternative Signing](#alternative-signing)).
    *xSHA256<sub>name</sub>(x, l)* is MGF1 with SHA256 [[RFC 8017, Appendix B.2.1](https://www.rfc-editor.org/rfc/rfc8017#appendix-B.2.1)] for the seed *SHA256(tag) || SHA256(tag) || int_to_bytes(len(x), 4) || x* and the mask length *l*, where *tag* is the UTF-8 encoding of *name*.
    The counter comes last, so that all inputs of SHA256 start with this seed: an implementation can process the seed once and clone the resulting SHA256 state for every block.

[^xsha256-security]: **What are the security properties of *xSHA256*?**\
    The length prefix *int_to_bytes(len(x), 4)* makes the inputs of SHA256 prefix-free, i.e., no input is a prefix of another, and this also holds after the SHA256 padding.
    Without it, an attacker who learns the first 32 bytes of *xSHA256<sub>name</sub>(x, l)* could compute the outputs for certain longer inputs that start with *x*, knowing only *len(x)* (a length-extension attack).

    *Indifferentiability.*
    Consider the function that maps a 64-byte array *t*, a byte array *x* with *len(x) < 2<sup>32</sup>*, and an integer *i* in the range *0..2<sup>32</sup>-1* to *SHA256(t || int_to_bytes(len(x), 4) || x || int_to_bytes(i, 4))*.
    Because its inputs to SHA256 are prefix-free, this function is indifferentiable from a random oracle if the SHA256 compression function is modeled as a random oracle [[CDMP05, Theorem 3.1](https://cs.nyu.edu/~dodis/ps/merkle.pdf)].
    The same holds if the block cipher SHACAL-2, from which the compression function is built with the Davies-Meyer construction, is modeled as an ideal cipher [CDMP05, Theorem 4.1]; a flaw in the simulator of that proof is fixed in [[LLG11, Section 3.2 and Theorem 3](https://www.researchgate.net/publication/262403520_Indifferentiability_of_Domain_Extension_Modes_for_Hash_Functions)].
    (The ideal-cipher results are stated for the Davies-Meyer construction with xor, whereas SHA256 adds words modulo *2<sup>32</sup>*.)
    *xSHA256<sub>name</sub>(x, l)* consists of the first *l* bytes of the concatenation of the outputs of this function for *i = 0, 1, 2, ...* and *t = SHA256(tag) || SHA256(tag)*, and *t* differs for different names unless two tags collide under SHA256.
    Hence, for fixed names, the functions *xSHA256<sub>name</sub>* are indifferentiable from independent random oracles with extendable output, i.e., random oracles whose outputs for different lengths *l* are prefixes of each other.

    *Pseudorandomness.*
    Without modeling the compression function as a random oracle, *xSHA256* is a pseudorandom function (PRF) if the SHA256 compression function is a PRF, both when keyed by its chaining input and when keyed by a part of its message input.
    More precisely, the outputs of *xSHA256* for different inputs *x* that start with the same uniformly random secret are indistinguishable from independent random byte arrays, even if an attacker chooses the rest of these inputs.
    The first compression that processes the secret yields a pseudorandom chaining value, and the remaining compressions form the cascade construction, which is a PRF on every prefix-free set of inputs [[BCK96](https://cseweb.ucsd.edu/~mihir/papers/cascade.pdf)].
    If the secret does not fit into the first compression that processes it, the remaining bytes of the secret are message inputs of the cascade, which the reduction can sample itself, because they are independent of the bytes in the first compression.
    In the signing algorithm, this argument applies if the auxiliary random data *a* is secret and uniformly random: the mask is then pseudorandom, so the masked key *t* is pseudorandom and independent of *d*, and it is the secret at the start of the input of the nonce derivation.
    Otherwise, the PRF argument does not apply, and the nonce derivation relies on the indifferentiability of *xSHA256*.
    For example, if *a* is known to the attacker, *t* is a function of *d*, and the attacker knows *P = d⋅G*.
    With *xSHA256* modeled as a random oracle, the nonce is indistinguishable from uniformly random bytes unless the attacker queries an input that contains *t*, which requires knowing *d*.

[^hkdf]: **Why is *xSHA256* not based on HKDF?**\
    HKDF [[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)] is a standard function for deriving keys from secret inputs, but it needs more calls of the SHA256 compression function.
    It computes HMAC once to process the input and once for every 32-byte output block, and every computation of HMAC takes at least two calls of the compression function.
    In addition, the key of the HMAC computations for the output blocks depends on the secret input, so the states after processing this key cannot be precomputed, which costs two more calls.
    For 32-byte messages, deriving the mask and the nonce with HKDF would take 23 calls instead of 9.[^cost-of-hashing]
    This is small compared to the scalar multiplications on typical platforms, but there may be platforms on which hashing is more expensive relative to them.
    On an x86-64 laptop processor, with an optimized implementation of secp521r1 and without using the SHA256 instructions of the processor, deriving the mask and the nonce with HKDF took about 7% to 8% of the signing time.

[^infinity]: **How can protocols encode the point at infinity?**\
    The point at infinity has no encoding, because none of the algorithms in this document needs one.
    Protocols built on top of this scheme that need to encode it can overload the encoding of points by using an array for which *point_from_bytes* fails.
    For example, [BIP327](bip-0327.mediawiki) (MuSig2), in which an aggregate nonce can be the point at infinity, encodes it on secp256k1 as 33 null bytes, i.e., with X coordinate 0, which is not an X coordinate on secp256k1.
    Since secp521r1 has points with X coordinate 0, protocols for secp521r1 can instead encode the point at infinity like a point with X coordinate *n* and an even Y coordinate, i.e., as *int_to_bytes(9, 1) || int_to_bytes(n, 66)[1:66]*.
    This array is not the encoding of any point, because *n* is not an X coordinate on secp521r1.

[^point-from-bytes]: **How is the Y coordinate computed?**\
    Given a candidate X coordinate *u* in the range *0..p-1*, there exist either exactly two or exactly zero valid Y coordinates.
    If no valid Y coordinate exists, then *u* is not a valid X coordinate either, i.e., no point *P* exists for which *x(P) = u*.
    The valid Y coordinates for a given candidate *u* are the square roots of *c = u<sup>3</sup> - 3u + b mod p*, and they can be computed as *y = ±c<sup>(p+1)/4</sup> mod p* (see [Quadratic residue](https://en.wikipedia.org/wiki/Quadratic_residue#Prime_or_prime_power_modulus)) if they exist, which can be checked by squaring and comparing with *c*.
    The two square roots *y* and *p - y* have different parities because *p* is odd and *y ≠ 0* (the curve has prime order, so it has no point with Y coordinate 0).

[^out-of-range]: **Why are these checks needed?**\
    If the random number generator works and the implementation is correct, both *d* in *SecKeyGen* and *k* in *Sign* are uniformly random 521-bit integers (for *k*, given uniform outputs of *xSHA256*).
    Such an integer is zero or at least *n* with probability below *2<sup>-262</sup>*, because *n* is close to *2<sup>521</sup>*, so the checks never fail in normal operation.
    They protect against failures of the random number generator and against mistakes in the implementation, e.g., a buffer for the random bytes or for the output of *xSHA256* that is never written and thus remains zero-initialized.
    Implementations should therefore keep the checks.
    Finding inputs for which the check on *k* fails is infeasible, so there is no test vector in which it fails.

[^cost-of-hashing]: **How many calls of the hash functions does signing take?**\
    For 32-byte messages, deriving the mask and the nonce takes 9 calls of the SHA256 compression function, or 2 calls of the Keccak-f[1600] permutation if *xSHA256* is replaced by cSHAKE128 (see [Alternative Signing](#alternative-signing)).
    These numbers assume that the state after processing the first block, which depends only on the tag, is precomputed for every tag.
    The 9 calls also assume that *xSHA256* processes the common prefix of its inputs only once for all counter values; otherwise, it takes 15 calls.

[^message-size]: **Why is the message length limited, and how should large messages be handled?**\
    The signature scheme accepts byte strings of arbitrary size as input messages, except that the default signing algorithm accepts only messages shorter than *2<sup>32</sup> - 132* bytes (about 4 GiB), because *xSHA256* encodes the length of its input in 4 bytes.
    Pre-hashing is recommended for performance reasons in applications that deal with large messages.
    Without pre-hashing, the signing algorithm hashes the message twice, one pass after the other, so the full message must be available throughout signing.

[^mask]: **Why is the secret key masked with a hash of the auxiliary random data?**\
    As in [BIP340](bip-0340.mediawiki), the auxiliary random data *a* is hashed as a precaution against randomness that is correlated with the secret key.
    The result is xored with the secret key rather than hashed together with it, so that no operation of the hash function processes the secret key itself.

    If *a* is fresh and secret, every value that the hash function computes from the secret key also depends on *a*, so no such value can be predicted from the secret key and known inputs.
    This prevents first-order side-channel attacks such as differential power analysis, which correlate the traces of many signatures with a value that is predicted from known inputs and a guess of a part of the secret key.
    It prevents neither second-order attacks, which combine values that depend on *mask* with values that depend on the masked key *t*, nor attacks that need only a single trace.

[^mask-pubkey]: **Why is the public key an input of the mask derivation?**\
    There are two reasons:

    - *Interaction with key generation.* Suppose the mask were derived only from *a*, and the secret key were generated from the low 521 bits of *xSHA256<sub>secp521r1-schnorr/aux</sub>(seed, 66)*. If the signer then set *a = seed*, all but the first 7 bits of the masked key *t* would be zero. The nonce could thus be guessed, and a single signature would reveal the secret key. With *point_to_bytes(P)* in the input, this can only happen if the key generation takes its own public key as an input, which is infeasible.
    - *Second-order side-channel attacks.* This reason applies to *xSHA256*, but not to cSHAKE128. SHA256 adds its chaining input to the result of every compression. If the input were only *a*, then *a* and the counter would be processed in the same compression, whose chaining input is the public tag state. Every word of the mask would then be the sum of a secret value and a public constant, and a second-order attack could learn individual bits of the secret key from the carries. With the 66-byte public key after *a*, all of *a* is processed in the first compression, and every output of *xSHA256* is computed from a chaining input that depends on *a*.

[^mask-message]: **Why is the message not an input of the mask derivation?**\
    If the mask depended on the message and *a* were predictable, the mask would be a known value that changes with every message.
    The xor of this value with the secret key would be a target for differential power analysis.

[^nonce-pubkey]: **Why is the public key also an input of the nonce derivation?**\
    As in [BIP340](bip-0340.mediawiki), this protects signers whose public key is computed incorrectly or maliciously, for example, because it is supplied by the caller for performance reasons.
    Two signatures with the same nonce for the same message but different public keys [would reveal the secret key](https://moderncrypto.org/mail-archive/curves/2020/001012.html).

    The mask depends on the public key as well, but if *a* is predictable, relying on this would require that the mask derivation is collision-resistant.
    Hashing the public key together with the masked key, which is secret, avoids this requirement.

[^nonce-dpa]: **What could be done to improve the resistance against differential power analysis?**\
    For example, a salt, i.e., further output of the mask derivation, could be hashed before the masked key *t*.
    Without a salt, as in [BIP340](bip-0340.mediawiki), the first words of *t* are combined with values that are derived from the public tag state, which gives a second-order attack more information than the Hamming weights of *t*.
    This improvement was not considered valuable enough to justify the additional calls of the compression function or the permutation that a salt costs with cSHAKE128 and, unless it is short, with *xSHA256*.

[^nonce-range]: **Why is *k* not reduced modulo *n*?**\
    [BIP340](bip-0340.mediawiki) reduces the nonce modulo *n*, but here this is unnecessary because *k* is never out of range in practice.
    Unlike with a reduction, the resulting *k* is exactly uniform in the range *1..n-1*, given uniform outputs of *xSHA256*.

[^verify-after-sign]: **Why is the signature verified before it is returned?**\
    Verifying the signature before it leaves the signer detects computation errors, whether they are random or provoked by an attacker.
    This prevents publishing invalid signatures, which may leak information about the secret key.
    The default algorithm performs this check.
    Alternative signing implementations may omit it if the cost is prohibitive, in which case they forgo this protection.

[^aux-rand-alternatives]: **What if randomness is expensive or not available?**\
    Using 32 bytes of randomness is optimal.
    If obtaining randomness is expensive, 16 random bytes can be padded with 16 null bytes to obtain a 32-byte array.
    If randomness is not available at all at signing time, a simple counter wide enough to not repeat in practice (e.g., 64 bits or wider) and padded with null bytes to a 32-byte array can be used, or even the constant array with 32 null bytes.
    Using any non-repeating value increases protection against [fault injection attacks](https://moderncrypto.org/mail-archive/curves/2017/000925.html).

    However, masking protects against other side-channel attacks only if *a* is unpredictable.
    If *a* is a counter, the attacker knows the mask, which changes with every signature, and the xor of the mask with the secret key is a target for differential power analysis.
    If *a* is constant, the masked key is constant as well, and the protection is that of a deterministic nonce.

[^cxof-alternatives]: **Why may signers use another cXOF?**\
    *xSHA256* requires no primitive other than SHA256, which every signer needs for the challenge hash.
    cSHAKE128 is an extendable-output function by design, which makes it the simpler choice for signers that implement Keccak anyway.
    The costs of *xSHA256* and cSHAKE128 are given in another footnote.[^cost-of-hashing]

    Signing requires of a cXOF that its functions for different names behave like independent random oracles.
    The nonce is then indistinguishable from uniformly random bytes for an attacker who does not know the secret key, whether or not the auxiliary random data is secret.
    *xSHA256* meets this requirement,[^xsha256-security] and so do cSHAKE128 and SHAKE128 with the tag encoded in the input,[^shake] because the sponge construction is indifferentiable from a random oracle [[BDPV08](https://keccak.team/files/SpongeIndifferentiability.pdf)].

    Allowing this choice does not harm interoperability, because verifiers cannot distinguish nonces derived with different functions.
    It is also safe to use *xSHA256*, cSHAKE128, and SHAKE128 with the same secret key, because they give independent nonces, even for the same message and the same auxiliary random data.

[^cshake]: **Why cSHAKE128?**\
    cSHAKE128 is standardized and provides exactly the interface of *xSHA256*, so no further construction is needed.
    Its capacity of 256 bits matches the target security level of 128 bits.
    The first 168-byte block of its padded input depends only on the tag (for tags as short as those in this document), so the state after processing it can be precomputed, like the tag state of a tagged hash.

    However, many cryptographic libraries provide SHAKE128 but not cSHAKE128, and cSHAKE128 cannot be computed with an interface for SHAKE128, because the padding differs.
    This is why SHAKE128 is mentioned as a fallback.

[^shake]: **Why is the tag encoded in this way for SHAKE128?**\
    SHAKE128 has no customization string, so the tag must be encoded in the input.
    The encoding starts with the length of the tag, so different pairs of *tag* and *x* give different inputs of SHAKE128.
    The tag is padded to a full block of 168 bytes, so the state after processing it can be precomputed, and the cost is the same as with cSHAKE128.

[^challenge-range]: **Why is *e* not reduced modulo *n*?**\
    In contrast to [BIP340](bip-0340.mediawiki), *e* is always less than *n*, because it is encoded by 32 bytes and thus less than *2<sup>256</sup>*.

[^batch-randomizers]: **Why do 128-bit randomizers suffice?**\
    Let *a<sub>1</sub> = 1*, and let *D<sub>i</sub> = s<sub>i</sub>⋅G - R<sub>i</sub> - e<sub>i</sub>⋅P<sub>i</sub>*, which is the point at infinity if and only if signature *i* is valid.
    *BatchVerify* succeeds if and only if *a<sub>1</sub>⋅D<sub>1</sub> + ... + a<sub>u</sub>⋅D<sub>u</sub>* is the point at infinity.
    If signature 1 is the only invalid signature, this sum is *D<sub>1</sub>*, and *BatchVerify* fails.
    Otherwise, some signature *j ≥ 2* is invalid.
    Then *D<sub>j</sub>* has order *n*, so for any values of the other randomizers, at most one value of *a<sub>j</sub>* in the range *0..n-1* makes the sum the point at infinity.
    Since *a<sub>j</sub>* is uniformly random in the range *0..2<sup>128</sup>-1*, *BatchVerify* succeeds with probability at most *2<sup>-128</sup>*.
    The randomizers are derived from the inputs, so an attacker can try many inputs, but every attempt succeeds with probability at most *2<sup>-128</sup>* (if *seed_hash* and the CSPRNG behave like random functions).
    This matches the target security level of 128 bits.

    Longer randomizers would make batch verification slower without any benefit.
    With 128-bit randomizers, the scalars *a<sub>i</sub>* of the points *R<sub>i</sub>* have 128 bits, and the scalars *a<sub>i</sub>e<sub>i</sub>* of the points *P<sub>i</sub>* have at most 384 bits, rather than 521 bits each.
    The batch verification of Ed25519 also uses 128-bit randomizers [[BDLSY11](https://ed25519.cr.yp.to/ed25519-20110926.pdf)].

[^batch-seed]: **Why does the seed depend on the lengths of the messages?**\
    The input of *seed_hash* must determine all inputs of the algorithm, so that different inputs give independent randomizers.
    Public keys and signatures have a fixed length, but messages do not, so the concatenation of the messages would not determine them: for example, the messages *0x01* and *0x0203* have the same concatenation as the messages *0x0102* and *0x03*.
    An attacker could then choose among several inputs after learning the randomizers that they share, which the argument for the size of the randomizers does not cover.[^batch-randomizers]
    With the length of every message in front of it, the input of *seed_hash* can be split into public keys, signatures, and messages in only one way.
