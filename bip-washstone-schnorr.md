```
  BIP: ?
  Title: Schnorr Signatures over secp160k1 and secp192k1
  Authors: Washstone contributors (AI-assisted: Claude)
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0
```

> **Warning: unaudited, AI-generated cryptography.** This draft, its reference code and its test
> vectors were written by an AI model (Claude) and have not been reviewed by a cryptographer.
> The curves are **deliberately weak**. Nothing here is a recommendation to protect value with them.
> Independent scrutiny is required before any other use.

## Abstract

This document specifies Schnorr signatures over the SECG Koblitz curves secp160k1 and secp192k1. The scheme follows [BIP340](bip-0340.mediawiki)'s shape, with these differences:

- **Compressed public keys.** Public keys are SEC1 compressed points (a 0x02 or 0x03 parity byte followed by the *x*-coordinate), not *x*-only keys.
- **Curve-sized fields.** Nonce *x*-coordinates and scalars use the byte lengths of each curve.
- **Per-curve tagged hash.** The challenge hash is domain-separated by curve.

| | secp160k1 | secp192k1 |
|---|---|---|
| Public key | 21 bytes | 25 bytes |
| Signature | 41 bytes | 48 bytes |

How these signatures are used in transactions (key lengths, sighash, validation cost) is specified separately in [bip-washstone-tapscript](bip-washstone-tapscript.md).

## Motivation

secp160k1 and secp192k1 are far weaker than secp256k1. A generic attack on their discrete logarithm costs about 2<sup>80</sup> and 2<sup>96</sup> group operations, against about 2<sup>128</sup> for secp256k1. That is the point: an output protected by one of these curves is a **canary**. If it is ever spent by someone other than its owner, that is concrete on-chain evidence that discrete-logarithm attacks have advanced, or that a better algorithm exists, well before secp256k1 is at risk.

A canary is a measurement, not a defence. A solve of a small curve by generic brute force does not by itself imply that secp256k1 is broken.

## Specification

The signing scheme is BIP340 with the changes described above. Where this document is silent, BIP340 applies with the curve parameters substituted.

### Curves

Both curves are of the form *y*<sup>2</sup> = *x*<sup>3</sup> + *b* over F<sub>p</sub> (*a* = 0) with cofactor 1. Parameters are from SEC 2: secp192k1 from version 2.0, and secp160k1 from version 1.0 (version 2.0 dropped it).

| | secp160k1 | secp192k1 |
|---|---|---|
| *p* | `FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFAC73` | `FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFEE37` |
| *b* | 7 | 3 |
| *G* (x) | `3B4C382CE37AA192A4019E763036F4F5DD4D7EBB` | `DB4FF10EC057E9AE26B07D0280B7F4341DA5D1B1EAE06C7D` |
| *G* (y) | `938CF935318FDCED6BC28286531733C3F03C4FEE` | `9B2F2F6D9C5628A7844163D015BE86344082AA88D95E2F9D` |
| *n* | `0100000000000000000001B8FA16DFAB9ACA16B6B3` | `FFFFFFFFFFFFFFFFFFFFFFFE26F2FC170F69466A74DEFD8D` |
| Field element (*L*) | 20 bytes | 24 bytes |
| Scalar (*M*) | 21 bytes | 24 bytes |

Both primes satisfy *p* ≡ 3 (mod 4), so `lift_x` computes square roots as *v*<sup>(*p*+1)/4</sup>.

### Notation

- *L* and *M* are the field-element and scalar byte lengths in the table above.
- `bytes(x)` and `int(x)` are big-endian conversions; `bytes(x)` is *L* bytes for field elements and *M* bytes for scalars.
- `has_even_y(P)` is true iff the *y*-coordinate of *P* is even.
- `lift_x(x)` returns the point with *x*-coordinate *x* and even *y*, or fails if *x* ≥ *p* or no such point exists.
- `hash_tag(m)` is SHA256(`tag` || `tag` || m) where `tag` = SHA256(`"WASHSTONE/"` || *curve name* || `"/challenge"`), for example `SHA256("WASHSTONE/secp160k1/challenge")`.

### Public key generation

Input: secret key *d*, an integer in [1, *n* - 1].

1. *P* = *d*⋅*G*.
2. The public key is `bytes(0x02 + (int(y(P)) mod 2))` || `bytes(x(P))`, that is *L* + 1 bytes: 0x02 for even *y*, 0x03 for odd *y*.

### Signing (informative)

Signing is not consensus-critical and is not standardised here. A conforming signature is produced as follows. Input: secret key *d*, 32-byte message *m*, and a fresh uniformly random nonce *k*' in [1, *n* - 1] (nonce generation is the signer's responsibility; reuse of a nonce reveals the secret key).

1. *R* = *k*'⋅*G*. Let *k* = *k*' if `has_even_y(R)`, otherwise *k* = *n* - *k*' (and replace *R* by its negation, which has even *y*).
2. *e* = int(`hash_tag`(`bytes(x(R))` || *pk* || *m*)) mod *n*, where *pk* is the compressed public key.
3. *s* = (*k* + *e*⋅*d*) mod *n*.
4. The signature is `bytes(x(R))` || `bytes(s)`, which is *L* + *M* bytes.

### Verification

Input: public key *pk* (*L* + 1 bytes), message *m* (32 bytes), signature *sig* (*L* + *M* bytes).

1. Fail if *sig* is not *L* + *M* bytes or *m* is not 32 bytes.
2. Parse *pk*: fail unless its first byte is 0x02 or 0x03 and its remaining bytes are an *x*-coordinate for which `lift_x` succeeds. Let *P* be the point with that *x* whose *y* parity matches the first byte.
3. Let *r* = int(*sig*[0:*L*]). Fail if *r* ≥ *p*. Let *s* = int(*sig*[*L*:*L*+*M*]). Fail if *s* ≥ *n*.
4. *e* = int(`hash_tag`(*sig*[0:*L*] || *pk* || *m*)) mod *n*, where *pk* is the encoded key from the input.
5. *R* = *s*⋅*G* - *e*⋅*P*.
6. Fail if *R* is the point at infinity, or `has_even_y(R)` is false, or *x*(*R*) ≠ *r*.
7. Otherwise succeed.

## Rationale

**Compressed keys, not *x*-only.** BIP342 treats a public key of any length other than 0 or 32 as an unknown type. An *x*-only key on these curves would be 20 or 24 bytes, which is a legal future choice but easy to confuse with a truncated 32-byte key. A parity byte keeps the sizes (21 and 25) distinct and means signers never need to negate the secret key.

**Even-*y* nonce point.** As in BIP340, the nonce point is encoded by its *x*-coordinate only, so verification requires a canonical *y*. This costs the signer one conditional negation and saves one byte.

**Per-curve tagged hash.** Domain separation by curve name prevents a signature or challenge on one curve from being replayed on the other, even though they share a hash function.

**Reducing a 256-bit hash mod *n*.** The challenge is a 256-bit SHA-256 output reduced modulo *n*. For secp160k1 (*n* ≈ 2<sup>160</sup>) and secp192k1 (*n* ≈ 2<sup>192</sup>) the resulting bias is negligible.

**Not constant time.** Verification handles only public data, so the reference verifier makes no constant-time claims. A signer implementation must be constant time with respect to the secret key and nonce.

**No batch verification.** Batch verification is not specified. These curves are meant for rare canary spends, not bulk validation.

## Test vectors and reference implementation

The directory [`bip-washstone-schnorr`](bip-washstone-schnorr) contains:

- `reference.py`: a small, slow, independent Python reference. It is unaudited.
- `gen_vectors.py`: deterministic vector generator, writing `test-vectors.csv`.
- `test-vectors.csv`: 140 vectors, 52 valid and 88 invalid, covering tampered signatures and keys, wrong message length, malformed encodings (prefix, size, *x* ≥ *p*, *x* not on the curve), *s* = *n*, *r* = *p*, zero values, and an odd-*y* nonce point.
- `fuzz_diff.py`: randomized differential vectors whose expected result comes from the reference.
- `openssl_check.py`: checks the reference's curve parameters and point arithmetic against OpenSSL keys and ECDSA signatures on both curves.

A C++ verifier is in [`src/washstone`](https://github.com/bitcoin-washstone/bitcoin/tree/secp160k1-secp192k1/src/washstone) of the Washstone Bitcoin Core branch. It agrees with the reference on all vectors and on 3,000 randomized cases (0 mismatches).

## Copyright

This document is released under CC0-1.0 (public domain dedication). The reference code is released into the public domain under the Unlicense.
