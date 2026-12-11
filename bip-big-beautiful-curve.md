```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: The Big Beautiful Curve
  Authors: shocknet-justin <justin@shock.network>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Version: 0.3.0
  Requires: 141, 341, 342, 350
```

## Abstract

This document specifies Schnorr signatures on a 512-bit elliptic curve, nicknamed **The Big Beautiful Curve**, and one new output type that uses them: SegWit version 3 with a 32-byte script hash.

The curve is `y² = x³ + 7` over the integers modulo `p = 2^512 − 314258493`. It is the 512-bit candidate published as Finney-512 in Olaoluwa Osuntokun's [`finneycurves`](https://github.com/Roasbeef/finneycurves) repository.[^finney512] That curve is a candidate, not a finalized standard, and this draft is intended as a starting point for a low-surface-area, curve-upgrade-only addition. Scripts in the new output type run under the Tapscript rules of BIP 342, so timelocks, hashlocks, and multisignature policies work as they do today, with 64-byte keys on the new curve in place of secp256k1 keys.

## Copyright

This document is licensed under the 2-clause BSD license.

## Motivation

Bitcoin signatures use secp256k1. The best published attacks on its discrete logarithm take about `2^128` steps, the square root of the group size, which is why it is described as having 128-bit security.

In early December 2026, speculation circulated that an unpublished classical attack on elliptic-curve discrete logarithms reduces an N-bit curve from N/2 bits of security to N/3 bits, which would leave 256-bit curves like secp256k1 at about 85 bits (`256 / 3`). John D. Cook summarized that speculation and its implications for 256- and 384-bit curves, noting Justin Drake's concurrent warning to large holders.[^cook] No algorithm or proof has been published, and a public review of candidate attack methods found none that reaches that complexity.[^olejnik]

This proposal does not claim the attack exists. It is a starting point for a minimal, low-surface-area curve upgrade—giving users who want to hedge against the 85-bit concern a way to move coins to a larger curve without changing anything for users who stay on secp256k1.

If an attack's cost scales with the curve's size the way the cube-root guess does, a 512-bit curve keeps about 170 bits of security, well above secp256k1's original 128-bit target. Under the square-root estimate it keeps about 256 bits.

The proposal changes only the curve. Hash functions, the script language, and the signature-digest rules are reused from existing deployed BIPs. Quantum computers are out of scope; this curve gives no protection against them, and defenses against them belong in separate proposals.

## Specification

### Conventions

* `||` is byte-string concatenation, and `x[i:j]` is bytes `i` (inclusive) through `j` (exclusive) of `x`.
* `bytes64(x)` is the 64-byte big-endian encoding of an integer `0 ≤ x < 2^512`.
* `int(b)` is the unsigned integer whose big-endian encoding is `b`.
* Field elements and scalars are 64 bytes.

### Curve

The curve is `y² = x³ + 7` over the integers modulo `p`, with base point `G` of prime order `n`. The cofactor is 1.

* `p = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed44cbc3`
* `n = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077`
* `x(G) = 0x2`
* `y(G) = 0x53bc462c8af1c5d62098452ac975a06c798d8c3dd42a932a2d374c5aad56c4b98fa5d711260d7e512638b64251cf3b6fca419413c12543cbdcc79b77896b4de2`

`p ≡ 3 (mod 4)`, so square roots take one exponentiation. Neither `x = 0` nor `x = 1` is on the curve, so `x = 2` is the smallest valid x-coordinate. `y(G)` is even.

### Keys

A secret key is an integer `d` with `1 ≤ d ≤ n − 1`. Its public key is `bytes64(x(d⋅G))`, 64 bytes. A public key names the curve point with that x-coordinate and an even y-coordinate.

`lift_x(x)` returns that point, or fails:

* Fail if `x ≥ p`.
* Let `c = (x³ + 7) mod p` and `y = c^((p + 1) / 4) mod p`.
* Fail if `y² mod p ≠ c`.
* Return `(x, y)` if `y` is even, otherwise `(x, p − y)`.

A 64-byte string `P` is a valid public key only if `lift_x(int(P))` succeeds.

### Tagged hashes

* `hash512_tag(x) = SHA512(SHA512(tag) || SHA512(tag) || x)`, 64 bytes.
* `hash256_tag(x) = SHA256(SHA256(tag) || SHA256(tag) || x)`, 32 bytes.

`tag` is the UTF-8 encoding of the tag name. Every tag defined here begins with `Finney512/`.

### Signatures

The scheme is BIP 340 with every size doubled and SHA-512 in place of SHA-256. A signature is 128 bytes: `bytes64(x(R)) || bytes64(s)`. The message `m` is a byte string of any length.

To sign `m` with secret key `d` and 64 bytes of auxiliary data `a`:

* Fail if `d` is not in `1..n−1`.
* Let `Q = d⋅G` and `P = bytes64(x(Q))`. Replace `d` with `n − d` if `y(Q)` is odd.
* Let `t` be the byte-wise XOR of `bytes64(d)` and `hash512_Finney512/aux(a)`.
* Let `k' = int(hash512_Finney512/nonce(t || P || m)) mod n`. Fail if `k' = 0`.
* Let `R = k'⋅G`. Let `k = k'` if `y(R)` is even, otherwise `n − k'`.
* Let `e = int(hash512_Finney512/challenge(bytes64(x(R)) || P || m)) mod n`.
* Let `sig = bytes64(x(R)) || bytes64((k + e⋅d) mod n)`.
* Fail if `Verify(P, m, sig)` fails. This catches computation faults that could leak the key.
* Return `sig`.

`a` should be fresh randomness. If none is available, 64 zero bytes may be used, as in BIP 340. Reducing a 512-bit hash modulo `n` adds no meaningful bias, because `2^512 − n` is below `2^257`.

`Verify(P, m, sig)` succeeds only if no step below fails:

* Fail if `P` is not 64 bytes or `sig` is not 128 bytes.
* Let `Q = lift_x(int(P))`. Fail if that fails.
* Let `r = int(sig[0:64])` and `s = int(sig[64:128])`. Fail if `r ≥ p` or `s ≥ n`.
* Let `e = int(hash512_Finney512/challenge(sig[0:64] || P || m)) mod n`.
* Let `R = s⋅G − e⋅Q`.
* Fail if `R` is the point at infinity, if `y(R)` is odd, or if `x(R) ≠ r`.

Batch verification works the same way as in BIP 340, with these sizes and tags.

### Output type

The output is a native SegWit version 3 output with a 32-byte witness program:

* `program = hash256_Finney512/Script(witnessScript)`
* `scriptPubKey = OP_3 0x20 program`, which is `0x53 0x20` followed by the 32 bytes.

Addresses use Bech32m (BIP 350). Witness version 3 is encoded as the character `r`, so mainnet addresses start with `bc1r` and are 62 characters long.

A single-key output is a script output whose script is `<64-byte public key> OP_CHECKSIG`.

Version 3 outputs whose program is not 32 bytes have no meaning under this proposal; they stay spendable by anyone, so later soft forks can use them. A version 3 program wrapped in P2SH also has no meaning, and wallets must not create one.

### Spending rules

These rules apply when an input spends a native version 3 output with a 32-byte program:

* If the witness has at least two elements and the first byte of the last element is `0x50`, the last element is the annex. Remove it, and handle it as BIP 341 does: the signature digest covers it, and no other rule reads it. Wallets should not include an annex until a soft fork gives it a meaning.
* Fail if the witness stack is now empty.
* Remove the last element and call it `witnessScript`.
* Fail if `hash256_Finney512/Script(witnessScript)` is not the program.
* Run `witnessScript` under the Tapscript rules of BIP 342, with the remaining witness elements as the initial stack, with the changes below. Tapscript rules include `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`, `OP_CHECKSIGADD`, `OP_SUCCESSx`, consensus `MINIMALIF`, the stack limits, and the absence of `OP_CHECKMULTISIG`.

#### Changes to Tapscript

**Public keys.** In `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD`, the public key's length decides how it is treated:

| Length | Meaning |
|---|---|
| 0 | Script fails, as in BIP 342 |
| 32, 33, or 65 | Script fails. These are secp256k1 key lengths. |
| 64 | A public key on this curve |
| Any other | An unknown key type, which BIP 342 treats as a successful check. Reserved for future soft forks. |

**Signatures.** For a 64-byte key, an empty signature behaves as in BIP 342. A non-empty signature `sig` is checked like this:

* If `sig` is 128 bytes, the hash type is `0x00` and the signature is `sig`.
* If `sig` is 129 bytes, the hash type is `sig[128]` and the signature is `sig[0:128]`. Fail if the hash type is `0x00`.
* Fail for any other length.
* Fail if `Verify(key, digest(hash type), signature)` fails.

**Signature digest.** `digest(hash_type) = hash256_Finney512/Sighash(0x00 || SigMsg(hash_type, 1) || ext)`.

`SigMsg` is the BIP 341 function, unchanged. That includes its hash-type rules, its SHA-256 sub-hashes, and its `spend_type` of `2` plus 1 if an annex is present. `ext` is the BIP 342 extension, with the script hash in place of the tapleaf hash:

* `program` (32 bytes).
* `key_version` (1 byte): `0x00`.
* `codesep_pos` (4 bytes, little-endian): the position of the last executed `OP_CODESEPARATOR`, or `0xffffffff` if none was executed.

**Signature budget.** BIP 342's validation budget applies with one number changed. The budget starts at the serialized size of the input's witness plus 190, and each signature check with a non-empty signature subtracts 190 instead of 50. The script fails if the budget goes below zero.

## Rationale

### Why this curve

The curve comes from a published rule that leaves no constants to choose once the size is fixed. The rule scans `p = 2^512 − c` for increasing `c`, and stops when `p` is prime, `p ≡ 7 (mod 12)`, `y² = x³ + 7` has a 512-bit prime number of points, and the quadratic twist has 3 times a prime number of points. The first value that passes is `c = 314258493`.

It keeps the properties secp256k1 implementations rely on:

* The same equation, `y² = x³ + 7`, and a cofactor of 1.
* Reduction modulo `p` is a multiply by the 29-bit constant `314258493`.
* The same speedup secp256k1 uses: `(x, y) → (β⋅x, y)` equals multiplication by `λ`, which splits a 512-bit scalar into two halves below `2^256`. Here `β = 0x6e2d97a3412465768bd58d01498bca70c46da16f0793456bfcb09cef8d6bd8b7d0a9b41c4bc17716868276084804a246f4d83ff18b017f66924fa0af5853a859` and `λ = 0x7cff05120594f77deddfd9793d9cd4a313b88e2a274a43da68aff4ffd25221d7d0221b22cac5d3bb2afa1d29adb57751b452b1955d9e7cf9aa021a57fcd312bf`. Consensus does not depend on them.
* 512 bits fills eight 64-bit words exactly. NIST P-521 is 521 bits and has no such speedup.

The finneycurves project proves in Lean that `p` and `n` are prime, that the curve has exactly `n` points, and that the embedding degree is `n − 1`, the largest possible value. The embedding degree rules out pairing-based attacks. The project also checks these facts with PARI/GP. Other curves `y² = x³ + b` over the same field have small factors in their group orders, so every public key must be checked to be on this curve. `lift_x` does that.

The project's README says its main curve has had no outside review, and the 512-bit curve is newer than that one. Review by cryptographers outside the project is a precondition for activation.

### Why 512 bits and not 384

The same project's main curve is Finney-384. A 512-bit verification costs 1.8 to 2.0 times as much as a 384-bit one in the project's benchmarks, and the 384-bit arithmetic code has machine-checked proofs; the 512-bit code does not. Under the cube-root guess, though, a 384-bit curve keeps exactly 128 bits, the target secp256k1 was meant to meet, with no margin. 512 bits keeps about 170. This proposal pays the higher verification cost for that margin.

This curve has the same structure as secp256k1: the same equation and the same kind of endomorphism. It hedges against an attack whose cost grows with the size of the curve. It does not hedge against an attack on that structure itself.

### Why a new witness version

A 64-byte key could be added to Taproot scripts as a new key type, but every Taproot output also has a key path through a secp256k1 key, and an attacker who can break secp256k1 can spend through that key path. A new witness version keeps secp256k1 out of the output entirely.

BIP 360 (Pay-to-Merkle-Root, draft, SegWit version 2) removes the key path. This proposal could instead be a new key type inside BIP 360 outputs. It doesn't, so it can be judged on its own and doesn't depend on activation of a proposal with a different motivation. It uses version 3 so that version 2 stays free for BIP 360.

### Why one output type

A key-hash output in the style of P2WPKH would save 2 bytes per spend compared to the script `<key> OP_CHECKSIG`. One output type keeps the consensus rules to a single path. Every output also looks the same until spent, so single-key and multi-party outputs can't be told apart on chain.

Storing a hash rather than the key is required anyway: a witness program can be at most 40 bytes, and a key on this curve is 64. A side effect is that the key stays hidden until the output is spent.

### Why the hashes stay SHA-256

The concern behind this proposal is the curve, not the hash functions. The witness program, the `SigMsg` sub-hashes, and the final digest are SHA-256, as in Taproot. The signed digest is 32 bytes, as in Taproot. The reference code matches the BIP 341 test vectors for `SigMsg` and the final digest.

SHA-512 appears only inside the signature scheme. The nonce and challenge must be as wide as a 512-bit scalar.

All tags begin with `Finney512/` so these hashes can't be confused with BIP 340 or BIP 341 hashes. The prefix names the curve rather than the BIP so that it survives any change to the BIP's title.

### Cost

Spending a single-key output takes 197 witness bytes, which is 361 weight units for the whole input. A Taproot key-path spend takes 230 weight units, and P2WPKH takes 272.

| Input | Witness bytes | Input weight | Relative to Taproot |
|---|---:|---:|---:|
| Taproot key path | 66 | 230 | 1.00 |
| P2WPKH | 108 | 272 | 1.18 |
| This proposal, one key | 197 | 361 | 1.57 |

Same-machine benchmarks on an AMD Ryzen 9 7945HX (Linux x86_64) comparing `libsecp256k1` (C with x86_64 assembly, GCC 15.2 `-O2`) against `finneycurves` (pure Go 1.24.5, no assembly):

| Curve / Implementation | Sign | Parse key | Verify (pre-parsed) | Total verify | vs `libsecp256k1` |
|---|---:|---:|---:|---:|---:|
| `secp256k1` (`libsecp256k1`, C + asm) | 12.4 µs | *(included)* | *(included)* | 26.9 µs | 1.0× |
| `Finney-384` (`finneycurves`, pure Go) | 48.5 µs | 6.5 µs | 77.9 µs | 84.4 µs | 3.1× |
| `Finney-512` (`finneycurves`, pure Go) | 89.8 µs | 13.5 µs | 143.7 µs | 157.2 µs | 5.8× |

`libsecp256k1`'s `schnorrsig_verify` benchmark includes `xonly_pubkey_parse`, so the apples-to-apples total for `finneycurves` is `ParsePublicKey + SchnorrVerify`. Because the `finneycurves` numbers are pure Go without assembly, 5.8× is a conservative upper bound; a C/assembly implementation is expected to narrow the gap.

BIP 342 charges 50 budget units per signature check, capping a 4,000,000-weight block at ~80,000 checks (~2.15 s single-threaded at 26.9 µs). This proposal charges 190 budget units per signature check. Each distinct key and signature in a script adds at least 194 witness bytes (65-byte key push + 129-byte signature push), so ordinary single-key and multisig scripts never exhaust the budget, while scripts that reuse keys or signatures are capped at ~21,050 checks per block (~3.31 s single-threaded in pure Go).

### Lightning

Scripts get `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`, and hashlocks, so Lightning's commitment and HTLC outputs can be built from them. The current Lightning scripts can't be used unchanged: they use `OP_CHECKMULTISIG`, which Tapscript removed, and would need to be rewritten with `OP_CHECKSIGADD`, as Taproot channels already did. No MuSig2 key aggregation is defined for this curve, so a two-party output reveals two keys and two signatures when spent, roughly 390 witness bytes.

### Out of scope

* Quantum resistance.
* Key aggregation, threshold signing, key derivation, descriptors, and PSBT fields. These are wallet standards and can be written separately.
* The activation mechanism and relay policy.

## Backward compatibility

This is a soft fork. Nodes that don't upgrade treat version 3 outputs as spendable by anyone and keep following the chain. Existing outputs are unchanged. Moving coins to this curve means spending them to a version 3 output. Wallets that follow BIP 350 can already send to `bc1r` addresses.

## Reference implementation and test vectors

`bip-big-beautiful-curve/reference.py` implements the curve, signing, verification, the output program, the signature digest, and addresses. Its digest code reproduces all seven key-path `sigMsg` and `sigHash` values in BIP 341's `wallet-test-vectors.json`. It does not execute scripts or enforce the signature budget. A consensus implementation is required before this proposal can be considered complete.

`bip-big-beautiful-curve/vectors.json` is generated by that script and contains:

* Signature cases: one valid signature, made with a key whose point has an odd y-coordinate, and seven invalid ones: a flipped byte, `r = p`, `s = n`, a nonce point with odd y, and public keys at `x = 0`, `x = 1`, and `x = p`.
* Spend cases: a single-key spend with hash type `0x00` (a 128-byte signature), the same with `SIGHASH_ANYONECANPAY | SIGHASH_SINGLE` (a 129-byte signature), and a script with a 144-block relative timelock. Each case gives the transaction, the script, the program, the address, the digest, and the witness.

The curve parameters are taken from Olaoluwa Osuntokun's [`Roasbeef/finneycurves`](https://github.com/Roasbeef/finneycurves) repository at commit `41a059df945280752bc9578a394bfcdfa5e3d534` ([`secp512k1-candidate.md`](https://github.com/Roasbeef/finneycurves/blob/41a059df945280752bc9578a394bfcdfa5e3d534/docs/wiki/curves/secp512k1-candidate.md)).

## Changelog

* 0.3.0 (2026-12-11): Reduced the outputs to one 32-byte script-hash type. Reused BIP 341's signature digest and SHA-256 hashes, keeping SHA-512 only inside the signature scheme. Renamed the tags to `Finney512/`. Rejected secp256k1 key lengths in scripts. Set the signature budget charge at 190 based on same-machine benchmarks against `libsecp256k1`. Added invalid-signature vectors. Cited John D. Cook and `Roasbeef/finneycurves` directly.
* 0.2.0 (2026-12-11): Added script outputs, a signature budget, and batch verification.
* 0.1.0 (2026-12-11): Initial draft.

[^finney512]: Olaoluwa Osuntokun (`Roasbeef`), "512-bit candidate (c = 314,258,493)", `finneycurves`, commit `41a059df945280752bc9578a394bfcdfa5e3d534`, <https://github.com/Roasbeef/finneycurves/blob/41a059df945280752bc9578a394bfcdfa5e3d534/docs/wiki/curves/secp512k1-candidate.md>.
[^cook]: John D. Cook, "Cryptography rumors are getting more specific", 5 December 2026, <https://www.johndcook.com/blog/2026/12/05/dlp-attack/>.
[^olejnik]: "Researcher Finds No Public secp256k1 Attack at 2⁸⁰–2⁸⁵ Complexity", TokenPost, 6 December 2026, <https://www.tokenpost.com/news/technology/70146>.
