```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: secp160k1 and secp192k1 Canary Keys in Tapscript
  Authors: Washstone contributors (AI-assisted: Claude)
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0
  Requires: 341, 342, washstone-schnorr
```

> **Warning: unaudited, AI-generated cryptography.** This draft and its reference implementation were
> written by an AI model (Claude) and have not been reviewed by a cryptographer or by Bitcoin Core
> reviewers. The curves are **deliberately weak**. Independent scrutiny is required before any use
> beyond experimentation.

## Abstract

This document gives meaning to two public key lengths that BIP342 tapscript (leaf version 0xc0) currently treats as unknown key types: 21-byte keys become secp160k1 Schnorr keys and 25-byte keys become secp192k1 Schnorr keys ([bip-washstone-schnorr](bip-washstone-schnorr.md)).

`OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD` verify signatures for these keys, and each check is charged five times the usual validation weight.

It also fixes one canonical **bounty** public key per curve. Anyone can fund an output locked to such a key, and whoever solves the key's discrete logarithm can spend it.

No new opcodes, leaf versions, or output types are introduced. The rules apply wherever tapscript runs: P2TR (BIP341) script paths and P2MR (BIP360) leaves.

## Motivation

Weak curves make useful **canaries**. An output protected by secp160k1 or secp192k1 should fall to discrete-logarithm attacks long before one protected by secp256k1. If a canary is spent by anyone other than its owner, that is concrete, verifiable, on-chain evidence that the security margin is shrinking, and a reason to begin migration to larger-curve or hash-based signature schemes.

There are two uses, both enabled by this one change:

- **Personal canaries.** Nothing stops a user from choosing weak cryptography for their own coins. A leaf that checks a weak-curve signature, beside real leaves in the same script tree, is a tripwire.
- **Public bounties.** A single well-known output funded by anyone is a standing reward for breaking a curve. The larger the balance, the larger the prize.

A canary is a measurement, not a defence. It signals attacker capability against *small* curves, which may or may not carry over to secp256k1.

BIP342 anticipated this kind of upgrade: a public key that is neither empty nor 32 bytes is "of an *unknown public key type*", and unknown types "allow adding new signature validation rules through softforks."

## Specification

This proposal modifies the rules of BIP342 for leaf version 0xc0 only.

### Key types

In `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD`:

| Public key length | Key type |
|---|---|
| 0 | script fails (unchanged) |
| 32 | BIP340 secp256k1 *x*-only key (unchanged) |
| **21** | **secp160k1 key (this document)** |
| **25** | **secp192k1 key (this document)** |
| any other | unknown type, signature check succeeds (unchanged) |

A 21- or 25-byte public key is a SEC1 compressed point as defined in [bip-washstone-schnorr](bip-washstone-schnorr.md).

### Signature opcodes

For a 21- or 25-byte key, with the signature *sig* popped from the stack:

1. If *sig* is empty, the check is *invalid but not an error*: it behaves as in BIP342, so `OP_CHECKSIG` pushes an empty vector, `OP_CHECKSIGVERIFY` fails the script, and `OP_CHECKSIGADD` leaves the accumulator unchanged. No validation weight is charged.
2. Otherwise, charge the validation weight below. If the budget falls below zero, the script MUST fail.
3. *sig* MUST be *L* + *M* bytes (41 for secp160k1, 48 for secp192k1), optionally followed by one `hash_type` byte. If a `hash_type` byte is present, it MUST NOT be 0x00. Otherwise the script MUST fail.
4. The message is the BIP341 signature hash for a tapscript spend, computed exactly as for BIP342 `OP_CHECKSIG` (including `key_version` 0 in the signature message extension, and with `hash_type` 0x00 when no byte is present).
5. The signature MUST verify per [bip-washstone-schnorr](bip-washstone-schnorr.md) against the public key and that message. If it does not, the script MUST fail.

The behaviour of `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` after a successful check is unchanged.

### Validation weight

BIP342 limits signature checks by giving each tapscript input a budget of its serialized witness size plus 50, and charging 50 per executed non-empty signature. Each weak-curve check is charged **250**, that is five times the usual 50. The budget rule is otherwise unchanged.

Consequence: since the budget is the witness size plus 50, a script that performs one weak-curve check needs at least 200 bytes of witness. Spenders pad the witness when it is smaller.

### Public bounty keys

One bounty key is defined per curve (compressed, even *y*):

| Curve | Bounty public key |
|---|---|
| secp160k1 | `021337c0dec0ffee00ba5eba11deadc0de0ff1ce01` |
| secp192k1 | `021337c0dec0ffee00ba5eba11deadc0de0ff1ce005eed1e55` |

The canonical bounty output is a P2TR output whose internal key is the BIP341 NUMS point *H* (`50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, so there is no key-path spend) and whose script tree is a single leaf (version 0xc0):

```
<bounty public key> OP_CHECKSIG
```

Funding needs no new rule: anyone pays to the output. Claiming needs no new rule: whoever knows the private key signs an ordinary spend under the rules above.

**The keys are declared, not derived.** They are hand-picked, leetspeak-flavoured *x*-coordinates that lie on the curve. They were not generated from a private key and the authors do not know one, but that cannot be proven the way a hash-derived key could be. Implementations MUST NOT rely on "nobody knows the key" for anything. A provably unknown key (for example one derived by hashing a published string, or the smallest valid *x*) can be added as a further bounty.

## Rationale

**Key-length dispatch.** As in BIP340-style upgrades, dispatching on public key length needs no new opcode. Only the lengths 21 and 25 are claimed. They are not 32, so BIP340 keys are unaffected, and they are not 20 or 24, which an *x*-only encoding of these curves would use.

**Validation weight.** The multiplier is intended to keep the cost of validating a signature-heavy block at or below what BIP342 already permits. On one x86-64 machine at `-O2`, libsecp256k1's Schnorr verification took 24.5 µs, and the reference verifier took 83 µs for secp160k1 and 100 µs for secp192k1, a ratio of 3.4 to 4.1. A multiplier of 5 leaves margin. This is a placeholder: it must be re-measured on reference hardware, with an optimised verifier.

**Signature and sighash.** Reusing the BIP342 signature message and the `hash_type` byte convention means wallets and PSBT tooling need no new sighash logic.

**Applies to P2MR.** Because leaf version 0xc0 is unchanged, the same rule applies to P2MR leaves.

**One soft fork.** The bounty is not a separate mechanism. It needs only the curve verification above and a specification of the keys. This keeps the consensus surface to two curves.

## Backward compatibility

The change tightens BIP342: a signature check with a 21- or 25-byte public key currently always succeeds for any non-empty signature, and after activation succeeds only for a valid signature. It is a soft fork. Outputs that used these key lengths before activation were spendable by *anyone*, so no honest wallet should hold value under them. The rule is no different from any BIP342 unknown-key-type upgrade.

**Do not fund a canary or bounty output on any network where this change is not active.** Until activation, a 21- or 25-byte key is anyone-can-spend and a miner or relay can take the funds.

Standardness is unchanged: `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE` continues to make unknown key types non-standard until activation. Pre-activation nodes (and upgraded nodes before activation) treat these keys as unknown, so a non-upgraded miner can include invalid weak-curve spends that upgraded nodes will reject after activation.

## Deployment

No activation parameters are proposed. The reference implementation defines a buried deployment, `DEPLOYMENT_WASHSTONE`, that is active from genesis on regtest, never active on other networks, and overridable on regtest with `-testactivationheight=washstone@<height>`.

## Test vectors

Signature test vectors are in [`bip-washstone-schnorr/test-vectors.csv`](bip-washstone-schnorr/test-vectors.csv). End-to-end tapscript spends with real sighashes are covered by the reference implementation's functional test, `test/functional/feature_washstone.py`.

## Reference implementation

The `secp160k1-secp192k1` branch of [`bitcoin-washstone/bitcoin`](https://github.com/bitcoin-washstone/bitcoin/tree/secp160k1-secp192k1), a fork of Bitcoin Core, contains the verifier (`src/washstone`), the interpreter change, the regtest deployment, and unit, differential and functional tests. See `doc/washstone.md` there. It is unaudited.

## Acknowledgements

The structure follows [Hashstone](https://hashstone.org)'s BIP drafts for P-521 Schnorr signatures and tapscript keys. Washstone is independent of Hashstone, Hashcover and Waystone.

## Copyright

This document is released under CC0-1.0 (public domain dedication).
