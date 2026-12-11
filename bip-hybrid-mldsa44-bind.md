```
  BIP: ?
  Title: Hybrid ML-DSA-44 Bind for Existing Keys
  Authors: Ying Willam Zhang <admin@scdo.com.au>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0
  Version: 0.1.0
```

## Abstract

This draft describes an optional hybrid signature rule: an existing secp256k1 key can bind a NIST ML-DSA-44 (FIPS 204) public key, and later spends authorized by that key are valid only when both the secp256k1 signature and the ML-DSA-44 signature verify.

The rule is taken from the hybrid post-quantum design SCDO deployed on its own chains. It does not define a Bitcoin output type, witness encoding, sighash, or activation height. Those Bitcoin consensus details are not specified here.

## Motivation

Bitcoin transaction authorization uses secp256k1 ECDSA or Schnorr signatures. A quantum computer that can run Shor's algorithm could recover a private key from a public key that has already been exposed.

A hybrid rule keeps the current secp256k1 check and adds a post-quantum signature. Breaking only one of the two schemes is not enough to spend. Binding has to happen before a quantum attacker can forge the secp256k1 half, because the bind itself is authorized by that secp256k1 key.

SCDO uses ML-DSA-44 rather than a new signature scheme. ML-DSA-44 is the NIST standard in FIPS 204. On SCDO the measured sizes are a 1312-byte public key and a 2420-byte signature. A secp256k1 signature is 65 bytes.

## Specification

### Algorithms and sizes

| Item | Value |
| --- | --- |
| Classical signature | secp256k1 |
| Post-quantum signature | ML-DSA-44, FIPS 204 |
| ML-DSA-44 public key | 1312 bytes |
| ML-DSA-44 signature | 2420 bytes |
| Bind context | ASCII `SCDO-PQ-BIND-v1` |
| Spend context | ASCII `SCDO-HYBRID-TX-v1` |

The two context strings are FIPS 204 context strings. A bind signature cannot be reused as a spend signature, and a spend signature cannot be reused as a bind signature.

### Bind

An existing key may bind one ML-DSA-44 public key.

The bind message used by the SCDO prototype is:

```
bind_message = keccak256("SCDO-PQ-BIND-v1" || address || sha3_256(pq_pk))
```

A bind is accepted only when all of the following hold:

1. The address has no ML-DSA-44 public key bound yet.
2. The secp256k1 signature verifies over the bind message for that address.
3. The ML-DSA-44 public key is exactly 1312 bytes.
4. The ML-DSA-44 signature verifies over the bind message, under context `SCDO-PQ-BIND-v1`, with that public key.

On SCDO Classic, the bind is a transaction sent by the address to itself, with amount 0, and payload `SCDO-PQ-BIND-v1:` followed by the 1312-byte ML-DSA-44 public key. The chain records address to ML-DSA-44 public key. The address itself does not change.

### Spend after bind

After a key is bound, a spend authorized by that key is valid only when both signatures verify:

1. The existing secp256k1 signature verifies over the transaction hash.
2. The ML-DSA-44 signature verifies over the same transaction hash, under context `SCDO-HYBRID-TX-v1`, with the bound public key.

A missing signature, a modified signature, a signature under the other context, or a signature from a different ML-DSA-44 key is rejected.

Keys that have not bound an ML-DSA-44 public key keep the secp256k1 rule.

### What this draft does not specify

This draft does not specify, for Bitcoin:

- an output type or witness version
- how the bound ML-DSA-44 public key is committed or stored
- the Bitcoin transaction message that would be signed
- a sighash mode
- block-size or fee rules for the larger signatures
- an activation height or activation method

Those items would have to be written before this draft could be implemented as a Bitcoin consensus rule.

## Rationale

The bind keeps existing addresses. Users do not have to move funds to a new address type in order to add a post-quantum key.

Hybrid verification means a later break of ML-DSA-44 alone does not let an attacker spend, and a quantum break of secp256k1 alone does not let an attacker spend a key that was bound in time.

Separate contexts stop a bind signature from being replayed as a spend, and the reverse.

Related Bitcoin drafts already propose post-quantum authorization, including hash-based SHRINCS and ML-DSA-65 authorization for P2MR leaves. This draft is a different construction: an optional bind of ML-DSA-44 to an existing secp256k1 key, with both signatures required afterwards.

## Backward Compatibility

On SCDO, the hybrid rule is off until an activation height, and unbound keys keep the previous secp256k1 rule.

This draft does not define a Bitcoin activation, so it does not change any existing Bitcoin transaction.

## Deployment note

SCDO Shard0 activated an ML-DSA-44 signature-verification precompile at block 465,300 on 5 December 2026. Binding there is optional, through the SCDOHybridWallet contract. Existing accounts are unchanged. Public note: https://scdo.com.au/downloads/shard0/pq/

SCDO Classic uses the hybrid bind described above. This draft does not claim a Bitcoin deployment.

## Copyright

This document is licensed under CC0-1.0.
