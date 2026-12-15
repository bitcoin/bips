```
  BIP: ?
  Title: SHRINCS: A Compact Hash-Based Signature Scheme
  Authors: conduition <conduition@proton.me>
           Ethan Heilman <ethan.r.heilman@gmail.com>
           Mikhail Kudinov <mishel.kudinov@gmail.com>
           Oleksandr Kurbatov <olkurbatov@gmail.com>
           Jonas Nick <jonas@n-ck.net>
           remix7531 <remix7531@mailbox.org>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
  Discussion: 2026-08-26: https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8
  Version: 0.2.0
```

## Abstract

This document specifies SHRINCS (_Shrunken SPHINCS_), a hash-based post-quantum signature scheme, for use in Bitcoin transaction authorization.

SHRINCS combines stateless hash-based signatures with compact stateful signatures[^hbsb].
It is instantiated with SHA-256, targeting NIST security category 1: 128 bits of classical and 64 bits of quantum security.
A [work-in-progress security proof](https://github.com/SHRINCS/Security-Analysis) is available.

This specification describes the key generation, signing, and verification algorithms of SHRINCS.

## Motivation

SHRINCS offers compact post-quantum signatures under conservative cryptographic assumptions.
It relies solely on the security of its underlying hash function.
In this specification, that function is SHA-256, which is already fundamental to Bitcoin's security.
Signature schemes from other post-quantum families also rely on hash-function security but additionally require separate hardness assumptions, such as the hardness of lattice problems.
Bitcoin outputs may remain unspent for long periods, making conservative cryptographic assumptions particularly valuable.
This conservatism gives hash-based signature schemes like SHRINCS a distinct place in the cryptographic design space, even when schemes from other families offer better size or performance.

Signature size is particularly important in Bitcoin because signatures consume scarce block space.
SHRINCS therefore offers signers a compact stateful signing path at the cost of additional implementation complexity.
This path allows SHRINCS to leverage the fact that a key pair in Bitcoin is typically used only a few times.
As a result, stateful SHRINCS signatures can be many times smaller than those of standardized hash-based signature schemes.
The minimum combined size of a SHRINCS public key and stateful signature is roughly <!-- CONST START SLH_DSA_128S_SIZE_RATIO -->13.23<!-- CONST END SLH_DSA_128S_SIZE_RATIO -->x smaller than that of SLH-DSA-SHA2-128s[^slhdsa] and <!-- CONST START ML_DSA_SIZE_RATIO -->6.26<!-- CONST END ML_DSA_SIZE_RATIO -->x smaller than that of the lattice-based ML-DSA-44 scheme (which targets NIST security category 2, whereas SHRINCS targets category 1).


## Overview

At a high level, a SHRINCS instance combines two hash-based signature schemes:

1. A **stateful** component — a flexible XMSS (FXMSS) tree of one-time signatures.
2. A **stateless** component — SLH-DSA[^slhdsa], the NIST-standardized variant of SPHINCS+[^sphincs+], with a non-standard parameter set.

A signature from either component is sufficient to pass verification.
The signer can use the stateful component as a compact optimization, and use the stateless component when signing state is unavailable (lost, uncertain, or intentionally reset, e.g. after seed recovery).

The **stateful** component, FXMSS, generates small signatures.
It is a variant of XMSS[^xmss].
In XMSS, the public key is the root of a Merkle tree whose leaves are one-time-signature public keys, and each signature is a single one-time signature together with the Merkle authentication path from its leaf to the root.
The signer must maintain state so that no leaf is used to sign more than once.
See [On Managing State](#on-managing-state) for the exact requirements a secure stateful signer implementation must satisfy.

FXMSS is _flexible_ in that the signer chooses the shape of the tree.
An _unbalanced_ tree (UXMSS) minimizes the size of the first few signatures but makes each subsequent signature larger, suiting signers that produce few signatures.
A _balanced_ tree (BXMSS) instead produces larger constant-size signatures, but can accommodate a greater total budget.

The **stateless** component generates larger signatures, but does not require the signer to manage state.
An SLH-DSA parameter set determines the _signature budget_ of the stateless component: the maximum number of signatures that may be produced under one public key while retaining the targeted security level.
Standardized SLH-DSA supports a budget of 2<sup>64</sup> signatures; the non-standard parameter set used here reduces this to 2<sup>40</sup>, which in turn yields signatures smaller than SLH-DSA-SHA2-128s.
See [this rationale section](#why-not-use-a-standardized-slh-dsa-parameter-set) for an explanation of why this is safe.

The stateful and stateless components can be viewed as distinct sub-schemes, with their own security properties, signature budgets, and performance profiles.
SHRINCS binds the two components together into a single composite signature scheme, such that a signature from either component suffices to satisfy a verifier.

Each component produces a 16-byte root hash as part of its public key.
The stateless root, `sl_root`, and the stateful root, `sf_root`, together with a common 16-byte seed value, `pk_seed`, form the 48-byte SHRINCS public key:

```py
PK = pk_seed + sl_root + sf_root
```

The SHRINCS verification algorithm consists mostly of evaluating a series of hash functions on elements of the signature to recompute a certain hash.
Ultimately the verifier recomputes one of the SHRINCS public key components: a stateful signature is checked against `sf_root`, a stateless signature against `sl_root`.

Public key and signature sizes are summarized below:

| Item | Size (min - max) |
|:--|:--|
| Public key | 48 bytes |
| Stateful signature | <!-- CONST START SHRINCS_SF_SIGNATURE_SIZE_MIN -->548<!-- CONST END SHRINCS_SF_SIGNATURE_SIZE_MIN --> - <!-- CONST START SHRINCS_SF_SIGNATURE_SIZE_MAX -->4615<!-- CONST END SHRINCS_SF_SIGNATURE_SIZE_MAX --> bytes |
| Stateless signature | <!-- CONST START SHRINCS_SL_SIGNATURE_SIZE -->5777<!-- CONST END SHRINCS_SL_SIGNATURE_SIZE --> bytes |

### Relation to SLH-DSA

The stateless component of SHRINCS uses the SLH-DSA algorithms defined in NIST FIPS-205 with a parameter set that is not among those standardized in FIPS-205 (see [Parameters](#parameters)).
The hash functions are instantiated with SHA-256, as in the FIPS-205 parameter sets of the SHA2 family at security category 1.

The algorithms specified below, `slh_dsa_sign` and `slh_dsa_verify`, match the FIPS-205 algorithms `slh_sign` (Algorithm 22) and `slh_verify` (Algorithm 24), except that in this document `slh_dsa_sign` receives optional additional randomness from its caller rather than generating it internally as in FIPS-205 (Algorithm 22).
An SLH-DSA implementation that supports custom parameter sets can therefore be used for the stateless component of SHRINCS, with a thin wrapper to produce SHRINCS signatures.

This document respecifies these algorithms in full, rather than referring to FIPS-205, in order to present both components of SHRINCS in one consistent notation.
The exact correspondence between parameters common between this document and FIPS-205 is given in [the section on stateless parameters](#stateless-parameters).

## Performance

SHRINCS performance during key generation, signing, and verification is dominated by hash function calls.
The tables below therefore report SHA-256 compression counts.
The signing and verification counts assume a 32-byte caller-supplied message and an empty context.
Actual runtimes depend on the implementation, including its use of SHA-256 hardware acceleration.[^sha_ni_bench]

### Verification

In this table we show exact compression counts, and show the maximum _compressions per byte_ (C/B) needed to verify a SHRINCS stateful and stateless signature.

| Signing Component | Verify Cost in SHA-256 Compressions (min - max) | C/B (max) |
|-|-|-|
| Stateful SHRINCS | <!-- CONST START STATEFUL_VERIFY_COMPRESSIONS_MIN -->255<!-- CONST END STATEFUL_VERIFY_COMPRESSIONS_MIN --> - <!-- CONST START STATEFUL_VERIFY_COMPRESSIONS_MAX -->509<!-- CONST END STATEFUL_VERIFY_COMPRESSIONS_MAX --> | <!-- CONST START STATEFUL_VERIFY_COMPRESSIONS_PER_BYTE_MAX -->0.465<!-- CONST END STATEFUL_VERIFY_COMPRESSIONS_PER_BYTE_MAX --> |
| Stateless SHRINCS | <!-- CONST START STATELESS_VERIFY_COMPRESSIONS_MIN -->467<!-- CONST END STATELESS_VERIFY_COMPRESSIONS_MIN --> - <!-- CONST START STATELESS_VERIFY_COMPRESSIONS_MAX -->2792<!-- CONST END STATELESS_VERIFY_COMPRESSIONS_MAX --> | <!-- CONST START STATELESS_VERIFY_COMPRESSIONS_PER_BYTE_MAX -->0.483<!-- CONST END STATELESS_VERIFY_COMPRESSIONS_PER_BYTE_MAX --> |

The variance in stateful verify compression count can be caused by signers supplying larger stateful signatures, which require additional hash invocations to verify.
The variance in stateless compression count can be controlled by the signer with no change to signature size, and is owed to the fact that the signatures of the WOTS-TW subscheme have a non-constant verification cost which depends on a signer-controlled hash.

SHRINCS verification time can be reduced using CPU instructions designed specifically for SHA-256[^sha_ni_bench] or by evaluating independent SHA-256 computations in parallel with vectorized (SIMD) CPU instructions[^simd_bench].

For comparison, the cost of BIP-340 Schnorr verification can be expressed as an equivalent number of SHA-256 compression calls by benchmarking both operations on the same system.
One benchmark using libsecp256k1's SHA-256 implementation found that BIP-340 verification, including public-key parsing, took the same time as 127 compression calls, or 1.98 equivalent compressions per byte of the 64-byte signature.[^bip340_sha256_bench]


### Key Generation

SHRINCS key generation is much slower than verification because it generates the stateless component's top-layer XMSS tree and the stateful component's FXMSS tree.
The cost of key-generation depends on the _structure_ of the stateful component's FXMSS tree - See the [FXMSS](#fxmss) specification section for a full explanation.
In general, putting more up-front work into key-generation allows the key a larger stateful signature budget.
The key-generation cost of the stateless component is constant.

Here we have illustrated several examples of SHRINCS key generation costs for different stateful structures.
Note this cost includes both stateful and stateless components.

| Stateful Structure | Total Key Generation Cost in SHA-256 Compressions | Stateful Signature Budget |
|-|-|-|
| UXMSS; depth 31 | <!-- CONST START UXMSS_31_KEYGEN_COMPRESSIONS -->309054<!-- CONST END UXMSS_31_KEYGEN_COMPRESSIONS --> | 32 |
| UXMSS; depth 255 | <!-- CONST START UXMSS_255_KEYGEN_COMPRESSIONS -->425982<!-- CONST END UXMSS_255_KEYGEN_COMPRESSIONS --> | 256 |
| BXMSS; depth 5 | <!-- CONST START BXMSS_5_KEYGEN_COMPRESSIONS -->309054<!-- CONST END BXMSS_5_KEYGEN_COMPRESSIONS --> | 2<sup>5</sup> |
| BXMSS; depth 8 | <!-- CONST START BXMSS_8_KEYGEN_COMPRESSIONS -->425982<!-- CONST END BXMSS_8_KEYGEN_COMPRESSIONS --> | 2<sup>8</sup> |
| BXMSS; depth 10 | <!-- CONST START BXMSS_10_KEYGEN_COMPRESSIONS -->826878<!-- CONST END BXMSS_10_KEYGEN_COMPRESSIONS --> | 2<sup>10</sup> |
| BXMSS; depth 12 | <!-- CONST START BXMSS_12_KEYGEN_COMPRESSIONS -->2430462<!-- CONST END BXMSS_12_KEYGEN_COMPRESSIONS --> | 2<sup>12</sup> |
| BXMSS; depth 16 | <!-- CONST START BXMSS_16_KEYGEN_COMPRESSIONS -->34502142<!-- CONST END BXMSS_16_KEYGEN_COMPRESSIONS --> | 2<sup>16</sup> |
| BXMSS; depth 20 | <!-- CONST START BXMSS_20_KEYGEN_COMPRESSIONS -->547649022<!-- CONST END BXMSS_20_KEYGEN_COMPRESSIONS --> | 2<sup>20</sup> |

SHRINCS key-generation performance can be improved by evaluating independent SHA-256 hashes in parallel using vectorized CPU instructions[^simd_bench][^sha256x8], or using CUDA or Vulkan[^vulkan].

One can also improve SHRINCS key-generation performance at the cost of stateless signature budget, using hypertree pruning[^pruning].

### Signing

SHRINCS signing performance depends on whether the signer uses the stateful or stateless component.

- In the stateless component, signing performance varies slightly from message to message.
- In the stateful component, signing performance differs vastly depending on the structure used for the stateful FXMSS tree.

| Signature Type | Average Signing Cost in SHA-256 Compressions | Stateful Signature Budget |
|-|-|-|
| Stateless | <!-- CONST START STATELESS_SIGN_COMPRESSIONS_AVG -->1707229<!-- CONST END STATELESS_SIGN_COMPRESSIONS_AVG --> | |
| Stateful (UXMSS; depth 31) | <!-- CONST START UXMSS_31_SIGN_COMPRESSIONS_AVG -->16510<!-- CONST END UXMSS_31_SIGN_COMPRESSIONS_AVG --> | 32 |
| Stateful (UXMSS; depth 255) | <!-- CONST START UXMSS_255_SIGN_COMPRESSIONS_AVG -->133326<!-- CONST END UXMSS_255_SIGN_COMPRESSIONS_AVG --> | 256 |
| Stateful (BXMSS; depth 5) | <!-- CONST START BXMSS_5_SIGN_COMPRESSIONS_AVG -->16522<!-- CONST END BXMSS_5_SIGN_COMPRESSIONS_AVG --> | 2<sup>5</sup> |
| Stateful (BXMSS; depth 8) | <!-- CONST START BXMSS_8_SIGN_COMPRESSIONS_AVG -->133447<!-- CONST END BXMSS_8_SIGN_COMPRESSIONS_AVG --> | 2<sup>8</sup> |
| Stateful (BXMSS; depth 10) | <!-- CONST START BXMSS_10_SIGN_COMPRESSIONS_AVG -->534341<!-- CONST END BXMSS_10_SIGN_COMPRESSIONS_AVG --> | 2<sup>10</sup> |
| Stateful (BXMSS; depth 12) | <!-- CONST START BXMSS_12_SIGN_COMPRESSIONS_AVG -->2137923<!-- CONST END BXMSS_12_SIGN_COMPRESSIONS_AVG --> | 2<sup>12</sup> |
| Stateful (BXMSS; depth 16) | <!-- CONST START BXMSS_16_SIGN_COMPRESSIONS_AVG -->34209599<!-- CONST END BXMSS_16_SIGN_COMPRESSIONS_AVG --> | 2<sup>16</sup> |
| Stateful (BXMSS; depth 20) | <!-- CONST START BXMSS_20_SIGN_COMPRESSIONS_AVG -->547356475<!-- CONST END BXMSS_20_SIGN_COMPRESSIONS_AVG --> | 2<sup>20</sup> |

SHRINCS signing performance can be improved by evaluating independent SHA-256 hashes in parallel using vectorized CPU instructions[^simd_bench][^sha256x8], or using CUDA or Vulkan[^vulkan].

To improve stateful signing performance further at the cost of memory, one can cache leaves or internal nodes in the [FXMSS](#fxmss) tree which are produced during key-generation or prior signing attempts.
Caching reduces the fraction of the FXMSS tree which the signer must regenerate on each signing attempt, which is by far the greatest computational cost in stateful signing.
Caching can therefore result in very significant (orders of magnitude) speedups, depending on the stateful tree structure.

The stateless component also admits a small speedup if an implementation can [cache the top-level XMSS tree](https://conduition.io/code/fast-slh-dsa/#XMSS-Tree-Caching).
One can also improve stateless SHRINCS signing performance at the cost of stateless signature budget, using hypertree pruning[^pruning].


## Security

The [work-in-progress security analysis](https://github.com/SHRINCS/Security-Analysis) proves that SHRINCS is existentially unforgeable under chosen-message attacks (EUF-CMA), provided that signers manage state as specified.
This specification claims no other security property for SHRINCS signatures, such as strong unforgeability (SUF-CMA) or the beyond-unforgeability features (BUFF)[^buff].
In particular, message binding is weak in SHRINCS: a signer can produce a signature that is valid for two different messages with about 2<sup>70</sup> SHA-256 compressions.

Signers and verifiers of SHRINCS **must not depend on unproven security properties.**


## Rationale

### Why not use a standardized SLH-DSA parameter set?

The stateless component of SHRINCS uses a non-standard SLH-DSA parameter set, primarily to reduce the signature budget from 2<sup>64</sup> to 2<sup>40</sup> signatures per public key.
Reducing the signature budget reduces the stateless signature size from 7,856 bytes for SLH-DSA-SHA2-128s to <!-- CONST START SHRINCS_SL_SIGNATURE_SIZE -->5777<!-- CONST END SHRINCS_SL_SIGNATURE_SIZE --> bytes for the stateless component of SHRINCS, a reduction of <!-- CONST START SHRINCS_SL_SIGNATURE_SIZE_REDUCTION_PERCENT -->26<!-- CONST END SHRINCS_SL_SIGNATURE_SIZE_REDUCTION_PERCENT -->%.
The stateless parameter set also requires <!-- CONST START SHRINCS_SL_SIGN_COMPRESSIONS_REDUCTION_PERCENT -->23<!-- CONST END SHRINCS_SL_SIGN_COMPRESSIONS_REDUCTION_PERCENT -->% fewer SHA-256 compressions for average-case signing and <!-- CONST START SHRINCS_SL_VERIFY_COMPRESSIONS_REDUCTION_PERCENT -->28<!-- CONST END SHRINCS_SL_VERIFY_COMPRESSIONS_REDUCTION_PERCENT -->% fewer for worst-case verification than SLH-DSA-SHA2-128s.

The 2<sup>40</sup> signature budget remains far beyond what could be exercised on-chain.
With Bitcoin's current 4 MB block size limit, 200 years of blocks would consume approximately <!-- CONST START SHRINCS_SL_SIGNATURE_BUDGET_USED_200_YEARS_PERCENT -->0.66<!-- CONST END SHRINCS_SL_SIGNATURE_BUDGET_USED_200_YEARS_PERCENT -->% of a key's signature budget if all block space were used for stateless SHRINCS signatures under that public key.

The 2<sup>40</sup> signature budget is not reduced further for two reasons.

First, off-chain protocols may generate many signatures under one public key.
Off-chain protocols are not constrained by block space and may produce many signatures that never appear on the blockchain.
A budget of 2<sup>40</sup> permits approximately 1.1 trillion signatures under a single public key, leaving substantial room for such protocols.

Second, a smaller budget would be easier to exhaust through repeated adversarial signing requests.
An attacker who can request signatures can in principle exhaust any finite signature budget, but a smaller budget makes such an attack more practical.
With a sufficiently small budget, an implementation would need to count signatures persistently and stop signing before the budget was exhausted, making the scheme effectively stateful.
The time required to generate each signature limits how quickly the budget can be exhausted.
Signing devices that require manual approval for every signature cannot feasibly exhaust a 2<sup>40</sup> budget, while automated signers can use rate limiting to make exhaustion impractical.
At a sustained rate of 1,000 signatures per second, producing 2<sup>40</sup> signatures would take approximately 35 years.

### Why not support multiple parameter sets?

The parameters of both SHRINCS components can be tuned to provide different trade-offs among signature size, signature budget, and key-generation, signing, and verification costs.
SHRINCS could therefore allow signers to select among multiple parameter sets at key generation.

SHRINCS instead fixes a single parameter set for both the stateful and stateless components.
This choice has three motivations:

- Misuse resistance. Wallet developers could misunderstand or misuse different parameter sets, or choose unsafe parameters.
- Implementation and integration. Supporting multiple parameter sets would increase verifier implementation complexity and test coverage requirements, make behavior across parameter sets harder to analyze, and complicate resource accounting in protocols that use SHRINCS.
- Privacy. Multiple parameter sets would make wallet fingerprinting easier, reducing anonymity sets across the network.

The selected parameter set balances signature size, signature budget, and key-generation, signing, and verification costs for a broad range of on-chain and off-chain Bitcoin use cases.

### Why these specific parameters?

The stateless parameter set specified here was selected using automated parameter-search and analysis tools.[^sl_param_tool][^sl_param_search]
Among the candidate parameter sets meeting the targeted security level and 2<sup>40</sup> signature budget, the stateless parameter set specified here minimizes signature size subject to keeping its key-generation cost, average signing cost, and worst-case verification cost below those of SLH-DSA-SHA2-128s.

The stateful parameter set specified here keeps its worst-case verification cost per signature byte close to that of the stateless component.
One way the stateful signature size could be reduced further is to increase `WOTS_C_CHAIN_BITS`, which decreases `WOTS_C_CHAIN_COUNT`.
However, this would increase key-generation and signing costs and raise the worst-case verification cost per signature byte above that of the stateless component.

Signatures from both components have a lower worst-case verification cost per byte than BIP340 signatures.
This leaves room for a witness discount that partly compensates for the larger signature size.
Such a discount could increase effective block capacity without a proportional increase in worst-case signature-verification work.
This specification does not define such a discount.

### Why not use a SPHINCS+ variant with smaller signatures for the stateless component?

Using the SLH-DSA algorithms defined in FIPS-205 allows an SLH-DSA implementation that supports custom parameter sets to be adapted for the stateless component specified here with little additional work.
The stateless component also benefits from analysis of these algorithms conducted during the development and standardization of SLH-DSA.

This choice comes at the cost of larger signatures.
For the same 2<sup>40</sup> signature budget, using SPHINCS+C[^sphincs+c] or replacing FORS with PORS+FP[^porsfp] could produce stateless signatures approximately 15% smaller than those specified here.

The ability to reuse SLH-DSA implementations and draw on its existing security analysis justifies this size trade-off.

### Why not a hybrid scheme?

A hybrid signature scheme combines two signature schemes so that it remains unforgeable as long as either component remains unforgeable.
The simplest construction pairs the two public keys, concatenates the two signatures, and accepts only if both signatures verify.
SHRINCS can therefore be used as the post-quantum component of a hybrid without modification, for example together with BIP340.

A dedicated non-black-box combiner can preserve stronger security properties or reduce the combined signature size.
Bird-of-Prey-2[^bop], for example, preserves strong unforgeability when one component is compromised.
Strong unforgeability prevents an attacker from producing a different valid signature for a message for which it has already obtained a valid signature.

This specification does not define a dedicated hybrid signature scheme for the following reasons:

- **Limited additional benefit.** Strong unforgeability does not appear to provide an additional property required for Bitcoin transaction authorization.
  Producing a different valid signature for an already signed transaction neither authorizes a different transaction nor changes its transaction identifier, because witness data is excluded from the transaction identifier.
  For a hybrid of BIP340 and SHRINCS, Bird-of-Prey-2 could reduce the combined signature size by 32 bytes relative to concatenation.[^bop-delving]
- **Complexity.** A Bird-of-Prey-2 combiner for BIP340 and SHRINCS would require modified BIP340 signing and verification algorithms rather than treating BIP340 as a black box.
  It would also require showing that SHRINCS satisfies the requirements imposed on the post-quantum component by the Bird-of-Prey-2 security proof.[^bop]
- **Cryptographic assumptions.** The SHRINCS instance specified here is hash-based and uses SHA-256, which BIP340 already relies on for security.
  It therefore does not introduce an entirely new family of cryptographic assumptions.

The limited additional benefits of a dedicated combiner do not justify its complexity.
Applications that want to hedge against state reuse, implementation flaws, or other failures affecting SHRINCS can instead combine it with another signature scheme through concatenation.

### Why NIST security category 1?

The SHRINCS instance specified here targets NIST security category 1 to match BIP340's approximately 128-bit classical security level.[^bip340-security]

The instance of SHRINCS specified here uses 16-byte outputs for its tweakable hash functions and pseudorandom functions, matching the output length used by the SHA2 category 1 parameter sets in FIPS-205.[^slhdsa][^why128]

### Why SHA-256 and not some newer hash function?

SHA-256 is already part of Bitcoin's consensus rules and fundamental to Bitcoin's security.
Using it for SHRINCS avoids adding another hash function to consensus validation and allows implementations to reuse existing code and any available hardware acceleration.

### Why use WOTS+C in the stateful path?

SLH-DSA signs with WOTS-TW, the Winternitz one-time signature scheme with a checksum.
The stateful path instead uses WOTS+C,[^sphincs+c] a variant that produces smaller signatures.
WOTS+C is not compatible with SLH-DSA, so it is used only on the stateful path, where compatibility is not required.

An alternative choice would be to use WOTS-TW in the stateful path too, which would reduce code surface at the cost of signature size and verification time.
With the parameter set specified here, this would result in stateful signatures up to approximately <!-- CONST START STATEFUL_WOTS_TW_SIZE_INCREASE_PERCENT -->8<!-- CONST END STATEFUL_WOTS_TW_SIZE_INCREASE_PERCENT -->% larger and require more hash computations for verification on average, although the exact number would depend on the signed message (which could be controlled by a malicious signer).
The additional code complexity appears to be worth the efficiency gains in this case:
The stateful component exists to reduce signature size and verification cost, and thus the WOTS+C optimization is warranted.

### Why combine stateful and stateless signatures?

Stateful signing is a significant departure from the signature schemes already used in Bitcoin.
Although SHRINCS also supports a stateless path, its stateful path requires signers to keep track of how many times each key pair has been used for stateful signing.
This state-management burden introduces implementation complexity, and incorrect state management can compromise security.

Signers using the stateful component accept this implementation complexity and its associated risks in exchange for smaller signatures and a lower maximum verification cost.
The smallest stateful signature is approximately <!-- CONST START STATEFUL_SIG_SIZE_RATIO -->10.54<!-- CONST END STATEFUL_SIG_SIZE_RATIO --> times smaller than a stateless signature.
Verification of a maximum-depth stateful signature requires <!-- CONST START STATEFUL_VERIFY_COMPRESSIONS_MAX -->509<!-- CONST END STATEFUL_VERIFY_COMPRESSIONS_MAX --> SHA-256 compressions.
A stateless signature requires at most <!-- CONST START STATELESS_VERIFY_COMPRESSIONS_MAX -->2792<!-- CONST END STATELESS_VERIFY_COMPRESSIONS_MAX --> SHA-256 compressions, approximately <!-- CONST START STATEFUL_VERIFY_SPEED_RATIO -->5.49<!-- CONST END STATEFUL_VERIFY_SPEED_RATIO --> times as many.

The stateless component provides a recovery path for every keypair.
A keypair that supports only stateful signing cannot sign once its state is lost.
A static seed backup cannot hold the state, so such a keypair also cannot be restored from its seed.
With SHRINCS, a keypair restored from its seed can always sign with the stateless component.
This recovery path remains available to signers that intend to sign only statefully but later lose their state.

An alternative design would deploy two schemes, a stateful scheme and a stateless scheme, separately.
Combining both components in one keypair is preferable, for two main reasons.
First, every keypair generated by `shrincs_keygen` always has a recoverable stateless signing path.
With separate schemes, a signer could use a stateful key alone, without a usable recovery path - a footgun.
Second, a script commits to one SHRINCS public key per signer, and each signer chooses the kind of signature when signing.
With separate schemes, the script would instead contain both of a signer's public keys and would need to accept a signature under either.
This doubles the number of public keys in every script, and introduces combinatorial complexity into multisignature scripts.

### Isn't statefulness unsafe?

The security of stateful signing requires that a state counter value is never reused under the same key pair.
Reusing a state counter value under the same key pair can enable anyone who observes the resulting signatures to produce forgeries.
Implementations can prevent such reuse by enforcing the invariants specified in [On Managing State](#on-managing-state).
Implementations that cannot safely manage state can still generate valid SHRINCS key pairs and sign using the stateless component.
If a key pair's state counter is lost, corrupted, or otherwise uncertain, an implementation MUST refuse stateful signing.
The stateless component allows the implementation to do so while always maintaining the ability to sign with that key pair.

Signers may provably disable the stateful component by setting `sf_root` to a transparent public constant, such as `zeros(16)`.

### Why does the stateful path use "flexible" XMSS?

SHRINCS uses FXMSS in its stateful component, which supports binary merkle trees of (almost) arbitrary structure.
This is because supporting only one tree shape, such as balanced XMSS (BXMSS) or unbalanced XMSS (UXMSS), locks out some use-cases from using the stateful path.
Balanced and unbalanced XMSS tree shapes have completely different usage profiles and trade-offs against one-another.

| Property | UXMSS | BXMSS |
|:-:|:-:|:-:|
| Keygen speed | Fast | Slow |
| Signature budget | Sign only a few times | Sign many times |
| Signature size | Compact, grows with use | Larger, fixed-size |
| Primary use cases | Personal wallets; single-use certification; cooperative signing | Address reuse; L2 protocols; persistent identity |

SHRINCS verifiers should therefore support either shape, so that the more-efficient stateful component can satisfy the needs of as many users as possible.
After all, verifiers need not care about exactly how many signatures a keypair can produce - They need only validate that a signature is authentic against its public key.

The naive way to support both balanced/unbalanced shapes would be to publish or commit a flag into each SHRINCS public key that identifies whether the stateful component uses balanced or unbalanced XMSS, and then react appropriately to that flag in the verifier.

In SHRINCS, the verifier is agnostic to the stateful XMSS tree structure, which enables a single unified verifier code path that covers any signer's tree, no matter how it is structured.
This "flexible XMSS" (FXMSS) verifier can accept signatures from other more complex XMSS tree structures as well as BXMSS and UXMSS.
This means stateful SHRINCS FXMSS trees can be designed to fit highly specialized use-cases, e.g. a keypair which produces constant size signatures for the first `n` signatures and then the size doubles; or a keypair which produces short signatures of increasing size a la UXMSS, until some threshold point where the signature size locks to a constant size until the rest of the XMSS budget is exhausted.

Many possibilities exist, but this specification prescribes only the BXMSS and UXMSS tree shapes and encourages further research into other tree shapes before suggesting their use in production.
Meanwhile, the FXMSS verifier is left open to accept signatures from unorthodox tree shapes for the sake of forwards compatibility.


### Does FXMSS have a big enough signature budget?

FXMSS admits trees of depth at most <!-- CONST START FXMSS_HEIGHT -->255<!-- CONST END FXMSS_HEIGHT -->.
FXMSS node indices are at most <!-- CONST START FXMSS_INDEX_BITS -->32<!-- CONST END FXMSS_INDEX_BITS --> bits wide, so BXMSS trees are limited to depth <!-- CONST START BXMSS_MAX_DEPTH -->32<!-- CONST END BXMSS_MAX_DEPTH -->.
A BXMSS tree at that depth contains 2<sup><!-- CONST START BXMSS_MAX_DEPTH -->32<!-- CONST END BXMSS_MAX_DEPTH --></sup> WOTS+C leaves.
An FXMSS shape which maximizes indexable leaf surface can hold up to \~2<sup><!-- CONST START FXMSS_MAX_LEAVES_LOG -->38.81<!-- CONST END FXMSS_MAX_LEAVES_LOG --></sup> WOTS+C leaves.

However, this is impractical because FXMSS is a single-tree design XMSS-variant.
A single-tree design puts a fundamental limit on the signer: *The signature budget is limited to the number of WOTS+C keys that can be constructed **up-front,*** during key-generation.
This is because all WOTS+C keys in FXMSS must be arranged into a single merkle tree, whose root must be known before the SHRINCS public key can be fully computed.

Assuming an extremely well-optimized and highly-parallel GPU implementation of WOTS+C key-generation which can execute one SHA-256 compression per nanosecond on average, the most WOTS+C keys this signer could generate per second would be about 2<sup>21</sup>, or about 2<sup>33</sup> WOTS+C keys per hour.
Only after generating a suitable number of these WOTS+C keys can SHRINCS key-generation be completed.

Let's be optimistic and assume this high-speed signer allocates one minute for stateful key generation.
It would produce about 115 million WOTS+C keys and spend an extra tenth of a second computing the Merkle root over those leaves, yielding an FXMSS signature budget of about 115 million.

For the average consumer Bitcoin wallet, this is far more signatures than would ever be needed.

For off-chain protocols, though, the FXMSS signature budget can be exhausted surprisingly fast.
Consider a busy lightning channel which signs 5 new commitment transactions per second on average.
**A signature budget of 115 million would only last 266 days** before the signer would run out of fresh WOTS+C keys, and would need to switch to the stateless path.

Single-tree XMSS could be generalized to *multi-tree XMSS,* written XMSS<sup>MT</sup>, which is specified alongside standard XMSS in RFC-8391[^xmss] as a stateful many-time hash-based signature scheme.
XMSS<sup>MT</sup> allows signers to use SPHINCS-style hypertrees to keep key-generation performance bounded while supporting very large signature budgets.

SHRINCS opts not to support XMSS<sup>MT</sup>, due to the additional code complexity, attack surface, and challenging security interplay with flexible tree structures that would be introduced.
High-frequency off-chain use-cases can be handled adequately by the stateless component of SHRINCS, which has sufficient signature budget (2<sup>40</sup>) to allow a 1000 TPS Lightning channel to operate continuously for over 30 years.
The additional size of stateless signatures only becomes a problem in rare non-cooperative edge cases where force-closures are needed.


### Why is the FXMSS index limited to <!-- CONST START FXMSS_INDEX_BITS -->32<!-- CONST END FXMSS_INDEX_BITS --> bits?

The FXMSS `leaf_index` is decoded from the signature as a <!-- CONST START FXMSS_INDEX_BITS -->32<!-- CONST END FXMSS_INDEX_BITS -->-bit integer.
Its maximum valid encoded value in the signature is at depth <!-- CONST START FXMSS_INDEX_BITS -->32<!-- CONST END FXMSS_INDEX_BITS --> or greater, where the highest index is `2**FXMSS_INDEX_BITS - 1`.
Higher index values cannot be encoded.

Yet, in the FXMSS `ADRS` encoding, we encode the leaf index field with 8 bytes big-endian, so some leading bits are always zero.
One may wonder: Why not support full 64-bit FXMSS leaf indexing?

The concrete bound for the stateful path in [the security analysis](https://github.com/SHRINCS/Security-Analysis) weakens as the number of WOTS+C leaves in the FXMSS tree grows.
To address this, we must restrict the size of FXMSS trees.
With a maximum leaf index size of <!-- CONST START FXMSS_INDEX_BITS -->32<!-- CONST END FXMSS_INDEX_BITS --> bits, signers can create at most \~2<sup><!-- CONST START FXMSS_MAX_LEAVES_LOG -->38.81<!-- CONST END FXMSS_MAX_LEAVES_LOG --></sup> WOTS+C leaves with a special shape that maximizes indexable leaf surface in the tree.


### What about hardware wallets?

Low-power signers, especially early-generation hardware wallets, typically lack the fast and highly-parallel computing hardware needed for efficient key-generation and signing in a hash-based signature scheme.[^ledger-bench][^trezor-bench]

Thankfully, signing with the stateful component of SHRINCS is very efficient and requires about <!-- CONST START UXMSS_255_SIGN_COMPRESSIONS_AVG -->133326<!-- CONST END UXMSS_255_SIGN_COMPRESSIONS_AVG --> SHA-256 compressions per signature for UXMSS.
Most of that work can be cached up-front during the stateful key-generation, which only requires about <!-- CONST START UXMSS_255_KEYGEN_COMPRESSIONS_STATEFUL_ONLY -->133631<!-- CONST END UXMSS_255_KEYGEN_COMPRESSIONS_STATEFUL_ONLY --> SHA-256 compressions - and even that can be reduced by decreasing the UXMSS tree depth.

The stateless component is much harder for low-power signers to work with because its parameters are more-or-less fixed, and it requires about <!-- CONST START STATELESS_SIGN_COMPRESSIONS_AVG -->1707229<!-- CONST END STATELESS_SIGN_COMPRESSIONS_AVG --> SHA-256 compressions to sign.
To remedy this, hardware wallets can implement a software-level trade-off in SLH-DSA called *hypertree pruning*[^pruning] which reduces the secure signature budget of the key from 2<sup>40</sup> to some arbitrary lower bound, in exchange for significantly faster signing and key-generation.

Since these hardware wallets typically have very weak processing power and require human interaction to produce a set of signatures, a signature budget of 2<sup>40</sup> is already overkill in this context, and so can safely be reduced while preserving the stateless property of SLH-DSA (assuming the key is not exported to a higher-power signing device).

Implementations using hypertree pruning must reproduce the same pruning strategy when regenerating a key.


## Specification

### Parameters

Here follow the parameters of the stateful and stateless components.

#### Stateful Parameters

| Parameter | Value | Description |
|:-:|:-:|:--|
| `WOTS_C_CHAIN_BITS` | <!-- CONST START WOTS_C_CHAIN_BITS -->4<!-- CONST END WOTS_C_CHAIN_BITS --> | The number of bits encoded by each Winternitz key chain. |
| `WOTS_C_CHAIN_COUNT` | <!-- CONST START WOTS_C_CHAIN_COUNT -->32<!-- CONST END WOTS_C_CHAIN_COUNT --> | The number of Winternitz chains. |
| `FXMSS_HEIGHT` | <!-- CONST START FXMSS_HEIGHT -->255<!-- CONST END FXMSS_HEIGHT --> | The maximum FXMSS leaf depth, also used as the fixed root height. |
| `BXMSS_MAX_DEPTH` | <!-- CONST START BXMSS_MAX_DEPTH -->32<!-- CONST END BXMSS_MAX_DEPTH --> | The maximum FXMSS leaf depth for balanced trees. |
| `FXMSS_INDEX_BITS` | <!-- CONST START FXMSS_INDEX_BITS -->32<!-- CONST END FXMSS_INDEX_BITS --> | The maximum width in bits of the FXMSS node index. |

#### Stateless Parameters

The FIPS-205 column gives the name of the parameter in FIPS-205.

| Parameter | FIPS-205 | Value | Description |
|:-:|:-:|:-:|:--|
| — | `n` | 16 | The byte length of the hash outputs, i.e. the security parameter. It is not a named parameter in SHRINCS: every tweakable hash function truncates its output to 16 bytes. |
| `WOTS_TW_CHAIN_BITS` | `lg_w` | <!-- CONST START WOTS_TW_CHAIN_BITS -->4<!-- CONST END WOTS_TW_CHAIN_BITS --> | The number of bits encoded by each Winternitz key chain. |
| `SPHX_LAYER_COUNT` | `d` | <!-- CONST START SPHX_LAYER_COUNT -->5<!-- CONST END SPHX_LAYER_COUNT --> | The number of XMSS layers in the SLH-DSA hypertree. |
| `SPHX_XMSS_HEIGHT` | `h'` | <!-- CONST START SPHX_XMSS_HEIGHT -->9<!-- CONST END SPHX_XMSS_HEIGHT --> | The height of each XMSS layer within the SLH-DSA hypertree. |
| `SPHX_FORS_HEIGHT` | `a` | <!-- CONST START SPHX_FORS_HEIGHT -->13<!-- CONST END SPHX_FORS_HEIGHT --> | The height of each FORS tree used in the SLH-DSA signature. |
| `SPHX_FORS_COUNT` | `k` | <!-- CONST START SPHX_FORS_COUNT -->10<!-- CONST END SPHX_FORS_COUNT --> | The number of FORS trees used in the SLH-DSA signature. |


### Derived Constants

The following constants are derived from the parameters above.
We show formulas for how these are computed, using the integer operations defined under [Utilities](#utilities).

#### Stateful Constants

| Constant | Value | Formula | Description |
|:-:|:-:|:-:|:-:|
| `WOTS_C_CHAINS_SIZE` | <!-- CONST START WOTS_C_CHAINS_SIZE -->512<!-- CONST END WOTS_C_CHAINS_SIZE --> | `WOTS_C_CHAIN_COUNT * 16` | The byte size of a full set of concatenated WOTS chain hashes. |
| `WOTS_C_CONSTANT_SUM` | <!-- CONST START WOTS_C_CONSTANT_SUM -->240<!-- CONST END WOTS_C_CONSTANT_SUM --> | `ceildiv((WOTS_C_CHAIN_COUNT - 1) * (2**WOTS_C_CHAIN_BITS - 1) + 2**WOTS_C_CHAIN_BITS - 2**(WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128), 2)` | The most likely sum for Winternitz hash chain indexes. |
|`FXMSS_SIGNATURE_SIZE_MIN`| <!-- CONST START FXMSS_SIGNATURE_SIZE_MIN -->530<!-- CONST END FXMSS_SIGNATURE_SIZE_MIN --> | `2 + WOTS_C_CHAINS_SIZE + 16` | The minimum byte size of an FXMSS signature. |
|`FXMSS_SIGNATURE_SIZE_MAX`| <!-- CONST START FXMSS_SIGNATURE_SIZE_MAX -->4594<!-- CONST END FXMSS_SIGNATURE_SIZE_MAX --> | `2 + WOTS_C_CHAINS_SIZE + 16 * FXMSS_HEIGHT` | The maximum byte size of an FXMSS signature. |
|`SHRINCS_SF_SIGNATURE_SIZE_MIN`| <!-- CONST START SHRINCS_SF_SIGNATURE_SIZE_MIN -->548<!-- CONST END SHRINCS_SF_SIGNATURE_SIZE_MIN --> | `1 + 16 + 1 + FXMSS_SIGNATURE_SIZE_MIN` | The minimum byte size of a stateful SHRINCS signature: an indicator byte, a randomizer, a leaf index, and an FXMSS signature. |
|`SHRINCS_SF_SIGNATURE_SIZE_MAX`| <!-- CONST START SHRINCS_SF_SIGNATURE_SIZE_MAX -->4615<!-- CONST END SHRINCS_SF_SIGNATURE_SIZE_MAX --> | `1 + 16 + ceildiv(FXMSS_INDEX_BITS, 8) + FXMSS_SIGNATURE_SIZE_MAX` | The maximum byte size of a stateful SHRINCS signature. Must stay below `SHRINCS_SL_SIGNATURE_SIZE`, so that the two signature shapes remain distinguishable by length. |

#### Stateless Constants

The FIPS-205 column gives the name of the parameter in FIPS-205.

| Constant | FIPS-205 | Value | Formula | Description |
|:-:|:-:|:-:|:-:|:-:|
| `WOTS_TW_CHAIN_COUNT1` | `len1` | <!-- CONST START WOTS_TW_CHAIN_COUNT1 -->32<!-- CONST END WOTS_TW_CHAIN_COUNT1 --> | `ceildiv(128, WOTS_TW_CHAIN_BITS)` | The number of Winternitz message chains per WOTS key. |
| `WOTS_TW_CHECKSUM_MAX` | `max_checksum` | <!-- CONST START WOTS_TW_CHECKSUM_MAX -->480<!-- CONST END WOTS_TW_CHECKSUM_MAX --> | `WOTS_TW_CHAIN_COUNT1 * (2**WOTS_TW_CHAIN_BITS - 1)` | The maximum possible sum of Winternitz hash chain indexes. |
| `WOTS_TW_CHAIN_COUNT2` | `len2` | <!-- CONST START WOTS_TW_CHAIN_COUNT2 -->3<!-- CONST END WOTS_TW_CHAIN_COUNT2 --> | The minimum number of bits needed to represent `WOTS_TW_CHECKSUM_MAX`, divided by `WOTS_TW_CHAIN_BITS`, rounding up, as in SLH-DSA Algorithm 1[^slhdsa]. | The number of Winternitz checksum chains per WOTS key. |
| `WOTS_TW_CHAIN_COUNT` | `len` | <!-- CONST START WOTS_TW_CHAIN_COUNT -->35<!-- CONST END WOTS_TW_CHAIN_COUNT --> | `WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2` | The overall number of Winternitz chains per WOTS key. |
| `WOTS_TW_CHAINS_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START WOTS_TW_CHAINS_SIZE -->560<!-- CONST END WOTS_TW_CHAINS_SIZE --> | `WOTS_TW_CHAIN_COUNT * 16` | The byte size of a full set of concatenated WOTS chain hashes.  |
| `SPHX_XMSS_SIGNATURE_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START SPHX_XMSS_SIGNATURE_SIZE -->704<!-- CONST END SPHX_XMSS_SIGNATURE_SIZE --> | `WOTS_TW_CHAINS_SIZE + 16 * SPHX_XMSS_HEIGHT` | The byte size of a serialized XMSS signature.  |
| `HYPERTREE_SIGNATURE_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START HYPERTREE_SIGNATURE_SIZE -->3520<!-- CONST END HYPERTREE_SIGNATURE_SIZE --> | `SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE` | The byte size of a hypertree signature. |
| `FORS_DIGEST_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START FORS_DIGEST_SIZE -->17<!-- CONST END FORS_DIGEST_SIZE --> | `ceildiv(SPHX_FORS_COUNT * SPHX_FORS_HEIGHT, 8)` | The byte size of a FORS message digest. Contains enough bits to select a random index for each FORS tree. |
| `FORS_SIGNATURE_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START FORS_SIGNATURE_SIZE -->2240<!-- CONST END FORS_SIGNATURE_SIZE --> | `16 * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1)` | The byte size of a FORS signature. |
| `SPHX_SIGNATURE_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START SPHX_SIGNATURE_SIZE -->5776<!-- CONST END SPHX_SIGNATURE_SIZE --> | `16 + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE` | The byte size of an SLH-DSA signature. |
| `SHRINCS_SL_SIGNATURE_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START SHRINCS_SL_SIGNATURE_SIZE -->5777<!-- CONST END SHRINCS_SL_SIGNATURE_SIZE --> | `1 + SPHX_SIGNATURE_SIZE` | The byte size of a stateless SHRINCS signature. |
| `SPHX_TREE_INDEX_BITS` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START SPHX_TREE_INDEX_BITS -->36<!-- CONST END SPHX_TREE_INDEX_BITS --> | `SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1)` | The number of bits needed to represent the index of an XMSS tree in the hypertree. |
| `SPHX_DIGEST_TREE_INDEX_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START SPHX_DIGEST_TREE_INDEX_SIZE -->5<!-- CONST END SPHX_DIGEST_TREE_INDEX_SIZE --> | `ceildiv(SPHX_TREE_INDEX_BITS, 8)` | The byte size of the tree index field extracted from the message digest. |
| `SPHX_DIGEST_LEAF_INDEX_SIZE` | <sub>(Not named in FIPS-205)</sub> | <!-- CONST START SPHX_DIGEST_LEAF_INDEX_SIZE -->2<!-- CONST END SPHX_DIGEST_LEAF_INDEX_SIZE --> | `ceildiv(SPHX_XMSS_HEIGHT, 8)` | The byte size of the leaf index field extracted from the message digest. |
| <sub>(Not named in SHRINCS)</sub> | `h` | 45 | `SPHX_LAYER_COUNT * SPHX_XMSS_HEIGHT` | The total height of the SLH-DSA hypertree. |
| `SPHX_DIGEST_PREFIX_SIZE` | `m` | <!-- CONST START SPHX_DIGEST_PREFIX_SIZE -->24<!-- CONST END SPHX_DIGEST_PREFIX_SIZE --> | `FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE` | The byte size of the prefix consumed from the message digest. Each field size is rounded up separately. |


### Key Generation Inputs

Generating a SHRINCS key requires a 48-byte random seed and a valid two-byte [FXMSS tree structure](#fxmss).
The structure encodes a [shape flag](#tree-shapes) followed by a depth byte subject to the [FXMSS addressing limits](#caveats).
The random seed is split into three 16-byte seeds.

- `sk_seed` is the core component of the secret key. Exposing this compromises the security of the keypair.
- `sk_prf` is a secret value used to derive per-message randomness.
- `pk_seed` is the public seed included in the public key.

More performant (but larger) secret key representations are possible.


#### Padding

To save computational effort, `pk_seed` is padded with zero bytes to a length of 64 bytes in most cases.
This aligns with the SHA-256 block size, so that `pk_seed` can be absorbed into the SHA-256 state, and that midstate can be cached & reused.


### Value Types

A function signature states the size of each value it takes and returns, in the notation below.
`shrincs.py` declares that notation as [`typing.Annotated`](https://docs.python.org/3/library/typing.html#typing.Annotated) metadata, so that it can be checked mechanically.
They are inert in the implementation, and the sizes they state are requirements on any implementation.

- `Bytes[n]` is a byte string of exactly `n` bytes.
  `n` may be an arithmetic expression over the constants this document defines, evaluated for the parameter set in force, as in `Bytes[2 + WOTS_C_CHAINS_SIZE]`.
- `Bytes[a:b]` is a byte string of at least `a` and at most `b` bytes.
  Both bounds are inclusive, unlike a Python slice.
  Either may be omitted: `Bytes[a:]` is at least `a` bytes, and `Bytes[:b]` at most `b`.
- A bare `bytes` is bounded only by its callers.
- `UInt8`, `UInt16`, `UInt32` and `UInt64` are integers in the ranges `[0, 2**8)`, `[0, 2**16)`, `[0, 2**32)` and `[0, 2**64)` respectively, serialized as described in [Utilities](#utilities).
  A bare `int` is an integer of unbounded width, and no value in this specification is negative.
- `Array[T, n]` is a sequence of exactly `n` values of type `T`.
  `n` may be an arithmetic expression over the constants this document defines, as it may in `Bytes[n]`.
- `list[T]` is a sequence of values of type `T`, as many of them as the paragraph beneath the signature states.
- `tuple[...]` is a fixed group of values of the given types, in that order, returned by the functions which produce more than one.
  Each element is written into the field its caller gives it, so the group has no size of its own.
- `Union[T, U]` is a value of one of the given types.
  For signatures, the indicator byte tells the reader which.
- `Optional[T]` is either a value of type `T` or `None`.
- `Result[T, E]` is either a bare value of type `T` or `Err(error)` with an error of type `E`.
  The errors `ContextTooLong`, `InvalidFxmssStructure` and `WotsCGrindExhausted` carry no fields.
- `bool` is true or false.

These sizes are normative.
A value is written into a field wide enough to hold it.
Writing one into a narrower field is an error rather than a value reduced to fit, and every field this specification writes is wide enough for every value which can reach it.

Assertions at function entry state additional input preconditions.
Like the annotated types, these preconditions are normative.
They express bounds and relationships between inputs, such as an index fitting a tree height or a signature length matching a leaf depth.
Callers must ensure that they hold before invoking the function.
A range stated for an output is normative in the same way, and callers may rely on it.
When the inputs of `shrincs_keygen`, `shrincs_sign` and `shrincs_verify` meet their annotated types, no entry assertion in this specification fails.
An implementation therefore does not need to check them at run time.

### Utilities

The specification uses the following operations and helper functions.

- `a**n` is the product of `n` copies of the integer `a`, for a non-negative integer `n`. `a**0` equals `1`.
- `a // b` divides the integer `a` by the positive integer `b`, rounding the quotient down.
- `ceildiv(a, b)` divides the non-negative integer `a` by the positive integer `b`, rounding the quotient up.
- `a % b` is the remainder `a - b * (a // b)` for a positive integer `b`.
- `sum(x)`: sums a sequence of numbers `x`.
- `replicate(b, n)`: returns a bytestring of length `n` containing only the repeated byte `b`, for `0 <= b < 256` and `n >= 0`.
- `zeros(n)`: returns a bytestring of length `n` containing only repeated zero bytes, for `n >= 0`.
- `range(start, end)`: returns the ascending sequence of all integers `i` such that `start <= i < end`.
  `range(end)` means `range(0, end)`.
- `+` also denotes concatenation for byte strings and lists.
- `xs * n` also repeats the list `xs` `n` times, for `n >= 0`.
- `concat(array)`: concatenates an array of byte strings.
- `to_bytes(x, n)`: returns the `n`-byte big-endian encoding of the integer `x`, for `0 <= x < 2**(8*n)`.
- `from_bytes(s)`: returns the integer whose big-endian encoding is the byte string `s`.
- `x[i]` is the element of `x` at index `i`, counting from `0`, and `x[a:b]` is the part of `x` from index `a` up to but not including `b`.
  A bound left out, as in `x[:b]` or `x[a:]`, is the start or the end of `x`.
- `a, b = x` assigns the two elements of `x` to `a` and `b`, in order.
- `isinstance(x, Err)` is true if the `Result` value `x` is an `Err`, and false if it is a bare value.

For a local variable `x` holding an integer or a byte string, `x op= y` assigns the result of `x op y` to `x`.

Every algorithm and every derived constant in this specification is computed with exact integer arithmetic.
Division in them appears only in the two integer forms above, so the specification never leaves a rounding decision to the implementation.
Note that `ceildiv(a, b)` must round up for every `a` it is given: writing it as a division that rounds toward zero, which is what the division operator does in most languages, would silently round down instead.

Every quantity in this specification denotes a mathematical integer, and every operation on one is exact.
Arithmetic never wraps at a machine word boundary, saturates, or implicitly truncates its result.
Subtraction computes the exact difference, and division rounds as defined above.
If an operation would produce a result outside the range specified for that value, the operation violates the specification.
It does not produce a different value within the range.

The [value types](#value-types) above are therefore refinements, not representations.
`UInt8` through `UInt64` assert that a value lies in `[0, 2**8)` through `[0, 2**64)`.

Unless stated otherwise, all integers are serialized to and parsed from bytes as fixed-width, big-endian (network byte order) values, where the width is the size of the byte field the integer occupies.


#### Integer shifts

Both operands are integers and must satisfy `x >= 0` and `n >= 0`.

- `x << n` equals `x * (2**n)`.
- `x >> n` equals `x // (2**n)`.

If `x` fits in `w` unsigned bits, `x >> n` is zero for `n >= w`.


#### Bitwise XOR

For non-negative integers `x` and `y`, `x ^ y` is their bitwise exclusive OR.
Align their binary representations at the least significant bit and extend each with leading zeros.
Each result bit is `1` exactly when the corresponding input bits differ.

<!-- DOC START xor -->
Requires `len(s1) == len(s2)`. Returns a byte string of the same length
by applying `^` to the corresponding bytes of `s1` and `s2`.

```py
def xor(s1: bytes, s2: bytes) -> bytes:
  assert len(s1) == len(s2)

  return bytes((b1 ^ b2 for (b1, b2) in zip(s1, s2)))
```
<!-- DOC END xor -->


#### `base_2b(...)`

<!-- DOC START base_2b -->
Decomposes the bytes `x` into `out_len` groups of `b` bits which are each
parsed as an integer in the range `[0, 2**b)`. The leading `out_len * b` bits
of `x` are parsed. If `x` is shorter than `out_len * b` bits, the missing
trailing bits are treated as zero. Requires `b > 0` and `out_len > 0`.

This version is equivalent to SLH-DSA Algorithm 4[^slhdsa] when `x`
contains at least `out_len * b` bits.

The FIPS `while` loop terminates because each byte adds eight bits.
Computing the refill count up front lets us write it as a `for` loop with
an explicit bound. We can then reason about every loop used by SHRINCS
the same way.

```py
def base_2b(x: bytes, b: int, out_len: int) -> list[int]:
  assert b > 0
  assert out_len > 0

  baseb = [0] * out_len # output array
  j = 0                 # counts the bytes read from the input x.
  bits = 0              # counts the bits accumulated
  total = 0             # accumulator, collects bits from x

  for out in range(out_len):
    for _ in range(ceildiv(b - bits if b > bits else 0, 8)): # FIPS-205 DIVERGENCE
      total = (total << 8) + (x[j] if j < len(x) else 0) # FIPS-205 DIVERGENCE
      j = j + 1
      bits = bits + 8

    bits = bits - b
    baseb[out] = total >> bits
    total %= 2**bits # prevent accumulator from overflowing

  return baseb
```
<!-- DOC END base_2b -->


### Building Blocks

SHRINCS is a high-level construction built out of many smaller sub-schemes.
To fully specify SHRINCS we start by defining the lowest level building blocks - addresses and the _hash functions_ and _pseudorandom functions_ (PRFs) - followed by the one-time signature schemes WOTS-TW and WOTS+C, and then the few-time signature scheme FORS, and finally we will move on to the higher-level constructions like XMSS and SLH-DSA, which together form SHRINCS.

```
     ADRS
        \
      hash functions
          & PRFs
        /         \
       /         /   \
      /         /      \
   WOTS+C   WOTS-TW   FORS
    /           \      /
   /             \    /
 FXMSS           SLH-DSA
    \        (contains XMSS)
     \           /
      \         /
       \       /
        SHRINCS
```


### ADRS

A critical security property of SHRINCS and its components is that every hash function invocation used in the verification algorithm must be _unique,_ so that inputs used in one hash function cannot be reused to produce the same output in another hash function.

To accomplish this goal, we will use _tweakable hash functions_ (explained below) which modify a hash function with some context-dependent location information.
This unambiguously specifies the exact instance of the hash function in the signing/verification algorithms where the hash function is being used.
This location is called an _address_ and we encode it into a 22-byte array, often called an `ADRS`.[^adrs]


#### Stateless ADRS Format

| `ADRS` Field | Size | Purpose |
|:-:|:-:|:-:|
| `layer` | 1 byte | Specifies the layer in the SLH-DSA hypertree. The topmost layer is at layer `SPHX_LAYER_COUNT - 1`. |
| `tree_address` | 8 bytes | A 64-bit integer serialized with big-endian encoding. Specifies the index of an XMSS tree within a layer of the SLH-DSA hypertree. |
| `type` | 1 byte | A context-dependent flag which gives meaning to the remaining 12 bytes. |
| `payload` | 12 bytes | <br> Usage depends on the `type` field. <br> <br> |


#### Stateful ADRS Format

| `ADRS` Field | Size | Purpose |
|:-:|:-:|:-:|
| `node_height` | 1 byte | Specifies the height of a node or leaf in the FXMSS tree. The root node is at height `FXMSS_HEIGHT`. |
| `node_index` | 8 bytes | A 64-bit integer serialized with big-endian encoding. Specifies the node index (from the left) within a layer of the FXMSS tree. |
| `type` | 1 byte | A context-dependent flag which gives meaning to the remaining 12 bytes. |
| `payload` | 12 bytes | <br> Usage depends on the `type` field. <br> <br> |


#### ADRS Types

| `ADRS` Type | Value | Purpose | Signing Path |
|:-:|:-:|:-:|:-:|
| `SL_WOTS_TW_HASH` | 0 | Used when iterating WOTS-TW hash chains. | Stateless |
| `SL_WOTS_TW_PK`  | 1 | Used when compressing WOTS-TW public keys. | Stateless |
| `SL_XMSS_TREE` | 2 | Used when combining merkle nodes in the SLH-DSA hypertree. | Stateless |
| `SL_FORS_TREE` | 3 | Used when combining merkle nodes in FORS trees. | Stateless |
| `SL_FORS_ROOTS` | 4 | Used when compressing FORS merkle roots together. | Stateless |
| `SL_WOTS_TW_PRF` | 5 | Used when generating WOTS-TW secret preimages. | Stateless |
| `SL_FORS_PRF` | 6 | Used when generating FORS secret preimages. | Stateless |
| `SF_WOTS_C_HASH` | 16 | Used when iterating WOTS+C hash chains. | Stateful |
| `SF_WOTS_C_PK`  | 17 | Used when compressing WOTS+C public keys. | Stateful |
| `SF_FXMSS_TREE` | 18 | Used when combining merkle nodes in the stateful FXMSS tree. | Stateful |
| `SF_WOTS_C_PRF` | 21 | Used when generating WOTS+C secret preimages. | Stateful |
| `SF_WOTS_C_GRIND` | 22 | Used when grinding WOTS+C message digests. | Stateful |


#### ADRS Payloads

Each `ADRS` type gives different contextual meaning to the 12 bytes of the ADRS `payload` field.
The following table describes how they are used under each ADRS type flag.

| Stateless `ADRS` Type | Payload Format | &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Stateful `ADRS` Type | Payload Format |
|:-:|-|:-:|:-:|-|
| `SL_WOTS_TW_HASH` | 4 bytes: key pair index <br> 4 bytes: chain index <br> 4 bytes: hash index | | `SF_WOTS_C_HASH` | 4 bytes: zero padding <br> 4 bytes: chain index <br> 4 bytes: hash index |
| `SL_WOTS_TW_PK` | 4 bytes: key pair index <br> 8 bytes: zero padding | | `SF_WOTS_C_PK` | 12 bytes: zero padding |
| `SL_XMSS_TREE` | 4 bytes: zero padding <br> 4 bytes: tree height <br> 4 bytes: tree index | | `SF_FXMSS_TREE` | 12 bytes: zero padding |
| `SL_FORS_TREE` | 4 bytes: key pair index <br> 4 bytes: tree height <br> 4 bytes: tree index | | `SF_WOTS_C_PRF` | 2 bytes: tree structure <br> 2 bytes: zero padding <br> 4 bytes: chain index <br> 4 bytes: zero padding |
| `SL_FORS_ROOTS` | 4 bytes: key pair index <br> 8 bytes: zero padding | | `SF_WOTS_C_GRIND` | 12 bytes: zero padding |
| `SL_WOTS_TW_PRF` | 4 bytes: key pair index <br> 4 bytes: chain index <br> 4 bytes: zero padding | | | |
| `SL_FORS_PRF` | 4 bytes: key pair index <br> 4 bytes: zero padding <br> 4 bytes: tree index | | | |

The implementation below represents each address type as an immutable record which exposes only its meaningful fields.
Serializing a record produces the 22-byte format above, with every unused payload word set to zero.

<!-- ADDRESS TYPES START -->
```py
@dataclass(frozen=True)
class Address:
  """
  Base class for typed addresses used by tweakable hash functions. `height` and
  `index` encode the common 9-byte prefix. On the stateless path they identify a
  hypertree layer and XMSS tree. On the stateful path they identify an FXMSS node.
  Concrete subclasses select the address type and expose its meaningful payload
  fields.
  """
  height: UInt8
  index: UInt64

  def pack(
      self,
      address_type: UInt8,
      word1: UInt32 = 0,
      word2: UInt32 = 0,
      word3: UInt32 = 0,
  ) -> Bytes[22]:
    """
    Serializes the common prefix, address type, and three payload words to 22 bytes.
    """
    return (to_bytes(self.height, 1)
            + to_bytes(self.index, 8)
            + to_bytes(address_type, 1)
            + to_bytes(word1, 4)
            + to_bytes(word2, 4)
            + to_bytes(word3, 4))

@dataclass(frozen=True)
class WotsTwHash(Address):
  keypair_index: UInt32
  chain_index: UInt32
  hash_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WOTS_TW_HASH,
                     word1=self.keypair_index, word2=self.chain_index, word3=self.hash_index)

@dataclass(frozen=True)
class WotsTwPrf(Address):
  keypair_index: UInt32
  chain_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WOTS_TW_PRF, word1=self.keypair_index, word2=self.chain_index)

@dataclass(frozen=True)
class WotsTwPk(Address):
  keypair_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WOTS_TW_PK, word1=self.keypair_index)

@dataclass(frozen=True)
class XmssTree(Address):
  tree_height: UInt32
  tree_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_XMSS_TREE, word2=self.tree_height, word3=self.tree_index)

@dataclass(frozen=True)
class ForsTree(Address):
  keypair_index: UInt32
  tree_height: UInt32
  tree_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_FORS_TREE,
                     word1=self.keypair_index, word2=self.tree_height, word3=self.tree_index)

@dataclass(frozen=True)
class ForsRoots(Address):
  keypair_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_FORS_ROOTS, word1=self.keypair_index)

@dataclass(frozen=True)
class ForsPrf(Address):
  keypair_index: UInt32
  tree_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_FORS_PRF, word1=self.keypair_index, word3=self.tree_index)

@dataclass(frozen=True)
class WotsCHash(Address):
  chain_index: UInt32
  hash_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SF_WOTS_C_HASH, word2=self.chain_index, word3=self.hash_index)

@dataclass(frozen=True)
class WotsCPrf(Address):
  tree_shape: UInt8
  tree_depth: UInt8
  chain_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(
      SF_WOTS_C_PRF,
      word1=(self.tree_shape << 24) + (self.tree_depth << 16),
      word2=self.chain_index,
    )

@dataclass(frozen=True)
class WotsCPk(Address):
  def serialize(self) -> Bytes[22]:
    return self.pack(SF_WOTS_C_PK)

@dataclass(frozen=True)
class WotsCGrind(Address):
  def serialize(self) -> Bytes[22]:
    return self.pack(SF_WOTS_C_GRIND)

@dataclass(frozen=True)
class FxmssTree(Address):
  def serialize(self) -> Bytes[22]:
    return self.pack(SF_FXMSS_TREE)
```
<!-- ADDRESS TYPES END -->


The following figures show, for each `ADRS` type, how the 22-byte address is laid out: the common leading fields (`layer` and `tree_address` for stateless types, `node_height` and `node_index` for stateful types) and the `type` field, followed by the type-specific interpretation of the 12-byte `payload`.
Field widths are drawn proportional to their byte sizes, with byte offsets along the top.

<img src="bip-XXXX/img/adrs-stateless.svg" alt="Stateless ADRS types">

<sup>Stateless (`SL_*`) `ADRS` types, used along the SLH-DSA hypertree signing path.</sup>

<img src="bip-XXXX/img/adrs-stateful.svg" alt="Stateful ADRS types">

<sup>Stateful (`SF_*`) `ADRS` types, used along the FXMSS signing path.</sup>


### Hash and Pseudorandom Functions

SHRINCS builds all of these functions from SHA-256[^sha256] as the base hash function, which we invoke as the primitive function `sha256(x)`, returning a 32-byte array.
Outputs are often truncated, which we denote using Pythonic list-slicing notation: `sha256(x)[:16]`.

<!-- DOC START sha256 -->
The `sha256` hash function.

- Inputs:
  - `message`: a message of at most `2**61 - 1` bytes.
- Output:
  - a 32-byte hash.

```py
def sha256(message: Bytes[:2**61 - 1]) -> Bytes[32]
```
<!-- DOC END sha256 -->

SHA-256 accepts an input of at most `2**61 - 1` bytes: its padding encodes the message length in a 64-bit field that counts bits, so the input cannot exceed `2**64 - 1` bits.
HMAC-SHA256 prepends a single 64-byte block to the message before hashing it, so `hmac_sha256` accepts at most `2**61 - 1 - 64` bytes.
These two primitive limits are the root of every message-length bound in the scheme; the resulting cap on a SHRINCS message is derived in [Maximum Message Length](#maximum-message-length).

These functions fall into three families, described in the following sections: _tweakable hash functions_, _pseudorandom functions_, and _message digest functions_.
Though built on the same primitive, they play conceptually distinct roles and are relied on for different security properties.


#### Tweakable Hash Functions

A tweakable hash function can be thought of as a hash function which supports additional independent parameters that scope it to a specific role.
Concretely, each invocation is parameterized by a public parameter, `pk_seed`, and a tweak, the `ADRS`, so that the same input hashed at two different positions yields unrelated outputs.


##### `T_sl(...)`

<!-- DOC START T_sl -->
The `T_sl` tweaked hash function. Compresses `WOTS_TW_CHAIN_COUNT` Winternitz chain tips into a
single 16-byte hash.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `ADRS`: a `WotsTwPk` address.
  - `M_l`: a `WOTS_TW_CHAINS_SIZE`-byte concatenation of chain tips.
- Output:
  - a 16-byte hash.

This function is only used in the stateless path, and by both the signer and the verifier.

```py
def T_sl(pk_seed: Bytes[16], ADRS: WotsTwPk, M_l: Bytes[WOTS_TW_CHAINS_SIZE]) -> Bytes[16]:
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_l)[:16]
```
<!-- DOC END T_sl -->


##### `T_sf(...)`

<!-- DOC START T_sf -->
The `T_sf` tweaked hash function. Compresses `WOTS_C_CHAIN_COUNT` Winternitz chain tips into a
single 16-byte hash.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `ADRS`: a `WotsCPk` address.
  - `M_l`: a `WOTS_C_CHAINS_SIZE`-byte concatenation of chain tips.
- Output:
  - a 16-byte hash.

This function is only used in the stateful path, and by both the signer and the verifier.

```py
def T_sf(pk_seed: Bytes[16], ADRS: WotsCPk, M_l: Bytes[WOTS_C_CHAINS_SIZE]) -> Bytes[16]:
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_l)[:16]
```
<!-- DOC END T_sf -->


##### `T_k(...)`

<!-- DOC START T_k -->
The `T_k` tweaked hash function. Compresses `SPHX_FORS_COUNT` FORS tree roots into a single
16-byte hash.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `ADRS`: a `ForsRoots` address.
  - `M_k`: a `SPHX_FORS_COUNT * 16`-byte concatenation of FORS tree roots.
- Output:
  - a 16-byte hash.

This function is only used in the stateless path, and by both the signer and the verifier.

```py
def T_k(pk_seed: Bytes[16], ADRS: ForsRoots, M_k: Bytes[SPHX_FORS_COUNT * 16]) -> Bytes[16]:
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_k)[:16]
```
<!-- DOC END T_k -->


##### `F(...)`

<!-- DOC START F -->
The `F` tweaked hash function. Hashes a single 16-byte input, to generate and iterate Winternitz
hash chains and to hash FORS leaves.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `ADRS`: a `WotsTwHash`, `WotsCHash` or `ForsTree` address.
  - `M_1`: a 16-byte hash.
- Output:
  - a 16-byte hash.

This function is used in both stateful and stateless paths, and by both the signer and the verifier.

```py
def F(pk_seed: Bytes[16], ADRS: Union[WotsTwHash, WotsCHash, ForsTree], M_1: Bytes[16]) -> Bytes[16]:
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_1)[:16]
```
<!-- DOC END F -->


##### `H(...)`

<!-- DOC START H -->
The `H` tweaked hash function. Combines a pair of 16-byte Merkle child nodes into their 16-byte
parent, building the Merkle trees in XMSS and FORS.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `ADRS`: an `XmssTree`, `FxmssTree` or `ForsTree` address.
  - `M_2`: a 32-byte concatenation of two child node hashes.
- Output:
  - a 16-byte hash.

This function is used in both stateful and stateless paths, and by both the signer and the verifier.

```py
def H(pk_seed: Bytes[16], ADRS: Union[XmssTree, FxmssTree, ForsTree], M_2: Bytes[32]) -> Bytes[16]:
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_2)[:16]
```
<!-- DOC END H -->


##### `H_grind(...)`

<!-- DOC START H_grind -->
The `H_grind` tweaked hash function. Hashes a 32-byte `digest` and a grinding `counter` to produce
a candidate for WOTS+C.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `ADRS`: a `WotsCGrind` address, of which only the leading 10 bytes are hashed.
  - `digest`: a 32-byte digest.
  - `counter`: a 16-bit unsigned integer.
- Output:
  - a 16-byte hash.

This function is only used in the stateful path, and by both the signer and the verifier.

```py
def H_grind(pk_seed: Bytes[16], ADRS: WotsCGrind, digest: Bytes[32], counter: UInt16) -> Bytes[16]:
  return sha256(pk_seed + zeros(48) + ADRS.serialize()[:10] + digest + zeros(8) + to_bytes(counter, 2))[:16]
```
<!-- DOC END H_grind -->

The extra 8 bytes of padding before the counter ensures the counter lines up with the SHA-256 message schedule word boundaries.

Notice we only use the first 10 bytes of `ADRS`.
This ensures the entire hash input fits inside a single SHA-256 compression call, given the cached `pk_seed` input.
The remaining 12 bytes are always zero padding.


#### Pseudorandom Functions

A _pseudorandom function_ produces output indistinguishable from random to anyone who does not know its key.
SHRINCS instantiates its two pseudorandom functions as _keyed hash functions_, that is, hash functions that take a dedicated key input alongside the message.
Both are keyed by a secret: `PRF` is keyed by `sk_seed` and derives secret key material, while `PRF_msg` is keyed by `sk_prf` and derives the per-message randomizer.
`PRF_msg` comes in a stateless and a stateful variant, `PRF_msg_sl` and `PRF_msg_sf`, both built on HMAC-SHA256[^hmac], which we invoke as the function `hmac_sha256(key, message)`.

##### `hmac_sha256(...)`

<!-- DOC START hmac_sha256 -->
The `hmac_sha256` keyed hash function.

- Inputs:
  - `key`: a key of at most 64 bytes.
  - `message`: a message of at most `2**61 - 1 - 64` bytes.
- Output:
  - a 32-byte hash.

```py
def hmac_sha256(key: Bytes[:64], message: Bytes[:2**61 - 1 - 64]) -> Bytes[32]:
  padded_key = key + zeros(64 - len(key))
  inner = sha256(xor(padded_key, replicate(0x36, 64)) + message)
  return sha256(xor(padded_key, replicate(0x5C, 64)) + inner)
```
<!-- DOC END hmac_sha256 -->


##### `PRF(...)`

<!-- DOC START PRF -->
The `PRF` pseudorandom function. Derives a secret 16-byte preimage from `sk_seed`, for signing
and key generation.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `sk_seed`: a 16-byte secret.
  - `ADRS`: a `WotsTwPrf`, `WotsCPrf` or `ForsPrf` address.
- Output:
  - a 16-byte hash.

This function is used in both stateful and stateless paths, but only by the signer.

```py
def PRF(
    pk_seed: Bytes[16], sk_seed: Bytes[16], ADRS: Union[WotsTwPrf, WotsCPrf, ForsPrf]
) -> Bytes[16]:
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + sk_seed)[:16]
```
<!-- DOC END PRF -->

Note the order of the arguments passed to `PRF` is _not_ the same order in which those arguments are processed by `sha256`.
This aligns with definitions in FIPS-205[^slhdsa].


##### `PRF_msg_sl(...)`

<!-- DOC START PRF_msg_sl -->
The `PRF_msg_sl` pseudorandom function. Derives the per-message randomizer for the stateless path via
HMAC-SHA256.

- Inputs:
  - `sk_prf`: a 16-byte secret.
  - `opt_rand`: a 16-byte value.
  - `M`: a message of at most `2**61 - 1 - 64 - 16` bytes.
- Output:
  - a 16-byte hash.

This function is only used in the stateless path, and only by the signer.

`opt_rand` is set to either `pk_seed` (giving the "deterministic variant" of SLH-DSA[^slhdsa]),
or a 16-byte random value sampled from a secure RNG (the "hedged variant" of SLH-DSA, which increases
resistance to side-channel attacks).

```py
def PRF_msg_sl(sk_prf: Bytes[16], opt_rand: Bytes[16], M: Bytes[:2**61 - 1 - 64 - 16]) -> Bytes[16]:
  return hmac_sha256(key=sk_prf, message=opt_rand + M)[:16]
```
<!-- DOC END PRF_msg_sl -->


##### `PRF_msg_sf(...)`

<!-- DOC START PRF_msg_sf -->
The `PRF_msg_sf` function. Derives the per-message randomizer for the stateful path via
HMAC-SHA256.

- Inputs:
  - `sk_prf`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `leaf_height`: an 8-bit unsigned integer, the height of the signing leaf.
  - `leaf_index`: a 32-bit unsigned integer, the index of the signing leaf.
  - `M`: a message of at most `2**61 - 1 - 64 - 25` bytes.
- Output:
  - a 16-byte hash.

This function is only used in the stateful path, and only by the signer.

```py
def PRF_msg_sf(
    sk_prf: Bytes[16],
    pk_seed: Bytes[16],
    leaf_height: UInt8,
    leaf_index: UInt32,
    M: Bytes[:2**61 - 1 - 64 - 25],
) -> Bytes[16]:
  leaf = to_bytes(leaf_height, 1) + to_bytes(leaf_index, 8)
  return hmac_sha256(key=sk_prf + replicate(0xFF, 48), message=pk_seed + leaf + M)[:16]
```
<!-- DOC END PRF_msg_sf -->

The `sk_prf` is padded with `0xFF` up until it is 64 bytes long.
This ensures domain separation between stateful and stateless paths.

Unlike `PRF_msg_sl`, `PRF_msg_sf` takes no additional randomness, so stateful signing is deterministic.
Repeating a stateful signing call with the same secret key, state counter, message, and context returns an identical signature.
This holds only if the secret key, including its cached `sl_root` and `sf_root`, is unchanged between the calls and both computations are free of faults.

The leaf position is encoded as one byte of height followed by eight bytes of index, matching the prefix of a [stateful address](#stateful-adrs-format).[^fxmss_index_32]


#### Message Digest Functions

Signing does not hash the user's message directly.
Instead, the message is compressed together with a randomizer `R` into a short digest, which the one-time and few-time signatures then sign.
SHRINCS uses a different digest function on each path.
The stateless `H_msg_sl` is a keyed hash function, keyed by `R`.
The stateful `H_msg_sf` is a tweakable hash function that takes the signing leaf's height and index as its tweak.

##### `H_msg_sl(...)`

<!-- DOC START H_msg_sl -->
The `H_msg_sl` message hash function. Produces the 32-byte signing digest for the stateless path.

- Inputs:
  - `R`: a 16-byte randomizer.
  - `pk_seed`: a 16-byte public seed.
  - `sl_root`: the 16-byte stateless root hash.
  - `M`: a message of at most `2**61 - 1 - 48` bytes.
- Output:
  - a 32-byte hash.

This function is only used in the stateless path, and by both the signer and the verifier.

Note that `pk_seed` is not padded in this keyed hash function.

```py
def H_msg_sl(
    R: Bytes[16], pk_seed: Bytes[16], sl_root: Bytes[16], M: Bytes[:2**61 - 1 - 48]
) -> Bytes[32]:
  return sha256(R + pk_seed + sha256(R + pk_seed + sl_root + M) + zeros(4))
```
<!-- DOC END H_msg_sl -->

The outer hash computes the first 32-byte MGF1-SHA-256 block.
`slh_dsa_digest_message` consumes its first `m = 24` bytes, which match the FIPS-205 definition for this parameter set.[^slhdsa][^mgf1]


##### `H_msg_sf(...)`

<!-- DOC START H_msg_sf -->
The `H_msg_sf` message hash function. Produces the 32-byte signing digest for the stateful path.

- Inputs:
  - `R`: a 16-byte randomizer.
  - `pk_seed`: a 16-byte public seed.
  - `sf_root`: the 16-byte stateful root hash.
  - `leaf_height`: an 8-bit unsigned integer, the height of the signing leaf.
  - `leaf_index`: a 32-bit unsigned integer, the index of the signing leaf.
  - `M`: a message of at most `2**61 - 1 - 57` bytes.
- Output:
  - a 32-byte hash.

This function is only used in the stateful path, and by both the signer and the verifier.

Note that `pk_seed` is not padded in this tweakable hash function.

```py
def H_msg_sf(
    R: Bytes[16],
    pk_seed: Bytes[16],
    sf_root: Bytes[16],
    leaf_height: UInt8,
    leaf_index: UInt32,
    M: Bytes[:2**61 - 1 - 57],
) -> Bytes[32]:
  leaf = to_bytes(leaf_height, 1) + to_bytes(leaf_index, 8)
  return sha256(R + pk_seed + sha256(R + pk_seed + sf_root + leaf + M) + leaf)
```
<!-- DOC END H_msg_sf -->

The leaf position is encoded as one byte of height followed by eight bytes of index, matching the prefix of a [stateful address](#stateful-adrs-format).[^fxmss_index_32]

Unlike `H_msg_sl`, `H_msg_sf` is specific to the stateful component and therefore need not match the definition of `H_msg` in FIPS-205[^slhdsa].
This accounts for two intentional differences from `H_msg_sl`:

- There is no trailing 4-byte zero-padding on the outer hash.
  That padding exists only to make `H_msg_sl` match the MGF1-SHA-256[^mgf1] definition mandated by FIPS-205, which does not apply here.
- The WOTS+C leaf position is bound into both the inner and outer hash inputs.
  This domain-separates the stateful digest by the leaf used to sign it.


#### Implementation Notes

- The only difference between `T_sf`, `T_sl`, `T_k`, `F`, and `H` is the byte-length of the third input parameter.
  They are defined as different hash functions for security.
- `PRF_msg_sl` may be replaced with an XOF such as MGF1-SHA-256 or SHAKE256, from which the caller can sample multiple randomizers for the purposes of grinding to implement hypertree pruning[^pruning] more efficiently.
  For security, the XOF itself needs to provide the required security guarantees of a PRF, and the XOF should absorb the same inputs as `PRF_msg_sl`.
- `F(...)` is the most performance-critical hash function to optimize, as it dominates the runtime of signing, keygen, and verification.
- The padded `pk_seed` should be absorbed into a SHA-256 midstate which is cached and reused.
  **This doubles performance.**
- These tweakable hash functions often handle secret inputs like `sk_seed`, so implementations should be free of control flows which branch and leak side-channel information based on potentially-secret data.
  Inputs should not be copied in memory unless securely erased afterwards.
- Many of these hash functions are invoked on independent data, and so can be run in parallel.
  Platforms with access to vectorized (SIMD) instruction sets on x86[^simd_x86] or ARM[^simd_arm] CPUs may utilize them to parallelize SHA-256[^sha256x8] to improve performance significantly: a factor of 4 or more in some cases.
- Implementors can use SHA2 hardware acceleration[^sha_ni], though this is best used to accelerate verification, not signing or keygen[^sha_ni_bench].


### WOTS Schemes

A _one-time signature_ (OTS) scheme restricts signers to creating at most one signature per keypair.
If this assumption is broken by publishing distinct signatures, then adversaries will be capable of forging new ones.
While limited in their practical utility, hash-based OTS schemes are a crucial building block to construct more advanced hash-based signature schemes.

The following two sections describe a pair of related one-time signature schemes: WOTS-TW and WOTS+C.

- WOTS+C is used for the stateful signing path.
- WOTS-TW is used for the stateless signing path.

Both WOTS-TW and WOTS+C are variants of the original _Winternitz one-time signature scheme_ (WOTS),[^merkle] but each has a distinct performance profile and features.
WOTS-TW is standardized in SLH-DSA[^slhdsa], which calls it WOTS+, and so we use it to preserve compatibility.
WOTS+C produces shorter signatures with faster and constant-work verification, but is not compatible with SLH-DSA and so we only use it on the stateful path where compatibility is not a concern.
WOTS+C can also technically fail when signing, a rare edge case which parameters must be carefully engineered to avoid.
See [On Signing Fallibility](#on-signing-fallibility).


#### Informal Description

Here follows an intuitive description of Winternitz OTS (WOTS) schemes in general.

A WOTS private key is an array of secret preimages.
Each preimage is hashed, and the output is then hashed again, and so on, forming a _chain_ of hashes.
After some prescribed number of steps in the chain (iterating the hash function) we reach the _tip_ of the hash chain.
The _tips_ of those hash chains form the Winternitz public key.

To sign, the key holder maps an approved message to a set of integers which each index a node in a hash chain, and reveals the hashes at those indexes as the Winternitz signature.

The verifier maps the message to those same integers as the signer did, and finishes computing the hash chains.
If the signer revealed the correct nodes, then the verifier will have recomputed the same hash chain tips that compose the signer's public key.

<img src="bip-XXXX/img/wots-diagram-generic.svg" alt="Simplified WOTS example with four hash chains of length four">

<sup>This diagram illustrates a simplified example of WOTS, using 4 hash chains of length 4 to sign an 8-bit message.</sup>

As written, this would be insecure: Adversaries could forge signatures by finding a message which maps to a higher set of indexes.
WOTS-TW uses additional checksum hash chains. WOTS+C instead prefixes the signature with a two-byte counter that maps the message to indexes that sum to a specific constant.


### WOTS Algorithm

Both WOTS schemes iterate their hash chains the same way, differing only in the `ADRS` type the steps are tweaked by.
Each scheme therefore has its own chaining function, which sets that type itself rather than leaving it to every caller.


#### `wots_tw_chain_iter(...)`

<!-- DOC START wots_tw_chain_iter -->
The WOTS-TW hash chain iteration function. Iterates the hash chain from index `start` to `stop`,
returning the node at index `stop`. Each step is tweaked by the address of the
chain, with the hash index set to that step. Algorithm 5 takes a start index `i` and a number
of steps `s` instead: `start` is `i` and `stop` is `i + s`.

- Inputs:
  - `node`: a 16-byte hash.
  - `start`: a 32-bit unsigned integer, the index of `node` in its hash chain, less than
    `2**WOTS_TW_CHAIN_BITS`.
  - `stop`: a 32-bit unsigned integer, the final chain index, at least `start` and at most
    `2**WOTS_TW_CHAIN_BITS - 1`.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS-TW keypair.
  - `chain_index`: a 32-bit unsigned integer, the index of the chain within the keypair.
- Output:
  - a 16-byte hash at index `stop`.

This function is only used in the stateless path, and by both the signer and the verifier.

Corresponds to SLH-DSA Algorithm 5[^slhdsa].

```py
def wots_tw_chain_iter(
    node: Bytes[16],
    start: UInt32,
    stop: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
    chain_index: UInt32,
) -> Bytes[16]:
  assert start <= stop < 2**WOTS_TW_CHAIN_BITS

  for j in range(start, stop):
    node = F(pk_seed, WotsTwHash(layer, tree_address, keypair_index, chain_index, j), node)
  return node
```
<!-- DOC END wots_tw_chain_iter -->


#### `wots_c_chain_iter(...)`

<!-- DOC START wots_c_chain_iter -->
The WOTS+C hash chain iteration function. Iterates the hash chain from index `start` to `stop`,
returning the node at index `stop`. Each step is tweaked by the address of the
chain, with the hash index set to that step.

- Inputs:
  - `node`: a 16-byte hash.
  - `start`: a 32-bit unsigned integer, the index of `node` in its hash chain, less than
    `2**WOTS_C_CHAIN_BITS`.
  - `stop`: a 32-bit unsigned integer, the final chain index, at least `start` and at most
    `2**WOTS_C_CHAIN_BITS - 1`.
  - `pk_seed`: a 16-byte public seed.
  - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
  - `node_index`: a 64-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
  - `chain_index`: a 32-bit unsigned integer, the index of the chain within the keypair.
- Output:
  - a 16-byte hash at index `stop`.

This function is only used in the stateful path, and by both the signer and the verifier.

```py
def wots_c_chain_iter(
    node: Bytes[16],
    start: UInt32,
    stop: UInt32,
    pk_seed: Bytes[16],
    node_height: UInt8,
    node_index: UInt64,
    chain_index: UInt32,
) -> Bytes[16]:
  assert start <= stop < 2**WOTS_C_CHAIN_BITS

  for j in range(start, stop):
    node = F(pk_seed, WotsCHash(node_height, node_index, chain_index, j), node)
  return node
```
<!-- DOC END wots_c_chain_iter -->


### WOTS-TW

WOTS-TW is the classic variant of Winternitz one-time signatures[^merkle] which uses a checksum to prevent forgeries.
In WOTS-TW, a 128-bit message is mapped directly into an array of `WOTS_TW_CHAIN_COUNT1` hash chain indexes. The checksum is their maximum possible sum minus their actual sum.
This checksum is then encoded into `WOTS_TW_CHAIN_COUNT2` hash chain indexes which are appended to the message indexes before signing and verification.

This process starts by breaking a 128-bit message into `WOTS_TW_CHAIN_COUNT1` integers of `WOTS_TW_CHAIN_BITS` bits each in the range `[0, 2**WOTS_TW_CHAIN_BITS)`.
The maximum possible sum of those indexes would be if every index was equal to `2**WOTS_TW_CHAIN_BITS - 1`, so the maximum sum is

```py
WOTS_TW_CHECKSUM_MAX = WOTS_TW_CHAIN_COUNT1 * (2**WOTS_TW_CHAIN_BITS - 1)
```

This constant is also defined explicitly in the earlier [table of derived constants](#derived-constants).

Given an array of `msg_indexes`, the checksum can be computed by:

```py
checksum = WOTS_TW_CHECKSUM_MAX - sum(msg_indexes)
```

This checksum is then converted into `WOTS_TW_CHAIN_COUNT2` integers of `WOTS_TW_CHAIN_BITS` bits each, which are appended to the original `msg_indexes`.


#### `wots_tw_message_to_indexes(...)`

<!-- DOC START wots_tw_message_to_indexes -->
The WOTS-TW message map function. Converts a 16-byte `message` into a checksummed array of
`WOTS_TW_CHAIN_COUNT` chain indexes in `[0, 2**WOTS_TW_CHAIN_BITS)`.

- Inputs:
  - `message`: a 16-byte hash.
- Output:
  - a checksummed array of `WOTS_TW_CHAIN_COUNT` `WOTS_TW_CHAIN_BITS`-bit unsigned integers,
    each in `[0, 2**WOTS_TW_CHAIN_BITS)`.

This function is only used in the stateless path, and by both the signer and the verifier.

```py
def wots_tw_message_to_indexes(message: Bytes[16]) -> Array[UInt16, WOTS_TW_CHAIN_COUNT]:
  msg_indexes = base_2b(message, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT1)
  checksum = WOTS_TW_CHECKSUM_MAX - sum(msg_indexes)

  checksum_indexes = [0] * WOTS_TW_CHAIN_COUNT2
  for i in range(WOTS_TW_CHAIN_COUNT2):
    checksum_indexes[WOTS_TW_CHAIN_COUNT2 - 1 - i] = (checksum >> (WOTS_TW_CHAIN_BITS * i)) % 2**WOTS_TW_CHAIN_BITS

  return msg_indexes + checksum_indexes
```
<!-- DOC END wots_tw_message_to_indexes -->

<!-- DOC START wots_tw_message_to_indexes_alt -->
Alternative implementation, equivalent to `wots_tw_message_to_indexes` but using the
more complex FIPS-205 algorithm.

```py
def wots_tw_message_to_indexes_alt(message: Bytes[16]) -> Array[UInt16, WOTS_TW_CHAIN_COUNT]:
  SPHX_WOTS_CHECKSUM_SHIFT = (8 - (WOTS_TW_CHAIN_BITS * WOTS_TW_CHAIN_COUNT2) % 8) % 8
  SPHX_WOTS_CHECKSUM_BYTE_LEN = ceildiv(WOTS_TW_CHAIN_COUNT2 * WOTS_TW_CHAIN_BITS, 8)
  msg_indexes = base_2b(message, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT1)
  checksum = (WOTS_TW_CHECKSUM_MAX - sum(msg_indexes)) << SPHX_WOTS_CHECKSUM_SHIFT
  checksum_bytes = to_bytes(checksum, SPHX_WOTS_CHECKSUM_BYTE_LEN)
  checksum_indexes = base_2b(checksum_bytes, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT2)
  return msg_indexes + checksum_indexes
```
<!-- DOC END wots_tw_message_to_indexes_alt -->

This algorithm is used by both signer and verifier, and **it is security-critical for both implementations to match.**

Note especially how the _low-order_ bits of the checksum are shifted off first, and they are inserted snugly at the very end of the checksum indexes, with some padding bits which are always zero in between them and the message indexes.
The checksum bits are NOT appended directly to the message indexes.


##### Example

Consider the following message indexes:

```py
msg = [10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13, 10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13]
```

The checksum of these message indexes is:

```py
checksum = WOTS_TW_CHECKSUM_MAX - sum(msg)
         = 260
         = 0b100000100
```

The original message has a binary representation:

```
1010 1011 0010 ... 1010 1001 1101
```


After appending the checksum, the final checksummed index sequence should look like this:

```
1010 1011 0010 ... 1010 1001 1101 0001 0000 0100
                                  ^^^^^^^^^^^^^^
                                     checksum
```


#### `wots_tw_pubkey_gen(...)`

<!-- DOC START wots_tw_pubkey_gen -->
The WOTS-TW public key generation function. Computes the 16-byte WOTS-TW public key of the
keypair at `keypair_index` in the XMSS tree at `layer` and `tree_address`.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS-TW keypair.
- Output:
  - a 16-byte hash representing the WOTS-TW public key.

This function is only used in the stateless path, and only by the signer.

Corresponds to SLH-DSA Algorithm 6[^slhdsa].

```py
def wots_tw_pubkey_gen(
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[16]:
  wots_pk = [b''] * WOTS_TW_CHAIN_COUNT
  for i in range(WOTS_TW_CHAIN_COUNT):
    sk = PRF(pk_seed, sk_seed, WotsTwPrf(layer, tree_address, keypair_index, i))
    wots_pk[i] = wots_tw_chain_iter(
      sk, 0, 2**WOTS_TW_CHAIN_BITS - 1, pk_seed, layer, tree_address, keypair_index, i
    )

  return T_sl(pk_seed, WotsTwPk(layer, tree_address, keypair_index), concat(wots_pk))
```
<!-- DOC END wots_tw_pubkey_gen -->


#### `wots_tw_sign(...)`

<!-- DOC START wots_tw_sign -->
The WOTS-TW signing function. Produces a WOTS-TW signature on a 16-byte `message`, with the
keypair at `keypair_index` in the XMSS tree at `layer` and `tree_address`.

- Inputs:
  - `message`: a 16-byte message to sign.
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS-TW keypair.
- Output:
  - a `WOTS_TW_CHAINS_SIZE`-byte signature.

This function is only used in the stateless path, and only by the signer.

Corresponds to SLH-DSA Algorithm 7[^slhdsa].

```py
def wots_tw_sign(
    message: Bytes[16],
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[WOTS_TW_CHAINS_SIZE]:
  indexes = wots_tw_message_to_indexes(message)
  signature = [b''] * WOTS_TW_CHAIN_COUNT
  for i in range(WOTS_TW_CHAIN_COUNT):
    sk = PRF(pk_seed, sk_seed, WotsTwPrf(layer, tree_address, keypair_index, i))
    signature[i] = wots_tw_chain_iter(
      sk, 0, indexes[i], pk_seed, layer, tree_address, keypair_index, i
    )
  return concat(signature)
```
<!-- DOC END wots_tw_sign -->


#### `wots_tw_pubkey_from_sig(...)`

<!-- DOC START wots_tw_pubkey_from_sig -->
The WOTS-TW verification function. Recovers a WOTS-TW public key from a `signature` on a 16-byte
`message`.

- Inputs:
  - `signature`: a `WOTS_TW_CHAINS_SIZE`-byte signature.
  - `message`: a 16-byte message.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS-TW keypair.
- Output:
  - a 16-byte hash representing the WOTS-TW public key.

This function is only used in the stateless path, and by both the signer and the verifier.

Corresponds to SLH-DSA Algorithm 8[^slhdsa].

```py
def wots_tw_pubkey_from_sig(
    signature: Bytes[WOTS_TW_CHAINS_SIZE],
    message: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[16]:
  indexes = wots_tw_message_to_indexes(message)
  wots_pk = [b''] * WOTS_TW_CHAIN_COUNT
  for i in range(WOTS_TW_CHAIN_COUNT):
    wots_pk[i] = wots_tw_chain_iter(
      signature[i*16 : (i+1)*16], indexes[i], 2**WOTS_TW_CHAIN_BITS - 1, pk_seed,
      layer, tree_address, keypair_index, i
    )

  return T_sl(pk_seed, WotsTwPk(layer, tree_address, keypair_index), concat(wots_pk))
```
<!-- DOC END wots_tw_pubkey_from_sig -->


### WOTS+C

WOTS+C was designed as an improvement to WOTS-TW[^sphincs+c].
It is superior in compactness & performance, but we nonetheless use WOTS-TW for the stateless path to retain compatibility with SLH-DSA[^slhdsa], while WOTS+C is used in the custom stateful component of SHRINCS to reduce signature size.

WOTS+C replaces the checksum in WOTS-TW with a protocol requirement that any message must be mapped to a set of indexes that sum to a fixed constant.
This prevents WOTS forgeries because an incremental increase in any index of a hash chain must be balanced out by decrementing a different index.
It also ensures a fixed-work verifier because the total number of hash operations needed to complete every WOTS hash chain is fixed.

The constant-sum parameter `WOTS_C_CONSTANT_SUM` is chosen to maximize the probability that a randomly selected set of indexes will sum to this value.
It can be computed[^const_sum_general_formula] by:

```py
WOTS_C_CONSTANT_SUM = ceildiv(
  (WOTS_C_CHAIN_COUNT - 1) * (2**WOTS_C_CHAIN_BITS - 1)
  + 2**WOTS_C_CHAIN_BITS - 2**(WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128),
  2,
)
```

Only a subset of index-sets have this "constant-sum" property - for the chosen parameters, about 2<sup><!-- CONST START WOTS_C_CONST_SUM_MESSAGES_LOG -->122<!-- CONST END WOTS_C_CONST_SUM_MESSAGES_LOG --></sup> out of the possible 2<sup>128</sup> sets of indexes.
To map a given message onto this subset, the signer must _grind_ a hash function applied to the message and a rolling integer counter.
The hash function ensures the surjective mapping of messages to index-sets is one-way and distributed randomly.
If the mapping were not one-way, an attacker could work backwards to find other messages valid under the same signature.

Eventually the signer finds a counter which maps the message to a set of indexes that sum to `WOTS_C_CONSTANT_SUM`.
The signer MUST use the smallest such counter, so that grinding is deterministic.
A parallel search can find a larger counter first, and must not return it.
The signer writes this counter in the first two bytes of the WOTS+C signature, before the hash chain values.
The verifier rejects counters which don't map the message to a constant-sum index-set.
It accepts every counter which does, so determinism protects the signer: signing the same message twice under one state with two different counters reveals two sets of chain values under one WOTS+C key.


#### `wots_c_map_digest(...)`

<!-- DOC START wots_c_map_digest -->
The WOTS+C digest map function. Evaluates a grinding `counter` and returns the constant-sum
index set it yields, or null if the counter is invalid.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `message_digest`: a 32-byte intermediate message digest (from `H_msg_sf`).
  - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
  - `node_index`: a 64-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
  - `counter`: a 16-bit unsigned integer.
- Output:
  - a constant-sum set of hash chain indexes (`WOTS_C_CHAIN_COUNT` `WOTS_C_CHAIN_BITS`-bit
    unsigned integers, each in `[0, 2**WOTS_C_CHAIN_BITS)`), or null.

This function is only used in the stateful path, and by both the signer and the verifier.

```py
def wots_c_map_digest(
    pk_seed: Bytes[16],
    message_digest: Bytes[32],
    node_height: UInt8,
    node_index: UInt64,
    counter: UInt16,
) -> Optional[Array[UInt16, WOTS_C_CHAIN_COUNT]]:
  hashed = H_grind(pk_seed, WotsCGrind(node_height, node_index), message_digest, counter)
  indexes = base_2b(hashed, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT)
  if sum(indexes) == WOTS_C_CONSTANT_SUM:
    return indexes
  else:
    return None
```
<!-- DOC END wots_c_map_digest -->


#### `wots_c_grind_to_constant_sum(...)`

<!-- DOC START wots_c_grind_to_constant_sum -->
The WOTS+C grinding function. Grinds up to `2**16` counters until one maps `message_digest` to a
constant-sum index set, returning the lowest such counter and its index set.

- Inputs:
  - `pk_seed`: a 16-byte public seed.
  - `message_digest`: a 32-byte intermediate message digest (from `H_msg_sf`).
  - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
  - `node_index`: a 64-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
- Outputs:
  - the smallest valid grinding `counter`: a 16-bit unsigned integer.
  - the constant-sum set of hash chain indexes it yields: `WOTS_C_CHAIN_COUNT`
    `WOTS_C_CHAIN_BITS`-bit unsigned integers, each in `[0, 2**WOTS_C_CHAIN_BITS)`.
  - or `Err(WotsCGrindExhausted())`, in place of both.

This function is only used in the stateful path, and only by the signer.

```py
def wots_c_grind_to_constant_sum(
    pk_seed: Bytes[16], message_digest: Bytes[32], node_height: UInt8, node_index: UInt64
) -> Result[tuple[UInt16, Array[UInt16, WOTS_C_CHAIN_COUNT]], WotsCGrindExhausted]:
  for i in range(2**16):
    indexes = wots_c_map_digest(pk_seed, message_digest, node_height, node_index, i)
    if indexes is not None:
      return (i, indexes)

  return Err(WotsCGrindExhausted()) # practically impossible
```
<!-- DOC END wots_c_grind_to_constant_sum -->

We max out at 2<sup>16</sup> grinding attempts because the counter is serialized as a 16-bit unsigned integer in the WOTS+C signature encoding - Counters larger than this would not fit into a signature.
There is technically a chance that the signer may exhaust all of these attempts without finding a valid counter; however, we have engineered our parameter set such that this probability is less than 1 chance in 2<sup><!-- CONST START WOTS_C_GRIND_FAIL_PROBABILITY_LOG -->1450<!-- CONST END WOTS_C_GRIND_FAIL_PROBABILITY_LOG --></sup>[^wotsgrind] - practically impossible.

> [!NOTE]
> [The `Err(WotsCGrindExhausted())` control path can typically be ignored in real-world implementations](#on-signing-fallibility).


#### `wots_c_pubkey_gen(...)`

<!-- DOC START wots_c_pubkey_gen -->
The WOTS+C public key generation function. Computes the 16-byte WOTS+C public key of the leaf
at `node_height` and `node_index` in the FXMSS tree.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
  - `node_index`: a 64-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
  - `tree_shape`: an 8-bit unsigned integer, the FXMSS tree shape.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
- Output:
  - a 16-byte hash representing the WOTS+C public key.

This function is only used in the stateful path, and only by the signer.

```py
def wots_c_pubkey_gen(
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    node_height: UInt8,
    node_index: UInt64,
    tree_shape: UInt8,
    tree_depth: UInt8,
) -> Bytes[16]:
  wots_pk = [b''] * WOTS_C_CHAIN_COUNT
  for i in range(WOTS_C_CHAIN_COUNT):
    sk = PRF(
      pk_seed, sk_seed,
      WotsCPrf(node_height, node_index, tree_shape, tree_depth, i)
    )
    wots_pk[i] = wots_c_chain_iter(
      sk, 0, 2**WOTS_C_CHAIN_BITS - 1, pk_seed, node_height, node_index, i
    )

  return T_sf(pk_seed, WotsCPk(node_height, node_index), concat(wots_pk))
```
<!-- DOC END wots_c_pubkey_gen -->


#### `wots_c_sign(...)`

<!-- DOC START wots_c_sign -->
The WOTS+C signing function. Produces a WOTS+C signature on a 32-byte `message_digest`, with the
leaf at `node_height` and `node_index` in the FXMSS tree.

- Inputs:
  - `message_digest`: a 32-byte message digest to sign.
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
  - `node_index`: a 64-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
  - `tree_shape`: an 8-bit unsigned integer, the FXMSS tree shape.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
- Output:
  - a `2 + WOTS_C_CHAINS_SIZE`-byte signature, or `Err(WotsCGrindExhausted())`.

This function is only used in the stateful path, and only by the signer.

```py
def wots_c_sign(
    message_digest: Bytes[32],
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    node_height: UInt8,
    node_index: UInt64,
    tree_shape: UInt8,
    tree_depth: UInt8,
) -> Result[Bytes[2 + WOTS_C_CHAINS_SIZE], WotsCGrindExhausted]:
  grinded = wots_c_grind_to_constant_sum(pk_seed, message_digest, node_height, node_index)
  if isinstance(grinded, Err):
    return grinded # practically impossible

  counter, indexes = grinded
  signature = [b''] * WOTS_C_CHAIN_COUNT

  for i in range(WOTS_C_CHAIN_COUNT):
    sk = PRF(
      pk_seed, sk_seed,
      WotsCPrf(node_height, node_index, tree_shape, tree_depth, i)
    )
    signature[i] = wots_c_chain_iter(
      sk, 0, indexes[i], pk_seed, node_height, node_index, i
    )
  return to_bytes(counter, 2) + concat(signature)
```
<!-- DOC END wots_c_sign -->

> [!NOTE]
> [The `Err(WotsCGrindExhausted())` control path can typically be ignored in real-world implementations](#on-signing-fallibility).


#### `wots_c_pubkey_from_sig(...)`

<!-- DOC START wots_c_pubkey_from_sig -->
The WOTS+C verification function. Recovers a WOTS+C public key from a `signature` on a 32-byte
`message_digest`.

- Inputs:
  - `signature`: a `2 + WOTS_C_CHAINS_SIZE`-byte signature.
  - `message_digest`: a 32-byte message digest.
  - `pk_seed`: a 16-byte public seed.
  - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
  - `node_index`: a 64-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
- Output:
  - a 16-byte hash representing the WOTS+C public key, or null.

This function is only used in the stateful path, and only by the verifier.

```py
def wots_c_pubkey_from_sig(
    signature: Bytes[2 + WOTS_C_CHAINS_SIZE],
    message_digest: Bytes[32],
    pk_seed: Bytes[16],
    node_height: UInt8,
    node_index: UInt64,
) -> Optional[Bytes[16]]:
  counter = from_bytes(signature[0:2])
  indexes = wots_c_map_digest(pk_seed, message_digest, node_height, node_index, counter)

  # Reject if counter doesn't satisfy the constant-sum requirement.
  if indexes is None:
    return None

  wots_pk = [b''] * WOTS_C_CHAIN_COUNT
  for i in range(WOTS_C_CHAIN_COUNT):
    wots_pk[i] = wots_c_chain_iter(
      signature[2+i*16 : 2+(i+1)*16], indexes[i], 2**WOTS_C_CHAIN_BITS - 1, pk_seed,
      node_height, node_index, i
    )

  return T_sf(pk_seed, WotsCPk(node_height, node_index), concat(wots_pk))
```
<!-- DOC END wots_c_pubkey_from_sig -->


### XMSS

The _eXtended Merkle Signature Scheme_ (XMSS) is a stateful hash-based signature scheme which can produce signatures on up to a fixed number of messages.

Conceptually, an XMSS keypair is a merkle tree whose leaves are one-time signature (OTS) keypairs.
The XMSS public key is the root hash of the merkle tree.
An XMSS signature is an OTS signature alongside a merkle tree authentication proof which links the OTS public key to the merkle root hash.
The verifier recomputes the OTS public key, and follows the merkle proof to recompute the XMSS public key.

In SHRINCS, we instantiate XMSS twice, to be used differently in both stateful and stateless components of a SHRINCS keypair.

```
      XMSS (balanced)                  |             FXMSS (flexible)
                                       |
           root                        |                 root
       ___/    \___                    |                /    \
      O            O                   |               O      L
     / \          / \                  |              / \
    O   O        O   O                 |             L   O
   / \ / \      / \ / \                |                / \
  L  L L  L    L  L L  L               |               L   L

                O = inner Merkle node    L = WOTS leaf (OTS keypair)
```

Both schemes are Merkle trees whose leaves are OTS keypairs and whose root is the public key.
Their tree structures differ: XMSS (stateless path) is always a perfectly balanced tree of fixed height, while FXMSS (stateful path) admits flexible structures, with WOTS+C leaves placed at varying depths.

- In the stateless component, traditional balanced XMSS is used with WOTS-TW as the leaf OTS scheme to certify child layers of the SLH-DSA hypertree, and to certify FORS public keys.
- In the stateful component, Flexible XMSS (FXMSS) is used with WOTS+C to sign messages directly.

In XMSS (stateless path), merkle trees are always perfectly balanced, and always have a fixed height `SPHX_XMSS_HEIGHT`.
This matches the XMSS tree structure specified in FIPS-205.

In FXMSS (stateful path), merkle trees can be balanced or unbalanced, and the WOTS+C leaf keys may be placed up to `FXMSS_HEIGHT` layers deep.
This permits more flexible constructions.

Notably for security, XMSS is always used as part of the SPHINCS (SLH-DSA) framework to sign trusted messages generated by the signer, while FXMSS is used as a standalone scheme and so may sign untrusted messages.
This means the interfaces of both XMSS and FXMSS are slightly different, and this is a crucial security requirement.

>[!note]
> ### On Merkle Tree Positions
>
> Every node in an XMSS or FXMSS merkle tree is identified by a pair of coordinates: a _height_ and an _index_.
>
> The index counts nodes from the left within a layer, starting at zero.
> The node at height `h` and index `i` has child nodes at indexes `2*i` (left) and `2*i + 1` (right) at height `h - 1`.
> Conversely, the ancestor of that node `j` layers above it has index `i >> j`, and the sibling of that ancestor has index `(i >> j) ^ 1`.
>
> More specifically for the different merkle tree constructions of XMSS, FXMSS, and FORS:
>
> - In XMSS, the WOTS-TW leaves sit at height 0, and the root sits at height `SPHX_XMSS_HEIGHT`.
>   All leaves share a common layer.
> - In FXMSS, the WOTS+C leaves can sit at any height, and the root always sits at height `FXMSS_HEIGHT`.
>   We often refer to a node's depth as its distance below the root: `depth = FXMSS_HEIGHT - height`.
>   Because WOTS+C leaves may be placed at different depths, there is no common leaf layer.
>   A leaf sits at height 0 only at the maximum depth of 255.
>   In this sense `FXMSS_HEIGHT` is an "imaginary" height because no real FXMSS tree can fully explore the enormous possible space of 2<sup>256</sup> nodes.
> - In FORS, the preimage leaves sit at height 0, and the root of each of the merkle trees in the forest is at height `SPHX_FORS_HEIGHT`.
>   All leaves share a common layer, but internally FORS tree node indexes count across the entire forest, and so the indexing scheme is more subtle.
>   A node at index `i` in the `j`-th FORS tree at height `h` actually has a forest-wide index of `j * 2**(SPHX_FORS_HEIGHT - h) + i`, which is filled in the `tree_index` field in `ADRS` under the `SL_FORS_TREE` type.
>   In other words, the index of a FORS node or leaf must account for all the other nodes to its left at the same height in the other FORS trees.
>
> When merkle nodes are combined with the hash function `H`, the coordinates written into the `ADRS` are those of the node being computed (the parent), not of its children.
> In XMSS, the tree height field of an `SL_XMSS_TREE` address therefore only takes values 1 through `SPHX_XMSS_HEIGHT` - Leaf nodes are not addressed by tree coordinates at all, but through the WOTS-TW keypair index, which equals the leaf's index at height 0.
> In FXMSS (stateful path), a WOTS+C leaf's coordinates are carried in the `node_height` and `node_index` fields of `ADRS`.

Unlike a directionless merkle tree, XMSS requires explicit left/right direction in the structure of its merkle tree for security.[^xmss-directional]

The following sections describe the XMSS and FXMSS algorithms.


### XMSS (stateless)

These algorithms are used only for the stateless XMSS sub-scheme.


#### `xmss_node(...)`

<!-- DOC START xmss_node -->
The XMSS internal node computation function. Recursively computes the XMSS node at the given
`node_index` and `node_height`, in the XMSS tree at `layer` and `tree_address`.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `node_index`: a 32-bit unsigned integer, the index (from the left) of the node in the XMSS layer.
  - `node_height`: a 32-bit unsigned integer, the height (from the bottom) of the node in the XMSS layer.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
- Output:
  - a 16-byte XMSS node hash.

This function is only used in the stateless path, and only by the signer.

Corresponds to SLH-DSA Algorithm 9[^slhdsa].

```py
def xmss_node(
    sk_seed: Bytes[16],
    node_index: UInt32,
    node_height: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Bytes[16]:
  assert node_height <= SPHX_XMSS_HEIGHT
  assert node_index < 2**(SPHX_XMSS_HEIGHT - node_height)

  if node_height == 0: # Bottom layer: return the WOTS-TW pubkey hash.
    return wots_tw_pubkey_gen(sk_seed, pk_seed, layer, tree_address, node_index)

  # Recursively derive the left/right child nodes.
  lchild_index = node_index << 1
  child_height = node_height - 1
  lchild = xmss_node(sk_seed, lchild_index, child_height, pk_seed, layer, tree_address)
  rchild = xmss_node(sk_seed, lchild_index + 1, child_height, pk_seed, layer, tree_address)

  # Compute and return the parent node.
  parent = XmssTree(layer, tree_address, node_height, node_index)
  return H(pk_seed, parent, lchild + rchild)
```
<!-- DOC END xmss_node -->


#### `xmss_sign(...)`

<!-- DOC START xmss_sign -->
The XMSS signing function. Produces a deterministic WOTS-TW signature at leaf `keypair_index` and
the Merkle authentication path of that leaf, which together form an XMSS signature, in the XMSS
tree at `layer` and `tree_address`.

- Inputs:
  - `message`: a 16-byte message to sign.
  - `sk_seed`: a 16-byte secret.
  - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS-TW keypair to sign with.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
- Output:
  - a `SPHX_XMSS_SIGNATURE_SIZE`-byte signature.

This function is only used in the stateless path, and only by the signer.

Corresponds to SLH-DSA Algorithm 10[^slhdsa].

```py
def xmss_sign(
    message: Bytes[16],
    sk_seed: Bytes[16],
    keypair_index: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Bytes[SPHX_XMSS_SIGNATURE_SIZE]:
  assert keypair_index < 2**SPHX_XMSS_HEIGHT

  # Sign the message with WOTS-TW.
  sig = wots_tw_sign(message, sk_seed, pk_seed, layer, tree_address, keypair_index)

  # Compute the Merkle authentication path.
  auth_path = [b''] * SPHX_XMSS_HEIGHT
  for j in range(SPHX_XMSS_HEIGHT):
    sibling_index = (keypair_index >> j) ^ 1
    auth_path[j] = xmss_node(sk_seed, sibling_index, j, pk_seed, layer, tree_address)

  return sig + concat(auth_path)
```
<!-- DOC END xmss_sign -->


#### `xmss_pubkey_from_sig(...)`

<!-- DOC START xmss_pubkey_from_sig -->
The XMSS verification function. Recovers an XMSS root from a `signature` on a 16-byte `message`
at leaf `keypair_index`, in the XMSS tree at `layer` and `tree_address`.

- Inputs:
  - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS-TW keypair to sign with.
  - `signature`: a `SPHX_XMSS_SIGNATURE_SIZE`-byte signature.
  - `message`: a 16-byte message.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
- Output:
  - a 16-byte XMSS root node hash.

This function is only used in the stateless path, and by both the signer and the verifier.

Corresponds to SLH-DSA Algorithm 11[^slhdsa].

```py
def xmss_pubkey_from_sig(
    keypair_index: UInt32,
    signature: Bytes[SPHX_XMSS_SIGNATURE_SIZE],
    message: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Bytes[16]:
  assert keypair_index < 2**SPHX_XMSS_HEIGHT

  wots_sig = signature[0 : WOTS_TW_CHAINS_SIZE]
  xmss_auth = signature[WOTS_TW_CHAINS_SIZE : SPHX_XMSS_SIGNATURE_SIZE]

  node = wots_tw_pubkey_from_sig(wots_sig, message, pk_seed, layer, tree_address, keypair_index)

  for k in range(SPHX_XMSS_HEIGHT):
    parent = XmssTree(layer, tree_address, k + 1, keypair_index >> (k + 1))
    sibling = xmss_auth[k*16 : (k+1)*16]
    if (keypair_index >> k) % 2 == 1:
      node = H(pk_seed, parent, sibling + node)
    else:
      node = H(pk_seed, parent, node + sibling)

  return node
```
<!-- DOC END xmss_pubkey_from_sig -->


### Hypertree Signing

The SHRINCS stateless path utilizes the design strategy of a _hypertree,_ first introduced by the original SPHINCS paper[^sphincs].
A hypertree is a tree of XMSS trees arranged into _layers_, where each OTS leaf signs the root hash of a child XMSS tree on the next layer down to certify the child tree's authenticity.
Every child tree is thus verifiably connected to the root tree, in a similar fashion to TLS certificate chains.
Each tree has `2**SPHX_XMSS_HEIGHT` such certified children.

Because each XMSS tree is generated deterministically from a seed, the signer does not need to worry about OTS key reuse when certifying child XMSS trees, and so she can avoid caching every XMSS tree in the hypertree.
The signer can _just-in-time_ generate the XMSS trees that will be used for a specific signature, and thereafter those trees can be discarded from memory.
This diagram shows a simplified example with three layers of XMSS trees with height 2.

<img src="bip-XXXX/img/hypertree.svg" alt="Example of a three-layer hypertree of XMSS trees">

A hypertree signature is simply a chain of `SPHX_LAYER_COUNT` XMSS signatures, starting from the bottom-layer which signs a given 16-byte message.

<img src="bip-XXXX/img/hypertree-signature.svg" alt="Example of a hypertree signature">

The following algorithms are used only for stateless hypertree signing and verification.

#### `hypertree_sign(...)`

<!-- DOC START hypertree_sign -->
The hypertree signing function. Signs a 16-byte `message` through a hypertree of XMSS trees.

- Inputs:
  - `message`: a 16-byte message to sign.
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `tree_index`: a 64-bit unsigned integer, the index (from the left) of the bottom-layer XMSS tree to sign with.
  - `leaf_index`: a 32-bit unsigned integer, the index (from the left) of the WOTS-TW key in the bottom-layer XMSS tree to sign with.
- Output:
  - a `HYPERTREE_SIGNATURE_SIZE`-byte signature.

This function is only used in the stateless path, and only by the signer.

Corresponds to SLH-DSA Algorithm 12[^slhdsa].

```py
def hypertree_sign(
    message: Bytes[16],
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    tree_index: UInt64,
    leaf_index: UInt32,
) -> Bytes[HYPERTREE_SIGNATURE_SIZE]:
  assert tree_index < 2**SPHX_TREE_INDEX_BITS
  assert leaf_index < 2**SPHX_XMSS_HEIGHT

  sig = [b''] * SPHX_LAYER_COUNT
  for j in range(SPHX_LAYER_COUNT):
    layer_sig = xmss_sign(message, sk_seed, leaf_index, pk_seed, j, tree_index)
    message = xmss_pubkey_from_sig(leaf_index, layer_sig, message, pk_seed, j, tree_index)
    leaf_index = tree_index % (2**SPHX_XMSS_HEIGHT)
    tree_index >>= SPHX_XMSS_HEIGHT
    sig[j] = layer_sig

  return concat(sig)
```
<!-- DOC END hypertree_sign -->


#### `hypertree_verify(...)`

<!-- DOC START hypertree_verify -->
The hypertree verification function. Recovers the hypertree root from a `signature` and compares
it against `sl_root`.

- Inputs:
  - `message`: a 16-byte message.
  - `signature`: a `HYPERTREE_SIGNATURE_SIZE`-byte signature.
  - `pk_seed`: a 16-byte public seed.
  - `tree_index`: a 64-bit unsigned integer, the index (from the left) of the bottom-layer XMSS tree to sign with.
  - `leaf_index`: a 32-bit unsigned integer, the index (from the left) of the WOTS-TW key in the bottom-layer XMSS tree to sign with.
  - `sl_root`: the 16-byte root hash of the stateless root tree.
- Output:
  - a boolean indicating if the signature is valid.

This function is only used in the stateless path, and only by the verifier.

Corresponds to SLH-DSA Algorithm 13[^slhdsa].

```py
def hypertree_verify(
    message: Bytes[16],
    signature: Bytes[HYPERTREE_SIGNATURE_SIZE],
    pk_seed: Bytes[16],
    tree_index: UInt64,
    leaf_index: UInt32,
    sl_root: Bytes[16],
) -> bool:
  assert tree_index < 2**SPHX_TREE_INDEX_BITS
  assert leaf_index < 2**SPHX_XMSS_HEIGHT

  for j in range(SPHX_LAYER_COUNT):
    layer_sig = signature[j * SPHX_XMSS_SIGNATURE_SIZE : (j+1) * SPHX_XMSS_SIGNATURE_SIZE]
    message = xmss_pubkey_from_sig(leaf_index, layer_sig, message, pk_seed, j, tree_index)
    leaf_index = tree_index % (2**SPHX_XMSS_HEIGHT)
    tree_index >>= SPHX_XMSS_HEIGHT

  return message == sl_root
```
<!-- DOC END hypertree_verify -->


### FXMSS

FXMSS is the stateful signature component used by SHRINCS.
An FXMSS signer selects a tree structure at key generation, subject to the addressing constraints described below.[^fxmss_node_index]
The tree structure determines which positions in the FXMSS tree contain WOTS+C public keys.

The FXMSS verifier is agnostic to the positions of WOTS+C public keys other than the one used for the signature.
It recomputes the FXMSS root from the WOTS+C signature, the position of the corresponding public key, and the Merkle authentication path.
This allows signers to select their FXMSS tree structure at key generation without changing the verifier.

Because of this flexibility, it is necessary for signers to remember what structure of FXMSS tree they created at key generation time.
To encourage interoperability, we define an encoding for FXMSS tree structures which will be stored in the SHRINCS signer's serialized secret key as two additional bytes.

A _tree structure_ for FXMSS is encoded as a tuple of two numbers: ***shape*** and ***depth***.

- ***Shape*** is a flag byte that defines which FXMSS nodes are to be WOTS+C leaves.
  We will describe two recommended tree shapes below.
- ***Depth*** is an 8-bit unsigned integer describing the height of the FXMSS tree, or more precisely, the distance from the root node to the deepest leaf node.

These two parameters define the FXMSS _tree structure_.

The shape and depth bytes will be encoded in the serialized SHRINCS secret key.
Implementations importing a SHRINCS secret key MUST use its encoded shape and depth when reconstructing the FXMSS tree.
The serialized key does not contain the state counter. If correct state is unavailable, the signer MUST use only the stateless signing path (see [On Managing State](#on-managing-state)).


#### Tree Shapes

This specification prescribes two FXMSS tree shapes: **Unbalanced XMSS (UXMSS)** and **Balanced XMSS (BXMSS)**.
Both shapes use the same FXMSS verifier.
They differ in how WOTS+C public keys are placed in the tree and selected for signing.

The two shapes are identified by their respective constants.

| Shape Flag | Value | Description |
|:-:|:-:|:-:|
| `FXMSS_SHAPE_UNBALANCED` | 0 | Indicates UXMSS, with a left-leaning unbalanced tree. |
| `FXMSS_SHAPE_BALANCED` | 1 | Indicates BXMSS, with a balanced tree of specific depth. |
| ... | 2...255 | Reserved. |

We leave open the possibility to define new shape flags for new XMSS tree structures, but we encourage signers to utilize the recommended shapes wherever possible, for the sake of security and anonymity.
The reference signing code rejects keys with reserved shape flags on both signing paths.
Verification is agnostic to the tree shape.

The following sections describe the usage properties of the two shapes, and we let the variable `depth` represent the depth byte as a parameter of the shape.


##### `FXMSS_SHAPE_UNBALANCED`

When the shape byte is set to `FXMSS_SHAPE_UNBALANCED`, signers use an unbalanced, left-leaning XMSS tree of height `depth`.

```
                   root
                  /    \
                 O    leaf
               /   \
              O   leaf
            /   \
           O   leaf
         /   \
       ...  leaf
       /
      O
    /   \
 leaf   leaf
```

This FXMSS tree shape allows signers to generate very short stateful signatures for the first few signatures, since the signer can use the shallowest WOTS+C leaves right away, and these have very short merkle authentication paths.

However, since each WOTS+C leaf can be used only once, subsequent signatures will grow larger at a rate of 16 or 17 bytes per signature issued as the merkle authentication path grows in length, with the exception of the last signature which has the same length as the penultimate one.[^last_two_sigs]

Eventually, after `depth + 1` signatures, the UXMSS stateful path will be exhausted and unusable, and the last few stateful signatures will be very large.

For most use cases, unless compute power is very limited, we recommend setting `depth = FXMSS_HEIGHT` for UXMSS (the maximum), as even a WOTS+C leaf at maximum depth will still produce a shorter signature than the stateless path.
FXMSS depth cannot exceed `FXMSS_HEIGHT = 255` because the FXMSS node height number is encoded into the signature and `ADRS` as a single byte.
The `depth` of a UXMSS tree must not be zero.


##### `FXMSS_SHAPE_BALANCED`

When the shape byte is set to `FXMSS_SHAPE_BALANCED`, signers use a balanced binary XMSS tree, of height `depth`.

```
                  root
              /          \
           /                \
         O                    O
       /   \                /   \
     ...   ...            ...   ...
     /       \            /       \
    O         O          O         O
  /   \     /   \      /   \     /   \
leaf leaf leaf leaf  leaf leaf leaf leaf
```

This FXMSS tree shape allows signers to generate a larger quantity of stateful signatures.
Unlike UXMSS, stateful SHRINCS signatures using a BXMSS tree will have a consistent size, up until the stateful path is exhausted, because all WOTS+C leaves will use the same merkle authentication path length.

The `depth` of the BXMSS tree at key generation time has a significant impact on the performance of the SHRINCS stateful signing path.
The exact size of the constant-size signatures is also dictated by `depth`: each step further from the root node we take, we must add 16 bytes to the FXMSS signature.
Furthermore, each step doubles the number of leaf nodes, and so doubles the signature budget, but also doubles the amount of computational work needed for BXMSS key generation and/or signing.

Signer implementations may specify any depth up to `BXMSS_MAX_DEPTH`.
Typical depths range from `depth = 8` (256 signatures, matching the budget of UXMSS) to `depth = 20` (about 1 million signatures).
The `depth` of a BXMSS tree must not be zero.


##### Custom Shapes

This specification only defines two shapes: BXMSS and UXMSS. For security and privacy we highly recommend signers stick to the two prescribed shapes.

Signers _may_ design custom shapes,[^fxmss_node_index] as the verifier is agnostic to the shape of the signer's FXMSS tree.

To define a custom shape, pick a set `L` of WOTS+C leaf node positions.
A node position is a non-negative integer tuple `(height, index)`, where `height <= FXMSS_HEIGHT` and `index < 2**FXMSS_INDEX_BITS`.
The root of the FXMSS tree is `r = (FXMSS_HEIGHT, 0)`.
Let `I` be the set of all internal nodes connecting the root `r` to all the leaves in `L`.
Each internal node at `(h, i)` has child nodes at positions `(h-1, 2*i)` and `(h-1, 2*i + 1)`, both of which must be in the union `L ∪ I`.
Let `depth` denote the depth byte.
Nodes in `L` have no children.

The requirements for a custom shape are as follows.

- `L` must not contain the root node `r`.
- The sets `L` and `I` must be fully determined by the `shape` and `depth` bytes at key generation time, and must never change for that key.
- The sets `L` and `I` must not intersect, i.e. an FXMSS node can be a leaf node _or_ an internal node, but not both.
- Every node in `I` must have exactly two child nodes.
- For every leaf node `(height, index)` in `L`, there must be a valid path through nodes in the union `L ∪ I`, back to `r`.

A custom shape must have an accompanying _leaf selection function,_ which is a pure function of the `shape` and `depth` bytes, and a non-negative `state_ctr < |L|`.
A leaf selection function _must_ be a _bijection_ between state counters in `[0 ... |L|-1]` and leaf nodes in `L`.
It must return a failure signal for any other state counters not in `[0 ... |L|-1]`.
The leaf selection function _may_ vary between SHRINCS key pairs, but it _must_ be fixed at key generation, so that no WOTS+C leaf is ever reused as long as the state counter is handled safely.

The custom shape must have its own defined `shape` byte, distinct from `FXMSS_SHAPE_BALANCED` and `FXMSS_SHAPE_UNBALANCED`.
The `(shape, depth)` bytes must be populated in the `SF_WOTS_C_PRF` ADRS type to ensure domain separation between structures.


##### Caveats

- Only nodes with index less than `2**FXMSS_INDEX_BITS` are indexable in FXMSS.[^fxmss_node_index]
- BXMSS depths above `BXMSS_MAX_DEPTH` are invalid. Generating a tree at a supported depth can still be impractical.
- A tree of depth 0 has no stateful signatures, whatever its shape.
  Its root is the only position a WOTS+C leaf could occupy, and a signature made there carries no authentication path, so it falls below `FXMSS_SIGNATURE_SIZE_MIN` and every verifier rejects it.
  Signers MUST NOT use a depth-zero tree; `shrincs_keygen` and `shrincs_sign` both return `Err(InvalidFxmssStructure())` for a BXMSS or UXMSS tree of depth zero.
  The signature counts given for each shape above therefore apply only from depth 1 upwards.
- Custom shapes may assign arbitrary meaning to the `depth` byte, so `depth == 0` for custom shapes does not necessarily mean the structure generates a depth-zero FXMSS tree.
- Implementations must take care when using SHRINCS secret keys imported from untrusted sources, especially if depending on shape and depth bytes for security-critical logic.


#### Algorithms

These algorithms are used only for the stateful FXMSS sub-scheme.


#### `fxmss_node(...)`

<!-- DOC START fxmss_node -->
The FXMSS internal node computation function. Recursively computes the FXMSS node at the given
`node_index` and `node_height` for a tree of the given shape and depth.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `node_index`: a 64-bit unsigned integer, the index (from the left) of the node in the FXMSS layer.
  - `node_height`: an 8-bit unsigned integer, equal to `FXMSS_HEIGHT` minus the depth of the node.
  - `pk_seed`: a 16-byte public seed.
  - `tree_shape`: an 8-bit unsigned integer, the FXMSS tree shape, either
    `FXMSS_SHAPE_UNBALANCED` or `FXMSS_SHAPE_BALANCED`.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
- Output:
  - a 16-byte FXMSS node hash.

This function is only used in the stateful path, and only by the signer.

```py
def fxmss_node(
    sk_seed: Bytes[16],
    node_index: UInt64,
    node_height: UInt8,
    pk_seed: Bytes[16],
    tree_shape: UInt8,
    tree_depth: UInt8,
) -> Bytes[16]:
  assert tree_shape == FXMSS_SHAPE_UNBALANCED or tree_shape == FXMSS_SHAPE_BALANCED
  assert FXMSS_HEIGHT - node_height <= tree_depth
  assert node_index < 2**(FXMSS_HEIGHT - node_height)
  # Balanced leaf indexes must fit in FXMSS_INDEX_BITS bits.
  assert tree_shape != FXMSS_SHAPE_BALANCED or tree_depth <= FXMSS_INDEX_BITS
  # Unbalanced nodes lie on the left spine or are its right children.
  assert tree_shape == FXMSS_SHAPE_BALANCED or node_index == 0 or node_index == 1

  node_depth = FXMSS_HEIGHT - node_height

  # Leaves are at the bottom layer or right children on the unbalanced spine.
  if node_depth == tree_depth or (tree_shape == FXMSS_SHAPE_UNBALANCED and node_index == 1):
    return wots_c_pubkey_gen(
      sk_seed, pk_seed, node_height, node_index, tree_shape, tree_depth
    )

  # Recursively derive the left/right child nodes.
  lchild_index = node_index << 1
  child_height = node_height - 1
  lchild = fxmss_node(
    sk_seed, lchild_index, child_height, pk_seed, tree_shape, tree_depth
  )
  rchild = fxmss_node(
    sk_seed, lchild_index + 1, child_height, pk_seed, tree_shape, tree_depth
  )

  # Compute and return the parent node.
  return H(pk_seed, FxmssTree(node_height, node_index), lchild + rchild)
```
<!-- DOC END fxmss_node -->


#### `fxmss_sign(...)`

<!-- DOC START fxmss_sign -->
The FXMSS signing function. Produces a deterministic WOTS+C signature at the leaf given by
`leaf_index`/`leaf_height` and the Merkle authentication path of that leaf, which together form
an FXMSS signature.

- Inputs:
  - `message_digest`: a 32-byte message digest.
  - `sk_seed`: a 16-byte secret.
  - `leaf_index`: a 32-bit unsigned integer, the index (from the left) of the signing leaf in the FXMSS layer.
  - `leaf_height`: an 8-bit unsigned integer, equal to `FXMSS_HEIGHT` minus the depth of the signing leaf.
  - `pk_seed`: a 16-byte public seed.
  - `tree_shape`: an 8-bit unsigned integer, the FXMSS tree shape, either
    `FXMSS_SHAPE_UNBALANCED` or `FXMSS_SHAPE_BALANCED`.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
- Output:
  - a `2 + 16 * (WOTS_C_CHAIN_COUNT + FXMSS_HEIGHT - leaf_height)`-byte signature, or `Err(WotsCGrindExhausted())`.

This function is only used in the stateful path, and only by the signer.

```py
def fxmss_sign(
    message_digest: Bytes[32],
    sk_seed: Bytes[16],
    leaf_index: UInt32,
    leaf_height: UInt8,
    pk_seed: Bytes[16],
    tree_shape: UInt8,
    tree_depth: UInt8,
) -> Result[Bytes[FXMSS_SIGNATURE_SIZE_MIN:FXMSS_SIGNATURE_SIZE_MAX], WotsCGrindExhausted]:
  assert tree_shape == FXMSS_SHAPE_UNBALANCED or tree_shape == FXMSS_SHAPE_BALANCED
  assert FXMSS_HEIGHT - tree_depth <= leaf_height < FXMSS_HEIGHT
  assert leaf_index < 2**(FXMSS_HEIGHT - leaf_height)
  # Balanced leaf indexes must fit in FXMSS_INDEX_BITS bits.
  assert tree_shape != FXMSS_SHAPE_BALANCED or tree_depth <= FXMSS_INDEX_BITS
  # Unbalanced nodes lie on the left spine or are its right children.
  assert tree_shape == FXMSS_SHAPE_BALANCED or leaf_index == 0 or leaf_index == 1
  # Leaves are at the bottom layer or right children on the unbalanced spine.
  assert FXMSS_HEIGHT - leaf_height == tree_depth or (tree_shape == FXMSS_SHAPE_UNBALANCED and leaf_index == 1)

  leaf_depth = FXMSS_HEIGHT - leaf_height

  sig = wots_c_sign(
    message_digest, sk_seed, pk_seed, leaf_height, leaf_index, tree_shape, tree_depth
  )
  if isinstance(sig, Err):
    return sig # practically impossible

  # Compute the Merkle authentication path.
  auth_path = [b''] * leaf_depth
  for level in range(leaf_depth):
    sibling_index = (leaf_index >> level) ^ 1
    sibling_height = leaf_height + level
    auth_path[level] = fxmss_node(
      sk_seed, sibling_index, sibling_height, pk_seed, tree_shape, tree_depth
    )

  return sig + concat(auth_path)
```
<!-- DOC END fxmss_sign -->

> [!NOTE]
> [The `Err(WotsCGrindExhausted())` control path can typically be ignored in real-world implementations](#on-signing-fallibility).


#### `fxmss_pubkey_from_sig(...)`

<!-- DOC START fxmss_pubkey_from_sig -->
The FXMSS verification function. Recovers an FXMSS root from a `signature` on a 32-byte
`message_digest`. The `leaf_height` and `leaf_index` arguments give the position of the
WOTS+C leaf in the tree.

- Inputs:
  - `leaf_index`: a 32-bit unsigned integer, the left-to-right position of the WOTS+C signing leaf.
  - `leaf_height`: an 8-bit unsigned integer, the height of the WOTS+C signing leaf.
  - `signature`: a signature of length proportional to the leaf depth
    `FXMSS_HEIGHT - leaf_height`. Specifically:
    `len(signature) == 2 + 16 * (WOTS_C_CHAIN_COUNT + FXMSS_HEIGHT - leaf_height)`.
  - `message_digest`: a 32-byte message digest.
  - `pk_seed`: a 16-byte public seed.
- Output:
  - a 16-byte FXMSS root node hash, or null.

The function is defined for every `leaf_index`. `shrincs_verify` rejects an index which is out
of range for `leaf_height` before calling it.

This function is only used in the stateful path, and only by the verifier.

```py
def fxmss_pubkey_from_sig(
    leaf_index: UInt32,
    leaf_height: UInt8,
    signature: Bytes[FXMSS_SIGNATURE_SIZE_MIN:FXMSS_SIGNATURE_SIZE_MAX],
    message_digest: Bytes[32],
    pk_seed: Bytes[16],
) -> Optional[Bytes[16]]:
  # The authentication path has one node per level.
  assert len(signature) == 2 + WOTS_C_CHAINS_SIZE + 16 * (FXMSS_HEIGHT - leaf_height)

  wots_sig = signature[0 : 2+WOTS_C_CHAINS_SIZE]
  xmss_auth = signature[2+WOTS_C_CHAINS_SIZE : len(signature)]
  leaf_depth = FXMSS_HEIGHT - leaf_height

  node = wots_c_pubkey_from_sig(
    wots_sig, message_digest, pk_seed, leaf_height, leaf_index
  )
  if node is None:
    return None

  for level in range(leaf_depth):
    ancestor_index = leaf_index >> level
    parent = FxmssTree(leaf_height + level + 1, ancestor_index >> 1)
    sibling = xmss_auth[level*16 : (level+1)*16]

    if ancestor_index % 2 == 0:
      node = H(pk_seed, parent, node + sibling)
    else:
      node = H(pk_seed, parent, sibling + node)

  return node
```
<!-- DOC END fxmss_pubkey_from_sig -->


### FORS

The stateless signing path of SHRINCS uses Forest Of Random Subsets (FORS), a hash-based _few-time_ signature scheme (FTS), to sign messages.

Compared to one-time signature (OTS) schemes like Winternitz, FTS schemes are characterized by security which resists forgery even when a keypair is reused to sign multiple messages.
The degradation in security can be quantified and calibrated using parameters, so that forgery-resistance does not fall below a target bound.
FORS is one such FTS scheme.


#### Informal Description

Here follows an informal description of the FORS FTS scheme as it is defined in FIPS-205.[^slhdsa]

A FORS keypair consists of a _forest_ of merkle trees of a fixed size, where each leaf is a hash of a preimage derived by a PRF.
We parameterize the number of merkle trees as `SPHX_FORS_COUNT`, and the height of each tree as `SPHX_FORS_HEIGHT`.
The FORS public key is a hash of the merkle roots of the entire forest.

When signing, a message and randomizer `R` are mapped via a hash to a set of `SPHX_FORS_COUNT` integer indexes, of `SPHX_FORS_HEIGHT` bits each.
Each index identifies a specific preimage from each merkle tree which the signer must reveal, along with a merkle authentication path.
The verifier uses the preimages and merkle paths to recompute the roots of each tree, and finally recomputes the FORS public key to verify the signature.

<img src="bip-XXXX/img/fors.svg" alt="Example of a toy FORS keypair">

<sup>This diagram illustrates a toy FORS keypair, with merkle trees of height 2. Messages are mapped to a set of `k` 2-bit integers which select an index from each tree.</sup>

Each signature reveals one of the preimages in each merkle tree in the forest.
Over the course of many signatures, the signer may reuse preimages that have already been revealed in prior signatures, because some messages may map to intersecting index-sets.

Unless he has an efficient way to find preimages, an adversary must hope the signer publishes signatures that admit a forgery by mixing and matching preimages from prior signatures.
The adversary _cannot_ control which index-sets the victim signs, and so he cannot trick the signer into exposing specific preimages, even if the adversary can query the signer for arbitrary signatures.

However, the adversary _may_ grind to find a message-randomizer pair which maps to an index-set that is a _subset_ of the index-sets signed previously, which would admit a forgery.
The probability that this occurs with a randomly sampled index-set can be made arbitrarily low by using more and taller trees, or by reducing the limit on the number of signatures the signer is expected to produce.
This is formalized as the security notion of _interleaved target-subset resilience._[^sphincs+]


### FORS Algorithms

The following sections describe the algorithms needed for FORS key-generation, signing, and verification.


#### `fors_sk_gen(...)`

<!-- DOC START fors_sk_gen -->
The FORS secret preimage generation function. Generates the secret 16-byte preimage of the FORS
leaf at forest-wide index `node_index`, for the FORS keypair at `keypair_index` in the XMSS tree
at `layer` and `tree_address`.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - `keypair_index`: a 32-bit unsigned integer, the index of the FORS keypair.
  - `node_index`: a 32-bit unsigned integer, a forest-wide leaf index in `[0, SPHX_FORS_COUNT * 2**SPHX_FORS_HEIGHT)`.
- Output:
  - a 16-byte preimage.

This function is only used in the stateless path, and only by the signer.

Note the `node_index` of a FORS leaf or node is _indexed across the entire forest,_ not just
within a single tree. The index of leaf `l` in tree `t` is `t * 2**SPHX_FORS_HEIGHT + l`.

Corresponds to SLH-DSA Algorithm 14[^slhdsa].

```py
def fors_sk_gen(
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
    node_index: UInt32,
) -> Bytes[16]:
  return PRF(pk_seed, sk_seed, ForsPrf(layer, tree_address, keypair_index, node_index))
```
<!-- DOC END fors_sk_gen -->


#### `fors_node(...)`

<!-- DOC START fors_node -->
The FORS internal node computation function. Recursively computes the FORS node at the forest-wide
`node_index` and `node_height`, for the FORS keypair at `keypair_index` in the XMSS tree at
`layer` and `tree_address`.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `node_index`: a 32-bit unsigned integer, a forest-wide node index in
    `[0, SPHX_FORS_COUNT * 2**(SPHX_FORS_HEIGHT - node_height))`.
  - `node_height`: a 32-bit unsigned integer, a node height in `[0, SPHX_FORS_HEIGHT]`.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - `keypair_index`: a 32-bit unsigned integer, the index of the FORS keypair.
- Output:
  - a 16-byte FORS node hash.

This function is only used in the stateless path, and only by the signer.

Note the `node_index` of a FORS leaf or node is _indexed across the entire forest,_ not just
within a single tree. The index of node `l` in tree `t` at height `h` is
`t * 2**(SPHX_FORS_HEIGHT - h) + l`.

Corresponds to SLH-DSA Algorithm 15[^slhdsa].

```py
def fors_node(
    sk_seed: Bytes[16],
    node_index: UInt32,
    node_height: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[16]:
  assert node_height <= SPHX_FORS_HEIGHT
  assert node_index < SPHX_FORS_COUNT * 2**(SPHX_FORS_HEIGHT - node_height)

  if node_height == 0:
    preimage = fors_sk_gen(
      sk_seed, pk_seed, layer, tree_address, keypair_index, node_index
    )
    leaf = ForsTree(layer, tree_address, keypair_index, 0, node_index)
    return F(pk_seed, leaf, preimage)

  lchild_index = node_index << 1
  child_height = node_height - 1
  lchild = fors_node(
    sk_seed, lchild_index, child_height, pk_seed, layer, tree_address, keypair_index
  )
  rchild = fors_node(
    sk_seed, lchild_index + 1, child_height, pk_seed, layer, tree_address, keypair_index
  )

  parent = ForsTree(layer, tree_address, keypair_index, node_height, node_index)
  return H(pk_seed, parent, lchild + rchild)
```
<!-- DOC END fors_node -->


#### `fors_sign(...)`

<!-- DOC START fors_sign -->
The FORS signing function. Produces a FORS signature on a `message_digest`, for the FORS keypair
at `keypair_index` in the XMSS tree at `layer` and `tree_address`.

- Inputs:
  - `message_digest`: a `FORS_DIGEST_SIZE`-byte message digest.
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - `keypair_index`: a 32-bit unsigned integer, the index of the FORS keypair.
- Output:
  - a `FORS_SIGNATURE_SIZE`-byte signature.

This function is only used in the stateless path, and only by the signer.

Corresponds to SLH-DSA Algorithm 16[^slhdsa].

```py
def fors_sign(
    message_digest: Bytes[FORS_DIGEST_SIZE],
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[FORS_SIGNATURE_SIZE]:
  sig = [b''] * SPHX_FORS_COUNT
  index_set = base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT)
  for i in range(SPHX_FORS_COUNT):
    tree_index = i * 2**SPHX_FORS_HEIGHT + index_set[i]
    preimage = fors_sk_gen(sk_seed, pk_seed, layer, tree_address, keypair_index, tree_index)
    auth_path = [b''] * SPHX_FORS_HEIGHT
    for j in range(SPHX_FORS_HEIGHT):
      sibling_index = (tree_index >> j) ^ 1
      auth_path[j] = fors_node(
        sk_seed, sibling_index, j, pk_seed, layer, tree_address, keypair_index
      )
    sig[i] = preimage + concat(auth_path)
  return concat(sig)
```
<!-- DOC END fors_sign -->


#### `fors_pubkey_from_sig(...)`

<!-- DOC START fors_pubkey_from_sig -->
The FORS verification function. Recovers a FORS public key from a `signature` on a
`message_digest`, for the FORS keypair at `keypair_index` in the XMSS tree at
`layer` and `tree_address`.

- Inputs:
  - `signature`: a `FORS_SIGNATURE_SIZE`-byte signature.
  - `message_digest`: a `FORS_DIGEST_SIZE`-byte message digest.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - `keypair_index`: a 32-bit unsigned integer, the index of the FORS keypair.
- Output:
  - a 16-byte hash of the FORS public key.

This function is only used in the stateless path, and by both the signer and the verifier.

Corresponds to SLH-DSA Algorithm 17[^slhdsa].

```py
def fors_pubkey_from_sig(
    signature: Bytes[FORS_SIGNATURE_SIZE],
    message_digest: Bytes[FORS_DIGEST_SIZE],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[16]:
  index_set = base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT)

  roots = [b''] * SPHX_FORS_COUNT
  for i in range(SPHX_FORS_COUNT):
    signature_offset = i * 16 * (SPHX_FORS_HEIGHT + 1)
    preimage = signature[signature_offset : signature_offset+16]
    tree_index = i * 2**SPHX_FORS_HEIGHT + index_set[i]

    leaf = ForsTree(layer, tree_address, keypair_index, 0, tree_index)
    node = F(pk_seed, leaf, preimage)
    for j in range(SPHX_FORS_HEIGHT):
      parent = ForsTree(
        layer, tree_address, keypair_index, j + 1, tree_index >> (j + 1)
      )

      sibling_offset = signature_offset + 16 * (j + 1)
      sibling = signature[sibling_offset : sibling_offset+16]

      if (tree_index >> j) % 2 == 1:
        node = H(pk_seed, parent, sibling + node)
      else:
        node = H(pk_seed, parent, node + sibling)
    roots[i] = node

  return T_k(pk_seed, ForsRoots(layer, tree_address, keypair_index), concat(roots))
```
<!-- DOC END fors_pubkey_from_sig -->


### SLH-DSA

The stateless signing path of SHRINCS uses the _StateLess Hash-based Digital Signature Algorithm_ (SLH-DSA) defined in FIPS-205[^slhdsa] with a non-standard parameter set (see [Relation to SLH-DSA](#relation-to-slh-dsa)).
In this section, we define SLH-DSA signing and verification algorithms which are byte-for-byte-compatible with the algorithms in FIPS-205[^slhdsa].

SLH-DSA is built out of the WOTS-TW, XMSS, and FORS subschemes already defined earlier in this document.
In SLH-DSA, the signer uses a hypertree of XMSS trees to sign one of many possible FORS keypairs, which then signs the actual message.
The addition of FORS makes SLH-DSA secure against a limited degree of leaf reuse, allowing us to discard state-management requirements.

By hashing a _randomizer_ with the message, the signer randomly selects the exact position of the FORS keypair used to sign the message, in a way the verifier can reproduce.
This ensures an adversary querying the signer for signatures cannot control which FORS keypair a signer will use, nor can they predictably control which FORS keypair to use for a forgery.
The randomizer is sampled pseudorandomly by the signer, using the `PRF_msg_sl` hash function.

The signer uses the selected FORS keypair to sign the message, and then certifies the FORS public key using a hypertree signature.
The final SLH-DSA signature consists of:

- A 16-byte _randomizer_
- A FORS signature on a message
- A hypertree signature on the FORS public key

<img src="bip-XXXX/img/slh-dsa-signature.svg" alt="SLH-DSA signature structure">

The following sections describe the algorithms used for SLH-DSA.


#### `slh_dsa_digest_message(...)`

<!-- DOC START slh_dsa_digest_message -->
The SLH-DSA message hashing function. Derives the FORS message digest, bottom-layer XMSS tree
index, and FORS keypair index from `message` under `H_msg_sl`.

- Inputs:
  - `R`: a 16-byte randomizer.
  - `pk_seed`: a 16-byte public seed.
  - `sl_root`: the 16-byte root hash of the stateless root tree.
  - `message`: a message of at most `2**61 - 1 - 48` bytes.
- Outputs:
  - a `FORS_DIGEST_SIZE`-byte message digest, ready for use by FORS.
  - a 64-bit unsigned integer, a pseudorandomly selected index of a bottom-layer XMSS tree,
    in `[0, 2**SPHX_TREE_INDEX_BITS)`.
  - a 32-bit unsigned integer, a pseudorandomly selected index of a FORS key within an XMSS
    tree, in `[0, 2**SPHX_XMSS_HEIGHT)`.

This function is only used in the stateless path, and by both the signer and the verifier.

```py
def slh_dsa_digest_message(
    R: Bytes[16], pk_seed: Bytes[16], sl_root: Bytes[16], message: Bytes[:2**61 - 1 - 48]
) -> tuple[Bytes[FORS_DIGEST_SIZE], UInt64, UInt32]:
  digest = H_msg_sl(R, pk_seed, sl_root, message)

  fors_digest = digest[:FORS_DIGEST_SIZE]

  tree_index_digest = digest[FORS_DIGEST_SIZE : FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE]

  leaf_index_digest = digest[FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE : SPHX_DIGEST_PREFIX_SIZE]

  tree_index = from_bytes(tree_index_digest) % (2**SPHX_TREE_INDEX_BITS)
  leaf_index = from_bytes(leaf_index_digest) % (2**SPHX_XMSS_HEIGHT)
  return (fors_digest, tree_index, leaf_index)
```
<!-- DOC END slh_dsa_digest_message -->


#### `slh_dsa_sign(...)`

<!-- DOC START slh_dsa_sign -->
The SLH-DSA signing function. Signs `message` with `sk_seed`, prepending the context `ctx`;
uses `pk_seed` as the public seed, derives the randomizer from `sk_prf`/`opt_rand`, and binds the
signature to `sl_root`. Verifiers must use `slh_dsa_verify` with the same `ctx`.

When `opt_rand` is `None`, the algorithm uses `pk_seed` in its place, resulting in the
_deterministic variant_ of SLH-DSA.

The resulting signature is composed of (1) a randomizer, (2) a FORS signature, and (3) a
hypertree signature, all concatenated together.

- Inputs:
  - `message`: a message of at most `2**61 - 1 - 64 - 16 - 2 - 255` bytes.
  - `ctx`: a context of at most 255 bytes.
  - `sk_seed`: a 16-byte secret.
  - `sk_prf`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `sl_root`: the 16-byte root hash of the stateless root tree.
  - `opt_rand`: 16 bytes of additional randomness, or `None` for deterministic signing.
- Output:
  - a `SPHX_SIGNATURE_SIZE`-byte signature.

This function is only used in the stateless path, and only by the signer.

Corresponds to SLH-DSA Algorithm 22[^slhdsa].

```py
def slh_dsa_sign(
    message: Bytes[:2**61 - 1 - 64 - 16 - 2 - 255],
    ctx: Bytes[:255],
    sk_seed: Bytes[16],
    sk_prf: Bytes[16],
    pk_seed: Bytes[16],
    sl_root: Bytes[16],
    opt_rand: Optional[Bytes[16]],
) -> Bytes[SPHX_SIGNATURE_SIZE]:
  contextualized_msg = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + message

  if opt_rand is None:
    opt_rand = pk_seed # deterministic mode

  R = PRF_msg_sl(sk_prf, opt_rand, contextualized_msg)
  fors_digest, tree_index, leaf_index = slh_dsa_digest_message(R, pk_seed, sl_root, contextualized_msg)

  fors_signature = fors_sign(fors_digest, sk_seed, pk_seed, 0, tree_index, leaf_index)
  fors_pubkey = fors_pubkey_from_sig(
    fors_signature, fors_digest, pk_seed, 0, tree_index, leaf_index
  )
  hypertree_signature = hypertree_sign(fors_pubkey, sk_seed, pk_seed, tree_index, leaf_index)

  return R + fors_signature + hypertree_signature
```
<!-- DOC END slh_dsa_sign -->


#### `slh_dsa_verify(...)`

<!-- DOC START slh_dsa_verify -->
The SLH-DSA verification function. Recovers the root-tree root from a `signature` on `message`
(with context `ctx`) and checks it against `sl_root`. Signatures must be produced via
`slh_dsa_sign` with the same `ctx`.

- Inputs:
  - `message`: a message of at most `2**61 - 1 - 48 - 2 - 255` bytes.
  - `signature`: a candidate signature, of any length. Any length other than
    `SPHX_SIGNATURE_SIZE` is not a signature, and is rejected.
  - `ctx`: a context of at most 255 bytes.
  - `pk_seed`: a 16-byte public seed.
  - `sl_root`: the 16-byte root hash of the stateless root tree.
- Output:
  - a boolean indicating if the signature is valid.

This function is only used in the stateless path, and only by the verifier.

Corresponds to SLH-DSA Algorithm 24[^slhdsa].

```py
def slh_dsa_verify(
    message: Bytes[:2**61 - 1 - 48 - 2 - 255],
    signature: bytes,
    ctx: Bytes[:255],
    pk_seed: Bytes[16],
    sl_root: Bytes[16],
) -> bool:
  contextualized_msg = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + message

  if len(signature) != SPHX_SIGNATURE_SIZE:
    return False

  R = signature[0:16]
  fors_signature = signature[16 : 16 + FORS_SIGNATURE_SIZE]
  hypertree_signature = signature[16 + FORS_SIGNATURE_SIZE : SPHX_SIGNATURE_SIZE]

  fors_digest, tree_index, leaf_index = slh_dsa_digest_message(R, pk_seed, sl_root, contextualized_msg)

  fors_pubkey = fors_pubkey_from_sig(
    fors_signature, fors_digest, pk_seed, 0, tree_index, leaf_index
  )
  return hypertree_verify(fors_pubkey, hypertree_signature, pk_seed, tree_index, leaf_index, sl_root)
```
<!-- DOC END slh_dsa_verify -->

### SHRINCS

Above we have defined all the prerequisite building blocks of the SHRINCS scheme, and we are ready to define the high-level stateful and stateless key-generation, signing, and verification algorithms of SHRINCS.

As described earlier in the [overview](#overview), SHRINCS combines FXMSS (stateful) and SLH-DSA (stateless) into a single unified signature scheme.
The stateful path admits very compact and efficient signatures, while the stateless path allows signers to retain signing capability even if state has been lost or corrupted.

#### SHRINCS Keys

A SHRINCS key pair starts its life at key-generation, which the caller seeds with 48 random bytes.
These 48 random bytes are partitioned into 3 x 16-byte chunks: `sk_seed`, `sk_prf`, and `pk_seed`.

From `sk_seed` and `pk_seed`, the key-generation procedure derives the roots of two merkle trees: `sl_root` and `sf_root`.
These represent the stateless and stateful keypairs respectively.
No additional parameters are needed to derive `sl_root`, but to derive `sf_root` the caller needs to know which `sf_structure` to apply in FXMSS (see [the section on FXMSS](#fxmss) for more details).

Once both roots are generated, the caller combines them with `pk_seed` to form the SHRINCS public key:

```py
shrincs_pubkey = pk_seed + sl_root + sf_root
```

This encoding is chosen such that slicing off the last 16 bytes (`sf_root`) yields the public key produced by the SLH-DSA key-generation algorithm with the non-standard parameter set used by the stateless component.

The SHRINCS secret key is encoded as:

```py
shrincs_seckey = sk_seed + sk_prf + pk_seed + sl_root + sf_structure + sf_root
```

This encoding is chosen such that slicing off the last 18 bytes (`sf_structure + sf_root`) yields a valid secret key for the stateless component.

<img src="./bip-XXXX/img/shrincs-keys.svg" alt="SHRINCS key structure">

The secret key contains copies of `sl_root` and `sf_root`, which `shrincs_sign` and `shrincs_pubkey_from_seckey` use without recomputing them.
A secret key used for signing MUST equal the output of `shrincs_keygen` for the seed `sk_seed + sk_prf + pk_seed` and the `sf_structure` it contains.
Implementations MUST ensure that a secret key is not modified, accidentally or maliciously, between key-generation and signing.
In particular, an implementation that imports a secret key MUST check that it equals the output of `shrincs_keygen` for that seed and `sf_structure`.

#### Contexts

The high-level `shrincs_sign` and `shrincs_verify` functions accept a context parameter `ctx`, which restricts signature validity to within a specific use-case, protocol, or other such zone of specificity.
Signatures created by `shrincs_sign` when given a certain `ctx` are invalid if verified using `shrincs_verify` with any other context value.
Typically `ctx` is set to some hard-coded constant value, to prevent misuse.
For example, if a signer creates a signature with `ctx = b"bitcoin-tx"`, this signature cannot be replayed with `ctx = b"auth-challenge"`.

This mirrors the interface of SLH-DSA[^slhdsa], and in fact the stateless signing component passes `ctx` transparently through to the `slh_dsa_sign` and `slh_dsa_verify` functions.

#### On Managing State

A SHRINCS secret key needs its accompanying state to use the high-efficiency stateful signing component.
Every SHRINCS key has a fixed number of stateful signature slots which allow the signer to use compact WOTS+C signatures via the FXMSS (stateful) signing path.
As previously discussed in [the section on WOTS](#wots-schemes), reusing a one-time signature keypair within FXMSS to sign distinct messages will break the security of the scheme and permit forgeries.
To avoid using the same WOTS+C keypair more than once, signers using FXMSS must track a single integer, called the _state counter._
This counter tracks the number of signatures previously issued by the keypair.
It increments once for every stateful FXMSS signature created, and _must never decrement._
When signing, the SHRINCS stateful signing algorithm chooses which WOTS+C leaf to use based on the state counter and the FXMSS tree structure.
Signers may restrict the tree depths and counter range they support. The last usable counter is determined by both the tree and the signer's supported counter range.

It is **absolutely critical for security that signers manage state counters extremely carefully.**
Implementors must take care to avoid many dangerous state management practices which lead to state reuse:

- State counters must not be backed up and restored by any mechanism.
- State counters must not live in unprotected storage (e.g. shared memory, a user-accessible folder, etc).
- State counters must not be exported and imported into other software.
- Implementations must not allow concurrent signing.
- If the next counter is within the signer's supported counter range, signers must increment the state counter in persistent storage _before_ computing an FXMSS signature.
- If incrementing the last usable counter would exceed that range, signers must record exhaustion in persistent storage _before_ signing with that counter. Subsequent calls must pass `None` to use the stateless path.

Implementations MUST ensure that a state counter is not modified, accidentally or maliciously, other than by the updates specified in this section.
Signers are highly encouraged to store state counters only in durable, persistent, rollback-resistant storage.
If incrementing and persisting the state counter fails for any reason, the signer must abort signing or switch to the stateless path.

If correct state is not available for any reason, such as when restoring from a static backup, then a SHRINCS implementation MUST refuse to sign with the stateful path, and utilize only the stateless signing path.

For more guidance on state management solutions, see [`state.md`](./bip-XXXX/docs/state.md).

#### Maximum Message Length

Every message SHRINCS hashes is bounded in length, because it is ultimately absorbed by SHA-256, which accepts at most `2**61 - 1` bytes.
`shrincs_sign` and `shrincs_verify` cap `message` at `2**61 - 384` bytes.
This cap is set by the longest prefix a message can sit behind.
On the stateless path it reaches the innermost hash behind `98` bytes of fixed prefixes (the 64-byte HMAC block, the 16-byte `opt_rand`, the 2-byte SLH-DSA message prefix, and the 16-byte `sf_root`); on the stateful path, behind `107` (the 64-byte HMAC block, the 16-byte `pk_seed`, the 9-byte leaf position, the 2-byte binding prefix, and the 16-byte `sl_root`), which is the longer of the two.
The caller's `ctx` is prepended on either path, adding up to a further 255 bytes, so the longest prefix any message sits behind is `362`.
SHA-256's limit then gives an exact maximum of `2**61 - 363` bytes, which we round down to `2**61 - 384`, the largest multiple of SHA-256's 64-byte block size that stays within this limit.
Each intermediate function that takes a message states its own bound in its annotation.
Every bound starts from the `2**61 - 1` bytes that SHA-256 accepts.
It then subtracts the bytes that the function and its callees put in front of the message, one term per prefix.
For example, `PRF_msg_sl` accepts at most `2**61 - 1 - 64 - 16` bytes: `hmac_sha256` puts its 64-byte block in front of the message, and `PRF_msg_sl` the 16-byte `opt_rand`.
A capped SHRINCS `message` meets every one of these bounds.
No realistic message will ever approach this cap.

#### SHRINCS Algorithms

The following sections describe algorithms used for SHRINCS.


#### `shrincs_keygen(...)`

<!-- DOC START shrincs_keygen -->
The SHRINCS key generation function. Computes the secret and public keys from a 48-byte `seed`
and the stateful tree `sf_structure`.

- Inputs:
  - `seed`: a 48-byte random seed. Must be sampled from a CSRNG.
  - `sf_structure`: a 2-byte FXMSS structure, with a shape byte followed by a depth byte.
    See [Tree Shapes](#tree-shapes) for the supported shapes and depths.
- Output:
  - a pair consisting of an 82-byte SHRINCS secret key and a 48-byte SHRINCS public key,
    or `Err(InvalidFxmssStructure())`.

This function returns `Err(InvalidFxmssStructure())` for an unknown FXMSS shape, a balanced
FXMSS tree depth above `BXMSS_MAX_DEPTH`, or a depth of zero (balanced or unbalanced).

> [!WARNING]
> The `sf_structure` argument, consisting of a shape byte followed by a depth byte `d`, must come
> from a trusted source or else be validated. If an adversary can control it, they may cause
> key-generation to fail, or hang consuming compute resources. Computing the root of a balanced tree
> of depth `d` requires `2**d` WOTS+C public-key generations, so implementations should reject a
> depth they cannot afford to compute.

```py
def shrincs_keygen(
    seed: Bytes[48], sf_structure: Bytes[2]
) -> Result[tuple[Bytes[82], Bytes[48]], InvalidFxmssStructure]:
  tree_shape, tree_depth = sf_structure
  if tree_shape != FXMSS_SHAPE_UNBALANCED and tree_shape != FXMSS_SHAPE_BALANCED:
    return Err(InvalidFxmssStructure())
  if tree_depth == 0:
    return Err(InvalidFxmssStructure())
  if tree_shape == FXMSS_SHAPE_BALANCED and tree_depth > BXMSS_MAX_DEPTH:
    return Err(InvalidFxmssStructure())

  sk_seed = seed[0:16]
  sk_prf  = seed[16:32]
  pk_seed = seed[32:48]

  sl_root = xmss_node(sk_seed, 0, SPHX_XMSS_HEIGHT, pk_seed, SPHX_LAYER_COUNT - 1, 0)
  sf_root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, tree_shape, tree_depth)

  shrincs_seckey = sk_seed + sk_prf + pk_seed + sl_root + sf_structure + sf_root
  shrincs_pubkey = pk_seed + sl_root + sf_root
  return (shrincs_seckey, shrincs_pubkey)
```
<!-- DOC END shrincs_keygen -->


#### `shrincs_pubkey_from_seckey(...)`

<!-- DOC START shrincs_pubkey_from_seckey -->
Extracts the public key from a serialized SHRINCS secret key by concatenating the stored
`pk_seed`, `sl_root`, and `sf_root` fields in that order.

- Inputs:
  - `shrincs_seckey`: an 82-byte serialized SHRINCS secret key.
- Output:
  - the corresponding 48-byte SHRINCS public key.

```py
def shrincs_pubkey_from_seckey(shrincs_seckey: Bytes[82]) -> Bytes[48]:
  return shrincs_seckey[32:64] + shrincs_seckey[66:82]
```
<!-- DOC END shrincs_pubkey_from_seckey -->


#### `shrincs_sf_leaf_select(...)`

<!-- DOC START shrincs_sf_leaf_select -->
The SHRINCS stateful-path leaf-selection function. Computes the position `(index, height)` of the
next WOTS+C leaf for the given `sf_structure` and `state_ctr`.

- Inputs:
  - `sf_structure`: a valid 2-byte FXMSS structure, with a supported shape and depth.
  - `state_ctr`: a 64-bit unsigned integer, the number of stateful signatures the keypair has
    previously issued, or `None`.
- Outputs:
  - a 32-bit unsigned integer, the left-to-right index of the next WOTS+C leaf in the FXMSS tree.
  - an 8-bit unsigned integer, equal to `FXMSS_HEIGHT` minus the depth of the next WOTS+C leaf.

Returns `None` if `state_ctr` is `None`, or if it is at least the number of WOTS+C leaves in the
FXMSS tree (as defined by its structure). A depth-zero tree has no usable leaf; both
`shrincs_keygen` and `shrincs_sign` reject a depth-zero structure outright.

This function is only used in the stateful path, and only by the signer.

```py
def shrincs_sf_leaf_select(
    sf_structure: Bytes[2], state_ctr: Optional[UInt64]
) -> Optional[tuple[UInt32, UInt8]]:
  tree_shape, tree_depth = sf_structure

  assert tree_shape == FXMSS_SHAPE_UNBALANCED or tree_shape == FXMSS_SHAPE_BALANCED
  assert tree_shape != FXMSS_SHAPE_BALANCED or tree_depth <= BXMSS_MAX_DEPTH
  assert tree_depth != 0

  if state_ctr is None:
    return None

  if tree_shape == FXMSS_SHAPE_UNBALANCED:
    if state_ctr == tree_depth:
      return (0, FXMSS_HEIGHT - tree_depth)
    elif state_ctr < tree_depth:
      return (1, FXMSS_HEIGHT - 1 - state_ctr)
  elif tree_shape == FXMSS_SHAPE_BALANCED:
    if state_ctr < 2**tree_depth:
      return (state_ctr, FXMSS_HEIGHT - tree_depth)

  # The counter is out of range for this tree.
  return None
```
<!-- DOC END shrincs_sf_leaf_select -->


#### `shrincs_sign(...)`

<!-- DOC START shrincs_sign -->
The SHRINCS signing function. Signs `message` and `ctx` with the serialized secret key
`shrincs_seckey` on the stateful FXMSS path when `state_ctr` selects a usable leaf, or on the
stateless SLH-DSA path otherwise.
Verifiers must use `shrincs_verify` with the same `ctx`.

- Inputs:
  - `message`: a message of at most `2**61 - 384` bytes.
  - `ctx`: a candidate context. Any length over 255 bytes is not a valid context, and returns
    `Err(ContextTooLong())`.
  - `shrincs_seckey`: an 82-byte SHRINCS secret key.
  - `state_ctr`: a 64-bit unsigned integer, the number of stateful signatures the keypair has
    previously issued, or `None` to sign statelessly.
  - `opt_rand`: 16 bytes of additional randomness, or `None` for deterministic SLH-DSA signing.
    The stateful path ignores this argument.
- Output:
  - a `SHRINCS_SL_SIGNATURE_SIZE`-byte stateless signature, or a stateful signature of at least
    `SHRINCS_SF_SIGNATURE_SIZE_MIN` bytes and at most `SHRINCS_SF_SIGNATURE_SIZE_MAX` bytes,
    or `Err(ContextTooLong())` or `Err(InvalidFxmssStructure())` or `Err(WotsCGrindExhausted())`.

This function is used only by the signer.

> [!WARNING]
> The two-byte FXMSS tree structure encoded in `shrincs_seckey`, consisting of a shape byte followed
> by a depth byte `d`, must come from a trusted source or else be validated. If an adversary can
> control it, they may cause signing to fail, or hang consuming compute resources. Computing the
> authentication path for a balanced tree of depth `d` from scratch requires `(2**d) - 1` WOTS+C
> public-key generations, so implementations should reject a depth they cannot afford to compute.

> [!CAUTION]
> Using the same key to sign different `(message, ctx)` pairs with the same `state_ctr` is
> a security vulnerability. The caller must follow [On Managing State](#on-managing-state).
> If incrementing the last usable counter would exceed the signer's supported counter range,
> the caller must durably record exhaustion before signing with that counter and pass `None`
> on subsequent calls.

```py
def shrincs_sign(
    message: Bytes[:2**61 - 384],
    ctx: bytes,
    shrincs_seckey: Bytes[82],
    state_ctr: Optional[UInt64],
    opt_rand: Optional[Bytes[16]],
) -> Result[
    Union[Bytes[SHRINCS_SL_SIGNATURE_SIZE],
          Bytes[SHRINCS_SF_SIGNATURE_SIZE_MIN:SHRINCS_SF_SIGNATURE_SIZE_MAX]],
    Union[ContextTooLong, InvalidFxmssStructure, WotsCGrindExhausted],
]:
  if len(ctx) > 255:
    return Err(ContextTooLong())

  sk_seed      = shrincs_seckey[0:16]
  sk_prf       = shrincs_seckey[16:32]
  pk_seed      = shrincs_seckey[32:48]
  sl_root      = shrincs_seckey[48:64]
  sf_structure = shrincs_seckey[64:66]
  sf_root      = shrincs_seckey[66:82]

  tree_shape, tree_depth = sf_structure
  if tree_shape != FXMSS_SHAPE_UNBALANCED and tree_shape != FXMSS_SHAPE_BALANCED:
    return Err(InvalidFxmssStructure())
  if tree_depth == 0:
    return Err(InvalidFxmssStructure())
  if tree_shape == FXMSS_SHAPE_BALANCED and tree_depth > BXMSS_MAX_DEPTH:
    return Err(InvalidFxmssStructure())

  leaf_position = shrincs_sf_leaf_select(sf_structure, state_ctr)

  # Stateless signing path.
  if leaf_position is None:
    # Bind the stateless signature to the stateful keypair.
    return to_bytes(FXMSS_HEIGHT, 1) + slh_dsa_sign(sf_root + message, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt_rand)

  # Stateful signing path.
  leaf_index, leaf_height = leaf_position

  # Bind the stateful signature to the stateless keypair and context in the
  # same manner as the stateless component.
  bound_message = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + sl_root + message

  R = PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, bound_message)

  # Bind the stateful signature to the stateless keypair.
  message_digest = H_msg_sf(
    R, pk_seed, sf_root, leaf_height, leaf_index, bound_message
  )
  fxmss_signature = fxmss_sign(
    message_digest, sk_seed, leaf_index, leaf_height, pk_seed, tree_shape, tree_depth
  )
  if isinstance(fxmss_signature, Err):
    return fxmss_signature # practically impossible

  leaf_depth = FXMSS_HEIGHT - leaf_height
  # Encode the leaf index using the byte width of 2**min(leaf_depth, FXMSS_INDEX_BITS) - 1.
  leaf_index_bytes = to_bytes(leaf_index, ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8))

  return to_bytes(leaf_height, 1) + R + leaf_index_bytes + fxmss_signature
```
<!-- DOC END shrincs_sign -->

> [!NOTE]
> [The `Err(WotsCGrindExhausted())` control path can typically be ignored in real-world implementations](#on-signing-fallibility).

#### `shrincs_verify(...)`

<!-- DOC START shrincs_verify -->
The SHRINCS verification function. Returns true iff `signature` is a valid stateful or stateless
SHRINCS signature on `message` under `shrincs_pubkey` and the same `ctx` used for signing.

The first byte of `signature` is called the _indicator byte_ and it tells the verifier which signing
component to use: Byte `b == FXMSS_HEIGHT` indicates a stateless signature, any other byte `b < FXMSS_HEIGHT`
indicates a stateful signature using a WOTS+C leaf at height `b` (i.e. depth `FXMSS_HEIGHT - b`).

The verifier recomputes `sl_root` on the stateless path and `sf_root` on the stateful path,
and compares the result against the public key.

This implementation validates the length of the entire signature against the indicator byte, but one
could also stream the signature byte-by-byte during verification, allowing for signature validation
in memory-constrained environments.

- Inputs:
  - `message`: a message of at most `2**61 - 384` bytes.
  - `signature`: a candidate signature, of any length. The stateless path accepts exactly
    `SHRINCS_SL_SIGNATURE_SIZE` bytes. Stateful signature lengths range from
    `SHRINCS_SF_SIGNATURE_SIZE_MIN` to `SHRINCS_SF_SIGNATURE_SIZE_MAX`, and the indicator byte
    determines the exact accepted length. Every other length is rejected.
  - `ctx`: a candidate context. Any length over 255 bytes is not a valid context, and is
    rejected.
  - `shrincs_pubkey`: a candidate SHRINCS public key. Any length other than 48 bytes is not a
    valid public key, and is rejected.
- Output:
  - a boolean indicating if the signature is valid.

This function is used only by the verifier.

```py
def shrincs_verify(
    message: Bytes[:2**61 - 384], signature: bytes, ctx: bytes, shrincs_pubkey: bytes
) -> bool:
  if len(ctx) > 255:
    return False

  if len(shrincs_pubkey) != 48:
    return False

  pk_seed = shrincs_pubkey[0:16]
  sl_root = shrincs_pubkey[16:32]
  sf_root = shrincs_pubkey[32:48]

  if len(signature) == 0:
    return False

  indicator = signature[0]

  # Stateless verification path.
  if indicator == FXMSS_HEIGHT:
    # Stateless signatures must be bound to the stateful keypair.
    return slh_dsa_verify(sf_root + message, signature[1:], ctx, pk_seed, sl_root)

  # Stateful verification path. The size bounds are the FXMSS bounds plus a variable-size header.
  elif 0 <= indicator < FXMSS_HEIGHT:
    # Signature must have correct length.
    if not SHRINCS_SF_SIGNATURE_SIZE_MIN <= len(signature) <= SHRINCS_SF_SIGNATURE_SIZE_MAX:
      return False

    R = signature[1:17]
    leaf_height = indicator
    leaf_depth = FXMSS_HEIGHT - leaf_height
    leaf_index_size = ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8)
    leaf_index = from_bytes(signature[17 : 17+leaf_index_size])

    # At the index width or deeper, every encoded index fits and the bound would overflow.
    if leaf_depth < FXMSS_INDEX_BITS and leaf_index >= 2**leaf_depth:
      return False

    fxmss_signature = signature[17+leaf_index_size:]

    # The FXMSS part must be a WOTS+C signature plus leaf_depth merkle nodes.
    if len(fxmss_signature) != 2 + WOTS_C_CHAINS_SIZE + leaf_depth * 16:
      return False

    # Stateful signatures must be bound to the stateless keypair and context
    # in the same manner as the stateless component.
    bound_message = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + sl_root + message

    message_digest = H_msg_sf(
      R, pk_seed, sf_root, leaf_height, leaf_index, bound_message
    )
    root = fxmss_pubkey_from_sig(leaf_index, leaf_height, fxmss_signature, message_digest, pk_seed)
    if root is None:
      return False

    return root == sf_root

  # An indicator above FXMSS_HEIGHT, not a valid SHRINCS signature.
  # Unreachable when FXMSS_HEIGHT == 255, but kept for consistency.
  else:
    return False
```
<!-- DOC END shrincs_verify -->


## On Signing Fallibility

`shrincs_sign` returns `Err(ContextTooLong())` if `ctx` is longer than 255 bytes, as SLH-DSA signing returns an error for such a context.
`shrincs_sign` returns `Err(InvalidFxmssStructure())` if the secret key encodes an unknown FXMSS shape, a depth of zero, or a balanced depth above `BXMSS_MAX_DEPTH`.
With a supported structure, the stateful signer can return `Err(WotsCGrindExhausted())` when `wots_c_grind_to_constant_sum` exhausts its attempts.
This failure propagates through `wots_c_sign` and `fxmss_sign` to `shrincs_sign`.

While this edge case is technically possible to hit, it has such a low probability due to the parameters we use that it is essentially impossible in our universe.
See [the docs for `wots_c_grind_to_constant_sum`](#wots_c_grind_to_constant_sum) to see why.

Still, as this python code is the official specification of SHRINCS, we must account for even extremely low-probability paths in the control flow of the algorithms.
Real-world implementations may treat `shrincs_sign`, `fxmss_sign`, `wots_c_sign`, and `wots_c_grind_to_constant_sum` as infallible functions, provided all input invariants are satisfied.

## Usage Risks

### Computation Faults

As in SLH-DSA, a computation fault during stateless signing can cause a WOTS-TW key in the hypertree to sign two different values, which can enable forgeries.[^grafting][^sphincs-faults]
A signature produced under such a fault can still pass verification, so verifying a signature before releasing it does not detect the fault.
Passing random `opt_rand` to `shrincs_sign` does not prevent this either.
Implementations on hardware where faults are a concern MUST use fault countermeasures, such as computing intermediate XMSS roots twice and comparing the results, or comparing them against cached copies.

Computation faults during stateful signing are less likely to enable forgeries.

### Unproven Properties

Bitcoin users may be accustomed to the BUFF properties of Schnorr signatures, and must not depend on these same properties in SHRINCS, until and unless they are proven.
We provide an instructive example of how dependence on unproven security properties can backfire.

Consider a system which uses a signature as a proof of commitment to a mutually-exclusive choice: option A, or option B.
A signer signs one of two messages, `"A"` or `"B"`.
His signature is recorded, and referenced as evidence for his choice later.
A voting system is one instance of such a use-case.

This system implicitly depends for security on the BUFF property known as _message-bound signatures_ (MBS), which requires that a signature must verify for only **one** message.
Without MBS, a malicious signer can equivocate by providing a signature which verifies under _both_ messages `"A"` and `"B"`, because a signature valid on message `"A"` **is not necessarily invalid on message `"B"`**, or on any other message, for that matter.

SHRINCS lacks MBS security.
A SHRINCS signer, with only \~2<sup>70</sup> SHA256 compressions, can find a collision between two message digests which map to the same WOTS index set, and thus produce a single signature which verifies over both messages.

This class of attack requires the _signer_ to be malicious, as the signer has ultimate control of the message digest to sign.
External attackers cannot control the message digest an honest SHRINCS signer signs, and so cannot reliably cause such collisions.


## Reference Implementation

We provide a naive, highly inefficient, and non-constant-time pure Python 3 implementation of the SHRINCS algorithms in [`shrincs.py`](./bip-XXXX/impl/shrincs.py), which is the normative source for the algorithms specified in this document.

Comprehensive test vectors covering every algorithm are still TODO; they are required to advance this proposal from Draft to Complete.

> [!WARNING]
> The implementation is for demonstration purposes only and not to be used in production environments.
> It exists to generate test vectors and to serve as an executable specification to write independent implementations against.
> It does not sample or protect secret key material, and it performs no state management at all: `shrincs_sign` takes the state counter as a caller-supplied argument and does nothing to prevent the same counter being used twice.
> See [On Managing State](#on-managing-state) for the rules a real implementation must enforce.


## Acknowledgements

We would like to thank:
- Mike Casey, for his feedback during the process of drafting SHRINCS.
- Andreas Hülsing, for his input on the SHRINCS security proof.
- Boris Nagaev, for his input on the SHRINCS specification and for his work exploring higher-level SHRINCS constructions.


## Changelog

To help the reader understand updates to this document, we attach a version number that resembles "semantic versioning" (`MAJOR.MINOR.PATCH`).
The `MAJOR` version is incremented if changes to this document are introduced that are incompatible with prior versions.
An exception to this rule is `MAJOR` version zero (0.y.z), which is for development and does not need to be incremented if backward-incompatible changes are introduced.
The `MINOR` version is incremented whenever the inputs or the output of an algorithm changes in a backward-compatible way or new backward-compatible functionality is added.
The `PATCH` version is incremented for other noteworthy changes (bug fixes, test vectors, important clarifications, etc.).

- **0.2.0** (2026-12-10):
  - Initial submission to the BIPs repository.
- **0.1.0** (2026-08-26):
  - Publication of the draft on the Bitcoin Development Mailing List.


## Copyright

This document is licensed under either the CC0-1.0 or MIT license, at your option.


## Footnotes

[^slhdsa]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
[^sha256]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
[^hbsb]: The underlying construction is sketched in the appendix of "Hash-based Signature Schemes for Bitcoin", https://eprint.iacr.org/2025/2203.
[^adrs]: The 22-byte `ADRS` format aligns with the ADRS<sup>c</sup> format in SLH-DSA and FIPS-205[^slhdsa] for SHA2 parameter sets.
[^xmss]: https://www.rfc-editor.org/rfc/rfc8391.html
[^mgf1]: https://datatracker.ietf.org/doc/html/rfc8017#appendix-B.2.1 - It is possible to restrict ourselves to a single outer SHA-256 invocation to match MGF1-SHA-256, because the SHRINCS parameter set does not require outputs larger than 32 bytes.
[^hmac]: https://datatracker.ietf.org/doc/html/rfc2104
[^simd_x86]: https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html
[^simd_arm]: https://arm-software.github.io/acle/neon_intrinsics/advsimd.html
[^sha_ni]: https://en.wikipedia.org/wiki/SHA_instruction_set
[^sha_ni_bench]: https://conduition.io/code/fast-slh-dsa/#Hardware-Acceleration
[^simd_bench]: https://conduition.io/code/fast-slh-dsa/#Vectorized-Hashing
[^sha256x8]: The [`sphincs/sphincsplus`](https://github.com/sphincs/sphincsplus/tree/7ec789ace6874d875f4bb84cb61b81155398167e) reference-code repository includes a [vectorized SHA-256 implementation](https://github.com/sphincs/sphincsplus/blob/7ec789ace6874d875f4bb84cb61b81155398167e/sha2-avx2/sha256avx.c).
[^vulkan]: For comparison, a 2025 benchmark of a [Vulkan implementation of SLH-DSA-SHA2-128s](https://conduition.io/code/fast-slh-dsa/#Vulkan-for-SLH-DSA) reports a signing time of 2.67 ms on a commodity RTX 3060 Ti GPU.
[^pruning]: https://conduition.io/cryptography/hypertree-pruning/
[^sl_param_tool]: https://blockstreamresearch.github.io/SPHINCS-Parameters/site/stateless.html
[^sl_param_search]: https://github.com/conduition/slh-experiments/blob/d0c56b173a2b1ecacaf9222aafa6868b1b7df504/param_search.py - To recover the SHRINCS parameters from this script, run it with the following arguments: `param_search.py --max-sigs '2**40' --secbits 128 --max-verify-hashes 2800 --max-kilohashes 2200 --no-cache --max-sig-size 5800`
[^ledger-bench]: https://youtu.be/V59OkKfATng?si=Q6MsI7VBm5NMdJWZ&t=2297
[^trezor-bench]: https://github.com/trezor/trezor-firmware/pull/4901 and https://gist.github.com/onvej-sl/3851bdae7ae5aa1f2624ca769737ea2e
[^merkle]: https://www.ralphmerkle.com/papers/Certified1979.pdf
[^sphincs]: https://eprint.iacr.org/2014/795.pdf
[^sphincs+]: https://sphincs.org/data/sphincs+-paper.pdf
[^sphincs+c]: https://eprint.iacr.org/2022/778
[^porsfp]: https://eprint.iacr.org/2025/2069
[^wotsgrind]: https://gist.github.com/conduition/c19f00d9420eee009c9f33d9cd991bd6
[^bop]: https://eprint.iacr.org/2025/1844
[^bop-delving]: https://delvingbitcoin.org/t/bird-of-prey-2-non-malleable-schnorr-pq-signatures/2514
[^bip340-security]: The best known classical attacks against the elliptic-curve discrete logarithm problem in secp256k1 require work proportional to the square root of the group order.
    Since that order is approximately 2<sup>256</sup>, these attacks require approximately 2<sup>128</sup> group operations.
[^why128]: Although Bitcoin relies on full 32-byte SHA-256 outputs elsewhere, this specification uses 16-byte hash outputs.
    By the birthday paradox, a generic search can find two inputs with the same 16-byte hash output after approximately 2<sup>64</sup> evaluations.
    This does not conflict with the category 1 target because SHRINCS does not rely on preventing such collisions to resist signature forgery.
[^xmss-directional]: Can we still prove XMSS secure if we use an unstructured (directionless) tree, a la taproot? (better privacy and XMSS clients are more flexible) No. Unstructured XMSS trees would give an attacker an advantage in multi-target attacks. Say you have an XMSS tree with height two (i.e. four leaves). Let's say you reveal the two intermediate nodes in the first layer to an attacker, e.g. by signing a transaction. The hash function used to compute both of these nodes must be the same - otherwise it would not be a directionless tree - So the attacker can try preimage search on both hash function outputs at once. This doubles their chances of successfully finding a preimage. Scaled up, with more target hashes, the attacker increases their advantage even more.
[^fxmss_node_index]: The key requirement for a valid FXMSS tree shape is that the indexes of all nodes must fit in a 32-bit unsigned integer. This means that while FXMSS trees can be up to 255 layers deep, only the leftmost 2<sup>32</sup> nodes in each layer are indexable. This provides plenty of space while maintaining a fixed max-length encoding for node indexes.
[^last_two_sigs]: The last two UXMSS leaves are both at equal depth, and so their signatures both have the same length.
[^bip340_sha256_bench]: https://github.com/mjthatch/bip340-vs-sha256
[^const_sum_general_formula]: When `WOTS_C_CHAIN_BITS` does not divide 128, `base_2b` pads the trailing index with `WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128` zero low-order bits. The formula accounts for this, so the target remains centered over the actual index distribution. When `128 % WOTS_C_CHAIN_BITS == 0`, then one may use the much simpler formula `ceildiv(WOTS_C_CHAIN_COUNT * (2**WOTS_C_CHAIN_BITS - 1), 2)`. We use the general formula for flexibility across parameter sets.
[^grafting]: "Grafting Trees: a Fault Attack against the SPHINCS framework", https://eprint.iacr.org/2018/102
[^sphincs-faults]: "Practical Fault Injection Attacks on SPHINCS", https://eprint.iacr.org/2018/674
[^buff]: "BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures", https://eprint.iacr.org/2020/1525
[^fxmss_index_32]: The FXMSS leaf index is a 32-bit unsigned integer, but is encoded as 8 bytes (big-endian) so that when concatenated with the leading leaf height byte, it matches the leading 9 bytes of the encoded ADRS that is supplied to the other hash functions.
