```
  BIP: 362
  Layer: Applications
  Title: Output Public Key Exposure Classification
  Authors: duncan0k <duncan0k@ark0.si>
  Status: Draft
  Type: Informational
  Assigned: 2026-11-02
  License: BSD-2-Clause OR CC0-1.0
  Discussion: 2026-09-03: https://delvingbitcoin.org/t/standardizing-an-exposure-classification-for-existing-outputs-pre-bip/2866
              2026-09-04: https://gnusha.org/pi/bitcoindev/010001a06dd4cdd9-b8082042-8750-4e9a-917e-2053c919e4c4-000000@email.amazonses.com/
  Version: 0.8.0
  Requires: 360
```

## Abstract

This document defines four exposure levels for Bitcoin outputs with respect to an adversary
holding a cryptographically relevant quantum computer (CRQC): `EXPOSED_AT_REST`,
`EXPOSED_ON_SPEND`, `NOT_EXPOSED` and `UNDETERMINED`. The first two are BIP 360's long exposure
and short exposure, applied to individual outputs. An output that commits only to a hash is
`EXPOSED_ON_SPEND` until a confirmed transaction publishes the key it hashes, or a confirmed spend
reveals the script it hashes or, for P2MR, a leaf and Merkle path; it is then `EXPOSED_AT_REST`,
unless spending through that leaf requires a post-quantum signature. No deployed output type is
`NOT_EXPOSED`. Levels are derived from confirmed chain data only, so implementations that see the
same chain and apply the same consensus rules assign the same levels. An implementation that lacks
the data to establish a level assigns `UNDETERMINED`.

## Motivation

Published estimates of the supply exposed to a CRQC range from about 25% to over 34%. The
difference comes from definitional choices that are rarely stated:

- A reused script that has been spent from and still holds funds. Its key is on the chain, but
  some tools report it as exposed only when next spent.
- P2TR. The output key is a public key, but some tools treat the output as protected because the
  internal key is hidden.
- P2SH and P2WSH outputs whose script has not been revealed.
- Keys disclosed off-chain, for example through an xpub or a spend on a fork.

BIP 360 lists which output types are vulnerable to long exposure and notes that other types
become vulnerable once their script reveals a public key. It does not specify, for a given
output, what counts as revealed or what to report when the history is incomplete. A holder
checking an address, or a custodian deciding which outputs to move first, needs every tool to give
the same answer for the same output.

This document specifies those rules, with test vectors. It does not score risk or set a timeline
for migration. Appendix A gives an informative minimum action for each level.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", and "MAY" in this document
are to be interpreted as described in RFC 2119.

### Terminology

* **Public key**: a point on secp256k1, encoded as compressed (`02`, `03`), uncompressed (`04`),
  hybrid (`06`, `07`) or x-only ([BIP 340](bip-0340.mediawiki)). An x-only key covers both
  points with its x-coordinate.
* **Published**: included in a confirmed transaction, in a `scriptPubKey`, a `scriptSig` or a
  witness.
* **Disclosed**: an output is disclosed if it meets the structural or derived condition of
  `EXPOSED_AT_REST`.
* **Long exposure** and **short exposure**: the two attacks defined in
  [BIP 360](bip-0360.mediawiki), on public keys that are on the chain and on public keys that are
  in the mempool while a spend is unconfirmed.
* **Requires a post-quantum signature**: a way of spending an output requires a post-quantum
  signature if, under the consensus rules in force, no one can use it without a valid post-quantum
  signature made for that spend with a key the output commits to. A script that accepts any key,
  or a signature already published, does not. `NOT_EXPOSED` and the derived condition use this
  sense.

Unconfirmed transactions and stale blocks MUST NOT be used to determine an exposure level.
Disclosure in them is not a property of the chain and may never become one. Implementations MAY
report it separately; see [Out-of-Band Disclosure](#out-of-band-disclosure).

### Exposure Levels

Each output has exactly one level.

#### `EXPOSED_AT_REST`

A published public key lets a quantum adversary derive its private key offline at any time, with no
warning to the owner. This is BIP 360's long exposure for a single output. An output can be at this
level even when private keys derived from published public keys are not enough to spend it.

Except as set out under `NOT_EXPOSED`, an output is `EXPOSED_AT_REST` if it is disclosed, that is,
if either condition holds:

1. **Structural**: its `scriptPubKey` contains a public key.
2. **Derived**: a confirmed transaction has revealed what the output's `scriptPubKey` commits to:
   * for the bytes `S` of a redeem script or witness script revealed by a spend, the output is
     P2SH with script hash `HASH160(S)` or `HASH160(0x0020 ‖ SHA256(S))`, or P2WSH with program
     `SHA256(S)`;
   * for a leaf script revealed with its leaf version and Merkle path by a P2TR or P2MR
     script-path spend, however the spend executed, the output is P2MR with root equal to the leaf
     hash or to a branch hash computed along that path as in [BIP 360](bip-0360.mediawiki), unless
     spending the output through that leaf requires a post-quantum signature;
   * for one of the six encodings `e` of the two points with a published key's x-coordinate
     (compressed, uncompressed and hybrid), the output is P2PKH or P2WPKH with key hash
     `HASH160(e)`, or P2SH with script hash `HASH160(0x0014 ‖ HASH160(e))`.

The condition matches outputs by hash only. Apart from the P2SH-P2WPKH redeem script above, no
script is rebuilt from published keys: any other script that has not been revealed does not match,
even when every key it needs is published. The order of the transactions does not matter. A script
or leaf counts as revealed when a confirmed spend carries it where the spent output's type places
it, whether or not that type's rules were in force when the spend was confirmed.

The exception is decided for each output a revealed leaf matches, under the rules of P2MR, even if
a P2TR spend revealed the leaf. A leaf that requires a secp256k1 signature in addition to a
post-quantum signature still meets it; a leaf that can be satisfied without a post-quantum
signature does not. While BIP 360 skips script execution at depth zero, the exception does not
hold for an output whose root equals the leaf hash. BIP 360 defines no post-quantum signature
check, and at the time of writing the consensus rules give a leaf no other way to require one, so
every revealed leaf discloses the outputs it matches. An implementation that cannot tell whether
the exception holds for an output cannot use that leaf to disclose it; by the
[fail-closed rule](#conservative-assignment) the output is then `UNDETERMINED` unless another
revealed leaf discloses it.

An output that meets the derived condition MUST NOT be assigned a lower level than one that meets
the structural condition. Where the spends themselves are not retrieved, a positive count of
confirmed spends of the output's `scriptPubKey` also establishes this level, except for P2MR; see
[Classification Under Partial History](#classification-under-partial-history).

#### `EXPOSED_ON_SPEND`

The output is not disclosed, and spending it is assumed to publish a public key. The exposure
window opens when a spending transaction is broadcast and closes when that transaction is confirmed
and buried. An adversary who derives the key within the window can replace the transaction. This
is BIP 360's short exposure. The level does not rule out an offline attack by an adversary who
rebuilds the output's script from published keys; the derived condition does not attempt that.

Outputs that pay the same `scriptPubKey` share one window. It opens when a spend of any of them is
broadcast and closes when the spend of the last remaining one is confirmed and buried. Once a
confirmed spend makes the derived condition hold for the `scriptPubKey`, the other outputs paying
it, and any paid to it later, are `EXPOSED_AT_REST`. Unconfirmed spends do not change a level.

#### `NOT_EXPOSED`

The consensus rules of the output's type require a valid post-quantum signature on every spending
path. A hybrid scheme that also requires a secp256k1 signature qualifies; a path that can be
satisfied without a post-quantum signature does not, nor does one that needs no signature at all.
A derived secp256k1 private key alone cannot spend such an output, so neither attack applies, and
the level holds even where a condition of `EXPOSED_AT_REST` is met. This level is a property of
the output type. It MUST NOT be inferred for a hash-committed script from the absence of
information about the script.

No deployed output type qualifies. P2MR ([BIP 360](bip-0360.mediawiki)) does not: its consensus
rules allow leaves that can be satisfied without a post-quantum signature. The level exists for
future output types built on post-quantum signature schemes.

#### `UNDETERMINED`

The implementation does not recognize the output's script semantics, or lacks the data to establish
another level, so no sound statement about the output's public keys can be made. An output that
cannot be classified MUST be assigned `UNDETERMINED`, never `NOT_EXPOSED`. Outputs of types
deployed after an implementation's release fall here, as do outputs whose history the
implementation cannot check; see
[Classification Under Partial History](#classification-under-partial-history).

### Conservative Assignment

Implementations MUST apply the **fail-closed rule**: a level other than `UNDETERMINED` MUST NOT be
assigned unless the available data establish its condition, and where they establish none,
`UNDETERMINED` MUST be assigned. Under-reporting gives false assurance; `UNDETERMINED` costs at
most an unneeded migration. The rule accepts the second error to avoid the first.

Consequences:

* A script parse failure MUST NOT clear a level established by other evidence.
* Truncated or partial history MUST NOT yield `NOT_EXPOSED`; see
  [Classification Under Partial History](#classification-under-partial-history).
* Output types the implementation does not recognize MUST yield `UNDETERMINED`.
* `NOT_EXPOSED` is assigned by output type only. It MUST NOT be inferred from the contents of an
  unrevealed script.

### Classification by Output Type

The table gives each type's level where the derived condition does not hold. The derived condition
overrides every row.

| Output type | On-chain commitment | Level without derived disclosure |
| --- | --- | --- |
| P2PK | public key, in full | `EXPOSED_AT_REST` |
| P2MS (bare multisig) | all `n` public keys, in full | `EXPOSED_AT_REST` |
| P2PKH | `HASH160` of the key | `EXPOSED_ON_SPEND` |
| P2WPKH | `HASH160` of the key | `EXPOSED_ON_SPEND` |
| P2SH | `HASH160` of the redeem script | `EXPOSED_ON_SPEND` |
| P2WSH | `SHA256` of the witness script | `EXPOSED_ON_SPEND` |
| P2TR | 32-byte x-only output key | `EXPOSED_AT_REST` |
| P2MR ([BIP 360](bip-0360.mediawiki)) | 32-byte script tree Merkle root | `EXPOSED_ON_SPEND` |
| Other witness versions / programs | undetermined | `UNDETERMINED` |
| Non-standard or unparsable | undetermined | `UNDETERMINED` |

**P2TR is `EXPOSED_AT_REST`, including script-path-only outputs.** The output key
`Q = P + H(P‖m)·G` is in the `scriptPubKey`. An adversary who computes the discrete logarithm of
`Q` can sign a key-path spend. Consensus does not check how `Q` was constructed, so a provably
unspendable (NUMS) internal key does not prevent this. `Q` alone does not reveal a BIP 341
output's internal key `P` or script tree, but neither limits key-path spending (see Rationale).
Implementations MAY report a holder-retained secret such as `P` as a separate attribute; they MUST
NOT let it lower the level.

**P2SH and P2WSH are `EXPOSED_ON_SPEND`.** The script is unknown until spent. A spend reveals it,
together with any public keys its signatures require. A revealed script that needs no signature
leaves every other output committing to it spendable by anyone, so those outputs are
`EXPOSED_AT_REST` as well. Before the spend, the script's contents cannot be observed and MUST
NOT be assumed.

**P2MR is `EXPOSED_ON_SPEND`.** P2MR has no key path, so its `scriptPubKey` contains no public
key: it is not exposed at rest. A script-path spend publishes the leaf script, its Merkle path
and the witness elements that satisfy the leaf. At the time of writing a leaf can enforce a
signature on the spending transaction only with the tapscript signature opcodes, which verify
BIP 340 signatures, so any such signature is published together with the secp256k1 public key it
verifies against.
While the spend is unconfirmed, an adversary who derives the key can spend the same output through
the same leaf, as with P2WSH. BIP 360 states that P2MR resists long exposure and that protection
against short exposure may require post-quantum signatures. The leaves of an unspent tree cannot be
observed, so an implementation MUST NOT assume a leaf that requires no signature, nor assume that
every leaf requires a post-quantum signature.

A confirmed script-path spend reveals the leaf script and its Merkle path, so every other output
committing to the same tree is `EXPOSED_AT_REST` by the derived condition, unless the leaf meets
its exception. The exception holds even when the spend through the leaf publishes a secp256k1
public key: a private key derived from that key cannot satisfy the leaf by itself, though the key
still discloses outputs that commit to its hash. A published leaf key alone does not disclose a
P2MR output, because spending it also requires the leaf script and Merkle path.

A P2MR output whose tree has depth zero can be spent by anyone once its leaf has been revealed,
whatever the leaf contains, since BIP 360 skips script execution at depth zero; like any other
output committing to a revealed script that needs no signature, it is `EXPOSED_AT_REST`. Before
BIP 360 activates, a witness version 2, 32-byte output can be spent without any key, which is not
exposure to a quantum adversary; its level describes it as P2MR after activation, and
implementations SHOULD flag the case separately, in addition to the level.

### Classification Under Partial History

These rules apply to types whose level depends on spend history, those that are otherwise
`EXPOSED_ON_SPEND`. Structural levels need no history: P2PK, P2MS and P2TR are `EXPOSED_AT_REST`
from the `scriptPubKey` alone, and an unrecognized type is `UNDETERMINED` whatever its history.

An implementation may be unable to retrieve a script's complete history, because of indexer
pagination, scan limits or pruning. An aggregate count of the script's confirmed spent outputs,
where available, is sufficient for `EXPOSED_AT_REST` as set out below.

If the count is greater than zero, at least one confirmed spend has occurred. For every type in
the table other than P2MR and `UNDETERMINED`, a spend reveals what the script commits to, the key
or the script, so all of its outputs are `EXPOSED_AT_REST`. For P2MR the count is not sufficient:
a spend confirmed before BIP 360 activates need not reveal a leaf, and once a leaf can require a
post-quantum signature the count does not show what the revealed leaves require. An implementation
MUST NOT assign `EXPOSED_AT_REST` to a P2MR output from the count alone. A count of zero
establishes only that no output paying this `scriptPubKey` has a confirmed spend.

Transactions that the implementation does retrieve cannot lower a level the count has
established. A revealed script that needs no signature is no exception: the other outputs
committing to it can be spent by anyone.

A count of zero does not establish `EXPOSED_ON_SPEND`, because the key or script may have been
published under another `scriptPubKey`. `EXPOSED_ON_SPEND` requires that the derived condition has
been checked against every confirmed transaction and is not met. An implementation that can
establish neither level MUST assign `UNDETERMINED`.

### Indexer Blind Spots

Address-indexed data sources index outputs by the address encoded in their `scriptPubKey`. P2PK
and bare P2MS outputs have no address and are often missing from the history of the P2PKH, P2WPKH
or P2SH-P2WPKH address for the same key, so such a source cannot show whether the key has been on
the chain since 2009. An implementation that relies on it can establish `EXPOSED_AT_REST` from a
positive spend count as set out above, but not `EXPOSED_ON_SPEND`, and MUST assign `UNDETERMINED`
where the count is zero, unless other data it has examined, such as a transaction or an index of
published keys, show that the output is disclosed. Implementations SHOULD also query an index of
published keys where one is available, and MUST document the limitation where none is.

### Out-of-Band Disclosure

The following disclose public keys without evidence on the Bitcoin chain and are outside this
classification:

* a transaction that was broadcast but never confirmed, or was replaced;
* a block that is not in the best chain, such as a stale block;
* spends on a fork that shares Bitcoin's UTXO history;
* an extended public key given to a third party, which reveals every public key derivable from it,
  including keys of outputs never spent;
* reuse of the key on sidechains, bridges or other protocols;
* compromise or publication by anyone holding the key.

The levels describe only what the chain shows. A level of `EXPOSED_ON_SPEND` or `NOT_EXPOSED` is
therefore not evidence that no disclosure has occurred, and implementations MUST NOT report it as
such. Implementations that learn of such disclosure by other means SHOULD report it as a separate
signal, labelled as not chain-derived.

### Limitations

* Levels use only transactions confirmed in the best chain. They follow the consensus rules in
  force when the level is assigned, with one exception: a witness version 2, 32-byte output is
  classified as P2MR under the rules of BIP 360 even before BIP 360 activates, when anyone can
  spend it.
* Disclosure outside the best chain is not reflected, and missing history gives `UNDETERMINED`
  unless other data establish a level; see [Out-of-Band Disclosure](#out-of-band-disclosure),
  [Classification Under Partial History](#classification-under-partial-history) and
  [Indexer Blind Spots](#indexer-blind-spots).
* What a P2SH, P2WSH or P2MR output commits to cannot be observed before a spend, and a P2MR spend
  reveals one leaf only. Levels ignore unrevealed contents, even those the holder knows.
* The structural condition does not compare the number of pushed public keys in a bare multisig
  output with the number of signatures its `scriptPubKey` requires. A bare multisig output
  requiring two signatures is `EXPOSED_AT_REST` even when only one pushed value is a public key.
* The derived condition matches by hash only and rebuilds no script from published keys other than
  the P2SH-P2WPKH redeem script, so an output can be `EXPOSED_ON_SPEND` when every key its script
  needs is published. Leaf scripts and redeem or witness scripts are not matched against each
  other's commitments, and a script or leaf carried anywhere other than where the spent output's
  type places it, such as in an `OP_RETURN` output, does not count as revealed.
* The derived condition's exception covers leaves only, where BIP 360 anticipates post-quantum
  signature checks, so a revealed redeem script or witness script always discloses. Any leaf
  satisfiable without a post-quantum signature discloses, even one needing an unpublished key or
  preimage, and post-quantum schemes are not assessed for strength.
* A soft fork can change a level without new transactions; an implementation released before the
  fork, using the rules it knows, can report `EXPOSED_AT_REST` for outputs a revealed leaf matches
  where the rules in force give `EXPOSED_ON_SPEND` or `UNDETERMINED`.
* Levels describe only public key exposure to a CRQC. They do not cover other quantum threats, such
  as attacks on hash functions or proof of work, or weaknesses unrelated to quantum computing, and
  they do not score risk.

### Test Vectors

Script-level vectors can be checked without network access. Each gives a `scriptPubKey` in hex and
the level required for an output paying to it with no derived disclosure. Every public key below
is a valid secp256k1 point. The P2WSH script hash and the P2MR Merkle root are arbitrary 32-byte
values.

```
# P2PK, uncompressed key (genesis coinbase output script)
4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac
=> EXPOSED_AT_REST

# P2PK, compressed key
2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac
=> EXPOSED_AT_REST

# P2PKH
76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac
=> EXPOSED_ON_SPEND

# P2MS, 1-of-2 bare multisig
5121022222222222222222222222222222222222222222222222222222222222222222
  21033333333333333333333333333333333333333333333333333333333333333333
  52ae
=> EXPOSED_AT_REST

# P2SH
a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba87
=> EXPOSED_ON_SPEND

# P2WPKH (witness v0, 20-byte program)
001489abcdefabbaabbaabbaabbaabbaabbaabbaabba
=> EXPOSED_ON_SPEND

# P2WSH (witness v0, 32-byte program)
00201111111111111111111111111111111111111111111111111111111111111111
=> EXPOSED_ON_SPEND

# P2TR (witness v1, 32-byte program; output key is the generator's x-coordinate)
512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
=> EXPOSED_AT_REST

# P2MR (witness v2, 32-byte program, BIP 360)
52201111111111111111111111111111111111111111111111111111111111111111
=> EXPOSED_ON_SPEND

# Witness v2, 16-byte program — valid per BIP 350, semantics unassigned
5210751e76e8199196d454941c45d1b3a323
=> UNDETERMINED

# Witness v16, 40-byte program — valid per BIP 350, semantics unassigned
60285fbf4c95ba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1c
=> UNDETERMINED
```

History-dependent vectors, which require chain state; every spend in them publishes a public key,
and no leaf they reveal requires a post-quantum signature:

| Condition | Required level |
| --- | --- |
| P2PKH script, one or more confirmed spends, balance remains | `EXPOSED_AT_REST` |
| P2WSH script, one or more confirmed spends, balance remains | `EXPOSED_AT_REST` |
| P2PKH script, no confirmed spend, retrieved history truncated | `UNDETERMINED` |
| P2PKH script, no confirmed spend, derived condition checked and not met | `EXPOSED_ON_SPEND` |
| P2TR script, no transactions at all | `EXPOSED_AT_REST` |
| P2MR script, no confirmed spend, derived condition checked and not met | `EXPOSED_ON_SPEND` |
| P2MR script, a confirmed spend revealed a leaf and Merkle path giving its root | `EXPOSED_AT_REST` |
| P2MR script, no confirmed spend, a confirmed P2TR script-path spend revealed a leaf and path giving its root | `EXPOSED_AT_REST` |
| P2MR script, no confirmed spend, a key in one of its leaves is a published key, derived condition checked and not met | `EXPOSED_ON_SPEND` |
| P2PKH script, no confirmed spend, its key was revealed in a leaf by a confirmed P2MR spend | `EXPOSED_AT_REST` |
| Hash-committed script (e.g. P2SH), aggregate statistics unavailable, history incomplete | `UNDETERMINED` |
| P2MR script, positive spend count, spends not examined | `UNDETERMINED` |
| P2PKH script, zero spend count from an address-indexed source, its key published in a transaction the implementation examined | `EXPOSED_AT_REST` |

## Rationale

**Four exposure levels.** A binary exposed/not-exposed flag would lump long-exposure and
short-exposure targets together into one bucket. `EXPOSED_AT_REST` outputs are a more urgent target
for migration, as they are more likely to be viable targets sooner than `EXPOSED_ON_SPEND` outputs,
and any exposure classification system ought to specify the distinction between them. `UNDETERMINED`
is required by the fail-closed rule, not by a difference in risk.

**A level with no members.** `NOT_EXPOSED` has no member today. Defining it now fixes its meaning,
a property of consensus rules and never an inference about an unseen script, before an output type
that needs it exists.

**Disclosure mechanism does not change the level.** Structural and derived disclosure give the
adversary the same capability. Separate levels would suggest that a reused address is safer than
P2PK. Implementations that report the mechanism SHOULD do so as a separate attribute, not by
lowering the level.

**Beyond the spent output.** A simpler rule would disclose only outputs whose own `scriptPubKey`
has a confirmed spend. It would miss exposures that need no search: the genesis coinbase key is in
a P2PK output while its P2PKH address holds tens of thousands of unspent outputs at the time of
writing, one witness script can be paid through both its P2WSH and P2SH-P2WSH forms, and BIP 360
describes moving script trees from P2TR to P2MR, where a leaf revealed by a P2TR spend then opens
the P2MR output. The rule stops at hashes that follow directly from published keys and revealed
scripts. A search through combinations of published keys could open further scripts. No level
claims that it could not.

**What a revealed leaf requires.** A secp256k1 private key derived by a CRQC cannot satisfy a leaf
that requires a post-quantum signature, so the other outputs paying the same root cannot be attacked
offline through it, and the derived condition excepts such a leaf. A leaf that accepts any key or a
published signature gives no such protection, which is why the definition in Terminology excludes
it. The test is the one `NOT_EXPOSED` applies to every spending path of an output type. It names no
opcode or leaf version, so it stays correct for whichever check a soft fork adopts. An output whose
revealed leaf meets the exception does not become `NOT_EXPOSED`, which is assigned by output type
only; its unrevealed leaves cannot be observed.

**Focus on attacker capability.** The classification describes what an adversary can do under
current consensus rules, according to a deterministic rule set about chain history. Whether the
holder retains a secret the adversary lacks, such as a P2TR internal key, is not relevant to this
question. A tweaked taproot output key cannot be distinguished on-chain from an untweaked output
key. Classification based on this is impossible, and recovery protocols are out-of-scope for this
BIP.

**No scoring.** A risk score would require a subjective scoring formula that factors in various
quantities like coin value and dormancy, and weighs their relative importance to an unidentified
coin holder. Rather than assessing risk with arbitrary formulas on behalf of users, this BIP aims
purely to inform users about well-defined properties of the coin supply. Users are free to make
their own judgments and act accordingly.

**Chain data only.** Mempool contents and stale blocks differ between nodes and change over time,
so a level based on them could not be reproduced later. An implementation that cannot see the
whole chain assigns `UNDETERMINED` where it cannot decide, so it never contradicts one with
complete data.

**The aggregate count.** The full history of a heavily used script is long, and many light clients
cannot retrieve it. A count of confirmed spends is one query, and a positive count establishes
`EXPOSED_AT_REST` by itself, so a scan that stops before the first spend still reports it. The
count is not sufficient for P2MR, whose spends need not reveal a leaf before BIP 360 activates and
may later go through a leaf that requires a post-quantum signature.

**Relationship to BIP 361.** BIP 361 defines its phases over output types, which consensus can
evaluate. This document answers a per-output question that consensus does not: whether the key of
a given output has already been published. Neither depends on the other.

**Relationship to BIP 360.** BIP 360 defines the two attacks and lists which output types are
vulnerable to long exposure; the table in
[Classification by Output Type](#classification-by-output-type) starts from that list. BIP 360 also
defines P2MR, which is not exposed at rest and, because an unrevealed tree may contain a leaf that
can be satisfied without a post-quantum signature, is `EXPOSED_ON_SPEND` rather than `NOT_EXPOSED`.
This document requires BIP 360 for its terms and for the definition of P2MR. All of its rules,
including those for P2MR, apply whether or not BIP 360 is activated.

## Appendix A: Holder Implications (Informative)

For each level, the table gives the minimum action a holder should be advised to take and a fixed
action key. Implementations MAY report the action key alongside the level so that wallets give the
same baseline advice. Implementations SHOULD NOT give advice that contradicts the table. Wording,
reasons and urgency are left to them.

| Level | Action key | Minimum advice |
| --- | --- | --- |
| `EXPOSED_AT_REST` | `MIGRATE` | Move the funds to an output type that is not exposed at rest as soon as one the holder trusts is available. Until then, do not add funds to the output. |
| `EXPOSED_ON_SPEND` | `SWEEP_WHEN_SPENDING` | Stop giving out the address for new payments; no other action while unspent. When spending, spend every output paying the same script in one transaction, and do not send change or new funds back to that script. |
| `NOT_EXPOSED` | `NONE` | No action. |
| `UNDETERMINED` | `MIGRATE` | As for `EXPOSED_AT_REST`, until the implementation can classify the output. |

Coins under `EXPOSED_AT_REST` SHOULD move to `NOT_EXPOSED` output types if possible, or else to
`EXPOSED_ON_SPEND` output types. Implementations SHOULD state which destinations they consider
available, and SHOULD NOT describe any of them as `NOT_EXPOSED` while no deployed type qualifies.

## Backward Compatibility

This document introduces no consensus, policy or peer-to-peer change. Implementations SHOULD version
their reports so that consumers can distinguish results produced before and after adoption.

## Reference Implementation

A Python implementation that uses only the standard library is available at:

    https://github.com/duncan0k/pubkey-exposure-classification

It implements the level assignment, the fail-closed rule, the derived condition and the
aggregate-count inference, and runs every vector in this document. The vectors are also published
there as `test_vectors.json` under CC0-1.0.

## Changelog

* 0.8.0 — The P2MR match now examines the revealed leaf: except at depth zero, a leaf that requires
  a post-quantum signature no longer discloses the other outputs paying the same root. A positive
  spend count no longer establishes `EXPOSED_AT_REST` for P2MR. Also covers the address-indexed zero
  count, when a script or leaf counts as revealed, and what to assign when an implementation cannot
  tell what a revealed leaf requires. Two history vectors are added.
* 0.7.0 — The derived condition matches hashes only, and a published key matches in every encoding.
  A revealed script that needs no signature gives `EXPOSED_AT_REST`. The fail-closed rule requires a
  level's condition to be established: a positive spend count gives `EXPOSED_AT_REST`, a count of
  zero no longer gives `EXPOSED_ON_SPEND`, and missing data gives `UNDETERMINED`. `UNDETERMINED`
  maps to `MIGRATE`; `TREAT_AS_MIGRATE` is removed.
* 0.6.1 — `NOT_EXPOSED` now requires a post-quantum signature on every spending path and takes
  precedence over `EXPOSED_AT_REST`. Hybrid schemes qualify as `NOT_EXPOSED`.
* 0.6.0 — `EXPOSED_ON_SPEND` now covers outputs that pay the same script, and its Appendix A floor
  recommends spending them in one transaction. Clarified disclosure, the aggregate-count floor, and
  how to report on anyone-can-spend outputs. Condensed text.
* 0.5.1 — Noted that a witness version 2, 32-byte output is spendable by anyone until BIP 360
  activates; implementations SHOULD flag it separately.
* 0.5.0 — Changed the type to Informational. Mapped the first two levels onto BIP 360's long and
  short exposure. Corrected P2MR from `NOT_EXPOSED` to `EXPOSED_ON_SPEND`. Redefined `NOT_EXPOSED`
  as a property of an output type's consensus rules, which no deployed type has. Added P2MR vectors
  and extended the aggregate floor to P2MR.
* 0.4.0 — Added Appendix A with an action key and minimum action per level.
* 0.3.0 — Distinguished attacker-spendability from holder-provability.
* 0.2.0 — Clarified that the derived condition requires a complete spend recipe, including for
  P2MR. Limited the partial-history `UNDETERMINED` rule to history-dependent levels.
* 0.1.0 — Initial draft.

## Acknowledgements

Thanks to Anzus, conduition, Hunter Beast and Murch for their feedback.

## Copyright

This document is licensed under the BSD 2-Clause License and, at the recipient's option, under
CC0 1.0 Universal. The test vectors are additionally placed under CC0 1.0 Universal.
