```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Scoped Authorization Delegation for P2MR
  Authors: Jeremy Rubin <j@rubin.io>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-3-Clause
  Discussion: 2026-12-09: https://groups.google.com/g/bitcoindev/c/56J0xa4Ly20
  Requires: 360
```

## Abstract

This soft fork lets one signature authorize several Pay-to-Merkle-Root
(P2MR) inputs in a transaction. A new leaf delegates authorization to
an earlier input that spends through a specified subtree. The outputs can
have different roots. At depth one, a delegating witness can be as
small as 36 bytes.

## Copyright

This document is licensed under BSD-3-Clause.

## Motivation

Two outputs with the same signing policy can require signatures over
different input digests. Repeating a large post-quantum signature for
every input is expensive. A one-time signature scheme may also require
a separate key for each input.

Suppose one output already commits to a signing leaf `B`. A second
output can pair `B` with a delegation leaf `D`. To spend both, the
first input satisfies `B` and the second selects `D`, asking for proof
that an earlier input satisfied `B`. As long as the signing key is
still usable, the owner can also spend the second output on its own
by selecting `B` directly.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in
BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html) and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)) when, and
only when, they appear in all capitals, as shown here.

### Authenticated input paths

Delegation uses a new even P2MR leaf version, `V_DELEGATION`.[^1]
Its numeric assignment and activation remain open. The earlier input,
called the *source*, MAY use any valid P2MR leaf version.[^2]

Each native P2MR input MUST pass the [BIP 360 spending rules](bip-0360.mediawiki#script-validation)
at every depth, including depth zero. The bytes committed to by TapLeaf
form the `leaf_program`. If P2MR authenticates a decoded program,
use the decoded bytes and length.[^3]

On the **selected path**, `path[0]` is the leaf hash and `path[d]` is
the hash `d` levels above it.[^4] The control block supplies `depth` sibling
hashes. At positive depth, `sibling_hashes[0]` is the immediate sibling.
The root `path[depth]` MUST equal the spent output's 32-byte witness program.

### Delegation targets

The *target* of a delegation is a 32-byte subtree hash. An earlier
input must prove a spend through that subtree.

For `V_DELEGATION`, the first byte of the authenticated program, if
present, is the selector. Selector bytes are unsigned and shown in
hexadecimal. Validators MUST determine the target from the authenticated
path using this table.

| Selected leaf | Target | Required depth |
| --- | --- | --- |
| `V_DELEGATION`, selector `ff` | Root `path[depth]` | Any |
| `V_DELEGATION`, empty program or selector `00` | Immediate sibling `sibling_hashes[0]`[^5] | `depth ≥ 1` |
| `V_DELEGATION`, selector `b` from `01` through `80` | Ancestor `path[b]`[^6] | `depth ≥ b` |
| `V_DELEGATION`, selector `81` through `fe` | None | Any |
| Other P2MR leaf versions | None | As required by that version |

### Witness and selector rules

A `V_DELEGATION` leaf with a target is an *active delegation*.
Validators MUST reject a spend that fails the applicable depth
requirement. An active witness MUST contain exactly the leaf item
followed by the control block, without an annex or initial stack
arguments. An active leaf executes no Script.

The empty program is shorthand for selector `00`. Both request the
immediate sibling and export the parent and its ancestors. The empty
program saves one byte. Use `00` followed by a salt for a salted
sibling request. Validators MUST hash the authenticated program
without substituting one encoding for another. The empty program
and the one-byte program `00` have distinct commitments.

Selector `ff` requests and exports only the outermost root. At positive
depth, an ancestor selector equal to the depth also requests the root.
When the tree becomes a subtree, the ancestor selector stays bound to
the original root while `ff` follows the new outermost root.[^7]

Selectors `81` through `fe` are reserved for future soft forks.
Validators MUST treat those leaves as successful once the ordinary
BIP 360 checks pass, including the annex and witness-item rules.[^8]
Wallets MUST NOT rely on a future meaning of a reserved selector.

Users MAY append arbitrary bytes after a selector as a *delegation
salt*, subject only to ordinary P2MR and block limits.[^9] TapLeaf
commits to the suffix, but validators MUST ignore it when interpreting
the selector. Future soft forks MUST NOT assign consensus meaning to the
suffix, even for reserved selectors.

Changing the salt in `00 || salt` changes the leaf hash while preserving
the sibling target. For an ancestor selector or `ff`, changing the
salt also changes the requested hash because it commits to the leaf.

### Export scope

An input *exports* a hash `X` when later inputs can rely on it as proof
of a spend through the subtree rooted at `X`.[^10] Revealing a sibling
in the control block does not export it.[^11]

The *export scope* is the part of the selected path that the input
exports. Starting at the leaf itself (`path[0]`), look up toward the root.
Validators MUST use the following table to determine
`first_export_index`, the index of the first hash the input exports.[^12]

| Selected leaf | `first_export_index` | First hash exported |
| --- | ---: | --- |
| `V_DELEGATION`, selector `ff` | `depth` | Root |
| `V_DELEGATION`, empty program or selector `00` | 1 | Leaf’s parent (`path[1]`) |
| `V_DELEGATION`, selector `b` from `01` through `80` | `b` | `path[b]` |
| `V_DELEGATION`, selector `81` through `fe` | 0 | Leaf |
| Other P2MR leaf versions | 0 | Leaf |

A native P2MR input MUST export exactly the hashes from
`path[first_export_index]` through `path[depth]`, inclusive. Other inputs
export nothing. For example, at depth 3 the selector `02` requests
`path[2]` and exports both `path[2]` and `path[3]`.

### Transaction-level validation

For each active delegation at index `i`, there MUST be an input in
the same transaction at index `j < i` whose exports include the target.[^13]
That source MAY itself be an active delegation.[^14] One source can
satisfy any number of matching later requests.

Each input MUST independently satisfy its spending rules in its own
input context. All other transaction validity rules still apply.

## Implementation Considerations

### Backward authorization resolution

Scan the inputs from last to first. The set `unsatisfied_targets`
holds the hashes that later inputs still need an earlier input to
export.[^15] Each input updates the set in two steps.

```text
unsatisfied_targets ← (unsatisfied_targets − exports) ∪ requests
```

First clear the targets this input exports. Then add its own request,
if any. This order prevents an input from satisfying itself.[^16]

Validators MAY use any equivalent algorithm. The following scan
combines the [target](#delegation-targets) and [scope](#export-scope)
rules with the Merkle proof. Start at the leaf.

* **No request.** Export the leaf.
* **Sibling request.** Read the target from the control block. Leave
  the sibling in the proof so the first step computes the parent.
* **Ancestor or root request.** Climb to the target and save its hash.
  It is also the first export. Skip removing it because this input
  would add it back.

From here, **every remaining step computes a parent to export**.
A root request has no steps left. In all cases, check the root
before adding the request.

`inputs` pairs each spent scriptPubKey with its witness in transaction
order. For the raw BIP 360 encoding, `parse_p2mr` checks the witness
framing and control block structure. It returns the leaf version,
leaf program, a view of the sibling hashes and a flag indicating
whether the original witness contained an annex.

```python
inputs: Sequence[tuple[bytes, Sequence[bytes]]]
unsatisfied_targets = set()
export = unsatisfied_targets.discard
request = unsatisfied_targets.add

for spent_script_pubkey, witness in reversed(inputs):
    if not is_native_p2mr(spent_script_pubkey):
        continue

    leaf_version, leaf_program, sibling_hashes, has_annex = parse_p2mr(witness)
    depth = len(sibling_hashes)

    remaining_siblings = iter(sibling_hashes)
    path_hash = TapLeaf(leaf_version, leaf_program)
    selector = leaf_program[0] if leaf_program else 0x00

    if leaf_version != V_DELEGATION or 0x81 <= selector <= 0xfe:
        target_hash = None
        if unsatisfied_targets:
            export(path_hash)
    elif has_annex or len(witness) != 2:
        raise ValidationError("active delegation requires only the leaf and control block")
    elif selector == 0x00:
        if depth == 0:
            raise ValidationError("sibling request requires positive depth")
        target_hash = sibling_hashes[0]
    else:
        levels_to_target = depth if selector == 0xff else selector
        if levels_to_target > depth:
            raise ValidationError("delegation selector exceeds path depth")
        for _ in range(levels_to_target):
            path_hash = TapBranch(path_hash, next(remaining_siblings))
        target_hash = path_hash

    for sibling_hash in remaining_siblings:
        path_hash = TapBranch(path_hash, sibling_hash)
        if unsatisfied_targets:
            export(path_hash)

    if path_hash != spent_script_pubkey[2:]:
        raise ValidationError("P2MR root mismatch")
    if target_hash is not None:
        request(target_hash)

if unsatisfied_targets:
    raise ValidationError("delegation has no earlier source")
```

When `unsatisfied_targets` is empty, the scan skips lookups but still
checks every root. A mismatch invalidates the transaction and all
provisional removals. If several inputs request the same hash, one
earlier export satisfies them all.

For `D` active delegates the scan uses **O(D + 1) auxiliary space**.
It keeps at most `D` distinct keys and constant working space for the
current proof, independent of depth.[^17]

### Example reverse scan

Read the columns from right to left, starting at input 5. “Pending”
shows `unsatisfied_targets` after each input. Arrows connect requests
to earlier sources in two interleaved chains.

![Sibling requests link 4 to 2 to 0. Root and ancestor requests link 5 to 3 to 1.](bip-scoped-authorization-delegation/reverse-scan.svg)

* **5 → 3 → 1.** Input 5 uses `ff` to request its root `Q`. Input 3
  exports `C` and `Q`. It clears `Q` and requests `C`, the parent of
  `A`. Only input 1 can clear `C`, which it exports under a different root.
* **4 → 2 → 0.** Input 4 uses the empty program to request its sibling
  `R = TapBranch(D, B)`. Input 2 clears `R` and uses `00` to request its
  own sibling `B`. Input 0 exports `B` by spending through that leaf.

The scan ends with no unsatisfied targets. Inputs 0 and 1 still need
valid signatures for their respective signing leaves `B` and `G`.

### Validation order

A validator can check P2MR commitments across a block in parallel with
Script validation. Each transaction has its own reverse scan. Within
a transaction, workers can start executing one input while the scan
continues through the others.

For tapscript, the [BIP 342 opcode scan](bip-0342.mediawiki#specification)
takes precedence over execution. For example, `OP_FALSE OP_VERIFY
OP_SUCCESS80` (`006950`) succeeds because the scan finds `OP_SUCCESS80`
before execution begins. A worker running ahead would fail at
`OP_VERIFY`. A validator can wait for that input's commitment and
opcode checks before dispatching it. If execution is speculative,
its result MUST NOT affect validity or interrupt the scan until those
checks establish that execution is required.

### Witness size and validation cost

Let `CS` denote Bitcoin CompactSize encoding. For a leaf item of `n`
bytes, an active witness occupies

```text
1 + len(CS(n)) + n + len(CS(1 + 32 × depth)) + 1 + 32 × depth bytes.
```

At depth one this is 36 bytes for an empty sibling request or 37 for a
one-byte selector. Each input retains its own witness weight and any
execution budget defined by its leaf version.

The following bounds count set operations and pending keys. They
exclude Merkle hashing, decoding and Script execution. They allow
inputs to consume the entire [BIP 141](bip-0141.mediawiki) block
budget of 4,000,000 weight units (WU).

**Input weight.** Each [input](bip-0144.mediawiki) needs at least
36 bytes for the outpoint, one for the scriptSig length and four for
the sequence, at 4 WU per byte. This bounds the total number of inputs
by `floor(4,000,000 / 164) = 24,390` per block. In transactions using
witness serialization, even an empty witness costs one additional WU,
so at most `floor(4,000,000 / 165) = 24,242` inputs per block can
belong to such transactions.

A P2MR witness adds at least four bytes to the base input (item count,
two lengths and a control byte), plus 32 bytes per sibling. At depth
8 the control block length prefix grows from one byte to three.
The minimum input weight is

```text
w(depth) = 4 × (36 + 1 + 4) + 4 + 32 × depth + (2 if depth ≥ 8 else 0) WU.
```

**Time.** Each P2MR input attempts at most `depth + 1` set operations.
A non-delegating input can attempt one removal per path hash. An
active delegation skips at least one removal and adds one request,
even at depth zero. The ratio of this bound to weight increases
within each CompactSize range. Comparing depths 7 and 128 gives

```text
(depth + 1) / w(depth) ≤ 129 / 4,266 operations per WU.
```

The scan attempts at most **120,956 set operations** per block,
including unsuccessful removals and duplicate insertions. A hash table
with a bounded load factor and well-distributed hashes takes expected
`O(1)` time per operation. The operation count does not bound the
number of probes. A balanced search tree gives a worst-case bound
of `O(log(K + 2))` per operation for `K` pending keys.

**Pending keys.** For a transaction of weight `W`, let `c` be a lower
bound on the average weight per distinct request, including the
32 WU for version and locktime once per transaction.

* Use `c = 170` for any scan. At depth zero, different salts on `ff`
  can produce distinct requests even though the transaction will
  fail. The only request below 170 WU is bare `ff` at depth zero (169 WU).
  All copies request the same hash, and version and locktime cover
  the difference of 1 WU.
* If the transaction has no depth-zero `ff` request, use `c = 200`.
  Every request then requires at least one sibling. An empty program
  at depth one costs exactly 200 WU.

Even a failing scan requests at most `floor(W / c)` distinct keys.
With `K` keys pending, the remaining inputs must supply at least `K`
removals for the scan to succeed. Their minimum weight adds to the
`c × K` WU already accounted for.

```text
c × K + K × 4,266 / 129 ≤ W.
```

A validator can reject before adding a distinct key that would exceed
`floor(129 × W / (129 × c + 4,266))` pending keys. Summing over all
transactions bounds storage even when all scans run concurrently.

| Per block | Keys | Raw key bytes | Keys with early rejection | Raw key bytes with early rejection |
| --- | ---: | ---: | ---: | ---: |
| Any scan | 23,529 | 752,928 | 19,697 | 630,304 |
| No depth-zero `ff` requests | 20,000 | 640,000 | 17,162 | 549,184 |

**Hash table sizing.** A validator can grow the set on demand or
count active delegates `D` per transaction in a forward pass. After
witness framing, only the version, program length and first byte
are needed. If the selector is unavailable, count that
`V_DELEGATION` input as a candidate and use `c = 170` if its depth is zero.

At half load, reserve `2 × min(D, floor(W / c))` slots. Sequential
scans can reuse the largest table. Parallel scans can use disjoint
ranges of one array totaling at most 47,058 slots. If scans share
buckets, compare both transaction index and full target and check
emptiness per transaction. For unpredictable bucket selection, key
SipHash with local secret randomness. The txid is public.

**Optional caching.** Checking proofs in a forward pass and resolving
delegation later takes under 4 MB to cache all path hashes per block
(`32 × 120,956 = 3,870,592` bytes before metadata). The fused scan
needs no path cache. Any cached delegation result MUST cover the
relevant witnesses and spent outputs.

Validators MAY skip pending set operations for transactions without
active delegates. All P2MR proofs still require validation.

## Security Considerations

### Scope confinement

In a valid transaction, every exported subtree contains a leaf
satisfied without delegation in some input's own context. Assuming
TapLeaf and TapBranch bind their contents, this follows by induction
on the input index.

* If the input makes no request, each export contains the selected
  leaf, which satisfies its own spending rule.
* If the input delegates, every export contains its target. For a
  sibling request, the first export is the parent of that sibling.
  For an ancestor or root request, the first export is the target
  itself. An earlier input must export that target, so the induction
  hypothesis applies within it.

The input index strictly decreases even when the target hash stays
the same. The converse fails. If `R = TapBranch(D, B)`, spending
`B` at depth zero exports only `B`. A later input requesting `R`
needs an earlier proof that actually exports `R`. An intervening
input selecting `D` beside `B` can supply that proof.

Consider `TapBranch(R, T)`, where `T` is an `OP_TRUE` leaf. Spending
through `T` exports the parent but does not satisfy a request for `R`.
If the requested subtree itself contains a permissive path, spending
through that path can satisfy the request.
Examples include `OP_TRUE`, `OP_SUCCESSx` and unknown leaf versions
under their current rules.

A wallet relying on a signature therefore needs to check every path
within the target. Excluding just the leaf hash from exports would
still allow that leaf to satisfy a request for its parent.

Future leaf versions or selectors that depend on enclosing Merkle
context MUST restrict exports to a scope that includes that context
or disable exports.[^18]

### Depth limits

BIP 360 applies the leaf's spending rule even at depth zero. A signing
leaf at that depth still needs a signature. Both the empty program and
selectors `00` through `80` fail their depth requirements. Selector `ff`
requests its own leaf hash at depth zero.
No earlier copy can originate that proof. Each depth-zero copy
makes the same request, and copies at greater depth export only
their roots. A tree containing only `Delegate(01)` children likewise
has no source for their parent.

The depth limit applies to each proof separately. A source can spend
through a leaf 128 levels below its root. A later input can request
that root as its immediate sibling even though the same leaf would
be 129 levels below the later input's root. The later witness supplies
just the source root alongside the delegation leaf.

### What the signature covers

The source satisfies its spending conditions in its own context.
For example, a relative timelock on the source says nothing about the
age of the delegating output. Wallets MUST identify which conditions
each input needs to enforce independently.

Under [BIP 341](bip-0341.mediawiki), `SIGHASH_DEFAULT` commits to all
input outpoints, amounts, spent scriptPubKeys, sequences and outputs.
Without `SIGHASH_ANYONECANPAY`, even `SIGHASH_NONE` and
`SIGHASH_SINGLE` commit to every input's `nSequence`, though they can
leave outputs unbound.[^19]

With `SIGHASH_ALL | SIGHASH_ANYONECANPAY`, the signer fixes the
outputs but leaves other inputs unbound. Adding an eligible delegating
input without other changes increases the fee by its entire value.[^20]

To choose fees later, a signer can use `SIGHASH_DEFAULT` for a zero-fee
transaction with a zero-value [ephemeral anchor](bip-0433.mediawiki).
A child spending the anchor can pay the package fee. Relay depends on
node policy.

### Wallets and light clients

Delegation works only within one transaction. If the original source
output has already been spent, a wallet can create a new output with
the same signing leaf `B`. To satisfy a request for `B`, the wallet
must spend that output through `B` at an earlier input index in the
delegating transaction.

This requires a usable signing key. Creating a new output cannot make
a retired one-time key safe to use again. If several outputs rely solely
on that key, signing for a subset can strand the rest. Wallets should
spend the group together or provide an independent spending path for
each output. Key retirement also applies to replacements, conflicting
transactions and off-chain signatures. Compromise of a shared signing
key puts every output it can authorize at risk.

A control block can reveal unselected delegation leaves. For sibling
requests, a fresh, unpredictable [delegation salt](#witness-and-selector-rules)
per output makes those leaves harder to recognize. Spending through
a sibling delegation still reveals its target and can link outputs
with different roots. Alternative witnesses can change the wtxid.

A light client checking delegation needs authenticated spent outputs,
the earlier witnesses and validation of the source spends. Transaction
inclusion alone cannot establish authorization.

## Backward Compatibility

This proposal restricts an unassigned P2MR leaf version. Activation
requires P2MR with depth-zero validation and a leaf version assignment.
Until activation, wallets MUST NOT rely on delegation to secure funds.
Transaction serialization, weight accounting and spending rules for
other output types remain unchanged.

## Test Vectors

This vector uses `ea` as a **test-only** delegation leaf version.
It assumes the two spent outputs below exist, ordinary finality and
fee rules permit the spend, and the specified P2MR and delegation rules
are active. Input zero spends a depth-zero tapscript consisting of
`PUSH32 <x-only key> CHECKSIG`, with a 64-byte BIP 340 signature and
`SIGHASH_DEFAULT`. Input one selects a sibling delegation with payload
`00`. Hex strings are in serialization order.

| Field | Hex |
| --- | --- |
| Source leaf hash `B` | `a5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f` |
| Delegation leaf hash | `b58431e333cf42a25b6553a03d24810f55ea57e60851252b622c259d664e0d7a` |
| Delegate output root | `60ef6909899ae6aa3aee8924889b7032203ba48eae7d8082b154065eb4bb3828` |
| Source TapSighash digest | `26d98c30aa4ccd67f3cf948cd122a341da9942a96fd19c66782b5dfa25b89e76` |
| Spent output zero (`CTxOut`) | `a086010000000000225220a5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f` |
| Spent output one (`CTxOut`) | `400d03000000000022522060ef6909899ae6aa3aee8924889b7032203ba48eae7d8082b154065eb4bb3828` |

The complete witness transaction is the concatenation of the following
lines. Its expected result is **valid**.

```text
02000000000102
11111111111111111111111111111111111111111111111111111111111111110000000000fdffffff
22222222222222222222222222222222222222222222222222222222222222220000000000fdffffff
01f88f040000000000225220a5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f
0340758a1126ec0ef21dbe9bb9179b28b6135ce2aed34be5d8f7501ef74a2b203a026089c1735c60b234c455cec47c2f79b17f06c12afe222483eb4b3448217dc72a
2220f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac01c1
02010021eba5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f
00000000
```

The pending set becomes `{B}` at input one and empty at input zero. Each
of the following mutations to the original vector has result **invalid**.

| Single change | Failing condition |
| --- | --- |
| Replace the first byte of the source signature (`75`) with `74` | Invalid source signature |
| Replace the delegate witness with `03 00 01 00 21` followed by its original control block | Extra empty witness argument |
| Replace the delegate witness count with `03` and append the one-byte annex item `01 50` to that witness | Annex on active delegation |
| Replace the last byte of the delegate control block (`5f`) with `5e` | Invalid Merkle commitment |

### Scope-resolution vectors

These cases assume valid framing, commitments and source scripts.
`X(Y,Z)` selects leaf `X` with siblings `Y` then `Z`. The signed vector
supplies the signing leaf hash `B`, sibling delegation leaf hash `D`
and root `R = TapBranch(D, B)`. Let `T` be the version-`c0` leaf containing
`51`. The version-`ea` leaves `A`, `E` and `F` contain `01`, the empty
program and `ff42`, respectively.

| Inputs in transaction order | Result | Reason |
| --- | --- | --- |
| `B(), D(R)` | Reject | The first input exports only `B` even though `R` contains `B` |
| `B(), D(B), D(R)` | Accept | The first delegate requests `B` and exports `R` for the second delegate |
| `D(B), B()` | Reject | Source appears after the request |
| `T(B), D(B)` | Reject | The first input selects the sibling beside `B` and exports only `T` and their parent |
| `B(), D(B), D(D)` | Reject | The first delegate exports `R`; the final input requests its unexported leaf `D` |
| `B(A), A(B,T)` | Accept | The fixed parent of `A` is `TapBranch(B, A)` under either outer embedding |
| `B(E), E(B,T)` | Accept | The empty program requests its immediate sibling `B` under either root |
| `T(B), E(B,T)` | Reject | Revealing `B` beside `T` does not export `B` |
| `B(F), F(B,T)` | Reject | The salted root request needs the outer root |
| `B(F,T), F(B,T)` | Accept | Both paths reach the same root |
| `E()` | Reject | The empty program requires a sibling |
| `F()` | Reject | The depth-zero root request has no earlier origin |

## Reference Implementation

The [Python model](bip-scoped-authorization-delegation/delegation.py)
checks raw BIP 360 proofs and delegation in one reverse scan. The host
handles ordinary Script and transaction validation. Full-node integration
and worst-case timing measurements remain open.

The [tests](bip-scoped-authorization-delegation/test_delegation.py) read
the signed transaction from this draft, verify its BIP 340 signature
and exercise the witness and scope cases. Run from the repository root
with Python 3.10 or later.

```sh
python3 -m unittest discover -s bip-scoped-authorization-delegation -p test_delegation.py
```

## Rationale

The design lets a wallet choose the subtree it trusts and lets a
validator resolve delegation while checking the Merkle proof. The
following notes explain the choices behind individual rules.

[^1]: **Why a dedicated TapLeaf?** A Script opcode could make the
    request depend on the execution path or stack. By the time the
    validator learns which hashes an input can export, it might already
    have finished checking the Merkle proof. A dedicated leaf exposes the
    request and its scope in the witness. The validator can resolve
    requests while it checks the proof, without storing paths or waiting
    for Script execution.

[^2]: **Why only P2MR?** One could allow a [P2TR](bip-0341.mediawiki)
    script-path spend to serve as a source, or put a delegation leaf in a
    P2TR tree. A key-path spend proves no selected subtree, and identical
    leaf hashes can have different spending rules across witness versions.
    Neither extension is recommended. Both would require separate consensus
    rules.

[^3]: **Which bytes determine the selector under compression?** Suppose
    the encoded item starts with `04` and the authenticated program starts
    with `00` followed by a salt. The selector requests the immediate
    sibling. If the item authenticates as raw bytes, `04` selects ancestor
    four. When authentication determines the encoding, only the selected
    program and its path may affect `unsatisfied_targets`.

[^4]: **How are the path hashes computed?** Use the [BIP 341](bip-0341.mediawiki)
    tagged hashes. The leaf hash `path[0]` is the TapLeaf hash of the
    leaf version byte, the CompactSize length of `leaf_program` and
    the program bytes, concatenated in that order. For each `d` from
    zero through `depth - 1`, hash `path[d]` and `sibling_hashes[d]` together
    in unsigned lexicographic order under the TapBranch tag to obtain
    `path[d + 1]`. The depth ranges from 0 to 128. These indices name
    hashes as they are computed. No path array is required.

[^5]: **Why give the sibling request the shortest encoding?** It
    names the narrowest target available to this delegation leaf.
    The source must export the exact sibling hash. If the sibling
    is a signing leaf, only a spend through that leaf qualifies,
    wherever it appears in the source tree. If the sibling is a branch,
    any qualifying spend through that subtree can suffice. This lets
    a new output delegate to an existing policy without changing it.

[^6]: **Why count up from the leaf?** A wallet can choose exactly which
    ancestor it trusts. In the [reverse scan](#example-reverse-scan),
    `A` uses selector `01`, `C = TapBranch(G, A)` and `P = TapBranch(C, Y)`.
    One level below `P` on the path to `A` is `C`. Embed `P` in
    `TapBranch(P, Z)` and the same count from the top now selects `P`,
    admitting `Y` as another way to authorize the spend. Counting one
    level up from `A` still selects `C`. A spend through `G` exports `C`
    under either root.

[^7]: **Why allow a request to follow the root?** When several outputs
    share a policy, any qualifying spend through the entire tree can
    authorize the others. Embedding that tree can broaden authority. Let
    `inner = TapBranch(TapBranch(L, A2), B)`, where `L` uses selector `ff`
    and `A2` uses `02`. Both request `inner`. Embed that tree under
    `outer = TapBranch(inner, X)`. Now an earlier spend through `X` exporting
    `outer` can satisfy `L` without satisfying `inner`. The fixed selector
    `A2` still requests `inner`. Prefer a fixed ancestor when only the
    policies within a known subtree should qualify.

[^8]: **Why can a reserved selector export its leaf?** It makes no
    request of another input. Once the P2MR proof passes, its current
    spending rule succeeds unconditionally. The same holds for unassigned
    leaf versions under [BIP 360](bip-0360.mediawiki#script-validation). An
    export proves satisfaction of the current rule. It does not imply a
    signature or enforcement of a future rule.

[^9]: **Why salt a delegation leaf?** A control block reveals a sibling
    hash at every level. Even a sibling high in an unbalanced tree can be a
    single delegation leaf. An observer can precompute the 131 unsalted
    active leaf hashes for the empty program and the 130 one-byte selectors
    `00` through `80` and `ff`. A match reveals the unselected leaf's
    program. A fresh, unpredictable salt prevents this lookup while it
    remains secret. Without a salt, someone who knows `B` can also
    predict the two-leaf roots for either sibling encoding by computing
    `TapBranch(D, B)` and `TapBranch(E, B)`.
    With `00 || salt`, each output can use a different salt and still
    request the same sibling `B`. An ancestor or root target includes the
    delegation leaf. To share that target, keep the entire subtree
    identical, including its salts. For example, if two outputs use
    `TapBranch(B, Delegate(ff || salt))` with different salts, spending
    through `B` in one does not satisfy the other's root request.

[^10]: **What does an export prove?** For a hash on the selected path,
    look down from that node, including the node itself. Does its subtree
    contain the policy that authorized the spend? A leaf is a subtree of
    one node. Think of each branch as `ANYOF(left, right)`. In
    `R = TapBranch(D, B)`, satisfying the signing leaf `B` directly proves
    both `B` and `R`. Selecting `D` with selector `00` requires a spend
    through its sibling. Only `R` commits to both the request and its
    target, so that input exports only `R`.

[^11]: **Why exclude siblings?** Suppose Alice places Bob's signing
    leaf hash `X` beside her subtree `R`, forming `TapBranch(R, X)`.
    Spending through `R` reveals `X` without Bob's signature, whether Alice
    signs directly or delegates within `R`. Exporting `X` would let Alice's
    choice to include it stand in for proof that Bob signed.

[^12]: **Why not export every hash on the selected path?** The leaf `D`
    says “use my sibling.” Its parent is the first hash that commits to
    **which sibling**. Here the same leaf requests `B` in input 1 and `D`
    in input 2.<br>
    ![Input 1 selects D but exports only its parent R. Input 0 satisfies the request for B, leaving D unresolved.](bip-scoped-authorization-delegation/first-export.svg?raw=true)<br>
    Input 1 exports only `R = TapBranch(D, B)`. Input 0 satisfies its
    request for `B`, but input 2's request for `D` remains pending.
    Exporting `D` would let a signature for `B` authorize a spend from
    `U = TapBranch(D, D)`, a tree with no commitment to `B`. If input 2
    instead requests `R`, it asks for the subtree that binds `D` to `B`.
    Input 1 can satisfy that request. The
    [scope vectors](#scope-resolution-vectors) cover both outcomes. For
    selector `02`, even `path[1]` can appear under a different parent.
    Exports therefore start at the requested `path[2]`.

[^13]: **Why put sources first?** Either strict input order rules out
    cycles. Searching all earlier inputs lets unrelated groups interleave
    and saves an explicit input index in the witness. Putting signers first
    also allows [BIP 341](bip-0341.mediawiki) `SIGHASH_SINGLE` when there
    are fewer outputs than inputs. With two outputs, signers at inputs 0
    and 1 can each sign the corresponding output while inputs 2 and 3
    delegate to them. Signers at inputs 2 and 3 would have no corresponding
    outputs and `SINGLE` would fail. See
    [what the signature covers](#what-the-signature-covers).

[^14]: **Why allow transitive delegation?** An active delegation can
    export a subtree it satisfies, so a later input can delegate to that
    subtree. A simpler design could have active delegations export nothing.
    This would eliminate the need to determine their first export and rule
    out delegation chains. Several inputs could still share one signature
    by delegating directly to the same signing input's exported subtree.

[^15]: **Why scan backward?** A reverse scan remembers only outstanding
    requests. A forward scan would have to remember earlier exports or
    revisit the proofs.

[^16]: **Can two copies of a delegation leaf authorize each other?**
    One copy can authorize the other, but they cannot form a cycle.
    Consider two outputs with root `R2 = TapBranch(R1, D)`, where
    `R1 = TapBranch(D, T)`. Both copies of `D` use selector `00`.<br>
    ![The inner D requests T and exports R1 and R2. The outer D requests R1 and exports only R2.](bip-scoped-authorization-delegation/nested-delegation.svg?raw=true)<br>
    Select the inner `D` first and the outer `D` second. The outer spend
    requests `R1`. The inner spend exports `R1` and `R2`, both of which
    contain `T`. It clears `R1` but still needs an earlier input to export
    `T`. If the outer spend comes first in transaction order, an earlier
    input exporting only `T` cannot supply `R1`, and the inner spend comes
    too late. Neither path exports the bare leaf `D`.

[^17]: **How much must a single pass remember?** Suppose an exact
    resolver sees requests and exports in reverse input order and cannot
    reread the witnesses. Let `U` be the number of distinct leaf hashes
    in a collection of leaves that can each be satisfied independently
    at depth zero. After `K` distinct, unsatisfied sibling requests for
    hashes from this collection, the resolver must distinguish every
    possible set of `K` hashes. If two sets led to the same state, earlier
    depth-zero inputs exporting exactly the first set would satisfy it
    while leaving at least one request in the second set unresolved. The
    resolver would give the same answer for both. This requires at least
    `ceil(log2(binomial(U, K)))` bits of state in the worst case. For an
    idealized stream with `U = 2^256` and `K = 8,192`, that is about 244
    bits per key. Each hash takes 256 bits before table overhead.
    Validators that revisit witness data can trade extra reads for less
    memory.

[^18]: **Can a soft fork change the export scope?** A soft fork can
    narrow an input's exports or remove them entirely. With the same
    requests, removing exports can only leave more requests unsatisfied.
    This is why reserved selectors start with the full selected path. A
    soft fork cannot rely on a new export to satisfy a request that older
    validators would reject.

[^19]: **Why not require zero `nSequence` on delegating inputs?**
    With `SIGHASH_ANYONECANPAY`, the source signature covers only the
    source's own sequence. If no other rule or signature binds the
    delegate's sequence, a third party can change it to another valid
    value. This changes the txid, so a pre-signed child referencing the
    original txid cannot spend the modified transaction's output.
    Requiring zero would prevent that particular change, but the source
    signature would still leave the input set open. It would also rule
    out positive [BIP 68](bip-0068.mediawiki) relative locks on delegates
    even when the signer commits to every sequence.

[^20]: **Could a signature prohibit paying fees?** A hypothetical
    `SIGHASH_NOFEE` flag could require equal input and output totals. With
    `ALL | ANYONECANPAY` this would fix the total value of the other inputs
    while allowing equal-value substitutions. It would apply only to spends
    using that signature. BIP 341 rejects undefined hash types, so such a
    flag would need a separate proposal, for example a new
    [BIP 342 key type](bip-0342.mediawiki). This BIP adds no fee rule.
