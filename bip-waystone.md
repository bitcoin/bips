```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Waystone
  Authors: Murch <murch@murch.one>
           Antoine Poinsot <mail@antoinep.com>
           Greg Sanders <gsanders87@gmail.com>
           Jonas Nick <jonas@n-ck.net>
           Pieter Wuille <bitcoin-dev@wuille.net>
           Matt Corallo <bips@bluematt.me>
           Cory Fields <bitcoin@coryfields.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
  Requires: 141, 350, 363, BIP-Wayscript, BIP-schnorr-521
  Replaces: 360
```

## Abstract

Waystone[^waystone] adds a new native segwit output type, Pay to Merkle Root (P2MR).[^p2mr]
It provides a path for and recommends migrating to more conservative cryptographic assumptions in light of concerns about the security of secp256k1.
The output’s witness program commits to the root of a [BIP341][] script tree.
Leaves in the tree use a new leaf version, [Wayscript][BIP-Wayscript], which extends [BIP342][] Tapscript with more conservative cryptographic primitives.

## Motivation

This proposal responds to two concerns regarding the cryptography used in Bitcoin.
Advances in the classical cryptanalysis of elliptic curve cryptography (ECC) have reduced the confidence in the security of 256-bit elliptic curves such as secp256k1.
As a consequence, Bitcoin users should adopt stronger cryptographic primitives as soon as possible.
To address these concerns, Waystone introduces support for Schnorr signatures over a larger elliptic curve that offers a much larger security margin to hedge against further advances.[^larger-curve]

Moreover, there has also been a growing concern about advances in quantum computing.
Cryptographically relevant quantum computers (CRQCs) would be able to break ECC entirely, no matter the curve size.
It is unclear when, or even whether, CRQCs will become available.
This proposal makes a post-quantum signature scheme available today,
so that wallets can move to outputs that rely on it alone without waiting for another soft fork, should that become necessary.
An ecosystem-wide migration to PQC is beyond the scope of this proposal.

Activating a soft fork and achieving broad adoption of a new output type can take months or years.
Introducing alternative signature schemes and starting the migration now gives wallets and users as much time as possible to migrate.

## Design

Waystone introduces a new native segwit (see [BIP141][]) output type.
Its witness version is 2, and its witness program contains the root of a script tree.
The script tree contains one or multiple leaf scripts using the newly defined leaf version, [Wayscript][BIP-Wayscript].
At spending time, the spender chooses any one of the leaves, proves its presence in the tree, and fulfills the contained spending conditions.[^script-tree]

The P2MR construction, as previously proposed by [BIP360][], is identical to Taproot (see [BIP341][]), except that it omits the key path spending option:[^no-key-path]
instead of constructing the witness program by tweaking an internal key with the Merkle root of the script tree,
the internal key is omitted and the Merkle root of the script tree is directly used as the witness program.[^witness-program]

Waystone builds on several companion proposals:
[BIP363][] describes SHRINCS, a hash-based post-quantum signature scheme deriving from SLH-DSA,
[BIP-schnorr-521] specifies a Bitcoin-adapted variant of secp521r1 Schnorr signatures,
[BIP-Wayscript][BIP-Wayscript] specifies a new leaf version based on Tapscript that adds these two signature schemes and hybrids of them and secp256k1 Schnorr signatures.[^standalone-secp256k1]
It sets signature operation costs for the new schemes and allows initial stack elements of up to 6,000 bytes for their larger signatures.

## Specification

This section specifies the P2MR script validation rules. Validity is defined by exclusion: a block or transaction is valid if no condition exists that marks it failed. Byte array concatenation (*||*) and tagged SHA-256 hashes (*hash<sub>tag</sub>(x)*) follow [BIP340][].

A P2MR output is a native segwit output (see [BIP141][]) with version number 2, and a 32-byte witness program. The following rules apply when it is spent:
- Let *r* be the 32-byte array containing the witness program (the second push in the scriptPubKey).
- If there are at least two witness elements, and the first byte of the top witness stack element is 0x50, this top element is called *annex* *a* and is removed from the witness stack.
- Fail if the witness stack is empty or has only 1 element.
- The top stack element is called the control block *c*, and must have length *1 + 32m*, for a value of *m* that is an integer between 0 and 128, inclusive. Fail if it does not have such a length.
- Call the element below it *s*, the script.
- Let *v = c[0]* and call it the *leaf version*.[^leaf-version]
- Let *k<sub>0</sub> = hash<sub>TapLeaf</sub>(v || compact_size(size of s) || s)*; also call it the *leaf hash*.
- For *j* in *[0,1,...,m-1]*:
  - Let *e<sub>j</sub> = c[1+32j:33+32j]*.
  - Let *k<sub>j+1</sub>* depend on whether *k<sub>j</sub>* &lt; *e<sub>j</sub>* (lexicographically):
    - If *k<sub>j</sub>* &lt; *e<sub>j</sub>*: *k<sub>j+1</sub> = hash<sub>TapBranch</sub>(k<sub>j</sub> || e<sub>j</sub>)*.
    - If *k<sub>j</sub>* &ge; *e<sub>j</sub>*: *k<sub>j+1</sub> = hash<sub>TapBranch</sub>(e<sub>j</sub> || k<sub>j</sub>)*.
- If *k<sub>m</sub>* &ne; *r*, fail.
- If the *leaf version* *v* is undefined, succeed with no further execution.
- Execute the script, according to the script rules defined for the *leaf version* *v*, using the witness stack elements excluding the script *s*, the control block *c*, and the annex *a* if present, as initial stack.

[BIP-Wayscript][BIP-Wayscript] defines script rules for leaf version 0xc2. All other leaf versions, including 0xc0, are undefined, and can be given rules by future soft forks.[^tapscript]

## Constructing and Spending P2MR Outputs

This section provides guidance on how to construct and spend P2MR outputs.
It is relevant to wallet software that implements receiving and spending, and does not describe consensus rules.

P2MR outputs are constructed much like [BIP341][] Taproot outputs, except without the last tweaking step.
The P2MR control block consists of the full leaf version byte followed by the Merkle path.
When adapting a BIP342 signature check to Wayscript, prefix the public key with the appropriate public key type.
Without the prefix, Wayscript interprets the first byte of the key as its type, and most types accept any nonempty signature.

When porting a script that reuses a signature, recheck the signature operation budget before funding the output.
At the same depth, a P2MR control block is 32 bytes shorter than a Taproot control block, and Wayscript omits the extra 50 units granted by [BIP342][].

Conceptually, every P2MR output corresponds to a combination of spending conditions encoded in scripts and organized in a tree.
Satisfying any of these conditions is sufficient to spend the output.
Once the spending conditions are split into a tree whose leaves are (leaf_version, script) tuples,
the output script can be created and spent using the Python3 algorithms below.

**Do not send funds to P2MR outputs before activation.**
Until then, [BIP141][] requires neither a Merkle proof nor a signature to spend them.

The following function, `p2mr_output_script`, returns a byte array with the [BIP141][] scriptPubKey for a P2MR output.
It relies on the `tagged_hash` function from [BIP340][] and the `taproot_tree_helper` function from [BIP341][] copied here unmodified for readability:

```python
def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()
```

```python
def taproot_tree_helper(script_tree):
    if isinstance(script_tree, tuple):
        leaf_version, script = script_tree
        h = tagged_hash("TapLeaf", bytes([leaf_version]) + ser_script(script))
        return ([((leaf_version, script), bytes())], h)
    left, left_h = taproot_tree_helper(script_tree[0])
    right, right_h = taproot_tree_helper(script_tree[1])
    ret = [(l, c + right_h) for l, c in left] + [(l, c + left_h) for l, c in right]
    if right_h < left_h:
        left_h, right_h = right_h, left_h
    return (ret, tagged_hash("TapBranch", left_h + right_h))
```

```python
def p2mr_output_script(script_tree):
    """Given a tree of scripts, compute the output script.
    script_tree is either:
     - a (leaf_version, script) tuple
     - a list of two elements, each with the same structure as script_tree itself

    Each leaf_version must have active P2MR rules that the wallet implements.
    Wayscript (0xc2) is the only P2MR leaf version proposed here.

    Taproot uses 0xc0 for Tapscript, but 0xc0 is undefined for P2MR.
    For a 0xc0 leaf, nodes verify the Merkle proof without running the script.
    Anyone who knows the script and its Merkle path can spend the output.
    """
    info, h = taproot_tree_helper(script_tree)
    # Consensus limits the Merkle path to 128 sibling hashes (32 bytes each).
    if any(len(path) > 32 * 128 for _, path in info):
        raise ValueError("Merkle path exceeds 128 levels")
    return bytes([0x52, 0x20]) + h
```

The following function, `p2mr_sign_script`, returns the [BIP141][] witness stack to spend a P2MR output.

```python
def p2mr_sign_script(script_tree, script_num, inputs):
    """Given the index of the script to spend in a tree of scripts, and its inputs, return the witness stack.
    script_tree is either:
     - a (leaf_version, script) tuple
     - a list of two elements, each with the same structure as script_tree itself
    script_num is an integer
    inputs is a list of byte arrays
    """
    info, _ = taproot_tree_helper(script_tree)
    (leaf_version, script), path = info[script_num]
    control_block = bytes([leaf_version]) + path
    return inputs + [script, control_block]
```

## Compatibility

By adhering to the segwit transaction structure and versioning, P2MR outputs are compatible with existing transaction processing rules.

Only wallets updated with support for Waystone are able to create output scripts for receiving funds to this new output type.
Per [BIP350] older wallets should be able to send funds to witness version 2 outputs.
Bitcoin Core nodes that treat witness version 2 as unknown can relay payments to P2MR outputs but consider spends of those outputs non-standard by default.
Do not reuse a Tapscript in a P2MR output without verifying that it enforces the intended spending conditions under Wayscript.
Waystone may support future leaf versions.

## Test Vectors and Reference Code

Test vectors and reference code are to follow.

## Deployment

This proposal is intended to deploy with the companion BIPs mentioned above:
- [Wayscript][BIP-Wayscript]
- [Schnorr signatures for secp521r1][BIP-schnorr-521]
- [SHRINCS][BIP363]

Concrete details of the mechanism and parameters for a deployment attempt to follow.

## Copyright

This document and its auxiliary files are available under [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/) or the [MIT License](https://opensource.org/license/mit), at your choice.

## Acknowledgements

This document builds on [BIP114][]: "Merkelized Abstract Syntax Tree", authored by Johnson Lau, [BIP360][]: "Pay-to-Merkle-Root", authored by Hunter Beast, Ethan Heilman, and Isabel Foxen Duke, and [BIP341][] "Segwit version 1 spending rules" (Taproot), authored by Pieter Wuille, Jonas Nick, and Anthony Towns.

## Rationale

[^waystone]: **Why the name “Waystone”?**\
    A waystone is a stone by a road that marks the route and how far you have come.
    We are taking one step on Bitcoin’s path to stronger cryptography.
    Thanks to [@stutxo](https://delvingbitcoin.org/u/stutxo) for the name suggestion.

[^p2mr]: **Why call the output type P2MR?**\
    The P2MR output construction used in this proposal was originally suggested in [BIP360][].
    While this document diverges substantially from [BIP360][] in its rationale, motivation, context, and some Specification details, the idea and output construction remain the same.
    As the construction matches what everyone already knows as P2MR, reusing the name makes it easier to understand and gives credit to the original authors.

[^larger-curve]: **Why a stronger curve in addition to secp256k1?**\
    Supporting a larger elliptic curve allows wallets to move away from reliance on the security of 256-bit elliptic curves while retaining much of their existing functionality.
    Switching from secp256k1 to secp521r1 increases the size of a signature only by 67 bytes, from 64 to 131 bytes, and the public key from 32 to 66 bytes.
    This is a much smaller weight increase than the PQC option that would otherwise be the only alternative to secp256k1.
    [BIP32][]-style unhardened key derivation and multi-party signing protocols such as MuSig2 and FROST can be adapted to secp521r1.

[^script-tree]: **Why a script tree?**\
    The script tree allows us to define multiple alternative leaves at receive time, but to choose one leaf at spend time.
    This retains some of Taproot’s privacy benefits by keeping unused spending conditions private, and saves the additional blockspace necessary to codify all alternative spending conditions in one script.

[^no-key-path]: **Why a new P2MR output type instead of a new leaf version for Taproot?**\
    The security of secp256k1 is in question.
    Any P2TR output can be spent through its key path by someone who can compute the discrete logarithm of its external public key,
    regardless of what leaves in its script tree require, even if its internal public key has no known discrete logarithm.
    A new leaf version for P2TR outputs therefore could not protect funds against
    a break of secp256k1.
    P2MR outputs have no key path, so they can only be spent through one of their leaves and are as secure as their weakest leaf and SHA-256.

[^witness-program]: **Why P2MR rather than P2TRv2 with a secp521r1 public key?**\
    Witness programs in the native segwit output type are limited to 2–40 bytes.
    secp521r1 public keys are expected to have 66 bytes and therefore cannot fit into native segwit outputs.
    Inputs spending non-segwit outputs cannot have any witness data.

[^standalone-secp256k1]: **What is the use case for standalone secp256k1 in scripts?**\
    It is possible, but not recommended,
    to create a P2MR output with one leaf that requires only weaker signatures (in this case, standalone secp256k1) and a fallback leaf that requires stronger ones (i.e., secp521r1 or SHRINCS).
    The wallet then chooses which leaf to use at spending time, allowing it to avoid revealing the weak public keys at that time.

    This form of public key hiding is very hard to achieve in general, and relying on it requires treating those public keys as cryptographic secrets.
    Any disclosure through address reuse or off-chain public key exposure such as failed transaction attempts, watch-only wallets, payment protocols, wallet backups, multisig configurations, claiming forkcoins, hardware signer companion wallets, or xpub sharing may expose public keys to third parties.
    Whether an output is vulnerable cannot be determined from blockchain data.
    Today, much of Bitcoin's infrastructure is built around treating public keys as public,
    and transitioning to a different model would limit many features Bitcoin wallets rely on today.

    It is strongly recommended not to rely on public key hiding as a primary security mechanism.
    As such, in order to take advantage of P2MR's additional security,
    all spending paths must require at least one secp521r1 or SHRINCS signature,
    regardless of whether the public keys are kept secret.

[^tapscript]: **Why can P2MR leaves not use [BIP342][] Tapscript as well as Wayscript?**\
    The functionality offered by Wayscript is a superset of that offered by Tapscript.
    Making Tapscript available in addition would give two ways of achieving the same capability, add unnecessary complexity, and introduce fingerprinting vector.
    Tapscript software would need changes for P2MR outputs in any case,
    because P2MR spends have no internal key and a shorter control block.
    The additional steps to fully migrate to Wayscript are trivial.

[^leaf-version]: **What constraints are there on the leaf version?**\

    A P2MR control block has no internal key, so its first byte does not carry a parity bit as in [BIP341][], and the leaf version is the whole byte.
    Unlike in Taproot, a leaf version can therefore be odd.
    It still cannot be 0x50, which would be ambiguous with the annex.

    As [BIP341][] does, we recommend leaf versions that let the type of the spent output be identified from the witness alone, without access to that output.
    A leaf version should therefore not be a valid first byte of a P2WPKH public key or of a P2WSH script,
    nor 0xc0 or 0xc1, the first byte of the control block of a Tapscript spend.
    The values that comply are 0xc2 through 0xff, 0xba through 0xbf, and 0x62, 0x65–0x68, 0x6a, 0x7e–0x81, 0x83–0x86, 0x89, 0x8a, 0x8d, 0x8e and 0x95–0x99.

[BIP32]: bip-0032.mediawiki
[BIP114]: bip-0114.mediawiki
[BIP141]: bip-0141.mediawiki
[BIP340]: bip-0340.mediawiki
[BIP341]: bip-0341.mediawiki
[BIP342]: bip-0342.mediawiki
[BIP350]: bip-0350.mediawiki
[BIP360]: bip-0360.mediawiki
[BIP363]: https://github.com/bitcoin/bips/pull/2407
[BIP-Wayscript]: TK
[BIP-schnorr-521]: TK
