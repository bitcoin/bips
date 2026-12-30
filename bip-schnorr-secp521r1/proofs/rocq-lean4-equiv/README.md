# The Rocq and Lean 4 formal specifications define the same functions

The BIP has two formal specifications: one in Rocq ([`Secp521r1Schnorr.v`](../../spec/rocq/Secp521r1Schnorr.v)) and one in Lean 4 ([`Secp521r1Schnorr.lean`](../../spec/lean4/Secp521r1Schnorr.lean)).
Each is written as is usual in its language: the Rocq one on integers and lists, and the Lean one with byte arrays, machine words, strings, arrays, and loops.

This directory has proofs that the two define the same functions.
The proofs go through a third definition of the functions, the *restricted form* of the Lean specification ([`Restricted.lean`](Restricted.lean)).
It is written like the Rocq specification, function by function, in the part of Lean that can be translated to Rocq: natural numbers, integers, bytes, and lists.
The proofs have two halves:

1. [`Equivalence.lean`](Equivalence.lean) proves, in Lean, that the Lean specification and the restricted form define the same functions.
2. [`Equivalence.v`](Equivalence.v) proves, in Rocq, that the restricted form and the Rocq specification define the same functions.
   For these proofs, the restricted form is exported with [lean4export](https://github.com/leanprover/lean4export), and [rocq-lean-import](https://github.com/rocq-community/rocq-lean-import) translates the export to Rocq definitions with the names `Restricted_...` (`Imported.v`).

The restricted form is only a step of the proofs, and not a specification to read.

## Checking

    make LEAN4EXPORT=... ROCQ_LEAN_IMPORT=...

`LEAN4EXPORT` is the path of the lean4export executable, built with the Lean version that `lean-toolchain` names.
`ROCQ_LEAN_IMPORT` is the path of the directory `src/` of a compiled rocq-lean-import.
Besides these, `make` needs Rocq 9 and Lake.

It does the following, which takes about a minute and a half:

- `make lean` has Lean check `Equivalence.lean` (with `lake build`).
  It needs only Lake.
- `make rocq` writes the export of the restricted form to `spec.out`, compiles the Rocq specification in `../../spec/rocq`, and compiles the Rocq files of this directory.
  `Equivalence.v` prints what each theorem depends on (see [below](#what-the-proofs-rest-on)).

## The theorems

The theorems of the two halves have the same names.
They hold for all inputs of the functions on their left-hand sides, without hypotheses:

- `SHA256_eq`, `hash_eq`, `xSHA256_eq`, `cSHAKE128_eq`, `cxof_cshake128_eq`, `SHAKE128_eq`, `cxof_shake128_eq`, and `tag_aux_eq`, `tag_nonce_eq`, and `tag_challenge_eq` for the three tags;
- `point_to_bytes_eq`, `scalar_to_bytes_eq`, `sig_to_bytes_eq`, `point_from_bytes_eq`, `scalar_from_bytes_checked_eq`, `scalar_from_bytes_nonzero_checked_eq`, and `sig_from_bytes_eq`;
- `point_add_eq`, `point_mul_eq`, and `is_infinite_eq`;
- `SecKeyGen_eq`, `PubKey_eq`, `Verify_eq`, and `BatchVerify_eq`;
- `Sign_with_eq` for every pair of cXOFs that agree, and its three instances `Sign_eq` (xSHA256), `Sign_cshake128_eq` (cSHAKE128), and `Sign_shake128_eq` (SHAKE128).

### The Lean specification and the restricted form

Each theorem of `Equivalence.lean` says that a function of the Lean specification, followed by a correspondence on its result, is the function of the restricted form applied to the corresponding arguments.
The correspondence is the following:

- a byte array `x` corresponds to the list of its bytes (`x.data.toList`), and an array of byte arrays or of numbers to the list of what its elements correspond to;
- a name, which is a string, corresponds to the tag that is its UTF-8 encoding (`name.toUTF8.data.toList`);
- a point `P` corresponds to the point with the same coordinates (`toR P`);
- inside SHA256 and Keccak, a 32-bit or 64-bit word corresponds to its value (`w.toNat`).

Every list of bytes is the list of the bytes of exactly one byte array, and likewise for arrays and for points (`bytes_injective`, `bytes_surjective`, `toR_inj`, and `toR_surjective`).
So the theorems are also about all inputs of the restricted form, except for the tags that are not the encoding of a name.
The algorithms use only the three tags of the BIP.

### The restricted form and the Rocq specification

Each theorem of `Equivalence.v` says that a function of the restricted form, followed by the embedding of its result, is the function of the Rocq specification applied to the embeddings of its arguments.

The embeddings map a Lean natural number or integer to the same integer of Rocq (`Zn`, `Zi`), a byte to its value (`Zb`), and lists, options, pairs, booleans, and points part by part (`EL`, `EO`, `EPr`, `Ebool`, `EP`; `EB` is `EL Zb`, for byte arrays).
They lose nothing: the first theorems of the file say that they are injective, and that the byte arrays of Lean are exactly the lists of integers in the range 0..255.
The Rocq specification is also defined on negative integers and on lists that have integers outside that range.
No Lean input is mapped to those, and the theorems say nothing about them.

## What the proofs rest on

The first half rests on Lean, and on the three axioms that most Lean proofs use: `propext`, `Classical.choice`, and `Quot.sound`.
The end of `Equivalence.lean` checks that the theorems depend on no other axiom.

Besides Rocq, the second half rests on the following:

- lean4export and rocq-lean-import are trusted to give the definitions that Lean has.
  The theorems are about the translated terms.
- `Print Assumptions`, which `Equivalence.v` calls for every theorem, names nothing that the proofs add.
  It names what the translation of Lean's logic brings:
  - the translated equality has definitional proof irrelevance ("relies on definitional UIP");
  - `Acc`, `WellFounded`, `Iff`, and `Subsingleton` are declared with Rocq's universe checking turned off ("relies on an unsafe hierarchy");
  - Lean's axioms `propext` and, for Sign, `Quot.sound` occur in proofs inside the Lean definitions (of termination, for instance).

The proofs were checked with Lean 4.34.0, lean4export at commit `c9f8373`, rocq-lean-import 0.0.2, and Rocq 9.2.0.
The translation is sensitive to the versions.
With these versions, it fails for strings, for machine words other than bytes, for `for` loops over ranges, for indexing that can fail, and for the termination proofs that Lean finds by itself.
This is why the restricted form has none of these, and proves the termination of its recursive functions by hand.

## The other files

- `lakefile.toml`, `lake-manifest.json`, and `lean-toolchain`: the Lake configuration for `Restricted.lean` and `Equivalence.lean`.
- `Prelude.v` and `Logic.v`: Lean's propositions and decidability in Rocq.
- `NatLemmas.v`, `NatBits.v`, and `IntLemmas.v`: arithmetic, bit operations, and recursion on natural numbers.
- `ListLemmas.v` and `Bytes.v`: lists, steps that can fail, and byte arrays.
- `Sha256Equiv.v`, `KeccakEquiv.v`, `CurveEquiv.v`, `EncodingEquiv.v`, and `SchemeEquiv.v`: one file for each part of the specification.
