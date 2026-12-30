/-!
# Schnorr signatures for secp521r1: the Lean specification, restricted for the translation to Rocq

This file defines the functions of the Lean specification of `bip-schnorr-secp521r1.md`
(`../../spec/lean4/Secp521r1Schnorr.lean`) a second time, in the part of Lean that
rocq-lean-import can translate to Rocq: the definitions use only lists, natural numbers,
integers, and bytes, and no strings, arrays, machine words, or loops, and the recursive functions
have explicit termination proofs.

It is a step of a proof, and not a specification to read: `Equivalence.lean` proves that every
function of this file is the function of the Lean specification, and `Equivalence.v` proves that
it is the function of the Rocq specification (`../../spec/rocq/Secp521r1Schnorr.v`). See
`README.md`.
-/

namespace Restricted

/-! ## Lists -/

/-- `elem x i`: the element of `x` at position `i`, or 0 if there is none. -/
def elem (x : List Nat) (i : Nat) : Nat :=
  (x.drop i).headD 0

/-! ## Byte arrays -/

abbrev Bytes := List UInt8

/-- `int_to_bytes x l`: the `l`-byte encoding of `x`, most significant byte first.
    (Only bits of `x` below bit `8l` are encoded.) -/
def int_to_bytes (x l : Nat) : Bytes :=
  (List.range l).map fun i => (x >>> (8 * (l - 1 - i))).toUInt8

/-- `int_from_bytes x`: the unsigned integer whose most significant byte first encoding is `x`. -/
def int_from_bytes (x : Bytes) : Nat :=
  x.foldl (fun acc byte => 256 * acc + byte.toNat) 0

/-- The byte-wise xor of two byte arrays of the same length. -/
def xor_bytes (x y : Bytes) : Bytes :=
  List.zipWith (· ^^^ ·) x y

/-! ## SHA256 (FIPS 180-4)

Words are natural numbers in the range 0..2^32-1. -/

namespace SHA256

def K : List Nat := [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

def H0 : List Nat := [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

/-- The rotation of the word `x` to the right by `r` bits, for `r` in the range 0..32. -/
def rotr (x r : Nat) : Nat := (x >>> r) ||| ((x <<< (32 - r)) % 2 ^ 32)

/-- `Ch`, where the "and" of the complement of `x` and `z` is (x and z) xor z. -/
def Ch (x y z : Nat) : Nat := (x &&& y) ^^^ ((x &&& z) ^^^ z)
def Maj (x y z : Nat) : Nat := ((x &&& y) ^^^ (x &&& z)) ^^^ (y &&& z)
def Sigma0 (x : Nat) : Nat := (rotr x 2 ^^^ rotr x 13) ^^^ rotr x 22
def Sigma1 (x : Nat) : Nat := (rotr x 6 ^^^ rotr x 11) ^^^ rotr x 25
def sigma0 (x : Nat) : Nat := (rotr x 7 ^^^ rotr x 18) ^^^ (x >>> 3)
def sigma1 (x : Nat) : Nat := (rotr x 17 ^^^ rotr x 19) ^^^ (x >>> 10)

/-- The compression function, applied to the state `H` and a 64-byte block. -/
def compress (H : List Nat) (block : Bytes) : List Nat :=
  -- The message schedule: W_(t+16) is computed from W_(t+14), W_(t+9), W_(t+1), and W_t.
  let W := (List.range 48).foldl
    (fun W t =>
      W ++ [(sigma1 (elem W (t + 14)) + elem W (t + 9) + sigma0 (elem W (t + 1)) + elem W t) % 2 ^ 32])
    ((List.range 16).map fun t => int_from_bytes (block.extract (4 * t) (4 * t + 4)))
  -- The working variables a, b, c, d, e, f, g, h.
  let v := (List.range 64).foldl
    (fun v t =>
      let a := elem v 0
      let b := elem v 1
      let c := elem v 2
      let d := elem v 3
      let e := elem v 4
      let f := elem v 5
      let g := elem v 6
      let h := elem v 7
      let T1 := (h + Sigma1 e + Ch e f g + elem K t + elem W t) % 2 ^ 32
      let T2 := (Sigma0 a + Maj a b c) % 2 ^ 32
      [(T1 + T2) % 2 ^ 32, a, b, c, (d + T1) % 2 ^ 32, e, f, g])
    H
  (List.range 8).map fun i => (elem H i + elem v i) % 2 ^ 32

end SHA256

/-- `SHA256 x`: the 32-byte SHA256 hash of `x`. -/
def SHA256 (x : Bytes) : Bytes :=
  let padded := x ++ ([0x80] ++ (int_to_bytes 0 ((119 - x.length % 64) % 64) ++
    int_to_bytes (8 * x.length) 8))
  let H := (List.range (padded.length / 64)).foldl
    (fun H i => SHA256.compress H (padded.extract (64 * i) (64 * i + 64)))
    SHA256.H0
  (H.map fun w => int_to_bytes w 4).flatten

/-! ## Keccak-f[1600] and SHAKE128 (FIPS 202), and cSHAKE128 (SP 800-185)

Lanes are natural numbers in the range 0..2^64-1. The lane with coordinates
(x, y) is at position x + 5y of the state. -/

namespace Keccak

/-- The round constants. -/
def RC : List Nat := [
  0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
  0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
  0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
  0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
  0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
  0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

/-- The rotation offsets of the step ρ. -/
def rho : List Nat := [
   0,  1, 62, 28, 27,
  36, 44,  6, 55, 20,
   3, 10, 43, 25, 39,
  41, 45, 15, 21,  8,
  18,  2, 61, 56, 14]

/-- The rotation of the lane `x` to the left by `r` bits, for `r` in the range 0..64. -/
def rotl (x r : Nat) : Nat := ((x <<< r) % 2 ^ 64) ||| (x >>> (64 - r))

/-- One round of Keccak-f[1600] with the round constant `rc`. -/
def round (A : List Nat) (rc : Nat) : List Nat :=
  -- θ
  let C := (List.range 5).map fun x =>
    (((elem A x ^^^ elem A (x + 5)) ^^^ elem A (x + 10)) ^^^ elem A (x + 15)) ^^^ elem A (x + 20)
  let D := (List.range 5).map fun x => elem C ((x + 4) % 5) ^^^ rotl (elem C ((x + 1) % 5)) 1
  let A := (List.range 25).map fun i => elem A i ^^^ elem D (i % 5)
  -- ρ and π: the lane (x, y) moves to (y, 2x + 3y), so the lane at position
  -- i = x + 5y comes from position j = (x + 3y) mod 5 + 5x.
  let B := (List.range 25).map fun i =>
    let j := (i % 5 + 3 * (i / 5)) % 5 + 5 * (i % 5)
    rotl (elem A j) (elem rho j)
  -- χ, where the "and" of the complement of a lane a and a lane b is (a and b) xor b
  let A := (List.range 25).map fun i =>
    elem B i ^^^ ((elem B (5 * (i / 5) + (i + 1) % 5) &&& elem B (5 * (i / 5) + (i + 2) % 5)) ^^^
      elem B (5 * (i / 5) + (i + 2) % 5))
  -- ι
  (List.range 25).map fun i => if i = 0 then elem A 0 ^^^ rc else elem A i

end Keccak

/-- The permutation Keccak-f[1600] (FIPS 202, Section 3). -/
def keccak_f1600 (A : List Nat) : List Nat :=
  Keccak.RC.foldl Keccak.round A

/-- The sponge construction with Keccak-f[1600] and a rate of `rate` bytes,
    applied to an input `data` that is already padded to a multiple of `rate`
    bytes. Returns `l` bytes of output. Lanes are little-endian. -/
def keccak_sponge (rate : Nat) (data : Bytes) (l : Nat) : Bytes :=
  let A := (List.range (data.length / rate)).foldl
    (fun A i =>
      keccak_f1600 ((List.range 25).map fun j =>
        if j < rate / 8 then
          elem A j ^^^
            int_from_bytes (data.extract (rate * i + 8 * j) (rate * i + 8 * j + 8)).reverse
        else elem A j))
    (List.replicate 25 0)
  -- Each step outputs the first `rate` bytes of the state and permutes it.
  let squeezed := (List.range ((l + rate - 1) / rate)).foldl
    (fun (s : List Nat × Bytes) _ =>
      (keccak_f1600 s.1,
       s.2 ++ ((s.1.map fun lane => (int_to_bytes lane 8).reverse).flatten).extract 0 rate))
    (A, [])
  squeezed.2.extract 0 l

/-- `SHAKE128(M, d)` (FIPS 202, Section 6.2), where `d` is a multiple of 8. -/
def SHAKE128 (M : Bytes) (d : Nat) : Bytes :=
  let rate := 168
  -- The suffix 1111 and the padding pad10*1 fill the block: these are q
  -- bytes, which are the little-endian encoding of 31 + 2^(8q-1).
  let q := rate - M.length % rate
  keccak_sponge rate (M ++ (int_to_bytes (31 + 2 ^ (8 * q - 1)) q).reverse) (d / 8)

/-- `left_encode(x)` (SP 800-185, Section 2.3.1). -/
def left_encode (x : Nat) : Bytes :=
  -- The smallest k ≥ 1 with x < 2^(8k).
  let k := x.log2 / 8 + 1
  int_to_bytes k 1 ++ int_to_bytes x k

/-- `encode_string(S)` (SP 800-185, Section 2.3.2). -/
def encode_string (S : Bytes) : Bytes :=
  left_encode (8 * S.length) ++ S

/-- `bytepad(X, w)` (SP 800-185, Section 2.3.3). -/
def bytepad (X : Bytes) (w : Nat) : Bytes :=
  let z := left_encode w ++ X
  z ++ int_to_bytes 0 ((w - z.length % w) % w)

/-- `cSHAKE128(X, L, N, S)` (SP 800-185, Section 3), where `L` is a multiple of
    8, and `N` and `S` are not both empty. (If both are empty, cSHAKE128 is
    defined as `SHAKE128 X L`, and not as below.) -/
def cSHAKE128 (X : Bytes) (L : Nat) (N S : Bytes) : Bytes :=
  let rate := 168
  let data := bytepad (encode_string N ++ encode_string S) rate ++ X
  -- The domain separation bits 00 and the padding pad10*1 fill the block:
  -- these are q bytes, which are the little-endian encoding of 4 + 2^(8q-1).
  let q := rate - data.length % rate
  keccak_sponge rate (data ++ (int_to_bytes (4 + 2 ^ (8 * q - 1)) q).reverse) (L / 8)

/-! ## Notation

From here on, the definitions use the notation of the BIP for operations on
integers and byte arrays, as far as Lean allows. The notations below define it
in terms of the operations of Lean that the definitions above use, and are
local to this file. The BIP's `x >> i` stays `x >>> i`, because `>>` has
another meaning in Lean. -/

/-- `x ‖ y`: the BIP's `x || y`, the concatenation of the byte arrays `x` and
    `y`. (In Lean, `||` is the "or" of booleans.) -/
local macro:65 x:term:66 " ‖ " y:term:65 : term => `($x ++ $y)

/-- `x & y`: the bitwise and of `x` and `y`. -/
local macro:60 x:term:60 " & " y:term:61 : term => `($x &&& $y)

/-- `x mod y`: the remainder of the division of `x` by `y`. -/
local macro:70 x:term:70 " mod " y:term:71 : term => `($x % $y)

/-- `x.[i:j]`: the BIP's `x[i:j]`, the bytes of `x` from position `i` (inclusive)
    to `j` (exclusive). (In Lean, `x[i:j]` is a slice of an array.) -/
local macro:max x:term:max noWs ".[" i:term " : " j:term "]" : term => `(List.extract $x $i $j)

/-- `len x`: the length of `x` in bytes. -/
local notation "len" => List.length

/-- `fail if c`: the step "fail if c" of an algorithm that returns an `Option`. -/
local macro "fail " "if " c:term : doElem => `(doElem| if $c then failure)

/-- The field size. -/
def p : Nat := 2 ^ 521 - 1

/-- The curve order. -/
def n : Nat := 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409

/-- The curve coefficient. -/
def b : Nat := 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00

/-- A point on the curve y^2 = x^3 - 3x + b over the integers modulo p: either
    the point at infinity, or a point with coordinates x(P) and y(P) in the
    range 0..p-1. -/
inductive Point where
  | infinity
  | affine (x y : Nat)
  deriving DecidableEq

def is_infinite : Point → Bool
  | .infinity => true
  | .affine _ _ => false

/-- The base point. -/
def G : Point := .affine
  0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66
  0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650

/-- `z mod p`, in the range 0..p-1. -/
def mod_p (z : Int) : Nat :=
  (z mod p).toNat

/-- `x^e mod p`, computed by square-and-multiply. -/
def pow_mod_p (x e : Nat) : Nat :=
  if e = 0 then 1
  else
    let r := pow_mod_p x (e / 2)
    if e mod 2 = 1 then r ^ 2 * x mod p else r ^ 2 mod p
termination_by e
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero ‹_›) (Nat.lt_succ_self 1)

/-- The inverse of `z` modulo p, for `z` not divisible by p. -/
def inv_mod_p (z : Int) : Nat :=
  pow_mod_p (mod_p z) (p - 2)

/-- The elliptic curve group operation. -/
def point_add : Point → Point → Point
  | .infinity, Q => Q
  | P, .infinity => P
  | .affine x₁ y₁, .affine x₂ y₂ =>
    -- P + (-P) is the point at infinity. (There is no point with y(P) = 0 on secp521r1.)
    if x₁ = x₂ ∧ (y₁ ≠ y₂ ∨ y₁ = 0) then .infinity
    else
      -- The slope of the line through both points, or of the tangent if they are equal.
      let lam : Int :=
        if x₁ = x₂ then (3 * x₁ ^ 2 - 3 : Int) * inv_mod_p (2 * y₁)
        else (y₂ - y₁ : Int) * inv_mod_p ((x₂ : Int) - x₁)
      let x₃ := mod_p (lam ^ 2 - x₁ - x₂)
      .affine x₃ (mod_p (lam * ((x₁ : Int) - x₃) - y₁))

instance : Add Point := ⟨point_add⟩

/-- `k⋅P`, computed by double-and-add from the least significant bit of `k`:
    k⋅P = (k mod 2)⋅P + floor(k / 2)⋅(P + P). -/
def point_mul (k : Nat) (P : Point) : Point :=
  if k = 0 then .infinity
  else if k mod 2 = 1 then P + point_mul (k / 2) (P + P)
  else point_mul (k / 2) (P + P)
termination_by k
decreasing_by all_goals exact Nat.div_lt_self (Nat.pos_of_ne_zero ‹_›) (Nat.lt_succ_self 1)

@[inherit_doc] infixr:75 " ⋅ " => point_mul

/-- `hash tag x`: the BIP's hash_name(x), the tagged hash
    SHA256(SHA256(tag) || SHA256(tag) || x), where `tag` is the UTF-8 encoding
    of name. -/
def hash (tag x : Bytes) : Bytes :=
  SHA256 (SHA256 tag ‖ SHA256 tag ‖ x)

/-- `xSHA256 tag x l`: the BIP's xSHA256_name(x, l), where `len(x) < 2^32` and
    `l` is in the range 1..2^37. -/
def xSHA256 (tag x : Bytes) (l : Nat) : Bytes :=
  let z := int_to_bytes (len x) 4 ‖ x
  let v := (List.range ((l + 31) / 32)).map fun i => hash tag (z ‖ int_to_bytes i 4)
  v.flatten.[0:l]

/-- The type of customizable extendable-output functions (cXOFs): a function
    of a tag, an input, and an output length in bytes. -/
abbrev CXOF := Bytes → Bytes → Nat → Bytes

/-- The UTF-8 encoding of "secp521r1-schnorr/", with which all names start. -/
def tag_prefix : Bytes := [
  0x73, 0x65, 0x63, 0x70, 0x35, 0x32, 0x31, 0x72, 0x31, 0x2d, 0x73, 0x63, 0x68, 0x6e, 0x6f, 0x72, 0x72, 0x2f]

/-! The tags of the hash functions: the UTF-8 encodings of their names. -/

def tag_aux : Bytes := tag_prefix ++ [0x61, 0x75, 0x78]
def tag_nonce : Bytes := tag_prefix ++ [0x6e, 0x6f, 0x6e, 0x63, 0x65]
def tag_challenge : Bytes := tag_prefix ++ [0x63, 0x68, 0x61, 0x6c, 0x6c, 0x65, 0x6e, 0x67, 0x65]

example : tag_aux = "secp521r1-schnorr/aux".toUTF8.data.toList := by decide
example : tag_nonce = "secp521r1-schnorr/nonce".toUTF8.data.toList := by decide
example : tag_challenge = "secp521r1-schnorr/challenge".toUTF8.data.toList := by decide

/-! ## Encodings -/

def point_to_bytes : Point → Bytes
  | .affine x y => int_to_bytes (8 + 2 * (y & 1) + (x >>> 520)) 1 ‖ (int_to_bytes x 66).[1:66]
  -- No encoding; the array of X coordinate n and an even Y coordinate, which is not a point.
  | .infinity => int_to_bytes 9 1 ‖ (int_to_bytes n 66).[1:66]

def scalar_to_bytes (s : Nat) : Bytes :=
  int_to_bytes (16 + 4 * (s >>> 520)) 1 ‖ (int_to_bytes s 66).[1:66]

def sig_to_bytes (R : Point) (s : Nat) : Bytes :=
  int_to_bytes
      (int_from_bytes (point_to_bytes R).[0:1] + int_from_bytes (scalar_to_bytes s).[0:1]) 1 ‖
    (point_to_bytes R).[1:66] ‖ (scalar_to_bytes s).[1:66]

def point_from_bytes (x : Bytes) : Option Point := do
  fail if len x ≠ 66
  let h := int_from_bytes x.[0:1]
  fail if h < 8 ∨ h > 11
  let u := int_from_bytes (int_to_bytes (h & 1) 1 ‖ x.[1:66])
  fail if u ≥ p
  let c := mod_p ((u : Int) ^ 3 - 3 * u + b)
  let y := pow_mod_p c ((p + 1) / 4)
  fail if c ≠ y ^ 2 mod p
  return .affine u (if y & 1 = (h >>> 1) & 1 then y else p - y)

def scalar_from_bytes_checked (x : Bytes) : Option Nat := do
  fail if len x ≠ 66
  let h := int_from_bytes x.[0:1]
  fail if h ≠ 16 ∧ h ≠ 20
  let s := int_from_bytes (int_to_bytes ((h >>> 2) & 1) 1 ‖ x.[1:66])
  fail if s ≥ n
  return s

def scalar_from_bytes_nonzero_checked (x : Bytes) : Option Nat := do
  let s ← scalar_from_bytes_checked x
  fail if s = 0
  return s

def sig_from_bytes (x : Bytes) : Option (Point × Nat) := do
  fail if len x ≠ 131
  let h := int_from_bytes x.[0:1]
  fail if h < 24 ∨ h > 31
  let R ← point_from_bytes (int_to_bytes (h & 11) 1 ‖ x.[1:66])
  let s ← scalar_from_bytes_checked (int_to_bytes (h & 20) 1 ‖ x.[66:131])
  return (R, s)

/-! ## Secret Key Generation -/

/-- `SecKeyGen()`, where the caller supplies `d`, a freshly generated uniformly
    random integer in the range 0..2^521-1. -/
def SecKeyGen (d : Nat) : Option Bytes := do
  fail if d = 0 ∨ d ≥ n
  return scalar_to_bytes d

/-! ## Public Key Generation -/

def PubKey (sk : Bytes) : Option Bytes := do
  let d ← scalar_from_bytes_nonzero_checked sk
  return point_to_bytes (d ⋅ G)

/-! ## Verification

Verification is defined before signing, because signing uses it. -/

/-- `Verify pk m sig` is `true` iff verification succeeds. -/
def Verify (pk m sig : Bytes) : Bool := Option.isSome do
  let P ← point_from_bytes pk
  let (R, s) ← sig_from_bytes sig
  let e := int_from_bytes (hash tag_challenge (point_to_bytes R ‖ point_to_bytes P ‖ m))
  fail if s ⋅ G ≠ R + e ⋅ P

/-! ## Default Signing and Alternative Signing -/

/-- `Sign sk m a` is the default signing algorithm. `Sign sk m a cxof` replaces
    xSHA256 by another cXOF (see Alternative Signing), such as `cxof_cshake128`
    or `cxof_shake128`. -/
def Sign (sk m a : Bytes) (cxof : CXOF := xSHA256) : Option Bytes := do
  fail if len m ≥ 2 ^ 32 - 132 ∨ len a ≠ 32
  let d ← scalar_from_bytes_nonzero_checked sk
  let P := d ⋅ G
  let mask := cxof tag_aux (a ‖ point_to_bytes P) 66
  let t := xor_bytes (int_to_bytes d 66) mask
  let k := int_from_bytes (cxof tag_nonce (t ‖ point_to_bytes P ‖ m) 66) mod 2 ^ 521
  fail if k = 0 ∨ k ≥ n
  let R := k ⋅ G
  let e := int_from_bytes (hash tag_challenge (point_to_bytes R ‖ point_to_bytes P ‖ m))
  let s := (k + e * d) mod n
  let sig := sig_to_bytes R s
  fail if !Verify (point_to_bytes P) m sig
  return sig

/-- The cXOF that replaces xSHA256_name(x, l) by cSHAKE128(x, 8l, "", tag), where
    tag is the UTF-8 encoding of name. -/
def cxof_cshake128 : CXOF :=
  fun tag x l => cSHAKE128 x (8 * l) [] tag

/-- The cXOF that replaces xSHA256_name(x, l) by
    SHAKE128(int_to_bytes(len(tag), 1) || tag || int_to_bytes(0, 167 - len(tag)) || x, 8l),
    where tag is the UTF-8 encoding of name and len(tag) ≤ 167. -/
def cxof_shake128 : CXOF :=
  fun tag x l =>
    SHAKE128 (int_to_bytes (len tag) 1 ‖ tag ‖ int_to_bytes 0 (167 - len tag) ‖ x) (8 * l)

/-! ## Batch Verification -/

/-- The sums of both sides of the equation of `BatchVerify` after one more
    signature with the randomizer `a_i`: `acc` is the pair of the sum of
    a_i s_i and the sum of a_i⋅R_i + (a_i e_i)⋅P_i so far. -/
def batch_step (acc : Nat × Point) (a_i : Nat) (pk_i m_i sig_i : Bytes) : Option (Nat × Point) := do
  let P_i ← point_from_bytes pk_i
  let (R_i, s_i) ← sig_from_bytes sig_i
  let e_i := int_from_bytes (hash tag_challenge (point_to_bytes R_i ‖ point_to_bytes P_i ‖ m_i))
  return (acc.1 + a_i * s_i, (acc.2 + a_i ⋅ R_i) + (a_i * e_i) ⋅ P_i)

def batch_sums (acc : Nat × Point) : List Nat → List Bytes → List Bytes → List Bytes → Option (Nat × Point)
  | a_i :: a, pk_i :: pk, m_i :: m, sig_i :: sig => do
    let acc ← batch_step acc a_i pk_i m_i sig_i
    batch_sums acc a pk m sig
  | _, _, _, _ => some acc

/-- `BatchVerify pk m sig a` is `true` iff batch verification of the `u`
    signatures `sig` on the messages `m` under the public keys `pk` succeeds,
    where `u` is at least 1 and `a` is the list of the `u - 1` randomizers
    a_2..a_u, which the caller generates as described in the BIP. -/
def BatchVerify (pk m sig : List Bytes) (a : List Nat) : Bool := Option.isSome do
  fail if len m ≠ len pk ∨ len sig ≠ len pk ∨ len a + 1 ≠ len pk
  -- The randomizer of the first signature is a_1 = 1.
  let (s, T) ← batch_sums (0, .infinity) (1 :: a) pk m sig
  fail if s ⋅ G ≠ T

end Restricted
