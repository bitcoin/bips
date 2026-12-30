/-!
# Schnorr signatures for secp521r1: formal specification in Lean 4

This file specifies the algorithms of `bip-schnorr-secp521r1.md` in Lean 4,
using only the Lean core library. The definitions follow the steps of the
algorithms in the BIP and use its names, so that they can be compared line by
line. They are meant for proofs: implementations can be proven correct against
them, and properties of the scheme can be proven about them.

The text of the BIP remains the actual specification of the scheme. This file
is a translation of it, and where the two differ, the text takes precedence.

The code is slow and not constant-time. It must not be used in production.

Lean functions are total, while the BIP leaves some values undefined:

- An algorithm that can fail returns an `Option`, and its steps "fail if ..."
  are written `fail if ...`.
- Inputs that violate the BIP's input requirements, such as byte arrays of the
  wrong length, make the algorithms fail.
- The point at infinity has no encoding. The algorithms never encode it, and
  `point_to_bytes` maps it to the array of a point with X coordinate n and an
  even Y coordinate, which no decoding function accepts because n is not an X
  coordinate on the curve.
-/

namespace Secp521r1Schnorr

/-! ## Byte arrays -/

/-- `int_to_bytes x l`: the `l`-byte encoding of `x`, most significant byte first.
    (Only bits of `x` below bit `8l` are encoded.) -/
def int_to_bytes (x l : Nat) : ByteArray :=
  ⟨(Array.range l).map fun i => (x >>> (8 * (l - 1 - i))).toUInt8⟩

/-- `int_from_bytes x`: the unsigned integer whose most significant byte first encoding is `x`. -/
def int_from_bytes (x : ByteArray) : Nat :=
  x.foldl (fun acc byte => 256 * acc + byte.toNat) 0

/-- The byte-wise xor of two byte arrays of the same length. -/
def xor_bytes (x y : ByteArray) : ByteArray :=
  ⟨Array.zipWith (· ^^^ ·) x.data y.data⟩

/-! ## SHA256 (FIPS 180-4) -/

namespace SHA256

def K : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

def H0 : Array UInt32 := #[
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

/-- The rotation of `x` to the right by `r` bits, for `r` in the range 1..31. -/
def rotr (x r : UInt32) : UInt32 := (x >>> r) ||| (x <<< (32 - r))

def Ch (x y z : UInt32) : UInt32 := (x &&& y) ^^^ (~~~x &&& z)
def Maj (x y z : UInt32) : UInt32 := (x &&& y) ^^^ (x &&& z) ^^^ (y &&& z)
def Sigma0 (x : UInt32) : UInt32 := rotr x 2 ^^^ rotr x 13 ^^^ rotr x 22
def Sigma1 (x : UInt32) : UInt32 := rotr x 6 ^^^ rotr x 11 ^^^ rotr x 25
def sigma0 (x : UInt32) : UInt32 := rotr x 7 ^^^ rotr x 18 ^^^ (x >>> 3)
def sigma1 (x : UInt32) : UInt32 := rotr x 17 ^^^ rotr x 19 ^^^ (x >>> 10)

/-- The compression function, applied to the state `H` and a 64-byte block. -/
def compress (H : Array UInt32) (block : ByteArray) : Array UInt32 := Id.run do
  -- The message schedule.
  let mut W := (Array.range 16).map fun t =>
    (int_from_bytes (block.extract (4 * t) (4 * t + 4))).toUInt32
  for t in [16:64] do
    W := W.push (sigma1 W[t - 2]! + W[t - 7]! + sigma0 W[t - 15]! + W[t - 16]!)
  -- The working variables.
  let mut (a, b, c, d, e, f, g, h) := (H[0]!, H[1]!, H[2]!, H[3]!, H[4]!, H[5]!, H[6]!, H[7]!)
  for t in [0:64] do
    let T1 := h + Sigma1 e + Ch e f g + K[t]! + W[t]!
    let T2 := Sigma0 a + Maj a b c
    (a, b, c, d, e, f, g, h) := (T1 + T2, a, b, c, d + T1, e, f, g)
  return #[H[0]! + a, H[1]! + b, H[2]! + c, H[3]! + d, H[4]! + e, H[5]! + f, H[6]! + g, H[7]! + h]

end SHA256

/-- `SHA256 x`: the 32-byte SHA256 hash of `x`. -/
def SHA256 (x : ByteArray) : ByteArray := Id.run do
  -- The padding: the byte 0x80, zero bytes, and the length of `x` in bits as
  -- 8 bytes, which together fill the last 64-byte block.
  let zeros := (64 - (x.size + 9) % 64) % 64
  let padded := x ++ int_to_bytes 0x80 1 ++ int_to_bytes 0 zeros ++ int_to_bytes (8 * x.size) 8
  let mut H := SHA256.H0
  for i in [0:padded.size / 64] do
    H := SHA256.compress H (padded.extract (64 * i) (64 * i + 64))
  return H.foldl (fun digest word => digest ++ int_to_bytes word.toNat 4) ByteArray.empty

/-! ## Keccak-f[1600] and SHAKE128 (FIPS 202), and cSHAKE128 (SP 800-185)

The state is an array of 25 lanes. The lane with coordinates (x, y) is at
position x + 5y. -/

namespace Keccak

/-- The round constants. -/
def RC : Array UInt64 := #[
  0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
  0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
  0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
  0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
  0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
  0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

/-- The rotation offsets of the step ρ. -/
def rho : Array UInt64 := #[
   0,  1, 62, 28, 27,
  36, 44,  6, 55, 20,
   3, 10, 43, 25, 39,
  41, 45, 15, 21,  8,
  18,  2, 61, 56, 14]

/-- The rotation of the lane `x` to the left by `r` bits, for `r` in the range 0..63. -/
def rotl (x r : UInt64) : UInt64 := (x <<< r) ||| (x >>> (64 - r))

/-- One round of Keccak-f[1600] with the round constant `rc`. -/
def round (A : Array UInt64) (rc : UInt64) : Array UInt64 :=
  -- θ
  let C := (Array.range 5).map fun x =>
    A[x]! ^^^ A[x + 5]! ^^^ A[x + 10]! ^^^ A[x + 15]! ^^^ A[x + 20]!
  let D := (Array.range 5).map fun x => C[(x + 4) % 5]! ^^^ rotl C[(x + 1) % 5]! 1
  let A := (Array.range 25).map fun i => A[i]! ^^^ D[i % 5]!
  -- ρ and π: the lane (x, y) moves to (y, 2x + 3y), so the lane at position
  -- i = x + 5y comes from position j = (x + 3y) mod 5 + 5x.
  let B := (Array.range 25).map fun i =>
    let j := (i % 5 + 3 * (i / 5)) % 5 + 5 * (i % 5)
    rotl A[j]! rho[j]!
  -- χ
  let A := (Array.range 25).map fun i =>
    B[i]! ^^^ (~~~B[5 * (i / 5) + (i + 1) % 5]! &&& B[5 * (i / 5) + (i + 2) % 5]!)
  -- ι
  A.modify 0 (· ^^^ rc)

/-- The lane whose little-endian encoding is the 8-byte array `x`. -/
def lane_of_bytes (x : ByteArray) : UInt64 :=
  (int_from_bytes ⟨x.data.reverse⟩).toUInt64

/-- The little-endian encoding of the lane `a`. -/
def bytes_of_lane (a : UInt64) : ByteArray :=
  ⟨(int_to_bytes a.toNat 8).data.reverse⟩

end Keccak

/-- The permutation Keccak-f[1600] (FIPS 202, Section 3). -/
def keccak_f1600 (A : Array UInt64) : Array UInt64 :=
  Keccak.RC.foldl Keccak.round A

/-- The sponge construction with Keccak-f[1600] and a rate of `rate` bytes,
    applied to an input `data` that is already padded to a multiple of `rate`
    bytes. Returns `l` bytes of output. -/
def keccak_sponge (rate : Nat) (data : ByteArray) (l : Nat) : ByteArray := Id.run do
  let mut A : Array UInt64 := Array.replicate 25 0
  -- Each step xors a block of `rate` bytes into the state and permutes it.
  for i in [0:data.size / rate] do
    let block := data.extract (rate * i) (rate * i + rate)
    for j in [0:rate / 8] do
      A := A.modify j (· ^^^ Keccak.lane_of_bytes (block.extract (8 * j) (8 * j + 8)))
    A := keccak_f1600 A
  -- Each step outputs the first `rate` bytes of the state and permutes it.
  let mut out := ByteArray.empty
  for _ in [0:(l + rate - 1) / rate] do
    let state := A.foldl (fun state lane => state ++ Keccak.bytes_of_lane lane) ByteArray.empty
    out := out ++ state.extract 0 rate
    A := keccak_f1600 A
  return out.extract 0 l

/-- `SHAKE128(M, d)` (FIPS 202, Section 6.2), where `d` is a multiple of 8. -/
def SHAKE128 (M : ByteArray) (d : Nat) : ByteArray :=
  let rate := 168
  -- The suffix 1111 and the padding pad10*1 fill the block with q bytes: the
  -- bits 11111 at the start are the byte 0x1F, and the bit 1 at the end is
  -- the byte 0x80. (For q = 1, the only byte is 0x9F.)
  let q := rate - M.size % rate
  let pad := (Array.replicate q 0).modify 0 (· ^^^ 0x1F) |>.modify (q - 1) (· ^^^ 0x80)
  keccak_sponge rate (M ++ ⟨pad⟩) (d / 8)

/-- `left_encode(x)` (SP 800-185, Section 2.3.1). -/
def left_encode (x : Nat) : ByteArray :=
  -- The smallest k ≥ 1 with x < 2^(8k).
  let k := x.log2 / 8 + 1
  int_to_bytes k 1 ++ int_to_bytes x k

/-- `encode_string(S)` (SP 800-185, Section 2.3.2). -/
def encode_string (S : ByteArray) : ByteArray :=
  left_encode (8 * S.size) ++ S

/-- `bytepad(X, w)` (SP 800-185, Section 2.3.3). -/
def bytepad (X : ByteArray) (w : Nat) : ByteArray :=
  let z := left_encode w ++ X
  z ++ int_to_bytes 0 ((w - z.size % w) % w)

/-- `cSHAKE128(X, L, N, S)` (SP 800-185, Section 3), where `L` is a multiple of
    8, and `N` and `S` are not both empty. (If both are empty, cSHAKE128 is
    defined as `SHAKE128 X L`, and not as below.) -/
def cSHAKE128 (X : ByteArray) (L : Nat) (N S : ByteArray) : ByteArray :=
  let rate := 168
  let data := bytepad (encode_string N ++ encode_string S) rate ++ X
  -- The domain separation bits 00 and the padding pad10*1 fill the block with
  -- q bytes: the bits 001 at the start are the byte 0x04, and the bit 1 at
  -- the end is the byte 0x80. (For q = 1, the only byte is 0x84.)
  let q := rate - data.size % rate
  let pad := (Array.replicate q 0).modify 0 (· ^^^ 0x04) |>.modify (q - 1) (· ^^^ 0x80)
  keccak_sponge rate (data ++ ⟨pad⟩) (L / 8)

/-! ## Notation

From here on, the definitions use the notation of the BIP for operations on
integers and byte arrays, as far as Lean allows. The notations below define it
in terms of the operations of Lean that the definitions above use, and are
local to this file. The BIP's `x >> i` stays `x >>> i`, because `>>` has
another meaning in Lean. -/

/-- `x ‖ y`: the BIP's `x || y`, the concatenation of the byte arrays `x` and
    `y`. (In Lean, `||` is the "or" of booleans.) -/
local macro:65 x:term:65 " ‖ " y:term:66 : term => `($x ++ $y)

/-- `x & y`: the bitwise and of `x` and `y`. -/
local macro:60 x:term:60 " & " y:term:61 : term => `($x &&& $y)

/-- `x mod y`: the remainder of the division of `x` by `y`. -/
local macro:70 x:term:70 " mod " y:term:71 : term => `($x % $y)

/-- `x.[i:j]`: the BIP's `x[i:j]`, the bytes of `x` from position `i` (inclusive)
    to `j` (exclusive). (In Lean, `x[i:j]` is a slice of an array.) -/
local macro:max x:term:max noWs ".[" i:term " : " j:term "]" : term => `(ByteArray.extract $x $i $j)

/-- `len x`: the length of `x` in bytes. -/
local notation "len" => ByteArray.size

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

@[inherit_doc] infixr:75 " ⋅ " => point_mul

/-- `hash name x`: the BIP's hash_name(x). -/
def hash (name : String) (x : ByteArray) : ByteArray :=
  let tag := name.toUTF8
  SHA256 (SHA256 tag ‖ SHA256 tag ‖ x)

/-- `xSHA256 name x l`: the BIP's xSHA256_name(x, l), where `len(x) < 2^32` and
    `l` is in the range 1..2^37. -/
def xSHA256 (name : String) (x : ByteArray) (l : Nat) : ByteArray := Id.run do
  let z := int_to_bytes (len x) 4 ‖ x
  let mut v := ByteArray.empty
  for i in [0:(l + 31) / 32] do
    v := v ‖ hash name (z ‖ int_to_bytes i 4)
  return v.[0:l]

/-- The type of customizable extendable-output functions (cXOFs): a function
    of a name, an input, and an output length in bytes. -/
abbrev CXOF := String → ByteArray → Nat → ByteArray

/-! ## Encodings -/

def point_to_bytes : Point → ByteArray
  | .affine x y => int_to_bytes (8 + 2 * (y & 1) + (x >>> 520)) 1 ‖ (int_to_bytes x 66).[1:66]
  -- No encoding; the array of X coordinate n and an even Y coordinate, which is not a point.
  | .infinity => int_to_bytes 9 1 ‖ (int_to_bytes n 66).[1:66]

def scalar_to_bytes (s : Nat) : ByteArray :=
  int_to_bytes (16 + 4 * (s >>> 520)) 1 ‖ (int_to_bytes s 66).[1:66]

def sig_to_bytes (R : Point) (s : Nat) : ByteArray :=
  int_to_bytes
      (int_from_bytes (point_to_bytes R).[0:1] + int_from_bytes (scalar_to_bytes s).[0:1]) 1 ‖
    (point_to_bytes R).[1:66] ‖ (scalar_to_bytes s).[1:66]

def point_from_bytes (x : ByteArray) : Option Point := do
  fail if len x ≠ 66
  let h := int_from_bytes x.[0:1]
  fail if h < 8 ∨ h > 11
  let u := int_from_bytes (int_to_bytes (h & 1) 1 ‖ x.[1:66])
  fail if u ≥ p
  let c := mod_p ((u : Int) ^ 3 - 3 * u + b)
  let y := pow_mod_p c ((p + 1) / 4)
  fail if c ≠ y ^ 2 mod p
  return .affine u (if y & 1 = (h >>> 1) & 1 then y else p - y)

def scalar_from_bytes_checked (x : ByteArray) : Option Nat := do
  fail if len x ≠ 66
  let h := int_from_bytes x.[0:1]
  fail if h ≠ 16 ∧ h ≠ 20
  let s := int_from_bytes (int_to_bytes ((h >>> 2) & 1) 1 ‖ x.[1:66])
  fail if s ≥ n
  return s

def scalar_from_bytes_nonzero_checked (x : ByteArray) : Option Nat := do
  let s ← scalar_from_bytes_checked x
  fail if s = 0
  return s

def sig_from_bytes (x : ByteArray) : Option (Point × Nat) := do
  fail if len x ≠ 131
  let h := int_from_bytes x.[0:1]
  fail if h < 24 ∨ h > 31
  let R ← point_from_bytes (int_to_bytes (h & 11) 1 ‖ x.[1:66])
  let s ← scalar_from_bytes_checked (int_to_bytes (h & 20) 1 ‖ x.[66:131])
  return (R, s)

/-! ## Secret Key Generation -/

/-- `SecKeyGen()`, where the caller supplies `d`, a freshly generated uniformly
    random integer in the range 0..2^521-1. -/
def SecKeyGen (d : Nat) : Option ByteArray := do
  fail if d = 0 ∨ d ≥ n
  return scalar_to_bytes d

/-! ## Public Key Generation -/

def PubKey (sk : ByteArray) : Option ByteArray := do
  let d ← scalar_from_bytes_nonzero_checked sk
  return point_to_bytes (d ⋅ G)

/-! ## Verification

Verification is defined before signing, because signing uses it. -/

/-- `Verify pk m sig` is `true` iff verification succeeds. -/
def Verify (pk m sig : ByteArray) : Bool := Option.isSome do
  let P ← point_from_bytes pk
  let (R, s) ← sig_from_bytes sig
  let e := int_from_bytes
    (hash "secp521r1-schnorr/challenge" (point_to_bytes R ‖ point_to_bytes P ‖ m))
  fail if s ⋅ G ≠ R + e ⋅ P

/-! ## Default Signing and Alternative Signing -/

/-- `Sign sk m a` is the default signing algorithm. `Sign sk m a cxof` replaces
    xSHA256 by another cXOF (see Alternative Signing), such as `cxof_cshake128`
    or `cxof_shake128`. -/
def Sign (sk m a : ByteArray) (cxof : CXOF := xSHA256) : Option ByteArray := do
  fail if len m ≥ 2 ^ 32 - 132 ∨ len a ≠ 32
  let d ← scalar_from_bytes_nonzero_checked sk
  let P := d ⋅ G
  let mask := cxof "secp521r1-schnorr/aux" (a ‖ point_to_bytes P) 66
  let t := xor_bytes (int_to_bytes d 66) mask
  let k := int_from_bytes (cxof "secp521r1-schnorr/nonce" (t ‖ point_to_bytes P ‖ m) 66) mod 2 ^ 521
  fail if k = 0 ∨ k ≥ n
  let R := k ⋅ G
  let e := int_from_bytes
    (hash "secp521r1-schnorr/challenge" (point_to_bytes R ‖ point_to_bytes P ‖ m))
  let s := (k + e * d) mod n
  let sig := sig_to_bytes R s
  fail if !Verify (point_to_bytes P) m sig
  return sig

/-- The cXOF that replaces xSHA256_name(x, l) by cSHAKE128(x, 8l, "", tag), where
    tag is the UTF-8 encoding of name. -/
def cxof_cshake128 : CXOF :=
  fun name x l => cSHAKE128 x (8 * l) "".toUTF8 name.toUTF8

/-- The cXOF that replaces xSHA256_name(x, l) by
    SHAKE128(int_to_bytes(len(tag), 1) || tag || int_to_bytes(0, 167 - len(tag)) || x, 8l),
    where tag is the UTF-8 encoding of name and len(tag) ≤ 167. -/
def cxof_shake128 : CXOF :=
  fun name x l =>
    let tag := name.toUTF8
    SHAKE128 (int_to_bytes (len tag) 1 ‖ tag ‖ int_to_bytes 0 (167 - len tag) ‖ x) (8 * l)

/-! ## Batch Verification -/

/-- `BatchVerify pk m sig a` is `true` iff batch verification of the `u`
    signatures `sig` on the messages `m` under the public keys `pk` succeeds,
    where `u` is at least 1 and `a` is the array of the `u - 1` randomizers
    a_2..a_u, which the caller generates as described in the BIP. -/
def BatchVerify (pk m sig : Array ByteArray) (a : Array Nat) : Bool := Option.isSome do
  fail if m.size ≠ pk.size ∨ sig.size ≠ pk.size ∨ a.size + 1 ≠ pk.size
  -- The randomizer of the first signature is a_1 = 1.
  let a := #[1] ++ a
  -- The sums of both sides of the equation: `s` is the sum of a_i s_i, and
  -- `T` is the sum of a_i⋅R_i + (a_i e_i)⋅P_i.
  let mut s := 0
  let mut T := Point.infinity
  for i in [0:pk.size] do
    let P_i ← point_from_bytes pk[i]!
    let (R_i, s_i) ← sig_from_bytes sig[i]!
    let e_i := int_from_bytes (hash "secp521r1-schnorr/challenge"
      (point_to_bytes R_i ‖ point_to_bytes P_i ‖ m[i]!))
    s := s + a[i]! * s_i
    T := T + a[i]! ⋅ R_i + (a[i]! * e_i) ⋅ P_i
  fail if s ⋅ G ≠ T

end Secp521r1Schnorr
