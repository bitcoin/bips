(** * Schnorr signatures for secp521r1: formal specification in Rocq

    This file specifies the algorithms of [bip-schnorr-secp521r1.md] in Rocq,
    using only the standard library. The definitions follow the steps of the
    algorithms in the BIP and use its names, so that they can be compared line
    by line. They are meant for proofs: implementations can be proven correct
    against them, and properties of the scheme can be proven about them.

    The text of the BIP remains the actual specification of the scheme. This
    file is a translation of it, and where the two differ, the text takes
    precedence.

    All definitions compute, but slowly: computing a signature with them takes
    hours. [Fast.v] defines faster functions and proves them equal to the ones
    of this file, and [make] checks this file against the test vectors of the
    BIP with them.

    Rocq functions are total, while the BIP leaves some values undefined:

    - Integers are of type [Z], and byte arrays are lists of integers in the
      range 0..255. The algorithms are only meaningful for such lists and for
      the non-negative integers that the BIP uses.
    - An algorithm that can fail returns an [option], which is [None] if it
      fails. A step "fail if ..." is written [fail if ... in], and a step
      "let x = ...; fail if that fails" is written [let* x := ... in].
      [Verify] and [BatchVerify] return whether they succeed.
    - Inputs that violate the BIP's input requirements, such as byte arrays
      of the wrong length, make the algorithms fail.
    - The point at infinity has no encoding. The algorithms never encode it,
      and [point_to_bytes] maps it to the array of a point with X coordinate n
      and an even Y coordinate, which no decoding function accepts because n
      is not an X coordinate on the curve. *)

From Stdlib Require Import String Ascii.
From Stdlib Require Import ZArith List Bool.
Import ListNotations.
Local Open Scope Z_scope.

(** ** Failure and loops *)

Definition option_bind {A B : Type} (x : option A) (f : A -> option B) : option B :=
  match x with
  | None => None
  | Some v => f v
  end.

(** [let* x := e1 in e2]: fails if [e1] fails, and is otherwise [e2], where
    [x] is the result of [e1]. *)
Notation "'let*' x ':=' e1 'in' e2" := (option_bind e1 (fun x => e2))
  (at level 200, x binder, e1 at level 100, e2 at level 200, right associativity).

(** [fail if cond in body]: fails if [cond] holds, and is otherwise [body]. *)
Notation "'fail' 'if' cond 'in' body" :=
  (if cond then None else body)
  (at level 200, cond at level 100, body at level 200, right associativity).

(** [is_some o]: whether [o] did not fail. *)
Definition is_some {A : Type} (o : option A) : bool :=
  match o with
  | Some _ => true
  | None => false
  end.

(** [for x in xs with acc := init do body]: the final value of [acc], which
    starts as [init] and becomes [body] for each element [x] of [xs] in turn. *)
Notation "'for' x 'in' xs 'with' acc ':=' init 'do' body" :=
  (fold_left (fun acc x => body) xs init)
  (at level 200, x binder, acc binder, xs at level 100, init at level 100, body at level 200).

(** ** Lists

    Lengths and positions are integers, like all other numbers. The type [nat]
    only appears where one of Rocq's list functions takes or returns a length
    or a position. *)

(** [len x]: the BIP's len(x). *)
Definition len {A : Type} (x : list A) : Z :=
  Z.of_nat (length x).

(** [slice i j x]: the BIP's x[i:j]. *)
Definition slice {A : Type} (i j : Z) (x : list A) : list A :=
  firstn (Z.to_nat (j - i)) (skipn (Z.to_nat i) x).

(** [range n]: the list of 0, 1, ..., n - 1. *)
Definition range (n : Z) : list Z :=
  map Z.of_nat (seq 0 (Z.to_nat n)).

(** [elem x i]: the element of [x] at position [i], or 0 if there is none. *)
Definition elem (x : list Z) (i : Z) : Z :=
  nth (Z.to_nat i) x 0.

(** ** Byte arrays *)

(** [int_to_bytes x l]: the [l]-byte encoding of [x], most significant byte first.
    (Only bits of [x] below bit [8l] are encoded.) *)
Definition int_to_bytes (x l : Z) : list Z :=
  map (fun i => Z.shiftr x (8 * (l - 1 - i)) mod 256) (range l).

(** [int_from_bytes x]: the unsigned integer whose most significant byte first encoding
    is [x]. *)
Definition int_from_bytes (x : list Z) : Z :=
  for byte in x with acc := 0 do 256 * acc + byte.

(** The byte-wise xor of two byte arrays of the same length. *)
Definition xor_bytes (x y : list Z) : list Z :=
  map (fun ab => Z.lxor (fst ab) (snd ab)) (combine x y).

(** The UTF-8 encoding of a string of ASCII characters. *)
Definition utf8 (s : string) : list Z :=
  map (fun c => Z.of_N (N_of_ascii c)) (list_ascii_of_string s).

(** ** SHA256 (FIPS 180-4)

    Words are integers in the range 0..2^32-1. *)

Definition sha256_K : list Z := [
  0x428a2f98; 0x71374491; 0xb5c0fbcf; 0xe9b5dba5; 0x3956c25b; 0x59f111f1; 0x923f82a4; 0xab1c5ed5;
  0xd807aa98; 0x12835b01; 0x243185be; 0x550c7dc3; 0x72be5d74; 0x80deb1fe; 0x9bdc06a7; 0xc19bf174;
  0xe49b69c1; 0xefbe4786; 0x0fc19dc6; 0x240ca1cc; 0x2de92c6f; 0x4a7484aa; 0x5cb0a9dc; 0x76f988da;
  0x983e5152; 0xa831c66d; 0xb00327c8; 0xbf597fc7; 0xc6e00bf3; 0xd5a79147; 0x06ca6351; 0x14292967;
  0x27b70a85; 0x2e1b2138; 0x4d2c6dfc; 0x53380d13; 0x650a7354; 0x766a0abb; 0x81c2c92e; 0x92722c85;
  0xa2bfe8a1; 0xa81a664b; 0xc24b8b70; 0xc76c51a3; 0xd192e819; 0xd6990624; 0xf40e3585; 0x106aa070;
  0x19a4c116; 0x1e376c08; 0x2748774c; 0x34b0bcb5; 0x391c0cb3; 0x4ed8aa4a; 0x5b9cca4f; 0x682e6ff3;
  0x748f82ee; 0x78a5636f; 0x84c87814; 0x8cc70208; 0x90befffa; 0xa4506ceb; 0xbef9a3f7; 0xc67178f2].

Definition sha256_H0 : list Z := [
  0x6a09e667; 0xbb67ae85; 0x3c6ef372; 0xa54ff53a; 0x510e527f; 0x9b05688c; 0x1f83d9ab; 0x5be0cd19].

(** The rotation of the word [x] to the right by [r] bits, for [r] in the
    range 0..32. *)
Definition rotr32 (x r : Z) : Z :=
  Z.lor (Z.shiftr x r) (Z.shiftl x (32 - r) mod 2 ^ 32).

(** [Z.lnot x], the complement of [x], is negative, and its "and" with a word
    is a word. *)
Definition Ch (x y z : Z) : Z := Z.lxor (Z.land x y) (Z.land (Z.lnot x) z).
Definition Maj (x y z : Z) : Z := Z.lxor (Z.lxor (Z.land x y) (Z.land x z)) (Z.land y z).
Definition Sigma0 (x : Z) : Z := Z.lxor (Z.lxor (rotr32 x 2) (rotr32 x 13)) (rotr32 x 22).
Definition Sigma1 (x : Z) : Z := Z.lxor (Z.lxor (rotr32 x 6) (rotr32 x 11)) (rotr32 x 25).
Definition sigma0 (x : Z) : Z := Z.lxor (Z.lxor (rotr32 x 7) (rotr32 x 18)) (Z.shiftr x 3).
Definition sigma1 (x : Z) : Z := Z.lxor (Z.lxor (rotr32 x 17) (rotr32 x 19)) (Z.shiftr x 10).

(** The compression function, applied to the state [H] and a 64-byte block. *)
Definition sha256_compress (H : list Z) (block : list Z) : list Z :=
  (* The message schedule: W_(t+16) is computed from W_(t+14), W_(t+9),
     W_(t+1), and W_t. *)
  let W :=
    for t in range 48
    with W := map (fun t => int_from_bytes (slice (4 * t) (4 * t + 4) block)) (range 16) do
      W ++ [(sigma1 (elem W (t + 14)) + elem W (t + 9) + sigma0 (elem W (t + 1)) + elem W t)
            mod 2 ^ 32] in
  (* The working variables a, b, c, d, e, f, g, h. *)
  let v :=
    for t in range 64 with v := H do
      let a := elem v 0 in
      let b := elem v 1 in
      let c := elem v 2 in
      let d := elem v 3 in
      let e := elem v 4 in
      let f := elem v 5 in
      let g := elem v 6 in
      let h := elem v 7 in
      let T1 := (h + Sigma1 e + Ch e f g + elem sha256_K t + elem W t) mod 2 ^ 32 in
      let T2 := (Sigma0 a + Maj a b c) mod 2 ^ 32 in
      [(T1 + T2) mod 2 ^ 32; a; b; c; (d + T1) mod 2 ^ 32; e; f; g] in
  map (fun i => (elem H i + elem v i) mod 2 ^ 32) (range 8).

(** [SHA256 x]: the 32-byte SHA256 hash of [x]. *)
Definition SHA256 (x : list Z) : list Z :=
  (* The padding: the byte 0x80, zero bytes, and the length of [x] in bits as
     8 bytes, which together fill the last 64-byte block. *)
  let padded := x ++ [0x80] ++ int_to_bytes 0 ((55 - len x) mod 64) ++ int_to_bytes (8 * len x) 8 in
  let H :=
    for i in range (len padded / 64) with H := sha256_H0 do
      sha256_compress H (slice (64 * i) (64 * i + 64) padded) in
  concat (map (fun w => int_to_bytes w 4) H).

(** ** Keccak-f[1600] and SHAKE128 (FIPS 202), and cSHAKE128 (SP 800-185)

    Lanes are integers in the range 0..2^64-1. The lane with coordinates
    (x, y) is at position x + 5y of the state. *)

(** The round constants. *)
Definition keccak_RC : list Z := [
  0x0000000000000001; 0x0000000000008082; 0x800000000000808a; 0x8000000080008000;
  0x000000000000808b; 0x0000000080000001; 0x8000000080008081; 0x8000000000008009;
  0x000000000000008a; 0x0000000000000088; 0x0000000080008009; 0x000000008000000a;
  0x000000008000808b; 0x800000000000008b; 0x8000000000008089; 0x8000000000008003;
  0x8000000000008002; 0x8000000000000080; 0x000000000000800a; 0x800000008000000a;
  0x8000000080008081; 0x8000000000008080; 0x0000000080000001; 0x8000000080008008].

(** The rotation offsets of the step rho. *)
Definition keccak_rho : list Z := [
   0;  1; 62; 28; 27;
  36; 44;  6; 55; 20;
   3; 10; 43; 25; 39;
  41; 45; 15; 21;  8;
  18;  2; 61; 56; 14].

(** The rotation of the lane [x] to the left by [r] bits, for [r] in the
    range 0..64. *)
Definition rotl64 (x r : Z) : Z :=
  Z.lor (Z.shiftl x r mod 2 ^ 64) (Z.shiftr x (64 - r)).

(** One round of Keccak-f[1600] with the round constant [rc]. *)
Definition keccak_round (A : list Z) (rc : Z) : list Z :=
  (* theta *)
  let C :=
    map (fun x => Z.lxor (Z.lxor (Z.lxor (Z.lxor (elem A x) (elem A (x + 5))) (elem A (x + 10)))
                                 (elem A (x + 15))) (elem A (x + 20)))
        (range 5) in
  let D := map (fun x => Z.lxor (elem C ((x + 4) mod 5)) (rotl64 (elem C ((x + 1) mod 5)) 1)) (range 5) in
  let A := map (fun i => Z.lxor (elem A i) (elem D (i mod 5))) (range 25) in
  (* rho and pi: the lane (x, y) moves to (y, 2x + 3y), so the lane at
     position i = x + 5y comes from position j = (x + 3y) mod 5 + 5x. *)
  let B :=
    map (fun i => let j := (i mod 5 + 3 * (i / 5)) mod 5 + 5 * (i mod 5) in
                  rotl64 (elem A j) (elem keccak_rho j))
        (range 25) in
  (* chi *)
  let A :=
    map (fun i => Z.lxor (elem B i)
                    (Z.land (Z.lnot (elem B (5 * (i / 5) + (i + 1) mod 5)))
                            (elem B (5 * (i / 5) + (i + 2) mod 5))))
        (range 25) in
  (* iota *)
  map (fun i => if i =? 0 then Z.lxor (elem A 0) rc else elem A i) (range 25).

(** The permutation Keccak-f[1600] (FIPS 202, Section 3). *)
Definition keccak_f1600 (A : list Z) : list Z :=
  for rc in keccak_RC with state := A do keccak_round state rc.

(** The sponge construction with Keccak-f[1600] and a rate of [rate] bytes,
    applied to an input [data] that is already padded to a multiple of [rate]
    bytes. Returns [l] bytes of output. Lanes are little-endian. *)
Definition keccak_sponge (rate : Z) (data : list Z) (l : Z) : list Z :=
  (* Each step xors a block of [rate] bytes into the state and permutes it. *)
  let A :=
    for i in range (len data / rate) with A := repeat 0 25 do
      keccak_f1600
        (map (fun j =>
                if j <? rate / 8
                then Z.lxor (elem A j)
                            (int_from_bytes
                               (rev (slice (rate * i + 8 * j) (rate * i + 8 * j + 8) data)))
                else elem A j)
             (range 25)) in
  (* Each step outputs the first [rate] bytes of the state and permutes it. *)
  let '(_, out) :=
    for _ in range ((l + rate - 1) / rate) with '(state, out) := (A, []) do
      (keccak_f1600 state,
       out ++ slice 0 rate (concat (map (fun lane => rev (int_to_bytes lane 8)) state))) in
  slice 0 l out.

(** [SHAKE128(M, d)] (FIPS 202, Section 6.2), where [d] is a multiple of 8. *)
Definition SHAKE128 (M : list Z) (d : Z) : list Z :=
  let rate := 168 in
  (* The suffix 1111 and the padding pad10*1 fill the block: these are q
     bytes, which are the little-endian encoding of 31 + 2^(8q-1). *)
  let q := rate - len M mod rate in
  keccak_sponge rate (M ++ rev (int_to_bytes (31 + 2 ^ (8 * q - 1)) q)) (d / 8).

(** [left_encode(x)] (SP 800-185, Section 2.3.1). *)
Definition left_encode (x : Z) : list Z :=
  (* The smallest k >= 1 with x < 2^(8k). *)
  let k := Z.log2 x / 8 + 1 in
  int_to_bytes k 1 ++ int_to_bytes x k.

(** [encode_string(S)] (SP 800-185, Section 2.3.2). *)
Definition encode_string (S : list Z) : list Z :=
  left_encode (8 * len S) ++ S.

(** [bytepad(X, w)] (SP 800-185, Section 2.3.3). *)
Definition bytepad (X : list Z) (w : Z) : list Z :=
  let z := left_encode w ++ X in
  z ++ int_to_bytes 0 ((w - len z mod w) mod w).

(** [cSHAKE128(X, L, N, S)] (SP 800-185, Section 3), where [L] is a multiple
    of 8, and [N] and [S] are not both empty. (If both are empty, cSHAKE128 is
    defined as [SHAKE128 X L], and not as below.) *)
Definition cSHAKE128 (X : list Z) (L : Z) (N S : list Z) : list Z :=
  let rate := 168 in
  let data := bytepad (encode_string N ++ encode_string S) rate ++ X in
  (* The domain separation bits 00 and the padding pad10*1 fill the block:
     these are q bytes, which are the little-endian encoding of 4 + 2^(8q-1). *)
  let q := rate - len data mod rate in
  keccak_sponge rate (data ++ rev (int_to_bytes (4 + 2 ^ (8 * q - 1)) q)) (L / 8).

(** ** Notation

    From here on, the definitions use the notation of the BIP for operations
    on integers, byte arrays, and points, as far as Rocq allows. The notations
    below define it in terms of the functions that the definitions above use,
    and are local to this file. *)

(** [x ‖ y]: the BIP's x || y, the concatenation of the byte arrays [x] and
    [y]. (In Rocq, [||] is the "or" of booleans.) *)
Local Notation "x ‖ y" := (x ++ y) (at level 60, right associativity).

(** [x >> i]: the right shift of [x] by [i] bits. *)
Local Notation "x >> i" := (Z.shiftr x i) (at level 30, no associativity).

(** [x .& y]: the BIP's x & y, the bitwise and of [x] and [y], written as in
    [Stdlib.ZArith.Zbitwise]. (An infix [&] would break Rocq's own notations
    that contain [&], such as [{x : A & P}] and [exists2 x, P & Q]: Rocq
    parses terms in the same way in every notation scope.) *)
Local Infix ".&" := Z.land (at level 40, left associativity).

(** [x.[i:j]]: the BIP's x[i:j]. *)
Local Notation "x .[ i : j ]" := (slice i j x) (i at level 99, format "x .[ i : j ]").

(** [x ≠? y]: whether the integers [x] and [y] are different. *)
Local Notation "x ≠? y" := (negb (x =? y)) (at level 70, no associativity) : Z_scope.

(** The field size. *)
Definition p : Z := 2 ^ 521 - 1.

(** The curve order. *)
Definition n : Z := 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409.

(** The curve coefficient. *)
Definition b : Z := 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00.

(** A point on the curve y^2 = x^3 - 3x + b over the integers modulo p: either
    the point at infinity, or a point with coordinates x(P) and y(P) in the
    range 0..p-1. *)
Inductive Point : Set :=
  | infinity
  | affine (x y : Z).

Definition is_infinite (P : Point) : bool :=
  match P with
  | infinity => true
  | affine _ _ => false
  end.

(** Whether two points are the same point. *)
Definition point_eqb (P Q : Point) : bool :=
  match P, Q with
  | infinity, infinity => true
  | affine x1 y1, affine x2 y2 => (x1 =? x2) && (y1 =? y2)
  | _, _ => false
  end.

(** The operations on points are written as in the BIP inside [( ... )%point]. *)
Declare Scope point_scope.
Delimit Scope point_scope with point.

(** [(P ≠? Q)%point]: whether the points [P] and [Q] are different. *)
Local Notation "P ≠? Q" := (negb (point_eqb P Q)) : point_scope.

(** The base point. *)
Definition G : Point := affine
  0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66
  0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650.

(** [x^e mod p], computed by square-and-multiply. *)
Fixpoint pow_mod_pos (x : Z) (e : positive) : Z :=
  match e with
  | xH => x mod p
  | xO e' => pow_mod_pos x e' ^ 2 mod p
  | xI e' => pow_mod_pos x e' ^ 2 * x mod p
  end.

Definition pow_mod_p (x e : Z) : Z :=
  match e with
  | Zpos e' => pow_mod_pos x e'
  | _ => 1
  end.

(** The inverse of [z] modulo p, for [z] not divisible by p. *)
Definition inv_mod_p (z : Z) : Z :=
  pow_mod_p (z mod p) (p - 2).

(** The elliptic curve group operation. *)
Definition point_add (P Q : Point) : Point :=
  match P, Q with
  | infinity, _ => Q
  | _, infinity => P
  | affine x1 y1, affine x2 y2 =>
      (* P + (-P) is the point at infinity. (There is no point with y(P) = 0
         on secp521r1.) *)
      if (x1 =? x2) && ((y1 ≠? y2) || (y1 =? 0)) then infinity
      else
        (* The slope of the line through both points, or of the tangent if
           they are equal. *)
        let lam :=
          if x1 =? x2 then (3 * x1 ^ 2 - 3) * inv_mod_p (2 * y1)
          else (y2 - y1) * inv_mod_p (x2 - x1) in
        let x3 := (lam ^ 2 - x1 - x2) mod p in
        affine x3 ((lam * (x1 - x3) - y1) mod p)
  end.

(** [(P + Q)%point]: the BIP's P + Q. *)
Local Notation "P + Q" := (point_add P Q) : point_scope.

(** [k⋅P], computed by double-and-add from the least significant bit of [k]:
    k⋅P = (k mod 2)⋅P + floor(k / 2)⋅(P + P). *)
Fixpoint point_mul_pos (k : positive) (P : Point) : Point :=
  match k with
  | xH => P
  | xO k' => point_mul_pos k' (P + P)%point
  | xI k' => (P + point_mul_pos k' (P + P))%point
  end.

Definition point_mul (k : Z) (P : Point) : Point :=
  match k with
  | Zpos k' => point_mul_pos k' P
  | _ => infinity
  end.

(** [k ⋅ P]: the BIP's k⋅P. *)
Local Notation "k ⋅ P" := (point_mul k P) (at level 35, right associativity).

(** [hash tag x]: the BIP's hash_name(x), the tagged hash
    SHA256(SHA256(tag) || SHA256(tag) || x), where [tag] is the UTF-8 encoding
    of name. *)
Definition hash (tag x : list Z) : list Z :=
  SHA256 (SHA256 tag ‖ SHA256 tag ‖ x).

(** [xSHA256 tag x l]: the BIP's xSHA256_name(x, l), where len(x) < 2^32 and
    [l] is in the range 1..2^37. *)
Definition xSHA256 (tag x : list Z) (l : Z) : list Z :=
  let z := int_to_bytes (len x) 4 ‖ x in
  let v := map (fun i => hash tag (z ‖ int_to_bytes i 4)) (range ((l + 31) / 32)) in
  (concat v).[0:l].

(** The tags of the hash functions: the UTF-8 encodings of their names. *)
Definition tag_aux : list Z := utf8 "secp521r1-schnorr/aux"%string.
Definition tag_nonce : list Z := utf8 "secp521r1-schnorr/nonce"%string.
Definition tag_challenge : list Z := utf8 "secp521r1-schnorr/challenge"%string.

(** ** Encodings *)

Definition point_to_bytes (P : Point) : list Z :=
  match P with
  | affine x y => int_to_bytes (8 + 2 * (y .& 1) + (x >> 520)) 1 ‖ (int_to_bytes x 66).[1:66]
  (* No encoding; the array of X coordinate n and an even Y coordinate, which
     is not a point. *)
  | infinity => int_to_bytes 9 1 ‖ (int_to_bytes n 66).[1:66]
  end.

Definition scalar_to_bytes (s : Z) : list Z :=
  int_to_bytes (16 + 4 * (s >> 520)) 1 ‖ (int_to_bytes s 66).[1:66].

Definition sig_to_bytes (R : Point) (s : Z) : list Z :=
  int_to_bytes
    (int_from_bytes (point_to_bytes R).[0:1] + int_from_bytes (scalar_to_bytes s).[0:1]) 1
  ‖ (point_to_bytes R).[1:66] ‖ (scalar_to_bytes s).[1:66].

Definition point_from_bytes (x : list Z) : option Point :=
  fail if len x ≠? 66 in
  let h := int_from_bytes x.[0:1] in
  fail if (h <? 8) || (h >? 11) in
  let u := int_from_bytes (int_to_bytes (h .& 1) 1 ‖ x.[1:66]) in
  fail if u >=? p in
  let c := (u ^ 3 - 3 * u + b) mod p in
  let y := pow_mod_p c ((p + 1) / 4) in
  fail if c ≠? y ^ 2 mod p in
  Some (affine u (if y .& 1 =? (h >> 1) .& 1 then y else p - y)).

Definition scalar_from_bytes_checked (x : list Z) : option Z :=
  fail if len x ≠? 66 in
  let h := int_from_bytes x.[0:1] in
  fail if (h ≠? 16) && (h ≠? 20) in
  let s := int_from_bytes (int_to_bytes ((h >> 2) .& 1) 1 ‖ x.[1:66]) in
  fail if s >=? n in
  Some s.

Definition scalar_from_bytes_nonzero_checked (x : list Z) : option Z :=
  let* s := scalar_from_bytes_checked x in
  fail if s =? 0 in
  Some s.

Definition sig_from_bytes (x : list Z) : option (Point * Z) :=
  fail if len x ≠? 131 in
  let h := int_from_bytes x.[0:1] in
  fail if (h <? 24) || (h >? 31) in
  let* R := point_from_bytes (int_to_bytes (h .& 11) 1 ‖ x.[1:66]) in
  let* s := scalar_from_bytes_checked (int_to_bytes (h .& 20) 1 ‖ x.[66:131]) in
  Some (R, s).

(** ** Secret Key Generation *)

(** [SecKeyGen()], where the caller supplies [d], a freshly generated
    uniformly random integer in the range 0..2^521-1. *)
Definition SecKeyGen (d : Z) : option (list Z) :=
  fail if (d =? 0) || (d >=? n) in
  Some (scalar_to_bytes d).

(** ** Public Key Generation *)

Definition PubKey (sk : list Z) : option (list Z) :=
  let* d := scalar_from_bytes_nonzero_checked sk in
  Some (point_to_bytes (d ⋅ G)).

(** ** Verification

    Verification is defined before signing, because signing uses it. *)

(** [Verify pk m sig] is [true] iff verification succeeds. *)
Definition Verify (pk m sig : list Z) : bool :=
  is_some (
    let* P := point_from_bytes pk in
    let* '(R, s) := sig_from_bytes sig in
    let e := int_from_bytes (hash tag_challenge (point_to_bytes R ‖ point_to_bytes P ‖ m)) in
    fail if (s ⋅ G ≠? R + e ⋅ P)%point in
    Some tt
  ).

(** ** Default Signing and Alternative Signing *)

(** [Sign_with cxof sk m a] is the signing algorithm with the customizable
    extendable-output function [cxof], a function of a tag, an input, and an
    output length in bytes. *)
Definition Sign_with (cxof : list Z -> list Z -> Z -> list Z) (sk m a : list Z) : option (list Z) :=
  fail if (len m >=? 2 ^ 32 - 132) || (len a ≠? 32) in
  let* d := scalar_from_bytes_nonzero_checked sk in
  let P := d ⋅ G in
  let mask := cxof tag_aux (a ‖ point_to_bytes P) 66 in
  let t := xor_bytes (int_to_bytes d 66) mask in
  let k := int_from_bytes (cxof tag_nonce (t ‖ point_to_bytes P ‖ m) 66) mod 2 ^ 521 in
  fail if (k =? 0) || (k >=? n) in
  let R := k ⋅ G in
  let e := int_from_bytes (hash tag_challenge (point_to_bytes R ‖ point_to_bytes P ‖ m)) in
  let s := (k + e * d) mod n in
  let sig := sig_to_bytes R s in
  fail if negb (Verify (point_to_bytes P) m sig) in
  Some sig.

(** [Sign sk m a] is the default signing algorithm. *)
Definition Sign (sk m a : list Z) : option (list Z) :=
  Sign_with xSHA256 sk m a.

(** The cXOF that replaces xSHA256_name(x, l) by cSHAKE128(x, 8l, "", tag),
    where tag is the UTF-8 encoding of name (see Alternative Signing). *)
Definition cxof_cshake128 (tag x : list Z) (l : Z) : list Z :=
  cSHAKE128 x (8 * l) [] tag.

(** The cXOF that replaces xSHA256_name(x, l) by
    SHAKE128(int_to_bytes(len(tag), 1) || tag || int_to_bytes(0, 167 - len(tag)) || x, 8l),
    where tag is the UTF-8 encoding of name and len(tag) <= 167 (see
    Alternative Signing). *)
Definition cxof_shake128 (tag x : list Z) (l : Z) : list Z :=
  SHAKE128 (int_to_bytes (len tag) 1 ‖ tag ‖ int_to_bytes 0 (167 - len tag) ‖ x) (8 * l).

(** ** Batch Verification *)

(** The sums of both sides of the equation of [BatchVerify] after one more
    signature with the randomizer [a_i]: [acc] is the pair of the sum of
    a_i s_i and the sum of a_i⋅R_i + (a_i e_i)⋅P_i so far. *)
Definition batch_step (acc : Z * Point) (a_i : Z) (pk_i m_i sig_i : list Z) : option (Z * Point) :=
  let* P_i := point_from_bytes pk_i in
  let* '(R_i, s_i) := sig_from_bytes sig_i in
  let e_i := int_from_bytes (hash tag_challenge (point_to_bytes R_i ‖ point_to_bytes P_i ‖ m_i)) in
  Some (fst acc + a_i * s_i, (snd acc + a_i ⋅ R_i + (a_i * e_i) ⋅ P_i)%point).

Fixpoint batch_sums (acc : Z * Point) (a : list Z) (pk m sig : list (list Z)) : option (Z * Point) :=
  match a, pk, m, sig with
  | a_i :: a', pk_i :: pk', m_i :: m', sig_i :: sig' =>
      let* acc' := batch_step acc a_i pk_i m_i sig_i in
      batch_sums acc' a' pk' m' sig'
  | _, _, _, _ => Some acc
  end.

(** [BatchVerify pk m sig a] is [true] iff batch verification of the u
    signatures [sig] on the messages [m] under the public keys [pk] succeeds,
    where u is at least 1 and [a] is the list of the u - 1 randomizers
    a_2..a_u, which the caller generates as described in the BIP. *)
Definition BatchVerify (pk m sig : list (list Z)) (a : list Z) : bool :=
  is_some (
    fail if (len m ≠? len pk) || (len sig ≠? len pk) || (len a + 1 ≠? len pk) in
    (* The randomizer of the first signature is a_1 = 1. *)
    let* '(s, T) := batch_sums (0, infinity) (1 :: a) pk m sig in
    fail if (s ⋅ G ≠? T)%point in
    Some tt
  ).
