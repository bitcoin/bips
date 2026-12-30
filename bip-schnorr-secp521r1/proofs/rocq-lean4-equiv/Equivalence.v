(** * The restricted form of the Lean specification and the Rocq specification are the same

    The restricted form of the Lean specification ([Restricted.lean]) is
    brought into Rocq by rocq-lean-import, which names its constants
    [Restricted_X].  The native Rocq specification ([Secp521r1Schnorr.v]) is
    the module [R] below, whose constants are [R.X].  ([Equivalence.lean]
    proves that the restricted form and the Lean specification are the same.)

    [LNat], [LInt], [LBool], [LList], [LOption] and [LProd] are Lean's
    [Nat], [Int], [Bool], [List], [Option] and [Prod] as imported, and
    [Restricted_Bytes] is [LList UInt8].  The types of the two
    specifications are related by these embeddings:

    - [Zn : LNat -> Z]
    - [Zi : LInt -> Z]
    - [Zb : UInt8 -> Z], the value of a byte
    - [EB : LList UInt8 -> list Z], a byte string, which is [EL Zb]
    - [EL E : LList A -> list A'], element by element; [EL Zn] for a list
      of naturals and [EL EB] for a list of byte strings
    - [EP : Restricted_Point -> R.Point]
    - [Ebool : LBool -> bool]
    - [EO E : LOption A -> option A']
    - [EPr E1 E2 : LProd A B -> A' * B']

    Every theorem says that a function of the restricted form, followed by
    the embedding of its result, is the function of the Rocq specification
    applied to the embeddings of the arguments.  They hold for all Lean
    inputs, without any hypothesis on ranges or lengths. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits IntLemmas ListLemmas Bytes
  Sha256Equiv CurveEquiv EncodingEquiv SchemeEquiv KeccakEquiv.

(** ** The embeddings lose nothing *)

Theorem nat_embedding_injective (x y : LNat) : Zn x = Zn y -> x = y.
Proof. apply Zn_inj. Qed.

Theorem nat_embedding_range (x : LNat) : 0 <= Zn x.
Proof. apply Zn_nonneg. Qed.

Theorem nat_embedding_surjective (z : Z) : 0 <= z -> exists x : LNat, Zn x = z.
Proof. intros H. exists (nZ z). apply Zn_nZ, H. Qed.

(** A Lean byte string is exactly a list of integers in the range 0..255. *)
Theorem bytes_embedding_injective (x y : Restricted_Bytes) : EB x = EB y -> x = y.
Proof. apply EB_inj. Qed.

Theorem bytes_embedding_range (x : Restricted_Bytes) :
  Forall (fun b => 0 <= b < 256) (EB x).
Proof. apply EB_bytes. Qed.

Theorem bytes_embedding_surjective (l : list Z) :
  Forall (fun b => 0 <= b < 256) l -> exists x : Restricted_Bytes, EB x = l.
Proof. intros H. exists (LE bZ l). apply EB_surj, H. Qed.

Theorem point_embedding_injective (P Q : Restricted_Point) : EP P = EP Q -> P = Q.
Proof. apply EP_inj. Qed.

Theorem bool_embedding_injective (a b : LBool) : Ebool a = Ebool b -> a = b.
Proof. apply Ebool_inj. Qed.

Print Assumptions bytes_embedding_injective.
Print Assumptions bytes_embedding_range.
Print Assumptions bytes_embedding_surjective.

(** ** Tags *)

Theorem tag_aux_eq : EB Restricted_tag_aux = R.tag_aux.
Proof. exact tag_aux_ok. Qed.
Print Assumptions tag_aux_eq.

Theorem tag_nonce_eq : EB Restricted_tag_nonce = R.tag_nonce.
Proof. exact tag_nonce_ok. Qed.
Print Assumptions tag_nonce_eq.

Theorem tag_challenge_eq : EB Restricted_tag_challenge = R.tag_challenge.
Proof. exact tag_challenge_ok. Qed.
Print Assumptions tag_challenge_eq.

(** ** Hash functions *)

Theorem SHA256_eq (x : Restricted_Bytes) :
  EB (Restricted_SHA256 x) = R.SHA256 (EB x).
Proof. exact (SHA256_ok x). Qed.
Print Assumptions SHA256_eq.

Theorem hash_eq (tag x : Restricted_Bytes) :
  EB (Restricted_hash tag x) = R.hash (EB tag) (EB x).
Proof. exact (hash_ok tag x). Qed.
Print Assumptions hash_eq.

Theorem xSHA256_eq (tag x : Restricted_Bytes) (l : LNat) :
  EB (Restricted_xSHA256 tag x l) = R.xSHA256 (EB tag) (EB x) (Zn l).
Proof. exact (xSHA256_ok tag x l). Qed.
Print Assumptions xSHA256_eq.

Theorem cSHAKE128_eq (X : Restricted_Bytes) (L : LNat) (N S : Restricted_Bytes) :
  EB (Restricted_cSHAKE128 X L N S) = R.cSHAKE128 (EB X) (Zn L) (EB N) (EB S).
Proof. exact (cSHAKE128_ok X L N S). Qed.
Print Assumptions cSHAKE128_eq.

Theorem cxof_cshake128_eq (tag x : Restricted_Bytes) (l : LNat) :
  EB (Restricted_cxof_cshake128 tag x l) = R.cxof_cshake128 (EB tag) (EB x) (Zn l).
Proof. exact (cxof_cshake128_ok tag x l). Qed.
Print Assumptions cxof_cshake128_eq.

Theorem SHAKE128_eq (M : Restricted_Bytes) (d : LNat) :
  EB (Restricted_SHAKE128 M d) = R.SHAKE128 (EB M) (Zn d).
Proof. exact (SHAKE128_ok M d). Qed.
Print Assumptions SHAKE128_eq.

Theorem cxof_shake128_eq (tag x : Restricted_Bytes) (l : LNat) :
  EB (Restricted_cxof_shake128 tag x l) = R.cxof_shake128 (EB tag) (EB x) (Zn l).
Proof. exact (cxof_shake128_ok tag x l). Qed.
Print Assumptions cxof_shake128_eq.

(** ** Encodings *)

Theorem point_to_bytes_eq (P : Restricted_Point) :
  EB (Restricted_point_to_bytes P) = R.point_to_bytes (EP P).
Proof. exact (point_to_bytes_ok P). Qed.
Print Assumptions point_to_bytes_eq.

Theorem scalar_to_bytes_eq (s : LNat) :
  EB (Restricted_scalar_to_bytes s) = R.scalar_to_bytes (Zn s).
Proof. exact (scalar_to_bytes_ok s). Qed.
Print Assumptions scalar_to_bytes_eq.

Theorem sig_to_bytes_eq (P : Restricted_Point) (s : LNat) :
  EB (Restricted_sig_to_bytes P s) = R.sig_to_bytes (EP P) (Zn s).
Proof. exact (sig_to_bytes_ok P s). Qed.
Print Assumptions sig_to_bytes_eq.

Theorem point_from_bytes_eq (x : Restricted_Bytes) :
  EO EP (Restricted_point_from_bytes x) = R.point_from_bytes (EB x).
Proof. exact (point_from_bytes_ok x). Qed.
Print Assumptions point_from_bytes_eq.

Theorem scalar_from_bytes_checked_eq (x : Restricted_Bytes) :
  EO Zn (Restricted_scalar_from_bytes_checked x) = R.scalar_from_bytes_checked (EB x).
Proof. exact (scalar_from_bytes_checked_ok x). Qed.
Print Assumptions scalar_from_bytes_checked_eq.

Theorem scalar_from_bytes_nonzero_checked_eq (x : Restricted_Bytes) :
  EO Zn (Restricted_scalar_from_bytes_nonzero_checked x)
  = R.scalar_from_bytes_nonzero_checked (EB x).
Proof. exact (scalar_from_bytes_nonzero_checked_ok x). Qed.
Print Assumptions scalar_from_bytes_nonzero_checked_eq.

Theorem sig_from_bytes_eq (x : Restricted_Bytes) :
  EO (EPr EP Zn) (Restricted_sig_from_bytes x) = R.sig_from_bytes (EB x).
Proof. exact (sig_from_bytes_ok x). Qed.
Print Assumptions sig_from_bytes_eq.

(** ** The curve *)

Theorem is_infinite_eq (P : Restricted_Point) :
  Ebool (Restricted_is_infinite P) = R.is_infinite (EP P).
Proof. destruct P; reflexivity. Qed.
Print Assumptions is_infinite_eq.

Theorem point_add_eq (P Q : Restricted_Point) :
  EP (Restricted_point_add P Q) = R.point_add (EP P) (EP Q).
Proof. exact (point_add_ok P Q). Qed.
Print Assumptions point_add_eq.

Theorem point_mul_eq (k : LNat) (P : Restricted_Point) :
  EP (Restricted_point_mul k P) = R.point_mul (Zn k) (EP P).
Proof. exact (point_mul_ok k P). Qed.
Print Assumptions point_mul_eq.

(** ** The signature scheme *)

Theorem SecKeyGen_eq (d : LNat) :
  EO EB (Restricted_SecKeyGen d) = R.SecKeyGen (Zn d).
Proof. exact (SecKeyGen_ok d). Qed.
Print Assumptions SecKeyGen_eq.

Theorem PubKey_eq (sk : Restricted_Bytes) :
  EO EB (Restricted_PubKey sk) = R.PubKey (EB sk).
Proof. exact (PubKey_ok sk). Qed.
Print Assumptions PubKey_eq.

Theorem Verify_eq (pk m sig : Restricted_Bytes) :
  Ebool (Restricted_Verify pk m sig) = R.Verify (EB pk) (EB m) (EB sig).
Proof. exact (Verify_ok pk m sig). Qed.
Print Assumptions Verify_eq.

(** Signing with any cXOF: the Lean function [cxof] and the Rocq function
    [cxof'] have to agree through the embeddings, and nothing else. *)
Theorem Sign_with_eq (cxof : Restricted_CXOF) (cxof' : list Z -> list Z -> Z -> list Z)
    (sk m a : Restricted_Bytes) :
  (forall tag x l, EB (cxof tag x l) = cxof' (EB tag) (EB x) (Zn l)) ->
  EO EB (Restricted_Sign sk m a cxof) = R.Sign_with cxof' (EB sk) (EB m) (EB a).
Proof. exact (Sign_with_ok cxof cxof' sk m a). Qed.
Print Assumptions Sign_with_eq.

(** The default signing algorithm.  (In Lean, xSHA256 is the default value
    of the last argument of [Sign].) *)
Theorem Sign_eq (sk m a : Restricted_Bytes) :
  EO EB (Restricted_Sign sk m a Restricted_xSHA256)
  = R.Sign (EB sk) (EB m) (EB a).
Proof. exact (Sign_ok sk m a). Qed.
Print Assumptions Sign_eq.

Theorem Sign_cshake128_eq (sk m a : Restricted_Bytes) :
  EO EB (Restricted_Sign sk m a Restricted_cxof_cshake128)
  = R.Sign_with R.cxof_cshake128 (EB sk) (EB m) (EB a).
Proof. exact (Sign_cshake128_ok sk m a). Qed.
Print Assumptions Sign_cshake128_eq.

Theorem Sign_shake128_eq (sk m a : Restricted_Bytes) :
  EO EB (Restricted_Sign sk m a Restricted_cxof_shake128)
  = R.Sign_with R.cxof_shake128 (EB sk) (EB m) (EB a).
Proof. exact (Sign_shake128_ok sk m a). Qed.
Print Assumptions Sign_shake128_eq.

Theorem BatchVerify_eq (pk m sig : LList Restricted_Bytes) (a : LList LNat) :
  Ebool (Restricted_BatchVerify pk m sig a)
  = R.BatchVerify (EL EB pk) (EL EB m) (EL EB sig) (EL Zn a).
Proof. exact (BatchVerify_ok pk m sig a). Qed.
Print Assumptions BatchVerify_eq.
