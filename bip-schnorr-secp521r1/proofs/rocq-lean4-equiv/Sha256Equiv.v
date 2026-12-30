(** SHA-256, the tagged hash and xSHA256. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits ListLemmas Bytes.

(** Remove the truncations of Lean's subtraction where they cannot occur. *)
Ltac max_r :=
  repeat match goal with
    | |- context [Z.max 0 ?e] => rewrite (Z.max_r 0 e) by zlia
    end.

Lemma rotr_ok x r :
  Zn r <= 32 -> Zn (Restricted_SHA256_rotr x r) = R.rotr32 (Zn x) (Zn r).
Proof.
  intros Hr. unfold Restricted_SHA256_rotr, R.rotr32. push. max_r. reflexivity.
Qed.

Ltac rotr_lit := rewrite !rotr_ok by (now vm_compute).

(** The restricted form has no complement of a natural number: it computes the "and" of the
    complement of [x] and [z] as (x and z) xor z. *)
Lemma lxor_land_self x z : Z.lxor (Z.land x z) z = Z.land (Z.lnot x) z.
Proof.
  apply Z.bits_inj'. intros i Hi.
  rewrite Z.lxor_spec, !Z.land_spec, Z.lnot_spec by exact Hi.
  destruct (Z.testbit x i), (Z.testbit z i); reflexivity.
Qed.

Lemma Ch_ok x y z : Zn (Restricted_SHA256_Ch x y z) = R.Ch (Zn x) (Zn y) (Zn z).
Proof. unfold Restricted_SHA256_Ch, R.Ch. push. rewrite lxor_land_self. reflexivity. Qed.

Lemma Maj_ok x y z : Zn (Restricted_SHA256_Maj x y z) = R.Maj (Zn x) (Zn y) (Zn z).
Proof. unfold Restricted_SHA256_Maj, R.Maj. push. reflexivity. Qed.

Lemma Sigma0_ok x : Zn (Restricted_SHA256_Sigma0 x) = R.Sigma0 (Zn x).
Proof. unfold Restricted_SHA256_Sigma0, R.Sigma0. push. rotr_lit. push. reflexivity. Qed.

Lemma Sigma1_ok x : Zn (Restricted_SHA256_Sigma1 x) = R.Sigma1 (Zn x).
Proof. unfold Restricted_SHA256_Sigma1, R.Sigma1. push. rotr_lit. push. reflexivity. Qed.

Lemma sigma0_ok x : Zn (Restricted_SHA256_sigma0 x) = R.sigma0 (Zn x).
Proof. unfold Restricted_SHA256_sigma0, R.sigma0. push. rotr_lit. push. reflexivity. Qed.

Lemma sigma1_ok x : Zn (Restricted_SHA256_sigma1 x) = R.sigma1 (Zn x).
Proof. unfold Restricted_SHA256_sigma1, R.sigma1. push. rotr_lit. push. reflexivity. Qed.

Lemma K_ok : EL Zn Restricted_SHA256_K = R.sha256_K.
Proof. unfold Restricted_SHA256_K. push. reflexivity. Qed.

Lemma H0_ok : EL Zn Restricted_SHA256_H0 = R.sha256_H0.
Proof. unfold Restricted_SHA256_H0. push. reflexivity. Qed.

Ltac rules_sha1 :=
  rewrite ?Ch_ok, ?Maj_ok, ?Sigma0_ok, ?Sigma1_ok, ?sigma0_ok, ?sigma1_ok, ?K_ok, ?H0_ok.
Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha1.
#[global] Opaque Restricted_SHA256_rotr Restricted_SHA256_Ch
  Restricted_SHA256_Maj Restricted_SHA256_Sigma0 Restricted_SHA256_Sigma1
  Restricted_SHA256_sigma0 Restricted_SHA256_sigma1 Restricted_SHA256_K
  Restricted_SHA256_H0
  R.rotr32 R.Ch R.Maj R.Sigma0 R.Sigma1 R.sigma0 R.sigma1 R.sha256_K R.sha256_H0.

Lemma compress_ok H block :
  EL Zn (Restricted_SHA256_compress H block) = R.sha256_compress (EL Zn H) (EB block).
Proof.
  cbv beta delta [Restricted_SHA256_compress R.sha256_compress].
  step_let (EL Zn).
  - apply (EL_foldl_eq (EL Zn) Zn).
    + push. reflexivity.
    + apply (EL_map_eq Zn); [push; reflexivity|]. intros t _. push. reflexivity.
    + intros W t _. push. reflexivity.
  - step_let (EL Zn).
    + apply (EL_foldl_eq (EL Zn) Zn); [push; reflexivity | reflexivity |].
      intros v t _. cbv zeta. push. reflexivity.
    + apply (EL_map_eq Zn); [push; reflexivity|]. intros i _. push. reflexivity.
Qed.

Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha1; rewrite ?compress_ok.
#[global] Opaque Restricted_SHA256_compress R.sha256_compress.

(** The number of zero bytes of the padding, which the restricted form computes without
    a subtraction that could be negative. *)
Lemma pad_zeros l : (119 - l mod 64) mod 64 = (55 - l) mod 64.
Proof.
  rewrite (Z.mod_eq l 64) by lia.
  replace (119 - (l - 64 * (l / 64))) with (55 - l + (1 + l / 64) * 64) by lia.
  apply Z.mod_add. lia.
Qed.

Theorem SHA256_ok x : EB (Restricted_SHA256 x) = R.SHA256 (EB x).
Proof.
  cbv beta delta [Restricted_SHA256 R.SHA256].
  step_let EB.
  - push. pose proof (Z.mod_pos_bound (R.len (EB x)) 64 ltac:(lia)). max_r.
    rewrite pad_zeros. reflexivity.
  - step_let (EL Zn).
    + apply (EL_foldl_eq (EL Zn) Zn); [push; reflexivity | apply H0_ok |].
      intros H i _. push. reflexivity.
    + rewrite EL_flatten. f_equal. apply (EL_map_eq Zn); [reflexivity|].
      intros h _. push. reflexivity.
Qed.

Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha1; rewrite ?compress_ok, ?SHA256_ok.
#[global] Opaque Restricted_SHA256 R.SHA256.

Theorem hash_ok tag x : EB (Restricted_hash tag x) = R.hash (EB tag) (EB x).
Proof. unfold Restricted_hash, R.hash. push. reflexivity. Qed.

Ltac rules_sha := rules_sha1; rewrite ?compress_ok, ?SHA256_ok, ?hash_ok.
Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha.
#[global] Opaque Restricted_hash R.hash.

Theorem xSHA256_ok tag x l :
  EB (Restricted_xSHA256 tag x l) = R.xSHA256 (EB tag) (EB x) (Zn l).
Proof.
  cbv beta delta [Restricted_xSHA256 R.xSHA256].
  step_let EB.
  - push. reflexivity.
  - step_let (EL EB).
    + apply (EL_map_eq Zn); [push; reflexivity|]. intros i _. push. reflexivity.
    + push. reflexivity.
Qed.

Ltac rules_sha ::= rules_sha1; rewrite ?compress_ok, ?SHA256_ok, ?hash_ok, ?xSHA256_ok.
#[global] Opaque Restricted_xSHA256 R.xSHA256.

(** Sealed copies. *)
Definition LSHA256 := seal_of Restricted_SHA256.
Lemma LSHA256_eq : Restricted_SHA256 = LSHA256.
Proof. apply seal_eq. Qed.
Lemma LSHA256_ok x : EB (LSHA256 x) = R.SHA256 (EB x).
Proof. rewrite <- LSHA256_eq. apply SHA256_ok. Qed.

Definition Lhash := seal_of Restricted_hash.
Lemma Lhash_eq : Restricted_hash = Lhash.
Proof. apply seal_eq. Qed.
Lemma Lhash_ok tag x : EB (Lhash tag x) = R.hash (EB tag) (EB x).
Proof. rewrite <- Lhash_eq. apply hash_ok. Qed.

Definition LxSHA256 := seal_of Restricted_xSHA256.
Lemma LxSHA256_eq : Restricted_xSHA256 = LxSHA256.
Proof. apply seal_eq. Qed.
Lemma LxSHA256_ok tag x l : EB (LxSHA256 tag x l) = R.xSHA256 (EB tag) (EB x) (Zn l).
Proof. rewrite <- LxSHA256_eq. apply xSHA256_ok. Qed.

Ltac seal_sha :=
  repeat match goal with
    | |- context [Restricted_SHA256] => rewrite LSHA256_eq
    | |- context [Restricted_hash] => rewrite Lhash_eq
    | |- context [Restricted_xSHA256] => rewrite LxSHA256_eq
    end.
Ltac seal ::= seal_sha.

Ltac rules_sha ::=
  rules_sha1;
  rewrite ?compress_ok, ?LSHA256_ok, ?Lhash_ok, ?LxSHA256_ok.
