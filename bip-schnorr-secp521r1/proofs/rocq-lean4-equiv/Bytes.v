(** Lean's bytes ([UInt8]) against integers in 0..255, and the byte-level
    helpers of the two specifications. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits IntLemmas ListLemmas.

Abbreviation LBytes := (LList UInt8).

(** The embedding of a byte: its value. *)
Definition Zb (b : UInt8) : Z := Zn (UInt8_toNat b).

(** The embedding of a byte string. *)
Abbreviation EB := (EL Zb).

Lemma Zn_toNat8 b : Zn (UInt8_toNat b) = Zb b.
Proof. reflexivity. Qed.

Lemma Zn_pow_2_8 :
  Zn (npow two (lit 8%Nat)) = 256.
Proof. reflexivity. Qed.

Lemma Zb_range b : 0 <= Zb b < 256.
Proof.
  split; [apply Zn_nonneg|].
  destruct b as [[[v h]]]. change (Zn v < 256).
  apply exposed_Zlt in h. rewrite Zn_pow_2_8 in h. exact h.
Qed.

Lemma Zb_inj a b : Zb a = Zb b -> a = b.
Proof.
  destruct a as [[[v1 h1]]], b as [[[v2 h2]]]. intros H.
  change (Zn v1 = Zn v2) in H. apply Zn_inj in H. subst v2. reflexivity.
Qed.

Lemma Zb_ofNat x : Zb (Nat_toUInt8 x) = Zn x mod 256.
Proof.
  change (Zn (nmod x (npow two (lit 8%Nat))) = Zn x mod 256).
  rewrite Zn_mod, Zn_pow_2_8. reflexivity.
Qed.

(** The inverse of the embedding on 0..255. *)
Definition bZ (z : Z) : UInt8 := Nat_toUInt8 (nZ z).

Lemma Zb_bZ z : 0 <= z < 256 -> Zb (bZ z) = z.
Proof. intros H. unfold bZ. rewrite Zb_ofNat, Zn_nZ by lia. apply Z.mod_small, H. Qed.

Lemma Zb_lit k : Zb (OfNat_ofNat_inst1 UInt8 k (UInt8_instOfNat k)) = Zn k mod 256.
Proof. apply Zb_ofNat. Qed.

Lemma Zb_xor a b :
  Zb (HXor_hXor_inst7 UInt8 UInt8 UInt8 (instHXorOfXorOp_inst1 UInt8 instXorOpUInt8) a b)
  = Z.lxor (Zb a) (Zb b).
Proof.
  change (Zn (nxor (UInt8_toNat a) (UInt8_toNat b)) = Z.lxor (Zb a) (Zb b)).
  apply Zn_xor.
Qed.

(** ** The embedding of byte strings is a bijection onto lists of 0..255 *)
Definition is_byte (z : Z) : Prop := 0 <= z < 256.

Theorem EB_inj x y : EB x = EB y -> x = y.
Proof. apply EL_inj, Zb_inj. Qed.

Theorem EB_bytes x : Forall is_byte (EB x).
Proof. apply EL_Forall, Zb_range. Qed.

Theorem EB_surj l : Forall is_byte l -> EB (LE bZ l) = l.
Proof. apply EL_LE. exact Zb_bZ. Qed.

Lemma Zn_length_bytes (l : LBytes) : Zn (List_length_inst1 UInt8 l) = R.len (EB l).
Proof. apply Zn_length. Qed.

Lemma Zn_length_nats (l : LList LNat) : Zn (List_length_inst1 LNat l) = R.len (EL Zn l).
Proof. apply Zn_length. Qed.

Lemma Zn_length_byteses (l : LList LBytes) :
  Zn (List_length_inst1 LBytes l) = R.len (EL EB l).
Proof. apply Zn_length. Qed.


(** Replace every byte literal in the goal by its value. *)
Ltac Zb_literals :=
  repeat match goal with
    | |- context [Zb (OfNat_ofNat_inst1 UInt8 ?k (UInt8_instOfNat ?k))] =>
        let v := numeral_value k in
        let w := eval vm_compute in (v mod 256) in
        let H := fresh in
        assert (H : Zb (OfNat_ofNat_inst1 UInt8 k (UInt8_instOfNat k)) = w)
          by (rewrite Zb_lit; refine (eq_trans (f_equal (fun z => z mod 256) (y := v) _) _);
              [prove_numeral | vm_compute; reflexivity]);
        rewrite !H; clear H
    end.

(** Push the embeddings through the Lean operations, then evaluate
    literals. *)
Ltac rules_base :=
  rewrite ?Zn_add, ?Zn_mul, ?Zn_pow, ?Zn_sub, ?Zn_div, ?Zn_mod,
    ?Zn_shr, ?Zn_shl, ?Zn_and, ?Zn_or, ?Zn_xor, ?Zn_log2,
    ?Zi_cast, ?Zi_ofNat, ?Zi_add, ?Zi_sub, ?Zi_mul, ?Zi_pow, ?Zn_toNat,
    ?@EL_app, ?@EL_cons, ?@EL_nil, ?@EL_extract, ?EL_range, ?@EL_reverse, ?@EL_flatten,
    ?@EL_replicate,
    ?Zn_toNat8, ?Zb_ofNat, ?Zb_xor, ?Zn_length_bytes, ?Zn_length_nats, ?Zn_length_byteses.

(** The correspondences proved so far; redefined as the development grows. *)
Ltac rules_spec := idtac.

(** ** Sealing

    Rocq has no fast arithmetic on Lean's unary [Nat], so closed Lean terms
    such as the hash of a tag must never be evaluated.  The kernel never
    needs to, but tactic unification can try when a rewrite finds no
    instance, and [Opaque] does not stop it.  A sealed copy of a constant
    is equal to it but cannot be unfolded; once the correspondence of a
    function is proved, [push] replaces the function by its sealed copy.
    Sealed copies do not appear in the statements of the main theorems. *)
Definition sealed {A : Type} (x : A) : { y : A | y = x }.
Proof. exists x. reflexivity. Qed.

Definition seal_of {A : Type} (x : A) : A := proj1_sig (sealed x).

Lemma seal_eq {A : Type} (x : A) : x = seal_of x.
Proof. symmetry. exact (proj2_sig (sealed x)). Qed.

(** Hook, extended as the development grows. *)
Ltac seal := idtac.

Ltac push :=
  cbv delta [Restricted_Bytes] in *; seal;
  repeat (progress (rules_base; rules_spec));
  Zb_literals; Zn_literals.

(** ** [int_to_bytes], [int_from_bytes], [xor_bytes], [elem] *)
Lemma int_to_bytes_ok l x : EB (Restricted_int_to_bytes x l) = R.int_to_bytes (Zn x) (Zn l).
Proof.
  unfold Restricted_int_to_bytes, R.int_to_bytes.
  apply (EL_map_eq Zn); [apply EL_range|].
  intros i Hi. apply In_range in Hi. push.
  rewrite !Z.max_r by lia. reflexivity.
Qed.

Lemma int_from_bytes_ok x : Zn (Restricted_int_from_bytes x) = R.int_from_bytes (EB x).
Proof.
  unfold Restricted_int_from_bytes, R.int_from_bytes.
  apply (EL_foldl_eq Zn Zb); [reflexivity | reflexivity |].
  intros a b _. push. reflexivity.
Qed.

Lemma xor_bytes_ok x y :
  EB (Restricted_xor_bytes x y) = R.xor_bytes (EB x) (EB y).
Proof.
  unfold Restricted_xor_bytes, R.xor_bytes.
  apply EL_zipWith. intros a b. apply Zb_xor.
Qed.

Lemma elem_ok x i : Zn (Restricted_elem x i) = R.elem (EL Zn x) (Zn i).
Proof.
  unfold Restricted_elem, R.elem.
  rewrite (E_headD Zn), EL_drop, nth_hd_skipn. unfold Zn at 3. rewrite Nat2Z.id.
  reflexivity.
Qed.


Ltac rules_bytes := rewrite ?int_to_bytes_ok, ?int_from_bytes_ok, ?xor_bytes_ok, ?elem_ok.
Ltac rules_spec ::= rules_bytes.

(** ** Tags *)
Lemma tag_aux_ok : EB Restricted_tag_aux = R.tag_aux.
Proof.
  unfold Restricted_tag_aux, Restricted_tag_prefix. push.
  reflexivity.
Qed.

Lemma tag_nonce_ok : EB Restricted_tag_nonce = R.tag_nonce.
Proof.
  unfold Restricted_tag_nonce, Restricted_tag_prefix. push.
  reflexivity.
Qed.

Lemma tag_challenge_ok : EB Restricted_tag_challenge = R.tag_challenge.
Proof.
  unfold Restricted_tag_challenge, Restricted_tag_prefix. push.
  reflexivity.
Qed.


Ltac rules_tags := rewrite ?tag_aux_ok, ?tag_nonce_ok, ?tag_challenge_ok.
Ltac rules_spec ::= rules_bytes; rules_tags.

(** From here on nothing needs to compute with Lean's unary numbers, and
    unification must never try to: keep the arithmetic sealed. *)
#[global] Opaque Lean.double Nat_add Nat_mul Nat_sub Nat_pow Nat_div Nat_mod Nat_modCore
  Nat_shiftLeft Nat_shiftRight Nat_bitwise Nat_log2 Nat_pred Nat_beq Nat_ble
  Int_add Int_mul Int_sub Int_neg Int_emod Int_pow Int_toNat Int_natAbs Int_subNatNat
  Int_negOfNat
  Restricted_int_to_bytes Restricted_int_from_bytes Restricted_xor_bytes Restricted_elem
  Restricted_tag_prefix Restricted_tag_aux Restricted_tag_nonce
  Restricted_tag_challenge
  R.int_to_bytes R.int_from_bytes R.xor_bytes R.elem R.tag_aux R.tag_nonce R.tag_challenge R.range.
