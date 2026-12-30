(** Field and curve arithmetic: [mod_p], [pow_mod_p], [inv_mod_p],
    [point_add], [point_mul]. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits IntLemmas ListLemmas Bytes
  Sha256Equiv.

Abbreviation LPoint := Restricted_Point.

(** The embedding of a point. *)
Definition EP (P : LPoint) : R.Point :=
  match P with
  | Restricted_Point_infinity => R.infinity
  | Restricted_Point_affine x y => R.affine (Zn x) (Zn y)
  end.

Lemma EP_inj P Q : EP P = EP Q -> P = Q.
Proof.
  destruct P as [|x1 y1], Q as [|x2 y2]; cbn; intros H; try discriminate; [reflexivity|].
  injection H as H1 H2. apply Zn_inj in H1, H2. subst. reflexivity.
Qed.

Lemma EP_affine x y : EP (Restricted_Point_affine x y) = R.affine (Zn x) (Zn y).
Proof. reflexivity. Qed.

Lemma EP_infinity : EP Restricted_Point_infinity = R.infinity.
Proof. reflexivity. Qed.

Lemma point_eqb_true P Q : R.point_eqb P Q = true <-> P = Q.
Proof.
  destruct P as [|x1 y1], Q as [|x2 y2]; cbn; split; intros H; try discriminate;
    try reflexivity.
  - apply andb_true_iff in H as [H1 H2]. apply Z.eqb_eq in H1, H2. subst. reflexivity.
  - injection H as -> ->. rewrite !Z.eqb_refl. reflexivity.
Qed.

Lemma decb_eqPoint P Q :
  decb (Restricted_instDecidableEqPoint P Q) = R.point_eqb (EP P) (EP Q).
Proof.
  apply (decb_eq _ _ (P = Q)); [apply exposed_eq|].
  rewrite point_eqb_true. split; [apply EP_inj | congruence].
Qed.

(** Turn every [decb] of an instance into the boolean it computes. *)
Ltac decbs :=
  cbv beta delta [Ne GE_ge_inst1 GT_gt_inst1];
  repeat (progress rewrite ?decb_and, ?decb_or, ?decb_not, ?decb_instDecidableEqNat,
            ?decb_Nat_decEq, ?decb_Nat_decLe, ?decb_Nat_decLt, ?decb_eqBool, ?decb_eqPoint).

(** ** Constants *)
Lemma p_pos : 2 < R.p.
Proof. now vm_compute. Qed.

Lemma p_ok : Zn Restricted_p = R.p.
Proof.
  unfold Restricted_p, R.p. push. apply Z.max_r. now vm_compute.
Qed.

Lemma n_ok : Zn Restricted_n = R.n.
Proof. unfold Restricted_n. push. reflexivity. Qed.

Lemma b_ok : Zn Restricted_b = R.b.
Proof. unfold Restricted_b. push. reflexivity. Qed.

Lemma G_ok : EP Restricted_G = R.G.
Proof. unfold Restricted_G. rewrite EP_affine. push. reflexivity. Qed.

(** ** Sealing [p]

    [p] is 2^521 - 1 in unary, and the fuel of the well-founded recursions
    [pow_mod_p] and [inv_mod_p] is their exponent. *)
Definition Lp_sig : { q : LNat | q = Restricted_p }.
Proof. exists Restricted_p. reflexivity. Qed.
Definition Lp : LNat := proj1_sig Lp_sig.
Lemma Lp_eq : Restricted_p = Lp.
Proof. symmetry. exact (proj2_sig Lp_sig). Qed.
Lemma Lp_ok : Zn Lp = R.p.
Proof. rewrite <- Lp_eq. apply p_ok. Qed.

Ltac seal ::=
  seal_sha;
  repeat match goal with
    | |- context [Restricted_p] => rewrite Lp_eq
    end.

Ltac rules_const := rewrite ?Lp_ok, ?n_ok, ?b_ok, ?G_ok, ?EP_affine, ?EP_infinity.
Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha; rules_const.
#[global] Opaque Restricted_p Restricted_n Restricted_b Restricted_G
  R.p R.n R.b R.G.

(** ** Field arithmetic *)
Lemma mod_p_ok z : Zn (Restricted_mod_p z) = Zi z mod R.p.
Proof.
  pose proof p_pos. unfold Restricted_mod_p. seal.
  rewrite Zn_toNat, Zi_mod; rewrite Zi_cast, Lp_ok; [|lia].
  apply Z.max_r. apply Z.mod_pos_bound. lia.
Qed.

Lemma Zpos_xI_div q : Zpos q~1 / 2 = Zpos q.
Proof. symmetry. apply Z.div_unique with (r := 1); lia. Qed.
Lemma Zpos_xI_mod q : Zpos q~1 mod 2 = 1.
Proof. symmetry. apply Z.mod_unique with (q := Zpos q); lia. Qed.
Lemma Zpos_xO_div q : Zpos q~0 / 2 = Zpos q.
Proof. symmetry. apply Z.div_unique with (r := 0); lia. Qed.
Lemma Zpos_xO_mod q : Zpos q~0 mod 2 = 0.
Proof. symmetry. apply Z.mod_unique with (q := Zpos q); lia. Qed.

(** The Rocq specification recurses on the binary representation; this is
    the same recursion in the form the restricted form writes it. *)
Lemma pow_mod_p_step x e :
  0 < e ->
  R.pow_mod_p x e =
    if e mod 2 =? 1 then R.pow_mod_p x (e / 2) ^ 2 * x mod R.p
    else R.pow_mod_p x (e / 2) ^ 2 mod R.p.
Proof.
  intros He. destruct e as [|q|q]; try lia. destruct q as [q|q|].
  - rewrite Zpos_xI_div, Zpos_xI_mod. reflexivity.
  - rewrite Zpos_xO_div, Zpos_xO_mod. reflexivity.
  - change (x mod R.p = 1 ^ 2 * x mod R.p). rewrite Z.pow_1_l, Z.mul_1_l by lia. reflexivity.
Qed.

Lemma pow_mod_p_range x e : 0 <= R.pow_mod_p x e < R.p.
Proof.
  pose proof p_pos. destruct e as [|q|q]; cbn [R.pow_mod_p]; try lia.
  destruct q; cbn [R.pow_mod_pos]; apply Z.mod_pos_bound; lia.
Qed.

Lemma pow_mod_p_ok x e :
  Zn (Restricted_pow_mod_p x e) = R.pow_mod_p (Zn x) (Zn e).
Proof.
  unfold Restricted_pow_mod_p. seal.
  apply (WF_fix_rel Zn (fun a => a) _ (fun e => R.pow_mod_p (Zn x) (Zn e))).
  clear e. intros e rec IH.
  apply dite_elim; intros h Hd; rewrite decb_instDecidableEqNat, Zn_0 in Hd.
  - apply Z.eqb_eq in Hd. rewrite Hd. reflexivity.
  - apply Z.eqb_neq in Hd. cbv zeta.
    rewrite dite_decb, decb_instDecidableEqNat, (apply_if Zn). push. rewrite IH. push.
    rewrite (pow_mod_p_step (Zn x) (Zn e)) by zlia. reflexivity.
Qed.

Definition Lpow_sig : { f : LNat -> LNat -> LNat | f = Restricted_pow_mod_p }.
Proof. exists Restricted_pow_mod_p. reflexivity. Qed.
Definition Lpow : LNat -> LNat -> LNat := proj1_sig Lpow_sig.
Lemma Lpow_eq : Restricted_pow_mod_p = Lpow.
Proof. symmetry. exact (proj2_sig Lpow_sig). Qed.
Lemma Lpow_ok x e : Zn (Lpow x e) = R.pow_mod_p (Zn x) (Zn e).
Proof. rewrite <- Lpow_eq. apply pow_mod_p_ok. Qed.

Ltac seal ::=
  seal_sha;
  repeat match goal with
    | |- context [Restricted_p] => rewrite Lp_eq
    | |- context [Restricted_pow_mod_p] => rewrite Lpow_eq
    end.

Lemma inv_mod_p_ok z : Zn (Restricted_inv_mod_p z) = R.inv_mod_p (Zi z).
Proof.
  pose proof p_pos. unfold Restricted_inv_mod_p, R.inv_mod_p. seal.
  rewrite Lpow_ok, mod_p_ok, Zn_sub, Lp_ok. Zn_literals. rewrite Z.max_r by lia.
  reflexivity.
Qed.

Definition Linv_sig : { f : LInt -> LNat | f = Restricted_inv_mod_p }.
Proof. exists Restricted_inv_mod_p. reflexivity. Qed.
Definition Linv : LInt -> LNat := proj1_sig Linv_sig.
Lemma Linv_eq : Restricted_inv_mod_p = Linv.
Proof. symmetry. exact (proj2_sig Linv_sig). Qed.
Lemma Linv_ok z : Zn (Linv z) = R.inv_mod_p (Zi z).
Proof. rewrite <- Linv_eq. apply inv_mod_p_ok. Qed.

Ltac seal_curve :=
  repeat match goal with
    | |- context [Restricted_p] => rewrite Lp_eq
    | |- context [Restricted_pow_mod_p] => rewrite Lpow_eq
    | |- context [Restricted_inv_mod_p] => rewrite Linv_eq
    end.
Ltac seal ::= seal_sha; seal_curve.

Ltac rules_field := rewrite ?mod_p_ok, ?Lpow_ok, ?Linv_ok.
Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha; rules_const; rules_field.
#[global] Opaque Restricted_mod_p Restricted_pow_mod_p Restricted_inv_mod_p
  R.pow_mod_p R.inv_mod_p.

(** ** Point addition *)
Theorem point_add_ok P Q :
  EP (Restricted_point_add P Q) = R.point_add (EP P) (EP Q).
Proof.
  destruct P as [|x1 y1], Q as [|x2 y2]; try reflexivity.
  rewrite !EP_affine.
  cbv beta iota delta [Restricted_point_add Restricted_point_add_match_1
                         Restricted_Point_casesOn Restricted_Point_recl
                         R.point_add].
  seal.
  rewrite ite_decb. decbs. rewrite Zn_0.
  destruct ((Zn x1 =? Zn x2) && (negb (Zn y1 =? Zn y2) || (Zn y1 =? 0))); [reflexivity|].
  step_let Zi.
  - rewrite ite_decb, decb_instDecidableEqNat, (apply_if Zi). push. reflexivity.
  - step_let Zn.
    + push. reflexivity.
    + push. reflexivity.
Qed.

Lemma EP_add P Q :
  EP (HAdd_hAdd_inst7 LPoint LPoint LPoint (instHAdd_inst1 LPoint Restricted_instAddPoint) P Q)
  = R.point_add (EP P) (EP Q).
Proof. apply point_add_ok. Qed.

Ltac rules_curve := rules_const; rules_field; rewrite ?point_add_ok, ?EP_add.
Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha; rules_curve.
#[global] Opaque Restricted_point_add R.point_add.

(** ** Scalar multiplication *)
Lemma point_add_infinity_r P : R.point_add P R.infinity = P.
Proof. destruct P; reflexivity. Qed.

Lemma point_mul_step k P :
  0 < k ->
  R.point_mul k P =
    if k mod 2 =? 1 then R.point_add P (R.point_mul (k / 2) (R.point_add P P))
    else R.point_mul (k / 2) (R.point_add P P).
Proof.
  intros Hk. destruct k as [|q|q]; try lia. destruct q as [q|q|].
  - rewrite Zpos_xI_div, Zpos_xI_mod. reflexivity.
  - rewrite Zpos_xO_div, Zpos_xO_mod. reflexivity.
  - change (P = R.point_add P R.infinity). rewrite point_add_infinity_r. reflexivity.
Qed.

Theorem point_mul_ok k P :
  EP (Restricted_point_mul k P) = R.point_mul (Zn k) (EP P).
Proof.
  unfold Restricted_point_mul, Restricted_point_mul__unary.
  apply (WF_fix_rel EP _ _
           (fun q : PSigma LNat (fun _ => LPoint) =>
              R.point_mul (Zn (Imported.fst1 _ _ q)) (EP (Imported.snd1 _ _ q)))).
  clear k P. intros [k P] rec IH.
  cbv beta delta [PSigma_casesOn PSigma_recl] iota. cbn [Imported.fst1 Imported.snd1].
  apply dite_elim; intros h Hd; rewrite decb_instDecidableEqNat, Zn_0 in Hd.
  - apply Z.eqb_eq in Hd. rewrite Hd. reflexivity.
  - apply Z.eqb_neq in Hd.
    rewrite dite_decb, decb_instDecidableEqNat, (apply_if EP). push. rewrite !IH.
    cbn [Imported.fst1 Imported.snd1]. push.
    rewrite (point_mul_step (Zn k) (EP P)) by zlia. reflexivity.
Qed.

Ltac rules_curve ::= rules_const; rules_field; rewrite ?point_add_ok, ?EP_add, ?point_mul_ok.
#[global] Opaque Restricted_point_mul R.point_mul.
