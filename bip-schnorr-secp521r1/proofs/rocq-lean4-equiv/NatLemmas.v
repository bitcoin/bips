(** Lean's natural numbers (unary, after import) against Rocq's [Z]. *)
From LeanEquiv Require Import Prelude Logic.

Abbreviation LNat := Lean.Nat.

Definition val (x : LNat) : nat := nat_of_Nat x.

(** The embedding of Lean's [Nat] into [Z]. *)
Definition Zn (x : LNat) : Z := Z.of_nat (val x).

(** Its inverse on the non-negative integers. *)
Definition nZ (z : Z) : LNat := Nat_of_nat (Z.to_nat z).

Lemma Zn_nonneg x : 0 <= Zn x.
Proof. apply Nat2Z.is_nonneg. Qed.

(** [lia], knowing that embedded naturals are non-negative. *)
Ltac Zn_bounds :=
  repeat match goal with
    | |- context [Zn ?x] =>
        lazymatch goal with _ : 0 <= Zn x |- _ => fail | _ => idtac end;
        pose proof (Zn_nonneg x)
    | _ : context [Zn ?x] |- _ =>
        lazymatch goal with _ : 0 <= Zn x |- _ => fail | _ => idtac end;
        pose proof (Zn_nonneg x)
    end.
Ltac zlia := Zn_bounds; lia.

Lemma val_inj x y : val x = val y -> x = y.
Proof. intros H. rewrite <- (Nat2natid x), <- (Nat2natid y). f_equal; exact H. Qed.

Lemma Zn_inj x y : Zn x = Zn y -> x = y.
Proof. intros H. apply val_inj, Nat2Z.inj, H. Qed.

Lemma Zn_nZ z : 0 <= z -> Zn (nZ z) = z.
Proof. intros H. unfold Zn, nZ, val. rewrite nat2Natid. apply Z2Nat.id, H. Qed.

Lemma nZ_Zn x : nZ (Zn x) = x.
Proof. unfold Zn, nZ, val. rewrite Nat2Z.id. apply Nat2natid. Qed.

Lemma Zn_val x : Zn x = Z.of_nat (val x).
Proof. reflexivity. Qed.

Lemma Zn_zero : Zn Nat_zero = 0.
Proof. reflexivity. Qed.

Lemma val_succ x : val (Nat_succ x) = S (val x).
Proof. reflexivity. Qed.

Lemma Zn_succ x : Zn (Nat_succ x) = Z.succ (Zn x).
Proof. unfold Zn. rewrite val_succ. lia. Qed.

Lemma Zn_double x : Zn (Lean.double x) = Z.double (Zn x).
Proof.
  rewrite Z.double_spec. unfold Zn.
  induction x as [|x IH]; [reflexivity|].
  change (val (Lean.double (Nat_succ x))) with (S (S (val (Lean.double x)))).
  rewrite val_succ. lia.
Qed.

(** ** Literals

    The importer writes numerals up to 5000 in unary and larger ones as
    chains of [Lean.double] and [Nat_succ]. *)
Lemma Zn_lit_succ x v : Zn x = v -> Zn (Nat_succ x) = Z.succ v.
Proof. intros <-. apply Zn_succ. Qed.

Lemma Zn_lit_double x v : Zn x = v -> Zn (Lean.double x) = Z.double v.
Proof. intros <-. apply Zn_double. Qed.

(** A Lean numeral, as elaborated: [lit 8%Nat] is Lean's [(8 : Nat)]. *)
Abbreviation lit k := (OfNat_ofNat_inst1 LNat k (instOfNatNat k)).

Lemma Zn_ofNat k : Zn (lit k) = Zn k.
Proof. reflexivity. Qed.

(** [Zn k = ?v] for a closed numeral [k]. *)
(** (The matching has to be syntactic: unification would happily unfold
    [Lean.double] on a numeral with hundreds of digits.) *)
Ltac Zn_numeral :=
  repeat lazymatch goal with
    | |- Zn (Nat_succ _) = _ => refine (Zn_lit_succ _ _ _)
    | |- Zn (Lean.double _) = _ => refine (Zn_lit_double _ _ _)
    end;
  exact Zn_zero.

(** The value of a closed numeral, as a (normalised) [Z]. *)
Ltac numeral_value k :=
  let rec go k :=
    lazymatch k with
    | Nat_zero => constr:(0)
    | Nat_succ ?k' => let v := go k' in constr:(Z.succ v)
    | Lean.double ?k' => let v := go k' in constr:(Z.double v)
    end in
  let v := go k in
  let v' := eval vm_compute in v in v'.

Ltac prove_numeral :=
  lazymatch goal with
  | |- Zn ?k = ?v =>
      refine (eq_trans (y := _) _ _); [Zn_numeral | vm_compute; reflexivity]
  end.

(** Replace every [Zn] of a literal in the goal by its value. *)
Ltac Zn_literals :=
  rewrite ?Zn_ofNat;
  repeat match goal with
    | |- context [Zn ?k] =>
        let v := numeral_value k in
        let H := fresh in
        assert (H : Zn k = v) by prove_numeral;
        rewrite !H; clear H
    end.

(** ** Arithmetic *)
Lemma val_add x y : val (Nat_add x y) = (val x + val y)%nat.
Proof.
  induction y as [|y IH].
  - change (val x = (val x + 0)%nat). lia.
  - change (S (val (Nat_add x y)) = (val x + S (val y))%nat). lia.
Qed.

Lemma val_mul x y : val (Nat_mul x y) = (val x * val y)%nat.
Proof.
  induction y as [|y IH].
  - change (0%nat = (val x * 0)%nat). lia.
  - change (val (Nat_add (Nat_mul x y) x) = (val x * S (val y))%nat).
    rewrite val_add. lia.
Qed.

Lemma val_pow x y : val (Nat_pow x y) = (val x ^ val y)%nat.
Proof.
  induction y as [|y IH].
  - reflexivity.
  - change (val (Nat_mul (Nat_pow x y) x) = (val x ^ S (val y))%nat).
    rewrite val_mul, IH. cbn. lia.
Qed.

Lemma val_pred x : val (Nat_pred x) = Nat.pred (val x).
Proof. destruct x; reflexivity. Qed.

Lemma val_sub x y : val (Nat_sub x y) = (val x - val y)%nat.
Proof.
  induction y as [|y IH].
  - change (val x = (val x - 0)%nat). lia.
  - change (val (Nat_pred (Nat_sub x y)) = (val x - S (val y))%nat).
    rewrite val_pred, IH. lia.
Qed.

Abbreviation nadd := (HAdd_hAdd_inst7 LNat LNat LNat (instHAdd_inst1 LNat instAddNat)).
Abbreviation nmul := (HMul_hMul_inst7 LNat LNat LNat (instHMul_inst1 LNat instMulNat)).
Abbreviation nsub := (HSub_hSub_inst7 LNat LNat LNat (instHSub_inst1 LNat instSubNat)).
Abbreviation ndiv := (HDiv_hDiv_inst7 LNat LNat LNat (instHDiv_inst1 LNat Nat_instDiv)).
Abbreviation nmod := (HMod_hMod_inst7 LNat LNat LNat (instHMod_inst1 LNat Nat_instMod)).
Abbreviation npow :=
  (HPow_hPow_inst7 LNat LNat LNat (instHPow_inst3 LNat LNat (instPowNat_inst1 LNat instNatPowNat))).

Lemma Zn_add x y : Zn (nadd x y) = Zn x + Zn y.
Proof. change (Zn (Nat_add x y) = Zn x + Zn y). unfold Zn. rewrite val_add. lia. Qed.

Lemma Zn_mul x y : Zn (nmul x y) = Zn x * Zn y.
Proof. change (Zn (Nat_mul x y) = Zn x * Zn y). unfold Zn. rewrite val_mul. lia. Qed.

Lemma Zn_pow x y : Zn (npow x y) = Zn x ^ Zn y.
Proof.
  change (Zn (Nat_pow x y) = Zn x ^ Zn y). unfold Zn. rewrite val_pow.
  rewrite Nat2Z.inj_pow. reflexivity.
Qed.

(** Lean's subtraction is truncated. *)
Lemma Zn_sub x y : Zn (nsub x y) = Z.max 0 (Zn x - Zn y).
Proof. change (Zn (Nat_sub x y) = Z.max 0 (Zn x - Zn y)). unfold Zn. rewrite val_sub. lia. Qed.

Lemma Zn_sub_le x y : Zn y <= Zn x -> Zn (nsub x y) = Zn x - Zn y.
Proof. intros H. rewrite Zn_sub. lia. Qed.

(** ** Order and equality *)
Lemma exposed_le x y : Exposed (Nat_le x y) (val x <= val y)%nat.
Proof. split; [apply Nat_le_nat_le' | apply nat_le_Nat_le]. Qed.

Lemma exposed_Zle x y : Exposed (Nat_le x y) (Zn x <= Zn y).
Proof. apply (exposed_iff _ (val x <= val y)%nat); [unfold Zn; lia | apply exposed_le]. Qed.

Lemma exposed_Zlt x y : Exposed (Nat_le (Nat_succ x) y) (Zn x < Zn y).
Proof.
  apply (exposed_iff _ (Zn (Nat_succ x) <= Zn y)); [rewrite Zn_succ; lia | apply exposed_Zle].
Qed.

Lemma decb_Nat_decLe x y : decb (Nat_decLe x y) = (Zn x <=? Zn y).
Proof. apply (decb_eq _ _ (Zn x <= Zn y)); [apply exposed_Zle | apply Z.leb_le]. Qed.

Lemma decb_Nat_decLt x y : decb (Nat_decLt x y) = (Zn x <? Zn y).
Proof. apply (decb_eq _ _ (Zn x < Zn y)); [apply exposed_Zlt | apply Z.ltb_lt]. Qed.

Lemma exposed_Zeq (x y : LNat) : Exposed (Lean.eq x y) (Zn x = Zn y).
Proof.
  apply (exposed_iff _ (x = y)); [|apply exposed_eq].
  split; [congruence | apply Zn_inj].
Qed.

Lemma decb_Nat_decEq x y : decb (Nat_decEq x y) = (Zn x =? Zn y).
Proof. apply (decb_eq _ _ (Zn x = Zn y)); [apply exposed_Zeq | apply Z.eqb_eq]. Qed.

Lemma decb_instDecidableEqNat x y : decb (instDecidableEqNat x y) = (Zn x =? Zn y).
Proof. apply decb_Nat_decEq. Qed.

(** ** Division and remainder *)
Lemma val_div_go y hy fuel : forall x hfuel,
  val (Nat_div_go y hy fuel x hfuel) = (val x / val y)%nat.
Proof.
  assert (Hy : (0 < val y)%nat) by (apply (exposed_le (Nat_succ Nat_zero) y), hy).
  induction fuel as [|fuel IH]; intros x hfuel.
  - exfalso. apply (exposed_le (Nat_succ x) Nat_zero) in hfuel. cbn in hfuel. lia.
  - change (val (dite LNat (Nat_le y x) (Nat_decLe y x)
              (fun h => Nat_succ (Nat_div_go y hy fuel (Nat_sub x y)
                                    (Nat_div_rec_fuel_lemma x y fuel hy h hfuel)))
              (fun _ => Nat_zero)) = (val x / val y)%nat).
    apply dite_elim; intros h Hd; rewrite decb_Nat_decLe in Hd; unfold Zn in Hd.
    + apply Z.leb_le in Hd. rewrite val_succ, IH, val_sub.
      transitivity ((val x - val y + 1 * val y) / val y)%nat;
        [rewrite Nat.div_add by lia; lia | f_equal; lia].
    + apply Z.leb_gt in Hd. symmetry. apply Nat.div_small. lia.
Qed.

Lemma val_div x y : val (Nat_div x y) = (val x / val y)%nat.
Proof.
  unfold Nat_div. apply dite_elim; intros h Hd; rewrite decb_Nat_decLt in Hd.
  - apply val_div_go.
  - apply Z.ltb_ge in Hd. change (Zn (OfNat_ofNat_inst1 LNat Nat_zero (instOfNatNat Nat_zero))) with 0 in Hd.
    pose proof (Zn_nonneg y). assert (val y = 0%nat) as -> by (unfold Zn in *; lia).
    reflexivity.
Qed.

Lemma val_modCore_go y hy fuel : forall x hfuel,
  val (Nat_modCore_go y hy fuel x hfuel) = (val x mod val y)%nat.
Proof.
  assert (Hy : (0 < val y)%nat) by (apply (exposed_le (Nat_succ Nat_zero) y), hy).
  induction fuel as [|fuel IH]; intros x hfuel.
  - exfalso. apply (exposed_le (Nat_succ x) Nat_zero) in hfuel. cbn in hfuel. lia.
  - change (val (dite LNat (Nat_le y x) (Nat_decLe y x)
              (fun h => Nat_modCore_go y hy fuel (Nat_sub x y)
                          (Nat_div_rec_fuel_lemma x y fuel hy h hfuel))
              (fun _ => x)) = (val x mod val y)%nat).
    apply dite_elim; intros h Hd; rewrite decb_Nat_decLe in Hd; unfold Zn in Hd.
    + apply Z.leb_le in Hd. rewrite IH, val_sub.
      transitivity ((val x - val y + 1 * val y) mod val y)%nat;
        [symmetry; apply Nat.Div0.mod_add | f_equal; lia].
    + apply Z.leb_gt in Hd. symmetry. apply Nat.mod_small. lia.
Qed.

Lemma val_modCore x y : val (Nat_modCore x y) = (val x mod val y)%nat.
Proof.
  unfold Nat_modCore. apply dite_elim; intros h Hd; rewrite decb_Nat_decLt in Hd.
  - apply val_modCore_go.
  - apply Z.ltb_ge in Hd. change (Zn (OfNat_ofNat_inst1 LNat Nat_zero (instOfNatNat Nat_zero))) with 0 in Hd.
    pose proof (Zn_nonneg y). assert (val y = 0%nat) as -> by (unfold Zn in *; lia).
    reflexivity.
Qed.

Lemma val_mod x y : val (Nat_mod x y) = (val x mod val y)%nat.
Proof.
  destruct x as [|x].
  - change (0%nat = (0 mod val y)%nat). symmetry. apply Nat.Div0.mod_0_l.
  - change (val (ite LNat (Nat_le y (Nat_succ x)) (Nat_decLe y (Nat_succ x))
                   (Nat_modCore (Nat_succ x) y) (Nat_succ x)) = (val (Nat_succ x) mod val y)%nat).
    rewrite ite_decb, decb_Nat_decLe. unfold Zn.
    destruct (Z.leb_spec (Z.of_nat (val y)) (Z.of_nat (val (Nat_succ x)))).
    + apply val_modCore.
    + symmetry. apply Nat.mod_small. lia.
Qed.

Lemma Zn_div x y : Zn (ndiv x y) = Zn x / Zn y.
Proof.
  change (Zn (Nat_div x y) = Zn x / Zn y). unfold Zn. rewrite val_div.
  apply Nat2Z.inj_div.
Qed.

Lemma Zn_mod x y : Zn (nmod x y) = Zn x mod Zn y.
Proof.
  change (Zn (Nat_mod x y) = Zn x mod Zn y). unfold Zn. rewrite val_mod.
  apply Nat2Z.inj_mod.
Qed.
