(** Lean's integers against Rocq's [Z]. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits.

Abbreviation LInt := Imported.Int.

(** The embedding of Lean's [Int] into [Z]. *)
Definition Zi (i : LInt) : Z :=
  match i with
  | Int_ofNat n => Zn n
  | Int_negSucc n => - Zn n - 1
  end.

Abbreviation iadd := (HAdd_hAdd_inst7 LInt LInt LInt (instHAdd_inst1 LInt Int_instAdd)).
Abbreviation isub := (HSub_hSub_inst7 LInt LInt LInt (instHSub_inst1 LInt Int_instSub)).
Abbreviation imul := (HMul_hMul_inst7 LInt LInt LInt (instHMul_inst1 LInt Int_instMul)).
Abbreviation imod := (HMod_hMod_inst7 LInt LInt LInt (instHMod_inst1 LInt Int_instMod)).
Abbreviation ipow :=
  (HPow_hPow_inst7 LInt LNat LInt (instHPow_inst3 LInt LNat (instPowNat_inst1 LInt Int_instNatPow))).
Abbreviation icast := (Nat_cast_inst1 LInt instNatCastInt).

Lemma Zi_cast n : Zi (icast n) = Zn n.
Proof. reflexivity. Qed.

Lemma Zi_ofNat k : Zi (OfNat_ofNat_inst1 LInt k (instOfNat k)) = Zn k.
Proof. reflexivity. Qed.

Lemma Zi_subNatNat m n : Zi (Int_subNatNat m n) = Zn m - Zn n.
Proof.
  unfold Int_subNatNat. pose proof (Zn_sub n m) as H. revert H.
  destruct (nsub n m) as [|k]; intros H.
  - change (Zn (nsub m n) = Zn m - Zn n). rewrite Zn_sub. rewrite Zn_zero in H. lia.
  - change (- Zn k - 1 = Zn m - Zn n). rewrite Zn_succ in H. zlia.
Qed.

Lemma Zi_negOfNat n : Zi (Int_negOfNat n) = - Zn n.
Proof.
  destruct n as [|n].
  - reflexivity.
  - change (- Zn n - 1 = - Zn (Nat_succ n)). rewrite Zn_succ. lia.
Qed.

Lemma Zi_neg a : Zi (Int_neg a) = - Zi a.
Proof.
  destruct a as [n|n].
  - apply Zi_negOfNat.
  - change (Zn (Nat_succ n) = - (- Zn n - 1)). rewrite Zn_succ. lia.
Qed.

Lemma Zi_add a b : Zi (iadd a b) = Zi a + Zi b.
Proof.
  change (Zi (Int_add a b) = Zi a + Zi b).
  destruct a as [m|m], b as [n|n].
  - change (Zn (nadd m n) = Zn m + Zn n). apply Zn_add.
  - change (Zi (Int_subNatNat m (Nat_succ n)) = Zn m + (- Zn n - 1)).
    rewrite Zi_subNatNat, Zn_succ. lia.
  - change (Zi (Int_subNatNat n (Nat_succ m)) = (- Zn m - 1) + Zn n).
    rewrite Zi_subNatNat, Zn_succ. lia.
  - change (- Zn (Nat_succ (nadd m n)) - 1 = (- Zn m - 1) + (- Zn n - 1)).
    rewrite Zn_succ, Zn_add. lia.
Qed.

Lemma Zi_sub a b : Zi (isub a b) = Zi a - Zi b.
Proof.
  change (Zi (iadd a (Int_neg b)) = Zi a - Zi b). rewrite Zi_add, Zi_neg. lia.
Qed.

Lemma Zi_mul a b : Zi (imul a b) = Zi a * Zi b.
Proof.
  change (Zi (Int_mul a b) = Zi a * Zi b).
  destruct a as [m|m], b as [n|n].
  - change (Zn (nmul m n) = Zn m * Zn n). apply Zn_mul.
  - change (Zi (Int_negOfNat (nmul m (Nat_succ n))) = Zn m * (- Zn n - 1)).
    rewrite Zi_negOfNat, Zn_mul, Zn_succ. lia.
  - change (Zi (Int_negOfNat (nmul (Nat_succ m) n)) = (- Zn m - 1) * Zn n).
    rewrite Zi_negOfNat, Zn_mul, Zn_succ. lia.
  - change (Zn (nmul (Nat_succ m) (Nat_succ n)) = (- Zn m - 1) * (- Zn n - 1)).
    rewrite Zn_mul, !Zn_succ. lia.
Qed.

Lemma Zn_natAbs a : Zn (Int_natAbs a) = Z.abs (Zi a).
Proof.
  destruct a as [n|n].
  - change (Zn n = Z.abs (Zn n)). pose proof (Zn_nonneg n). lia.
  - change (Zn (Nat_succ n) = Z.abs (- Zn n - 1)). rewrite Zn_succ.
    pose proof (Zn_nonneg n). lia.
Qed.

Lemma Zi_pow a k : Zi (ipow a k) = Zi a ^ Zn k.
Proof.
  change (Zi (Int_pow a k) = Zi a ^ Zn k).
  destruct a as [m|m].
  - change (Zn (npow m k) = Zn m ^ Zn k). apply Zn_pow.
  - change (Zi (ite LInt _ (instDecidableEqNat (nmod k two) (OfNat_ofNat_inst1 LNat Nat_zero (instOfNatNat Nat_zero)))
                 (Int_ofNat (npow (Nat_succ m) k))
                 (Int_neg (Int_ofNat (npow (Nat_succ m) k)))) = (- Zn m - 1) ^ Zn k).
    rewrite ite_decb, decb_instDecidableEqNat, Zn_mod, Zn_two, Zn_0.
    replace (- Zn m - 1) with (- Zn (Nat_succ m)) by (rewrite Zn_succ; lia).
    pose proof (Zn_nonneg k) as Hk.
    rewrite Zmod_even.
    destruct (Z.even (Zn k)) eqn:E; cbn [Z.eqb].
    + rewrite Z.pow_opp_even by (apply Z.even_spec, E).
      change (Zn (npow (Nat_succ m) k) = Zn (Nat_succ m) ^ Zn k). apply Zn_pow.
    + rewrite Zi_neg. change (- Zn (npow (Nat_succ m) k) = (- Zn (Nat_succ m)) ^ Zn k).
      rewrite Zn_pow, Z.pow_opp_odd; [reflexivity|].
      apply Z.odd_spec. rewrite <- Z.negb_even, E. reflexivity.
Qed.

Lemma Zn_toNat a : Zn (Int_toNat a) = Z.max 0 (Zi a).
Proof.
  destruct a as [n|n].
  - change (Zn n = Z.max 0 (Zn n)). pose proof (Zn_nonneg n). lia.
  - change (0 = Z.max 0 (- Zn n - 1)). pose proof (Zn_nonneg n). lia.
Qed.

(** Lean's [%] on [Int] is the Euclidean remainder, which agrees with
    Rocq's [mod] for a positive modulus. *)
Lemma Zi_mod a b : 0 < Zi b -> Zi (imod a b) = Zi a mod Zi b.
Proof.
  intros Hb. change (Zi (Int_emod a b) = Zi a mod Zi b).
  assert (Habs : Zn (Int_natAbs b) = Zi b) by (rewrite Zn_natAbs; lia).
  destruct a as [m|m].
  - change (Zn (nmod m (Int_natAbs b)) = Zn m mod Zi b).
    rewrite Zn_mod, Habs. reflexivity.
  - change (Zi (Int_subNatNat (Int_natAbs b) (Nat_succ (nmod m (Int_natAbs b))))
            = (- Zn m - 1) mod Zi b).
    rewrite Zi_subNatNat, Zn_succ, Zn_mod, Habs.
    pose proof (Z.mod_pos_bound (Zn m) (Zi b) Hb) as Hr.
    pose proof (Z.div_mod (Zn m) (Zi b) ltac:(lia)) as Hdm.
    apply Z.mod_unique with (q := - (Zn m / Zi b) - 1); [lia|].
    rewrite Hdm at 1. ring.
Qed.
