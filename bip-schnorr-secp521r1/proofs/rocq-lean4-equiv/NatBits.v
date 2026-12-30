(** Shifts, well-founded recursion on Lean's [Nat], bitwise operations and
    the binary logarithm. *)
From LeanEquiv Require Import Prelude Logic NatLemmas.

Abbreviation nshr :=
  (HShiftRight_hShiftRight_inst7 LNat LNat LNat
     (instHShiftRightOfShiftRight_inst1 LNat Nat_instShiftRight)).
Abbreviation nshl :=
  (HShiftLeft_hShiftLeft_inst7 LNat LNat LNat
     (instHShiftLeftOfShiftLeft_inst1 LNat Nat_instShiftLeft)).
Abbreviation nand :=
  (HAnd_hAnd_inst7 LNat LNat LNat (instHAndOfAndOp_inst1 LNat Nat_instAndOp)).
Abbreviation nxor :=
  (HXor_hXor_inst7 LNat LNat LNat (instHXorOfXorOp_inst1 LNat Nat_instXorOp)).
Abbreviation nor :=
  (HOr_hOr_inst7 LNat LNat LNat (instHOrOfOrOp_inst1 LNat Nat_instOrOp)).
Abbreviation two := (OfNat_ofNat_inst1 LNat (Nat_succ (Nat_succ Nat_zero)) (instOfNatNat (Nat_succ (Nat_succ Nat_zero)))).

Lemma Zn_two : Zn two = 2.
Proof. reflexivity. Qed.

Lemma Zn_0 : Zn (OfNat_ofNat_inst1 LNat Nat_zero (instOfNatNat Nat_zero)) = 0.
Proof. reflexivity. Qed.

Lemma Zn_1 :
  Zn (OfNat_ofNat_inst1 LNat (Nat_succ Nat_zero) (instOfNatNat (Nat_succ Nat_zero))) = 1.
Proof. reflexivity. Qed.

Lemma Zn_shiftRight x k : Zn (Nat_shiftRight x k) = Z.shiftr (Zn x) (Zn k).
Proof.
  rewrite Z.shiftr_div_pow2 by apply Zn_nonneg.
  induction k as [|k IH].
  - change (Zn x = Zn x / 2 ^ 0). rewrite Z.div_1_r. reflexivity.
  - change (Zn (ndiv (Nat_shiftRight x k) two) = Zn x / 2 ^ Zn (Nat_succ k)).
    rewrite Zn_div, IH, Zn_two, Zn_succ, Z.pow_succ_r by apply Zn_nonneg.
    rewrite Z.div_div by (pose proof (Zn_nonneg k); lia).
    f_equal; lia.
Qed.

Lemma Zn_shr x k : Zn (nshr x k) = Z.shiftr (Zn x) (Zn k).
Proof. apply Zn_shiftRight. Qed.

Lemma Zn_shiftLeft x k : Zn (Nat_shiftLeft x k) = Z.shiftl (Zn x) (Zn k).
Proof.
  rewrite Z.shiftl_mul_pow2 by apply Zn_nonneg.
  revert x; induction k as [|k IH]; intros x.
  - change (Zn x = Zn x * 2 ^ 0). lia.
  - change (Zn (Nat_shiftLeft (nmul two x) k) = Zn x * 2 ^ Zn (Nat_succ k)).
    rewrite IH, Zn_mul, Zn_two, Zn_succ, Z.pow_succ_r by apply Zn_nonneg. lia.
Qed.

Lemma Zn_shl x k : Zn (nshl x k) = Z.shiftl (Zn x) (Zn k).
Proof. apply Zn_shiftLeft. Qed.

(** ** Well-founded recursion on a [Nat]-valued measure

    Lean compiles such definitions to [WellFounded.Nat.fix], which runs on
    fuel; here is its unfolding principle, relative to an embedding [ER] of
    the result type and a function [g] that the recursion is to compute. *)
Lemma WF_fix_rel {A R R' : Type} (ER : R -> R') (h : A -> LNat)
    (F : forall x : A,
        (forall y : A,
            InvImage A LNat (fun a b => LT_lt_inst1 LNat instLTNat a b) h y x -> R) -> R)
    (g : A -> R') :
  (forall x rec, (forall y hy, ER (rec y hy) = g y) -> ER (F x rec) = g x) ->
  forall x, ER (WellFounded_Nat_fix A (fun _ => R) h F x) = g x.
Proof.
  intros HF x. unfold WellFounded_Nat_fix.
  generalize (WellFounded_Nat_fix__proof_2 A h x).
  generalize (WellFounded_Nat_eager (nadd (h x) (OfNat_ofNat_inst1 LNat (Nat_succ Nat_zero) (instOfNatNat (Nat_succ Nat_zero))))).
  intros fuel; revert x; induction fuel as [|fuel IH]; intros x hfuel.
  - exfalso. apply (exposed_le (Nat_succ (h x)) Nat_zero) in hfuel. cbn in hfuel. lia.
  - change (ER (F x (fun y hy =>
              WellFounded_Nat_fix_go A (fun _ => R) h F fuel y
                (WellFounded_Nat_fix__proof_1 A h fuel x hfuel y hy))) = g x).
    apply HF. intros y hy. apply IH.
Qed.

(** ** Bitwise operations *)
Section Bitwise.
  Variable zf : Z -> Z -> Z.
  Variable bf : bool -> bool -> bool.
  Variable bf_ff : bf false false = false.
  Variable zf_spec : forall a b i, 0 <= i ->
    Z.testbit (zf a b) i = bf (Z.testbit a i) (Z.testbit b i).

  Lemma zf_0_l m : zf 0 m = if bf false true then m else 0.
  Proof.
    apply Z.bits_inj'; intros i Hi. rewrite zf_spec, Z.bits_0 by assumption.
    destruct (bf false true) eqn:E; [|rewrite Z.bits_0];
      destruct (Z.testbit m i); congruence.
  Qed.

  Lemma zf_0_r n : zf n 0 = if bf true false then n else 0.
  Proof.
    apply Z.bits_inj'; intros i Hi. rewrite zf_spec, Z.bits_0 by assumption.
    destruct (bf true false) eqn:E; [|rewrite Z.bits_0];
      destruct (Z.testbit n i); congruence.
  Qed.

  Lemma zf_step n m :
    zf n m = 2 * zf (n / 2) (m / 2) + Z.b2z (bf (n mod 2 =? 1) (m mod 2 =? 1)).
  Proof.
    assert (Hodd : forall a, (a mod 2 =? 1) = Z.odd a).
    { intros a. rewrite Zmod_odd. destruct (Z.odd a); reflexivity. }
    apply Z.bits_inj'; intros i Hi. rewrite zf_spec by assumption.
    destruct (Z.eq_dec i 0) as [->|Hne].
    - rewrite Z.testbit_0_r, !Z.bit0_odd, !Hodd. reflexivity.
    - replace i with (Z.succ (i - 1)) by lia.
      rewrite Z.testbit_succ_r, zf_spec by lia.
      rewrite !Z.div2_bits by lia. reflexivity.
  Qed.

  Variable f : LBool -> LBool -> LBool.
  Variable f_spec : forall a b, Ebool (f a b) = bf (Ebool a) (Ebool b).

  Lemma Zn_bitwise n m : Zn (Nat_bitwise f n m) = zf (Zn n) (Zn m).
  Proof.
    unfold Nat_bitwise, Nat_bitwise__unary.
    apply (WF_fix_rel Zn _ _
             (fun p : PSigma LNat (fun _ => LNat) =>
                zf (Zn (Imported.fst1 _ _ p)) (Zn (Imported.snd1 _ _ p)))).
    clear n m. intros [n m] rec IH.
    cbv beta delta [PSigma_casesOn PSigma_recl] iota. cbn [Imported.fst1 Imported.snd1].
    apply dite_elim; intros h1 Hd1; rewrite decb_instDecidableEqNat, Zn_0 in Hd1.
    - apply Z.eqb_eq in Hd1. rewrite Hd1, zf_0_l, dite_decb, decb_eqBool, f_spec.
      cbn [Ebool]. destruct (bf false true); reflexivity.
    - apply dite_elim; intros h2 Hd2; rewrite decb_instDecidableEqNat, Zn_0 in Hd2.
      + apply Z.eqb_eq in Hd2. rewrite Hd2, zf_0_r, dite_decb, decb_eqBool, f_spec.
        cbn [Ebool]. destruct (bf true false); reflexivity.
      + cbv zeta. rewrite dite_decb, decb_eqBool, f_spec, !Ebool_decide.
        rewrite !decb_instDecidableEqNat, !Zn_mod, Zn_1, Zn_two.
        rewrite (zf_step (Zn n) (Zn m)).
        destruct (bf (Zn n mod 2 =? 1) (Zn m mod 2 =? 1)); cbn [Bool.eqb Ebool Z.b2z]; rewrite ?Zn_add, IH;
          cbn [Imported.fst1 Imported.snd1]; rewrite !Zn_div, Zn_two, ?Zn_1; lia.
  Qed.
End Bitwise.

Lemma Zn_and x y : Zn (nand x y) = Z.land (Zn x) (Zn y).
Proof.
  change (Zn (Nat_bitwise Bool_and x y) = Z.land (Zn x) (Zn y)).
  apply (Zn_bitwise Z.land andb); [reflexivity | intros; apply Z.land_spec |].
  intros [] []; reflexivity.
Qed.

Lemma Zn_or x y : Zn (nor x y) = Z.lor (Zn x) (Zn y).
Proof.
  change (Zn (Nat_bitwise Bool_or x y) = Z.lor (Zn x) (Zn y)).
  apply (Zn_bitwise Z.lor orb); [reflexivity | intros; apply Z.lor_spec |].
  intros [] []; reflexivity.
Qed.

Lemma Zn_xor x y : Zn (nxor x y) = Z.lxor (Zn x) (Zn y).
Proof.
  change (Zn (Nat_bitwise (bne_inst1 LBool (instBEqOfDecidableEq_inst1 LBool instDecidableEqBool)) x y)
          = Z.lxor (Zn x) (Zn y)).
  apply (Zn_bitwise Z.lxor xorb); [reflexivity | intros; apply Z.lxor_spec |].
  intros [] []; reflexivity.
Qed.

(** ** Binary logarithm *)
Lemma Ebool_ble a : forall b, Ebool (Nat_ble a b) = (Zn a <=? Zn b).
Proof.
  induction a as [|a IH]; intros [|b]; try reflexivity.
  change (Ebool (Nat_ble a b) = (Zn (Nat_succ a) <=? Zn (Nat_succ b))).
  rewrite IH, !Zn_succ. destruct (Z.leb_spec (Zn a) (Zn b)); symmetry;
    [apply Z.leb_le | apply Z.leb_gt]; lia.
Qed.

Lemma Zn_log2 x : Zn (Nat_log2 x) = Z.log2 (Zn x).
Proof.
  unfold Nat_log2.
  assert (H : forall fuel n, Zn n <= Zn fuel ->
            Zn (Nat_recl (fun _ => LNat -> LNat) (fun _ => Nat_zero)
                  (fun _ ih n0 =>
                     Bool_recl (fun _ => LNat) Nat_zero (Nat_succ (ih (Nat_div n0 (Nat_succ (Nat_succ Nat_zero)))))
                       (Nat_ble (Nat_succ (Nat_succ Nat_zero)) n0)) fuel n) = Z.log2 (Zn n)).
  { induction fuel as [|fuel IH]; intros n Hn.
    - pose proof (Zn_nonneg n). rewrite Zn_zero in Hn.
      replace (Zn n) with 0 by lia. reflexivity.
    - cbn [Nat_recl].
      pose proof (Ebool_ble (Nat_succ (Nat_succ Nat_zero)) n) as Hb.
      change (Zn (Nat_succ (Nat_succ Nat_zero))) with 2 in Hb.
      pose proof (Zn_nonneg n) as Hn0.
      destruct (Nat_ble (Nat_succ (Nat_succ Nat_zero)) n); cbn [Ebool] in Hb; cbn [Bool_recl].
      + symmetry in Hb. apply Z.leb_gt in Hb.
        assert (Zn n = 0 \/ Zn n = 1) as [-> | ->] by lia; reflexivity.
      + symmetry in Hb. apply Z.leb_le in Hb. rewrite Zn_succ in Hn |- *.
        change (Nat_div n (Nat_succ (Nat_succ Nat_zero))) with (ndiv n two).
        rewrite IH; rewrite Zn_div, Zn_two.
        * pose proof (Z.div_mod (Zn n) 2 ltac:(lia)) as Hdm.
          pose proof (Z.mod_pos_bound (Zn n) 2 ltac:(lia)) as Hm.
          assert (Hq : 0 < Zn n / 2) by (apply Z.div_str_pos; lia).
          destruct (Z.eq_dec (Zn n mod 2) 0) as [E|E].
          -- rewrite Hdm at 2. rewrite E, Z.add_0_r, Z.log2_double by lia. reflexivity.
          -- rewrite Hdm at 2. replace (Zn n mod 2) with 1 by lia.
             rewrite Z.log2_succ_double by lia. reflexivity.
        * apply Z.lt_succ_r. apply Z.lt_le_trans with (Zn n); [|lia].
          apply Z.div_lt_upper_bound; lia. }
  apply H. lia.
Qed.
