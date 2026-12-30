(** Key generation, verification, signing and batch verification. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits IntLemmas ListLemmas Bytes
  Sha256Equiv CurveEquiv EncodingEquiv.

Ltac do_if := do_fail_if_step; [decbs; push; flip; reflexivity|].

Lemma Prod_recl_mk {A B T} (f : A -> B -> T) a b :
  Prod_inst3_recl A B (fun _ => T) f (Prod_mk_inst3 A B a b) = f a b.
Proof. reflexivity. Qed.

(** ** Key generation *)
Theorem SecKeyGen_ok d :
  EO EB (Restricted_SecKeyGen d) = R.SecKeyGen (Zn d).
Proof.
  cbv beta delta [Restricted_SecKeyGen R.SecKeyGen].
  do_if.
  rewrite EO_pure. push. reflexivity.
Qed.

Theorem PubKey_ok sk :
  EO EB (Restricted_PubKey sk) = R.PubKey (EB sk).
Proof.
  cbv beta delta [Restricted_PubKey R.PubKey].
  bind_step Zn; [push; reflexivity|].
  rewrite EO_pure. push. reflexivity.
Qed.

(** ** Verification *)

(** Both specifications write a check as an option of a unit, and test whether it is some
    value: Lean with [isSome], Rocq with [is_some]. *)
Definition Eok (x : LOption PUnit) : bool := Ebool (Option_isSome_inst1 PUnit x).
Definition EU (_ : PUnit) : unit := tt.

Lemma Eok_is_some (x : LOption PUnit) (y : option unit) :
  EO EU x = y -> Eok x = R.is_some y.
Proof. intros <-. destruct x; reflexivity. Qed.

(** The final equation test of [Verify] and [BatchVerify]. *)
Lemma fail_if_ne_points P Q :
  EO EU (ite (LOption PUnit) (Ne LPoint P Q)
           (instDecidableNot (Lean.eq P Q) (Restricted_instDecidableEqPoint P Q))
           (ofail PUnit) (opure PUnit PUnit_unit))
  = if negb (R.point_eqb (EP P) (EP Q)) then None else Some tt.
Proof.
  rewrite ite_decb. decbs.
  destruct (R.point_eqb (EP P) (EP Q)); reflexivity.
Qed.

Theorem Verify_ok pk m sig :
  Ebool (Restricted_Verify pk m sig) = R.Verify (EB pk) (EB m) (EB sig).
Proof.
  change (Ebool (Restricted_Verify pk m sig))
    with (Eok (obind _ _ (Restricted_point_from_bytes pk) (fun P =>
            obind _ _ (Restricted_sig_from_bytes sig) (fun x =>
              Restricted_Verify_match_1 (fun _ => LOption PUnit) x (fun R s =>
                let e := Restricted_int_from_bytes
                           (Restricted_hash Restricted_tag_challenge
                              (lapp _ (Restricted_point_to_bytes R)
                                 (lapp _ (Restricted_point_to_bytes P) m))) in
                ite (LOption PUnit)
                  (Ne LPoint (Restricted_point_mul s Restricted_G)
                     (Restricted_point_add R (Restricted_point_mul e P)))
                  (instDecidableNot _ (Restricted_instDecidableEqPoint _ _))
                  (ofail PUnit) (opure PUnit PUnit_unit)))))).
  cbv beta delta [R.Verify]. apply Eok_is_some.
  bind_step EP; [push; reflexivity|].
  bind_step (EPr EP Zn); [push; reflexivity|].
  destruct a0 as [Rp s]. rewrite EPr_mk.
  cbv beta iota delta [Restricted_Verify_match_1 Prod_casesOn_inst6].
  rewrite Prod_recl_mk.
  step_let Zn; [push; reflexivity|].
  rewrite fail_if_ne_points. push. reflexivity.
Qed.

#[global] Opaque Restricted_Verify R.Verify.

(** ** Signing *)

(** Signing with any cXOF: the Lean function [cxof] and the Rocq function
    [cxof'] only have to agree through the embeddings. *)
Theorem Sign_with_ok (cxof : Restricted_CXOF) (cxof' : list Z -> list Z -> Z -> list Z)
    sk m a :
  (forall tag x l, EB (cxof tag x l) = cxof' (EB tag) (EB x) (Zn l)) ->
  EO EB (Restricted_Sign sk m a cxof) = R.Sign_with cxof' (EB sk) (EB m) (EB a).
Proof.
  intros Hc.
  cbv beta delta [Restricted_Sign R.Sign_with].
  do_fail_if_step.
  { decbs. push. rewrite (Z.max_r 0 (2 ^ 32 - 132)) by (now vm_compute). flip. reflexivity. }
  bind_step Zn; [push; reflexivity|].
  step_let EP; [push; reflexivity|].
  step_let EB; [rewrite Hc; push; reflexivity|].
  step_let EB; [push; reflexivity|].
  step_let Zn; [push; rewrite Hc; push; reflexivity|].
  do_if.
  step_let EP; [push; reflexivity|].
  step_let Zn; [push; reflexivity|].
  step_let Zn; [push; reflexivity|].
  step_let EB; [push; reflexivity|].
  do_fail_if_step.
  { rewrite decb_eqBool, Ebool_not, Verify_ok. push.
    match goal with |- context [R.Verify ?a ?b ?c] => destruct (R.Verify a b c) end;
      reflexivity. }
  apply EO_pure.
Qed.

(** The default signing algorithm, with xSHA256. *)
Theorem Sign_ok sk m a :
  EO EB (Restricted_Sign sk m a Restricted_xSHA256)
  = R.Sign (EB sk) (EB m) (EB a).
Proof. apply Sign_with_ok. intros. apply xSHA256_ok. Qed.

(** ** Batch verification *)
Lemma batch_step_ok acc a_i pk_i m_i sig_i :
  EO (EPr Zn EP) (Restricted_batch_step acc a_i pk_i m_i sig_i)
  = R.batch_step (EPr Zn EP acc) (Zn a_i) (EB pk_i) (EB m_i) (EB sig_i).
Proof.
  cbv beta delta [Restricted_batch_step R.batch_step].
  bind_step EP; [push; reflexivity|].
  bind_step (EPr EP Zn); [push; reflexivity|].
  destruct a0 as [R_i s_i]. rewrite EPr_mk.
  cbv beta iota delta [Restricted_Verify_match_1 Prod_casesOn_inst6].
  rewrite Prod_recl_mk.
  step_let Zn; [push; reflexivity|].
  rewrite EO_pure, EPr_mk.
  cbv beta delta [EPr Prod_fst_inst3 Prod_snd_inst3]. cbn [fst snd].
  push. reflexivity.
Qed.

(** The two equations of the structural recursion. *)
Lemma batch_sums_nil_a acc pk m sig :
  Restricted_batch_sums acc (lnil _) pk m sig = Option_some_inst1 _ acc.
Proof. reflexivity. Qed.

Lemma batch_sums_cons acc a_i a pk_i pk m_i m sig_i sig :
  Restricted_batch_sums acc (lcons _ a_i a) (lcons _ pk_i pk) (lcons _ m_i m)
    (lcons _ sig_i sig)
  = obind _ _ (Restricted_batch_step acc a_i pk_i m_i sig_i)
      (fun acc' => Restricted_batch_sums acc' a pk m sig).
Proof. reflexivity. Qed.

Lemma batch_sums_ok a : forall acc pk m sig,
  EO (EPr Zn EP) (Restricted_batch_sums acc a pk m sig)
  = R.batch_sums (EPr Zn EP acc) (EL Zn a) (EL EB pk) (EL EB m) (EL EB sig).
Proof.
  induction a as [|a_i a IH]; intros acc pk m sig; [reflexivity|].
  destruct pk as [|pk_i pk]; [reflexivity|].
  destruct m as [|m_i m]; [reflexivity|].
  destruct sig as [|sig_i sig]; [reflexivity|].
  rewrite batch_sums_cons, !EL_cons. cbn [R.batch_sums].
  bind_step (EPr Zn EP); [apply batch_step_ok | apply IH].
Qed.

Theorem BatchVerify_ok pk m sig a :
  Ebool (Restricted_BatchVerify pk m sig a)
  = R.BatchVerify (EL EB pk) (EL EB m) (EL EB sig) (EL Zn a).
Proof.
  change (Ebool (Restricted_BatchVerify pk m sig a))
    with (Eok ltac:(let t := eval cbv beta delta [Restricted_BatchVerify] in
                      (Restricted_BatchVerify pk m sig a) in
                    lazymatch t with Option_isSome_inst1 _ ?x => exact x end)).
  cbv beta delta [R.BatchVerify]. apply Eok_is_some.
  do_fail_if_step.
  { decbs. push. rewrite Bool.orb_assoc. reflexivity. }
  bind_step (EPr Zn EP).
  { rewrite batch_sums_ok, EPr_mk, EL_cons. push. reflexivity. }
  destruct a0 as [s T]. rewrite EPr_mk.
  cbv beta iota delta [Restricted_BatchVerify_match_1 Prod_casesOn_inst6].
  rewrite Prod_recl_mk.
  rewrite fail_if_ne_points. push. reflexivity.
Qed.

#[global] Opaque Restricted_BatchVerify R.BatchVerify.
