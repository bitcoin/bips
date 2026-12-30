(** Encodings and decodings of points, scalars and signatures. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits IntLemmas ListLemmas Bytes
  Sha256Equiv CurveEquiv.

Theorem point_to_bytes_ok P :
  EB (Restricted_point_to_bytes P) = R.point_to_bytes (EP P).
Proof.
  destruct P as [|x y];
    cbv beta iota delta [Restricted_point_to_bytes Restricted_point_to_bytes_match_1
                           Restricted_Point_casesOn Restricted_Point_recl
                           R.point_to_bytes EP];
    push; reflexivity.
Qed.

Theorem scalar_to_bytes_ok s :
  EB (Restricted_scalar_to_bytes s) = R.scalar_to_bytes (Zn s).
Proof. unfold Restricted_scalar_to_bytes, R.scalar_to_bytes. push. reflexivity. Qed.

Ltac rules_enc := rewrite ?point_to_bytes_ok, ?scalar_to_bytes_ok.
Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha; rules_curve; rules_enc.
#[global] Opaque Restricted_point_to_bytes Restricted_scalar_to_bytes
  R.point_to_bytes R.scalar_to_bytes.

Theorem sig_to_bytes_ok P s :
  EB (Restricted_sig_to_bytes P s) = R.sig_to_bytes (EP P) (Zn s).
Proof. unfold Restricted_sig_to_bytes, R.sig_to_bytes. push. reflexivity. Qed.

Ltac do_if := do_fail_if_step; [decbs; push; flip; reflexivity|].

Theorem point_from_bytes_ok x :
  EO EP (Restricted_point_from_bytes x) = R.point_from_bytes (EB x).
Proof.
  cbv beta delta [Restricted_point_from_bytes R.point_from_bytes]. seal.
  do_if.
  step_let Zn; [push; reflexivity|].
  do_if.
  step_let Zn; [push; reflexivity|].
  do_if.
  step_let Zn; [push; reflexivity|].
  step_let_keep Zn; [push; reflexivity|].
  do_if.
  rewrite EO_pure, EP_affine. do 2 f_equal.
  rewrite ite_decb, (apply_if Zn). decbs. push.
  match goal with H : Zn ?y = R.pow_mod_p ?c ?e |- _ =>
    pose proof (pow_mod_p_range c e); rewrite <- H in *
  end.
  max_r. reflexivity.
Qed.

Theorem scalar_from_bytes_checked_ok x :
  EO Zn (Restricted_scalar_from_bytes_checked x) = R.scalar_from_bytes_checked (EB x).
Proof.
  cbv beta delta [Restricted_scalar_from_bytes_checked R.scalar_from_bytes_checked].
  do_if.
  step_let Zn; [push; reflexivity|].
  do_if.
  step_let Zn; [push; reflexivity|].
  do_if.
  apply EO_pure.
Qed.

Ltac rules_enc ::=
  rewrite ?point_to_bytes_ok, ?scalar_to_bytes_ok, ?sig_to_bytes_ok, ?point_from_bytes_ok,
    ?scalar_from_bytes_checked_ok.
#[global] Opaque Restricted_sig_to_bytes Restricted_point_from_bytes
  Restricted_scalar_from_bytes_checked
  R.sig_to_bytes R.point_from_bytes R.scalar_from_bytes_checked.

Theorem scalar_from_bytes_nonzero_checked_ok x :
  EO Zn (Restricted_scalar_from_bytes_nonzero_checked x)
  = R.scalar_from_bytes_nonzero_checked (EB x).
Proof.
  cbv beta delta [Restricted_scalar_from_bytes_nonzero_checked
                    R.scalar_from_bytes_nonzero_checked].
  bind_step Zn; [push; reflexivity|].
  do_if.
  apply EO_pure.
Qed.

Theorem sig_from_bytes_ok x :
  EO (EPr EP Zn) (Restricted_sig_from_bytes x) = R.sig_from_bytes (EB x).
Proof.
  cbv beta delta [Restricted_sig_from_bytes R.sig_from_bytes].
  do_if.
  step_let Zn; [push; reflexivity|].
  do_if.
  bind_step EP; [push; reflexivity|].
  bind_step Zn; [push; reflexivity|].
  rewrite EO_pure, EPr_mk. reflexivity.
Qed.

Ltac rules_enc ::=
  rewrite ?point_to_bytes_ok, ?scalar_to_bytes_ok, ?sig_to_bytes_ok, ?point_from_bytes_ok,
    ?scalar_from_bytes_checked_ok, ?scalar_from_bytes_nonzero_checked_ok, ?sig_from_bytes_ok.
#[global] Opaque Restricted_scalar_from_bytes_nonzero_checked
  Restricted_sig_from_bytes
  R.scalar_from_bytes_nonzero_checked R.sig_from_bytes.
