(** Keccak-f[1600], the sponge, cSHAKE128, SHAKE128, and the cXOFs based on them. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits IntLemmas ListLemmas Bytes
  Sha256Equiv CurveEquiv EncodingEquiv SchemeEquiv.

(** ** Rotation

    Lean's subtraction truncates at 0, so [64 - r] agrees only for
    [r <= 64]; every use is with a rotation offset of at most 62. *)
Lemma rotl_ok x r :
  Zn r <= 64 -> Zn (Restricted_Keccak_rotl x r) = R.rotl64 (Zn x) (Zn r).
Proof.
  intros Hr. unfold Restricted_Keccak_rotl, R.rotl64. push. max_r. reflexivity.
Qed.

Lemma RC_ok : EL Zn Restricted_Keccak_RC = R.keccak_RC.
Proof. unfold Restricted_Keccak_RC. push. reflexivity. Qed.

Lemma rho_ok : EL Zn Restricted_Keccak_rho = R.keccak_rho.
Proof. unfold Restricted_Keccak_rho. push. reflexivity. Qed.

Lemma rho_bound j : R.elem R.keccak_rho j <= 64.
Proof.
  change (nth (Z.to_nat j) R.keccak_rho 0 <= 64).
  assert (H : Forall (fun v => v <= 64) R.keccak_rho).
  { repeat constructor; now vm_compute. }
  destruct (Nat.lt_ge_cases (Z.to_nat j) (length R.keccak_rho)) as [Hlt|Hlen].
  - rewrite Forall_forall in H. apply H, nth_In, Hlt.
  - rewrite nth_overflow by exact Hlen. lia.
Qed.

Lemma rotl_rho_ok x j :
  Zn (Restricted_Keccak_rotl x (Restricted_elem Restricted_Keccak_rho j))
  = R.rotl64 (Zn x) (R.elem R.keccak_rho (Zn j)).
Proof.
  rewrite rotl_ok; rewrite elem_ok, rho_ok; [reflexivity | apply rho_bound].
Qed.

Lemma rotl_1_ok x :
  Zn (Restricted_Keccak_rotl x (lit 1%Nat)) = R.rotl64 (Zn x) 1.
Proof. rewrite rotl_ok by (now vm_compute). reflexivity. Qed.

Ltac rules_keccak := rewrite ?rotl_rho_ok, ?rotl_1_ok, ?RC_ok, ?rho_ok.
Ltac rules_spec ::= rules_bytes; rules_tags; rules_sha; rules_curve; rules_enc; rules_keccak.
#[global] Opaque Restricted_Keccak_rotl Restricted_Keccak_RC
  Restricted_Keccak_rho R.rotl64 R.keccak_RC R.keccak_rho.

(** ** The round and the permutation *)
Ltac map_step := apply (EL_map_eq Zn); [push; reflexivity|]; intros ? _; cbv beta.

Lemma round_ok A rc :
  EL Zn (Restricted_Keccak_round A rc) = R.keccak_round (EL Zn A) (Zn rc).
Proof.
  cbv beta delta [Restricted_Keccak_round R.keccak_round].
  step_let (EL Zn); [map_step; push; reflexivity|].
  step_let (EL Zn); [map_step; push; reflexivity|].
  step_let (EL Zn); [map_step; push; reflexivity|].
  step_let (EL Zn); [map_step; cbv zeta; push; reflexivity|].
  step_let (EL Zn); [map_step; push; rewrite lxor_land_self; reflexivity|].
  map_step. rewrite ite_decb, (apply_if Zn). decbs. push. reflexivity.
Qed.

Lemma f1600_ok A :
  EL Zn (Restricted_keccak_f1600 A) = R.keccak_f1600 (EL Zn A).
Proof.
  unfold Restricted_keccak_f1600, R.keccak_f1600.
  apply (EL_foldl_eq (EL Zn) Zn); [apply RC_ok | reflexivity |].
  intros S rc _. apply round_ok.
Qed.

Definition Lf1600 := seal_of Restricted_keccak_f1600.
Lemma Lf1600_eq : Restricted_keccak_f1600 = Lf1600.
Proof. apply seal_eq. Qed.
Lemma Lf1600_ok A : EL Zn (Lf1600 A) = R.keccak_f1600 (EL Zn A).
Proof. rewrite <- Lf1600_eq. apply f1600_ok. Qed.

Ltac seal_keccak :=
  repeat match goal with
    | |- context [Restricted_keccak_f1600] => rewrite Lf1600_eq
    end.
Ltac seal ::= seal_sha; seal_curve; seal_keccak.
Ltac rules_keccak ::= rewrite ?rotl_rho_ok, ?rotl_1_ok, ?RC_ok, ?rho_ok, ?Lf1600_ok.
#[global] Opaque Restricted_Keccak_round Restricted_keccak_f1600
  R.keccak_round R.keccak_f1600.

(** ** The sponge *)

(** The number of squeezing steps; for [l + r = 0] both sides are 0. *)
Lemma sponge_count l r :
  0 <= l -> 0 <= r -> Z.max 0 (l + r - 1) / r = (l + r - 1) / r.
Proof.
  intros Hl Hr. destruct (Z.eq_dec r 0) as [->|Hr0].
  - rewrite !Z.div_0_r. reflexivity.
  - rewrite Z.max_r by lia. reflexivity.
Qed.

Theorem sponge_ok rate data l :
  EB (Restricted_keccak_sponge rate data l)
  = R.keccak_sponge (Zn rate) (EB data) (Zn l).
Proof.
  cbv beta delta [Restricted_keccak_sponge R.keccak_sponge].
  step_let (EL Zn).
  { apply (EL_foldl_eq (EL Zn) Zn); [push; reflexivity | push; reflexivity |].
    intros A i _. push. f_equal. map_step.
    rewrite ite_decb, (apply_if Zn). decbs. push. reflexivity. }
  step_let_pair (EL Zn) EB.
  { apply (EL_foldl_eq (EPr (EL Zn) EB) Zn).
    - push. rewrite sponge_count by apply Zn_nonneg. reflexivity.
    - rewrite EPr_mk. push. reflexivity.
    - intros s i _. rewrite EPr_mk.
      cbv beta iota delta [EPr Prod_fst_inst3 Prod_snd_inst3]. push.
      rewrite (EL_map Zn EB _ (fun lane => rev (R.int_to_bytes lane 8)))
        by (intros lane _; push; reflexivity).
      reflexivity. }
  cbv beta delta [Prod_snd_inst3]. push. reflexivity.
Qed.

(** ** cSHAKE128 *)
Lemma left_encode_ok x :
  EB (Restricted_left_encode x) = R.left_encode (Zn x).
Proof.
  cbv beta delta [Restricted_left_encode R.left_encode].
  step_let Zn; [push; reflexivity|]. push. reflexivity.
Qed.

Ltac rules_keccak ::=
  rewrite ?rotl_rho_ok, ?rotl_1_ok, ?RC_ok, ?rho_ok, ?Lf1600_ok, ?sponge_ok, ?left_encode_ok.
#[global] Opaque Restricted_keccak_sponge Restricted_left_encode
  R.keccak_sponge R.left_encode.

Lemma encode_string_ok S :
  EB (Restricted_encode_string S) = R.encode_string (EB S).
Proof. unfold Restricted_encode_string, R.encode_string. push. reflexivity. Qed.

Lemma int_to_bytes_nonpos l x : l <= 0 -> R.int_to_bytes x l = [].
Proof.
  intros Hl.
  change (R.int_to_bytes x l)
    with (map (fun i => Z.shiftr x (8 * (l - 1 - i)) mod 256)
            (map Z.of_nat (seq 0 (Z.to_nat l)))).
  replace (Z.to_nat l) with 0%nat by lia. reflexivity.
Qed.

(** The length of the padding; for [w = 0] both sides are empty. *)
Lemma bytepad_count w L :
  0 <= w -> 0 <= L ->
  R.int_to_bytes 0 (Z.max 0 (w - L mod w) mod w) = R.int_to_bytes 0 ((w - L mod w) mod w).
Proof.
  intros Hw HL. destruct (Z.eq_dec w 0) as [->|Hw0].
  - rewrite !Z.mod_0_r. rewrite !int_to_bytes_nonpos by lia. reflexivity.
  - pose proof (Z.mod_pos_bound L w ltac:(lia)). rewrite Z.max_r by lia. reflexivity.
Qed.

Lemma bytepad_ok X w :
  EB (Restricted_bytepad X w) = R.bytepad (EB X) (Zn w).
Proof.
  cbv beta delta [Restricted_bytepad R.bytepad].
  step_let EB; [push; reflexivity|]. push.
  rewrite bytepad_count; [reflexivity | apply Zn_nonneg | unfold R.len; lia].
Qed.

Ltac rules_keccak ::=
  rewrite ?rotl_rho_ok, ?rotl_1_ok, ?RC_ok, ?rho_ok, ?Lf1600_ok, ?sponge_ok, ?left_encode_ok,
    ?encode_string_ok, ?bytepad_ok.
#[global] Opaque Restricted_encode_string Restricted_bytepad
  R.encode_string R.bytepad.

Theorem cSHAKE128_ok X L N S :
  EB (Restricted_cSHAKE128 X L N S) = R.cSHAKE128 (EB X) (Zn L) (EB N) (EB S).
Proof.
  cbv beta delta [Restricted_cSHAKE128 R.cSHAKE128].
  step_let_keep Zn; [push; reflexivity|].
  step_let EB; [push; reflexivity|].
  step_let_keep Zn.
  { push.
    match goal with |- context [?L mod Zn ?r] =>
      pose proof (Z.mod_pos_bound L (Zn r) ltac:(lia))
    end.
    max_r. reflexivity. }
  push.
  match goal with H : Zn ?q = Zn ?r - ?L mod Zn ?r |- _ =>
    pose proof (Z.mod_pos_bound L (Zn r) ltac:(lia))
  end.
  max_r. reflexivity.
Qed.

Definition LcSHAKE128 := seal_of Restricted_cSHAKE128.
Lemma LcSHAKE128_eq : Restricted_cSHAKE128 = LcSHAKE128.
Proof. apply seal_eq. Qed.
Lemma LcSHAKE128_ok X L N S :
  EB (LcSHAKE128 X L N S) = R.cSHAKE128 (EB X) (Zn L) (EB N) (EB S).
Proof. rewrite <- LcSHAKE128_eq. apply cSHAKE128_ok. Qed.

Ltac seal_keccak ::=
  repeat match goal with
    | |- context [Restricted_keccak_f1600] => rewrite Lf1600_eq
    | |- context [Restricted_cSHAKE128] => rewrite LcSHAKE128_eq
    end.
Ltac rules_keccak ::=
  rewrite ?rotl_rho_ok, ?rotl_1_ok, ?RC_ok, ?rho_ok, ?Lf1600_ok, ?sponge_ok, ?left_encode_ok,
    ?encode_string_ok, ?bytepad_ok, ?LcSHAKE128_ok.
#[global] Opaque Restricted_cSHAKE128 R.cSHAKE128.

(** ** SHAKE128 *)
Theorem SHAKE128_ok M d :
  EB (Restricted_SHAKE128 M d) = R.SHAKE128 (EB M) (Zn d).
Proof.
  cbv beta delta [Restricted_SHAKE128 R.SHAKE128].
  step_let_keep Zn; [push; reflexivity|].
  step_let_keep Zn.
  { push.
    match goal with |- context [?L mod Zn ?r] =>
      pose proof (Z.mod_pos_bound L (Zn r) ltac:(lia))
    end.
    max_r. reflexivity. }
  push.
  match goal with H : Zn ?q = Zn ?r - ?L mod Zn ?r |- _ =>
    pose proof (Z.mod_pos_bound L (Zn r) ltac:(lia))
  end.
  max_r. reflexivity.
Qed.

Definition LSHAKE128 := seal_of Restricted_SHAKE128.
Lemma LSHAKE128_eq : Restricted_SHAKE128 = LSHAKE128.
Proof. apply seal_eq. Qed.
Lemma LSHAKE128_ok M d :
  EB (LSHAKE128 M d) = R.SHAKE128 (EB M) (Zn d).
Proof. rewrite <- LSHAKE128_eq. apply SHAKE128_ok. Qed.

Ltac seal_keccak ::=
  repeat match goal with
    | |- context [Restricted_keccak_f1600] => rewrite Lf1600_eq
    | |- context [Restricted_cSHAKE128] => rewrite LcSHAKE128_eq
    | |- context [Restricted_SHAKE128] => rewrite LSHAKE128_eq
    end.
Ltac rules_keccak ::=
  rewrite ?rotl_rho_ok, ?rotl_1_ok, ?RC_ok, ?rho_ok, ?Lf1600_ok, ?sponge_ok, ?left_encode_ok,
    ?encode_string_ok, ?bytepad_ok, ?LcSHAKE128_ok, ?LSHAKE128_ok.
#[global] Opaque Restricted_SHAKE128 R.SHAKE128.

(** ** The cSHAKE128-based cXOF, and signing with it *)
Theorem cxof_cshake128_ok tag x l :
  EB (Restricted_cxof_cshake128 tag x l) = R.cxof_cshake128 (EB tag) (EB x) (Zn l).
Proof. unfold Restricted_cxof_cshake128, R.cxof_cshake128. push. reflexivity. Qed.

Theorem Sign_cshake128_ok sk m a :
  EO EB (Restricted_Sign sk m a Restricted_cxof_cshake128)
  = R.Sign_with R.cxof_cshake128 (EB sk) (EB m) (EB a).
Proof. apply Sign_with_ok. intros. apply cxof_cshake128_ok. Qed.

(** ** The SHAKE128-based cXOF, and signing with it *)

(** The number of null bytes after the tag; for a tag of more than 167
    bytes both sides are empty. *)
Lemma int_to_bytes_max x l : R.int_to_bytes x (Z.max 0 l) = R.int_to_bytes x l.
Proof.
  destruct (Z.le_gt_cases 0 l) as [H|H]; [rewrite Z.max_r by lia; reflexivity|].
  rewrite Z.max_l by lia. rewrite !int_to_bytes_nonpos by lia. reflexivity.
Qed.

Theorem cxof_shake128_ok tag x l :
  EB (Restricted_cxof_shake128 tag x l) = R.cxof_shake128 (EB tag) (EB x) (Zn l).
Proof.
  unfold Restricted_cxof_shake128, R.cxof_shake128. push.
  rewrite int_to_bytes_max. reflexivity.
Qed.

Theorem Sign_shake128_ok sk m a :
  EO EB (Restricted_Sign sk m a Restricted_cxof_shake128)
  = R.Sign_with R.cxof_shake128 (EB sk) (EB m) (EB a).
Proof. apply Sign_with_ok. intros. apply cxof_shake128_ok. Qed.
