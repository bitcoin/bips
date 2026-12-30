(** * A fast evaluator for the formal specification

    The specification [Secp521r1Schnorr] computes with affine coordinates on
    the binary integers of the standard library, which is too slow to run the
    test vectors. This file defines faster functions [fast_pow_mod_p],
    [fast_point_add], and [fast_point_mul], which compute with Jacobian
    coordinates on the machine-word integers of the Bignums library, and
    proves that they are equal to [pow_mod_p], [point_add], and [point_mul]
    on all inputs. It then proves that the algorithms of the specification can
    be computed with them.

    The proofs use that p is prime, which the Coqprime library proves with the
    Lucas-Lehmer test. Bignums computes with the primitive 63-bit integers of
    Rocq, so the theorems of this file depend on the axioms of the standard
    library that specify those integers. The specification itself depends on
    no axioms. *)

From Stdlib Require Import ZArith Lia Znumtheory Zpow_facts Ring Field ZArithRing Setoid Morphisms List Bool.
From Coqprime Require Import LucasLehmer Zp Euler.
From Bignums Require Import BigZ.
Require Import Secp521r1Schnorr.
Import ListNotations.
Local Open Scope Z_scope.

(** ** The integers modulo p as a field *)

Theorem p_prime : prime p.
Proof. change p with (Mp 521). apply LucasTest. vm_compute. reflexivity. Qed.

Lemma p_gt_1 : 1 < p.
Proof. reflexivity. Qed.

Definition feq (x y : Z) : Prop := x mod p = y mod p.

#[local] Instance feq_equiv : Equivalence feq.
Proof.
  split; [intros x | intros x y H | intros x y z H1 H2]; unfold feq in *; congruence.
Qed.

Lemma feq_mod : forall x, feq (x mod p) x.
Proof. intros. unfold feq. apply Z.mod_mod. pose proof p_gt_1. lia. Qed.

(** Reduction modulo p respects the congruence. *)
Definition is_p (x y : Z) : Prop := x = p /\ y = p.

#[local] Instance is_p_p : Proper is_p p.
Proof. split; reflexivity. Qed.

#[local] Instance feq_modulo : Proper (feq ==> is_p ==> feq) Z.modulo.
Proof. intros x y H ? ? [-> ->]. rewrite !feq_mod. exact H. Qed.

#[local] Instance feq_add : Proper (feq ==> feq ==> feq) Z.add.
Proof. intros x x' Hx y y' Hy. unfold feq in *. rewrite Z.add_mod, Hx, Hy, <- Z.add_mod by (pose proof p_gt_1; lia). reflexivity. Qed.

#[local] Instance feq_mul : Proper (feq ==> feq ==> feq) Z.mul.
Proof. intros x x' Hx y y' Hy. unfold feq in *. rewrite Z.mul_mod, Hx, Hy, <- Z.mul_mod by (pose proof p_gt_1; lia). reflexivity. Qed.

#[local] Instance feq_opp : Proper (feq ==> feq) Z.opp.
Proof. intros x x' Hx. replace (- x) with (-1 * x) by ring. replace (- x') with (-1 * x') by ring. apply feq_mul; [reflexivity | exact Hx]. Qed.

#[local] Instance feq_sub : Proper (feq ==> feq ==> feq) Z.sub.
Proof. intros x x' Hx y y' Hy. rewrite <- !Z.add_opp_r. apply feq_add; [exact Hx | apply feq_opp; exact Hy]. Qed.

#[local] Instance feq_pow : Proper (feq ==> eq ==> feq) Z.pow.
Proof.
  intros x y H e e' <-. unfold feq in *.
  destruct (Z.lt_ge_cases e 0) as [He | He].
  - rewrite !Z.pow_neg_r by assumption. reflexivity.
  - rewrite (Zpower_mod x), (Zpower_mod y), H by (pose proof p_gt_1; lia). reflexivity.
Qed.

Lemma feq_0_divide : forall x, feq x 0 <-> (p | x).
Proof.
  intros. unfold feq. rewrite Z.mod_0_l by (pose proof p_gt_1; lia).
  apply Z.mod_divide. pose proof p_gt_1. lia.
Qed.

(** A product is zero only if a factor is. *)
Lemma feq_mul_0 : forall x y, feq (x * y) 0 -> feq x 0 \/ feq y 0.
Proof.
  intros x y H. rewrite !feq_0_divide in *.
  apply Z.divide_prime_mul; [apply prime_alt; exact p_prime | exact H].
Qed.

Lemma feq_mul_neq_0 : forall x y, ~ feq x 0 -> ~ feq y 0 -> ~ feq (x * y) 0.
Proof. intros x y Hx Hy H. destruct (feq_mul_0 _ _ H); tauto. Qed.

(** [pow_mod_p] is the power modulo p. *)
Lemma pow_mod_pos_spec : forall x e, pow_mod_pos x e = x ^ Zpos e mod p.
Proof.
  intros x e. induction e as [e IH | e IH |].
  - change (feq (pow_mod_pos x e ^ 2 * x) (x ^ Zpos e~1)).
    rewrite IH, feq_mod.
    replace (Zpos e~1) with (Zpos e * 2 + 1) by lia.
    rewrite Z.pow_add_r, Z.pow_mul_r, Z.pow_1_r by lia. reflexivity.
  - change (feq (pow_mod_pos x e ^ 2) (x ^ Zpos e~0)).
    rewrite IH, feq_mod.
    replace (Zpos e~0) with (Zpos e * 2) by lia.
    rewrite Z.pow_mul_r by lia. reflexivity.
  - change (feq x (x ^ 1)). rewrite Z.pow_1_r. reflexivity.
Qed.

Lemma inv_mod_p_spec : forall z, inv_mod_p z = z ^ (p - 2) mod p.
Proof.
  intros z. unfold inv_mod_p. change (p - 2) with (Zpos (Z.to_pos (p - 2))). cbn [pow_mod_p].
  rewrite pow_mod_pos_spec. apply feq_pow; [apply feq_mod | reflexivity].
Qed.

(** Fermat's little theorem gives the inverse. *)
Lemma inv_mod_p_l : forall x, ~ feq x 0 -> feq (inv_mod_p x * x) 1.
Proof.
  intros x Hx. rewrite inv_mod_p_spec. unfold feq.
  rewrite Z.mul_mod_idemp_l by (pose proof p_gt_1; lia).
  replace (x ^ (p - 2) * x) with (x ^ (p - 1)).
  - rewrite <- (prime_phi_n_minus_1 p p_prime).
    rewrite phi_power_is_1; [reflexivity | exact p_gt_1 |].
    assert (Hg : Z.gcd p x = 1).
    { apply Z.coprime_prime_l; [apply prime_alt; exact p_prime |].
      intro Hd. apply Hx. apply feq_0_divide. exact Hd. }
    constructor; [apply Z.divide_1_l | apply Z.divide_1_l |].
    intros d Hd1 Hd2. rewrite <- Hg. apply Z.gcd_greatest; assumption.
  - replace (p - 1) with (p - 2 + 1) by lia.
    rewrite Z.pow_add_r by (unfold p; lia). rewrite Z.pow_1_r. reflexivity.
Qed.

#[local] Instance feq_inv : Proper (feq ==> feq) inv_mod_p.
Proof. intros x y H. rewrite !inv_mod_p_spec, !feq_mod. apply feq_pow; [exact H | reflexivity]. Qed.

Definition fdiv (x y : Z) : Z := x * inv_mod_p y.

Lemma feq_ring_theory : ring_theory 0 1 Z.add Z.mul Z.sub Z.opp feq.
Proof. constructor; intros; unfold feq; f_equal; ring. Qed.

Lemma feq_ring_ext : ring_eq_ext Z.add Z.mul Z.opp feq.
Proof.
  constructor.
  - exact feq_add.
  - exact feq_mul.
  - exact feq_opp.
Qed.

Lemma feq_field_theory : field_theory 0 1 Z.add Z.mul Z.sub Z.opp fdiv inv_mod_p feq.
Proof.
  constructor.
  - exact feq_ring_theory.
  - unfold feq. discriminate.
  - intros. reflexivity.
  - exact inv_mod_p_l.
Qed.

(** The coefficients of polynomials are integers that are compared modulo p. *)
Definition feqb (x y : Z) : bool := x mod p =? y mod p.

Lemma feq_morph :
  ring_morph 0 1 Z.add Z.mul Z.sub Z.opp feq 0 1 Z.add Z.mul Z.sub Z.opp feqb (fun x => x).
Proof. constructor; intros; try reflexivity. apply Z.eqb_eq. assumption. Qed.

Lemma feq_power : power_theory 1 Z.mul feq Z.of_N Z.pow.
Proof. constructor. intros r e. rewrite (rpow_pow_N ZArithRing.Zpower_theory). reflexivity. Qed.

Ltac feq_const t :=
  lazymatch t with
  | Z0 => constr:(t)
  | Zpos ?q => lazymatch isPcst q with true => constr:(t) | false => constr:(InitialRing.NotConstant) end
  | Zneg ?q => lazymatch isPcst q with true => constr:(t) | false => constr:(InitialRing.NotConstant) end
  | _ => constr:(InitialRing.NotConstant)
  end.

Ltac feq_pow_const t :=
  lazymatch t with
  | Z0 => constr:(N0)
  | Zpos ?q => lazymatch isPcst q with true => constr:(Npos q) | false => constr:(InitialRing.NotConstant) end
  | _ => constr:(InitialRing.NotConstant)
  end.

(** From here on, [ring] and [field] prove congruences modulo p between
    integers, and no longer equalities. *)
Add Field feq_field : feq_field_theory
  (setoid feq_equiv feq_ring_ext, morphism feq_morph, constants [feq_const],
   power_tac feq_power [feq_pow_const]).

Lemma feq_2_neq_0 : ~ feq 2 0.
Proof. unfold feq. discriminate. Qed.

(** Integers in the range 0..p-1 that are congruent modulo p are equal. *)
Lemma feq_reduced : forall x y, 0 <= x < p -> 0 <= y < p -> feq x y -> x = y.
Proof. intros x y Hx Hy H. unfold feq in H. rewrite !Z.mod_small in H by assumption. exact H. Qed.

Lemma mod_p_range : forall x, 0 <= x mod p < p.
Proof. intros. apply Z.mod_pos_bound. reflexivity. Qed.

(** ** Arithmetic modulo p on machine-word integers *)

Local Abbreviation val := BigZ.to_Z.

Definition bp : bigZ := BigZ.of_Z p.
Definition b2 : bigZ := BigZ.of_Z 2.
Definition b3 : bigZ := BigZ.of_Z 3.
Definition b4 : bigZ := BigZ.of_Z 4.
Definition b8 : bigZ := BigZ.of_Z 8.
Definition b521 : bigZ := BigZ.of_Z 521.

(** Reduction modulo p. Because 2^521 = 1 modulo p, [a] is congruent to
    (a mod 2^521) + floor(a / 2^521), which is usually in the range 0..p-1
    already when [a] is a product of two reduced integers. *)
Definition red (a : bigZ) : bigZ :=
  let r := BigZ.add (BigZ.land a bp) (BigZ.shiftr a b521) in
  if BigZ.leb BigZ.zero r && BigZ.ltb r bp then r else BigZ.modulo r bp.

(** Whether [a] is divisible by p. *)
Definition is0 (a : bigZ) : bool := BigZ.eqb (red a) BigZ.zero.

Lemma val_red : forall a, val (red a) = val a mod p.
Proof.
  intros a. unfold red. cbv zeta.
  set (r := BigZ.add (BigZ.land a bp) (BigZ.shiftr a b521)).
  assert (Hr : val r mod p = val a mod p).
  { unfold r, bp, b521. rewrite BigZ.spec_add, BigZ.spec_land, BigZ.spec_shiftr, !BigZ.spec_of_Z.
    change p with (Z.ones 521). rewrite Z.land_ones, Z.shiftr_div_pow2 by lia.
    change (Z.ones 521) with p.
    rewrite (Z.div_mod (val a) (2 ^ 521)) at 3 by lia.
    change (2 ^ 521) with (p + 1).
    replace ((p + 1) * (val a / (p + 1)) + val a mod (p + 1))
      with (val a mod (p + 1) + val a / (p + 1) + val a / (p + 1) * p) by lia.
    rewrite Z.mod_add by (pose proof p_gt_1; lia). reflexivity. }
  rewrite BigZ.spec_leb, BigZ.spec_ltb, BigZ.spec_0.
  destruct ((0 <=? val r) && (val r <? val bp)) eqn:E.
  - apply andb_true_iff in E. destruct E as [E1 E2].
    apply Z.leb_le in E1. apply Z.ltb_lt in E2.
    unfold bp in E2. rewrite BigZ.spec_of_Z in E2.
    rewrite <- Hr. symmetry. apply Z.mod_small. lia.
  - rewrite BigZ.spec_modulo. unfold bp at 1. rewrite BigZ.spec_of_Z. exact Hr.
Qed.

Lemma is0_spec : forall a, is0 a = (val a mod p =? 0).
Proof. intros. unfold is0. rewrite BigZ.spec_eqb, val_red, BigZ.spec_0. reflexivity. Qed.

Lemma val_b2 : val b2 = 2. Proof. apply BigZ.spec_of_Z. Qed.
Lemma val_b3 : val b3 = 3. Proof. apply BigZ.spec_of_Z. Qed.
Lemma val_b4 : val b4 = 4. Proof. apply BigZ.spec_of_Z. Qed.
Lemma val_b8 : val b8 = 8. Proof. apply BigZ.spec_of_Z. Qed.

Ltac push_val :=
  rewrite ?val_red, ?BigZ.spec_mul, ?BigZ.spec_add, ?BigZ.spec_sub, ?val_red,
    ?val_b2, ?val_b3, ?val_b4, ?val_b8, ?BigZ.spec_0, ?BigZ.spec_1, ?BigZ.spec_of_Z.

(** The power modulo p, computed like [pow_mod_pos]. *)
Fixpoint bpow (x : bigZ) (e : positive) : bigZ :=
  match e with
  | xH => red x
  | xO e' => let r := bpow x e' in red (r * r)
  | xI e' => let r := bpow x e' in red (r * r * x)
  end.

Lemma val_bpow : forall x e, val (bpow x e) = pow_mod_pos (val x) e.
Proof.
  intros x e. induction e as [e IH | e IH |]; cbn [bpow pow_mod_pos]; cbv zeta.
  - rewrite val_red, !BigZ.spec_mul, IH, Z.pow_2_r. reflexivity.
  - rewrite val_red, !BigZ.spec_mul, IH, Z.pow_2_r. reflexivity.
  - apply val_red.
Qed.

Definition fast_pow_mod_p (x e : Z) : Z :=
  match e with
  | Zpos e' => val (bpow (BigZ.of_Z x) e')
  | _ => 1
  end.

Theorem fast_pow_mod_p_eq : forall x e, fast_pow_mod_p x e = pow_mod_p x e.
Proof.
  intros x e. unfold fast_pow_mod_p, pow_mod_p. destruct e; try reflexivity.
  rewrite val_bpow, BigZ.spec_of_Z. reflexivity.
Qed.

(** ** Jacobian coordinates

    [(X, Y, Z)] with Z not divisible by p stands for the point with the affine
    coordinates X / Z^2 and Y / Z^3, and for the point at infinity otherwise.
    The functions [zjdbl] and [zjadd] on integers define the formulas, and
    [jdbl] and [jadd] are the same functions on machine-word integers. *)

Definition zjdbl (J : Z * Z * Z) : Z * Z * Z :=
  let '(X, Y, Z) := J in
  let ZZ := Z * Z mod p in
  let YY := Y * Y mod p in
  let S := 4 * (X * YY) mod p in
  let M := 3 * ((X - ZZ) * (X + ZZ)) mod p in
  let X' := (M * M - 2 * S) mod p in
  (X', (M * (S - X') - 8 * (YY * YY)) mod p, 2 * (Y * Z) mod p).

Definition zjadd (J1 J2 : Z * Z * Z) : Z * Z * Z :=
  let '(X1, Y1, Z1) := J1 in
  let '(X2, Y2, Z2) := J2 in
  if Z1 mod p =? 0 then J2 else
  if Z2 mod p =? 0 then J1 else
  let Z1Z1 := Z1 * Z1 mod p in
  let Z2Z2 := Z2 * Z2 mod p in
  let U1 := X1 * Z2Z2 mod p in
  let U2 := X2 * Z1Z1 mod p in
  let S1 := Y1 * (Z2 * Z2Z2 mod p) mod p in
  let S2 := Y2 * (Z1 * Z1Z1 mod p) mod p in
  let H := (U2 - U1) mod p in
  let R := (S2 - S1) mod p in
  if H mod p =? 0 then (if R mod p =? 0 then zjdbl J1 else (1, 1, 0)) else
  let HH := H * H mod p in
  let HHH := H * HH mod p in
  let V := U1 * HH mod p in
  let X3 := (R * R - HHH - 2 * V) mod p in
  (X3, (R * (V - X3) - S1 * HHH) mod p, H * (Z1 * Z2 mod p) mod p).

Definition jac : Type := bigZ * bigZ * bigZ.

Definition jval (J : jac) : Z * Z * Z :=
  let '(X, Y, Z) := J in (val X, val Y, val Z).

Local Open Scope bigZ_scope.

Definition jdbl (J : jac) : jac :=
  let '(X, Y, Z) := J in
  let ZZ := red (Z * Z) in
  let YY := red (Y * Y) in
  let S := red (b4 * (X * YY)) in
  let M := red (b3 * ((X - ZZ) * (X + ZZ))) in
  let X' := red (M * M - b2 * S) in
  (X', red (M * (S - X') - b8 * (YY * YY)), red (b2 * (Y * Z))).

Definition jadd (J1 J2 : jac) : jac :=
  let '(X1, Y1, Z1) := J1 in
  let '(X2, Y2, Z2) := J2 in
  if is0 Z1 then J2 else
  if is0 Z2 then J1 else
  let Z1Z1 := red (Z1 * Z1) in
  let Z2Z2 := red (Z2 * Z2) in
  let U1 := red (X1 * Z2Z2) in
  let U2 := red (X2 * Z1Z1) in
  let S1 := red (Y1 * red (Z2 * Z2Z2)) in
  let S2 := red (Y2 * red (Z1 * Z1Z1)) in
  let H := red (U2 - U1) in
  let R := red (S2 - S1) in
  if is0 H then (if is0 R then jdbl J1 else (BigZ.one, BigZ.one, BigZ.zero)) else
  let HH := red (H * H) in
  let HHH := red (H * HH) in
  let V := red (U1 * HH) in
  let X3 := red (R * R - HHH - b2 * V) in
  (X3, red (R * (V - X3) - S1 * HHH), red (H * red (Z1 * Z2))).

Local Close Scope bigZ_scope.

Lemma jval_jdbl : forall J, jval (jdbl J) = zjdbl (jval J).
Proof.
  intros [[X Y] Z]. unfold jdbl, zjdbl, jval. cbv zeta. repeat push_val. reflexivity.
Qed.

Lemma jval_if : forall (c : bool) J1 J2, jval (if c then J1 else J2) = if c then jval J1 else jval J2.
Proof. intros [] J1 J2; reflexivity. Qed.

Lemma jval_jadd : forall J1 J2, jval (jadd J1 J2) = zjadd (jval J1) (jval J2).
Proof.
  intros [[X1 Y1] Z1] [[X2 Y2] Z2]. unfold jadd. cbv zeta.
  rewrite !is0_spec, !jval_if, jval_jdbl. unfold jval, zjadd. cbv zeta.
  repeat push_val. reflexivity.
Qed.
(** The point that Jacobian coordinates stand for. *)
Definition zaff (J : Z * Z * Z) : Point :=
  let '(X, Y, Z) := J in
  if Z mod p =? 0 then infinity
  else affine (X * inv_mod_p Z ^ 2 mod p) (Y * inv_mod_p Z ^ 3 mod p).

Lemma feq_0_eqb : forall x, (x mod p =? 0) = true <-> feq x 0.
Proof. intros. rewrite Z.eqb_eq. unfold feq. reflexivity. Qed.

Lemma zaff_inf : forall X Y Z, feq Z 0 -> zaff (X, Y, Z) = infinity.
Proof. intros X Y Z H. unfold zaff. apply feq_0_eqb in H. rewrite H. reflexivity. Qed.

Lemma zaff_intro : forall X Y Z x y,
  ~ feq Z 0 -> 0 <= x < p -> 0 <= y < p -> feq X (x * Z ^ 2) -> feq Y (y * Z ^ 3) ->
  zaff (X, Y, Z) = affine x y.
Proof.
  intros X Y Z x y HZ Hx Hy HX HY. unfold zaff.
  destruct (Z mod p =? 0) eqn:E; [apply feq_0_eqb in E; contradiction |].
  f_equal; (apply feq_reduced; [apply mod_p_range | assumption |]); rewrite feq_mod.
  - rewrite HX. field. exact HZ.
  - rewrite HY. field. exact HZ.
Qed.

Lemma zaff_elim : forall X Y Z, ~ feq Z 0 ->
  exists x y, zaff (X, Y, Z) = affine x y /\ 0 <= x < p /\ 0 <= y < p /\
    feq X (x * Z ^ 2) /\ feq Y (y * Z ^ 3).
Proof.
  intros X Y Z HZ. exists (X * inv_mod_p Z ^ 2 mod p), (Y * inv_mod_p Z ^ 3 mod p).
  unfold zaff. destruct (Z mod p =? 0) eqn:E; [apply feq_0_eqb in E; contradiction |].
  split; [reflexivity |]. split; [apply mod_p_range |]. split; [apply mod_p_range |].
  split.
  - rewrite feq_mod. field. exact HZ.
  - rewrite feq_mod. field. exact HZ.
Qed.

Lemma reduced_neq_0 : forall y, 0 <= y < p -> y <> 0 -> ~ feq y 0.
Proof. intros y Hy Hn H. apply Hn. apply feq_reduced; [assumption | pose proof p_gt_1; lia | exact H]. Qed.

Lemma feq_dec : forall x y, {feq x y} + {~ feq x y}.
Proof. intros. apply Z.eq_dec. Qed.

Lemma zaff_zjdbl : forall J, zaff (zjdbl J) = point_add (zaff J) (zaff J).
Proof.
  intros [[X Y] Z]. unfold zjdbl. cbv zeta.
  destruct (feq_dec Z 0) as [HZ | HZ].
  - rewrite (zaff_inf X Y Z HZ). cbn [point_add]. apply zaff_inf.
    rewrite feq_mod, HZ. ring.
  - destruct (zaff_elim X Y Z HZ) as (x & y & E & Hx & Hy & HX & HY). rewrite E.
    cbv beta iota zeta delta [point_add]. rewrite !Z.eqb_refl. cbn [negb andb orb].
    destruct (y =? 0) eqn:Ey.
    + apply Z.eqb_eq in Ey. subst y. apply zaff_inf. rewrite feq_mod, HY. ring.
    + apply Z.eqb_neq in Ey. pose proof (reduced_neq_0 y Hy Ey) as Hy0.
      apply zaff_intro; try apply mod_p_range.
      * rewrite feq_mod. repeat apply feq_mul_neq_0; try assumption. exact feq_2_neq_0.
        rewrite HY. assert (Hc : feq (y * Z ^ 3) (y * (Z * (Z * Z)))) by ring. rewrite Hc.
        repeat apply feq_mul_neq_0; assumption.
      * rewrite !feq_mod, HX, HY. field. split; [exact Hy0 | exact feq_2_neq_0].
      * rewrite !feq_mod, HX, HY. field. split; [exact Hy0 | exact feq_2_neq_0].
Qed.

Lemma feq_sub_0 : forall a b, feq (a - b) 0 -> feq a b.
Proof. intros a b H. assert (E : feq a (a - b + b)) by ring. rewrite E, H. ring. Qed.

Lemma feq_pow2_neq_0 : forall z, ~ feq z 0 -> ~ feq (z ^ 2) 0.
Proof. intros z H. assert (E : feq (z ^ 2) (z * z)) by ring. rewrite E. apply feq_mul_neq_0; assumption. Qed.

Lemma feq_pow3_neq_0 : forall z, ~ feq z 0 -> ~ feq (z ^ 3) 0.
Proof. intros z H. assert (E : feq (z ^ 3) (z * (z * z))) by ring. rewrite E. repeat apply feq_mul_neq_0; assumption. Qed.

Lemma zaff_zjadd : forall J1 J2, zaff (zjadd J1 J2) = point_add (zaff J1) (zaff J2).
Proof.
  intros [[X1 Y1] Z1] [[X2 Y2] Z2]. unfold zjadd.
  destruct (Z1 mod p =? 0) eqn:E1.
  { apply feq_0_eqb in E1. rewrite (zaff_inf X1 Y1 Z1 E1). reflexivity. }
  destruct (Z2 mod p =? 0) eqn:E2.
  { apply feq_0_eqb in E2. rewrite (zaff_inf X2 Y2 Z2 E2).
    destruct (zaff (X1, Y1, Z1)); reflexivity. }
  assert (HZ1 : ~ feq Z1 0) by (rewrite <- feq_0_eqb; congruence).
  assert (HZ2 : ~ feq Z2 0) by (rewrite <- feq_0_eqb; congruence).
  destruct (zaff_elim X1 Y1 Z1 HZ1) as (x1 & y1 & A1 & Hx1 & Hy1 & HX1 & HY1).
  destruct (zaff_elim X2 Y2 Z2 HZ2) as (x2 & y2 & A2 & Hx2 & Hy2 & HX2 & HY2).
  cbv zeta.
  match goal with |- context [if ?h mod p =? 0 then _ else _] => set (H := h) end.
  match goal with |- context [if ?r mod p =? 0 then zjdbl _ else _] => set (R := r) end.
  assert (HH : feq H ((x2 - x1) * (Z1 ^ 2 * Z2 ^ 2))).
  { unfold H. rewrite !feq_mod, HX1, HX2. ring. }
  assert (HR : feq R ((y2 - y1) * (Z1 ^ 3 * Z2 ^ 3))).
  { unfold R. rewrite !feq_mod, HY1, HY2. ring. }
  destruct (H mod p =? 0) eqn:EH.
  - (* The X coordinates are equal. *)
    apply feq_0_eqb in EH. rewrite HH in EH.
    assert (x2 = x1) as ->.
    { apply feq_reduced; try assumption. apply feq_sub_0.
      destruct (feq_mul_0 _ _ EH) as [Hc | Hc]; [exact Hc | exfalso].
      revert Hc. apply feq_mul_neq_0; apply feq_pow2_neq_0; assumption. }
    destruct (R mod p =? 0) eqn:ER.
    + apply feq_0_eqb in ER. rewrite HR in ER.
      assert (y2 = y1) as ->.
      { apply feq_reduced; try assumption. apply feq_sub_0.
        destruct (feq_mul_0 _ _ ER) as [Hc | Hc]; [exact Hc | exfalso].
        revert Hc. apply feq_mul_neq_0; apply feq_pow3_neq_0; assumption. }
      rewrite A2, <- A1. apply zaff_zjdbl.
    + assert (Hy : y1 <> y2).
      { intros ->. rewrite <- not_true_iff_false, feq_0_eqb, HR in ER. apply ER. ring. }
      rewrite A1, A2. cbv beta iota zeta delta [point_add].
      rewrite Z.eqb_refl. apply Z.eqb_neq in Hy. rewrite Hy. cbn [negb andb orb].
      apply zaff_inf. reflexivity.
  - (* The X coordinates differ. *)
    assert (Hd : ~ feq (x2 - x1) 0).
    { intro Hc. rewrite <- not_true_iff_false, feq_0_eqb, HH in EH. apply EH. rewrite Hc. ring. }
    assert (Hx : x1 <> x2).
    { intros ->. apply Hd. ring. }
    rewrite A1, A2. cbv beta iota zeta delta [point_add].
    apply Z.eqb_neq in Hx. rewrite Hx. cbn [andb].
    apply zaff_intro; try apply mod_p_range.
    + rewrite !feq_mod, HH.
      apply feq_mul_neq_0; [apply feq_mul_neq_0; [exact Hd |] | apply feq_mul_neq_0; assumption].
      apply feq_mul_neq_0; apply feq_pow2_neq_0; assumption.
    + rewrite !feq_mod, HH, HR, HX1. field. exact Hd.
    + rewrite !feq_mod, HH, HR, HX1, HY1. field. exact Hd.
Qed.

(** The point that Jacobian coordinates on machine-word integers stand for. *)
Definition aff (J : jac) : Point := zaff (jval J).

Lemma aff_jdbl : forall J, aff (jdbl J) = point_add (aff J) (aff J).
Proof. intros. unfold aff. rewrite jval_jdbl. apply zaff_zjdbl. Qed.

Lemma aff_jadd : forall J1 J2, aff (jadd J1 J2) = point_add (aff J1) (aff J2).
Proof. intros. unfold aff. rewrite jval_jadd. apply zaff_zjadd. Qed.

(** Points with coordinates in the range 0..p-1 have Jacobian coordinates. *)
Definition reduced (P : Point) : bool :=
  match P with
  | infinity => true
  | affine x y => (0 <=? x) && (x <? p) && (0 <=? y) && (y <? p)
  end.

Definition of_affine (P : Point) : jac :=
  match P with
  | infinity => (BigZ.one, BigZ.one, BigZ.zero)
  | affine x y => (BigZ.of_Z x, BigZ.of_Z y, BigZ.one)
  end.

Lemma aff_of_affine : forall P, reduced P = true -> aff (of_affine P) = P.
Proof.
  intros [| x y] H; unfold aff, of_affine, jval; repeat push_val.
  - apply zaff_inf. reflexivity.
  - cbn [reduced] in H. rewrite !andb_true_iff in H. destruct H as [[[H1 H2] H3] H4].
    apply zaff_intro; try (apply Z.leb_le in H1, H3; apply Z.ltb_lt in H2, H4; lia).
    + unfold feq. discriminate.
    + ring.
    + ring.
Qed.

(** [to_affine] computes [aff]. *)
Definition pm2 : positive := Z.to_pos (p - 2).

Lemma inv_mod_p_pm2 : forall z, inv_mod_p z = pow_mod_pos (z mod p) pm2.
Proof.
  intros z. unfold inv_mod_p, pm2. change (p - 2) with (Zpos (Z.to_pos (p - 2))). reflexivity.
Qed.

Definition to_affine (J : jac) : Point :=
  let '(X, Y, Z) := J in
  if is0 Z then infinity else
  let zi := bpow (red Z) pm2 in
  let zi2 := red (zi * zi) in
  affine (val (red (X * zi2))) (val (red (Y * red (zi2 * zi)))).

Lemma to_affine_spec : forall J, to_affine J = aff J.
Proof.
  intros [[X Y] Z]. unfold to_affine, aff, jval, zaff. rewrite is0_spec.
  destruct (val Z mod p =? 0); [reflexivity |]. cbv zeta.
  repeat push_val. rewrite val_bpow, val_red.
  rewrite <- inv_mod_p_pm2.
  (* [ring] must not see the terms [inv_mod_p (val Z)], [val X], and [val Y]:
     it compares them, which unfolds the power. *)
  generalize (inv_mod_p (val Z)) (val X) (val Y). intros zi x y.
  f_equal; match goal with |- ?a mod p = ?b mod p => change (feq a b) end; rewrite !feq_mod; ring.
Qed.

(** ** The fast functions *)

Definition fast_point_add (P Q : Point) : Point :=
  if reduced P && reduced Q then to_affine (jadd (of_affine P) (of_affine Q))
  else point_add P Q.

Theorem fast_point_add_eq : forall P Q, fast_point_add P Q = point_add P Q.
Proof.
  intros P Q. unfold fast_point_add.
  destruct (reduced P) eqn:HP; [| reflexivity]. destruct (reduced Q) eqn:HQ; [| reflexivity].
  cbn [andb]. rewrite to_affine_spec, aff_jadd, !aff_of_affine by assumption. reflexivity.
Qed.

(** The scalar multiplication, computed like [point_mul_pos]. *)
Fixpoint jmul_pos (k : positive) (J : jac) : jac :=
  match k with
  | xH => J
  | xO k' => jmul_pos k' (jdbl J)
  | xI k' => jadd J (jmul_pos k' (jdbl J))
  end.

Lemma aff_jmul_pos : forall k J, aff (jmul_pos k J) = point_mul_pos k (aff J).
Proof.
  intros k. induction k as [k IH | k IH |]; intros J; cbn [jmul_pos point_mul_pos].
  - rewrite aff_jadd, IH, aff_jdbl. reflexivity.
  - rewrite IH, aff_jdbl. reflexivity.
  - reflexivity.
Qed.

Definition fast_point_mul (k : Z) (P : Point) : Point :=
  match k with
  | Zpos k' => if reduced P then to_affine (jmul_pos k' (of_affine P)) else point_mul k P
  | _ => infinity
  end.

Theorem fast_point_mul_eq : forall k P, fast_point_mul k P = point_mul k P.
Proof.
  intros k P. unfold fast_point_mul, point_mul. destruct k as [| k | k]; try reflexivity.
  destruct (reduced P) eqn:HP; [| reflexivity].
  rewrite to_affine_spec, aff_jmul_pos, aff_of_affine by assumption. reflexivity.
Qed.

(** ** The algorithms, computed with the fast functions

    For each algorithm of the specification, [fast_...] is its definition with
    [pow_mod_p], [point_add], and [point_mul] replaced by the fast functions.
    The definitions are derived from the ones of the specification by a
    tactic, so they do not repeat them. *)

Definition fast_point_from_bytes : list Z -> option Point :=
  ltac:(let t := eval cbv delta [point_from_bytes] in point_from_bytes in
        let t := eval pattern pow_mod_p in t in
        lazymatch t with ?F _ => let r := eval cbv beta in (F fast_pow_mod_p) in exact r end).

Definition fast_sig_from_bytes : list Z -> option (Point * Z) :=
  ltac:(let t := eval cbv delta [sig_from_bytes] in sig_from_bytes in
        let t := eval pattern point_from_bytes in t in
        lazymatch t with ?F _ => let r := eval cbv beta in (F fast_point_from_bytes) in exact r end).

Definition fast_PubKey : list Z -> option (list Z) :=
  ltac:(let t := eval cbv delta [PubKey] in PubKey in
        let t := eval pattern point_mul in t in
        lazymatch t with ?F _ => let r := eval cbv beta in (F fast_point_mul) in exact r end).

Definition fast_Verify : list Z -> list Z -> list Z -> bool :=
  ltac:(let t := eval cbv delta [Verify] in Verify in
        let t := eval pattern point_from_bytes, sig_from_bytes, point_add, point_mul in t in
        lazymatch t with
        | ?F _ _ _ _ =>
            let r := eval cbv beta in
              (F fast_point_from_bytes fast_sig_from_bytes fast_point_add fast_point_mul) in
            exact r
        end).

Definition fast_Sign_with : (list Z -> list Z -> Z -> list Z) -> list Z -> list Z -> list Z -> option (list Z) :=
  ltac:(let t := eval cbv delta [Sign_with] in Sign_with in
        let t := eval pattern point_mul, Verify in t in
        lazymatch t with ?F _ _ => let r := eval cbv beta in (F fast_point_mul fast_Verify) in exact r end).

Definition fast_batch_step : Z * Point -> Z -> list Z -> list Z -> list Z -> option (Z * Point) :=
  ltac:(let t := eval cbv delta [batch_step] in batch_step in
        let t := eval pattern point_from_bytes, sig_from_bytes, point_add, point_mul in t in
        lazymatch t with
        | ?F _ _ _ _ =>
            let r := eval cbv beta in
              (F fast_point_from_bytes fast_sig_from_bytes fast_point_add fast_point_mul) in
            exact r
        end).

Definition fast_batch_sums : Z * Point -> list Z -> list (list Z) -> list (list Z) -> list (list Z) -> option (Z * Point) :=
  ltac:(let t := eval cbv delta [batch_sums] in batch_sums in
        let t := eval pattern batch_step in t in
        lazymatch t with ?F _ => let r := eval cbv beta in (F fast_batch_step) in exact r end).

Definition fast_BatchVerify : list (list Z) -> list (list Z) -> list (list Z) -> list Z -> bool :=
  ltac:(let t := eval cbv delta [BatchVerify] in BatchVerify in
        let t := eval pattern batch_sums, point_mul in t in
        lazymatch t with ?F _ _ => let r := eval cbv beta in (F fast_batch_sums fast_point_mul) in exact r end).

Theorem fast_point_from_bytes_eq : forall x, fast_point_from_bytes x = point_from_bytes x.
Proof.
  intros x. unfold fast_point_from_bytes, point_from_bytes. cbv zeta.
  rewrite !fast_pow_mod_p_eq. reflexivity.
Qed.

Theorem fast_sig_from_bytes_eq : forall x, fast_sig_from_bytes x = sig_from_bytes x.
Proof.
  intros x. unfold fast_sig_from_bytes, sig_from_bytes. cbv zeta.
  rewrite fast_point_from_bytes_eq. reflexivity.
Qed.

Theorem fast_PubKey_eq : forall sk, fast_PubKey sk = PubKey sk.
Proof.
  intros sk. unfold fast_PubKey, PubKey.
  destruct (scalar_from_bytes_nonzero_checked sk) as [d |]; cbn [option_bind]; [| reflexivity].
  rewrite fast_point_mul_eq. reflexivity.
Qed.

Theorem fast_Verify_eq : forall pk m sig, fast_Verify pk m sig = Verify pk m sig.
Proof.
  intros pk m sig. unfold fast_Verify, Verify.
  rewrite fast_point_from_bytes_eq, fast_sig_from_bytes_eq.
  destruct (point_from_bytes pk) as [P |]; cbn [option_bind]; [| reflexivity].
  destruct (sig_from_bytes sig) as [[R s] |]; cbn [option_bind]; [| reflexivity].
  cbv zeta. rewrite !fast_point_mul_eq, fast_point_add_eq. reflexivity.
Qed.

Theorem fast_Sign_with_eq : forall cxof sk m a, fast_Sign_with cxof sk m a = Sign_with cxof sk m a.
Proof.
  intros cxof sk m a. unfold fast_Sign_with, Sign_with.
  destruct ((len m >=? 2 ^ 32 - 132) || negb (len a =? 32)); cbv iota; [reflexivity |].
  destruct (scalar_from_bytes_nonzero_checked sk) as [d |]; cbn [option_bind]; [| reflexivity].
  cbv zeta. rewrite !fast_point_mul_eq, !fast_Verify_eq. reflexivity.
Qed.

Theorem fast_batch_step_eq : forall acc a_i pk_i m_i sig_i,
  fast_batch_step acc a_i pk_i m_i sig_i = batch_step acc a_i pk_i m_i sig_i.
Proof.
  intros acc a_i pk_i m_i sig_i. unfold fast_batch_step, batch_step.
  rewrite fast_point_from_bytes_eq, fast_sig_from_bytes_eq.
  destruct (point_from_bytes pk_i) as [P |]; cbn [option_bind]; [| reflexivity].
  destruct (sig_from_bytes sig_i) as [[R s] |]; cbn [option_bind]; [| reflexivity].
  cbv zeta. rewrite !fast_point_mul_eq, !fast_point_add_eq. reflexivity.
Qed.

Theorem fast_batch_sums_eq : forall a acc pk m sig,
  fast_batch_sums acc a pk m sig = batch_sums acc a pk m sig.
Proof.
  intros a. induction a as [| a_i a IH]; intros acc pk m sig; [reflexivity |].
  destruct pk as [| pk_i pk], m as [| m_i m], sig as [| sig_i sig]; try reflexivity.
  cbn [fast_batch_sums batch_sums]. rewrite fast_batch_step_eq.
  destruct (batch_step acc a_i pk_i m_i sig_i) as [acc' |]; cbn [option_bind]; [apply IH | reflexivity].
Qed.

Theorem fast_BatchVerify_eq : forall pk m sig a, fast_BatchVerify pk m sig a = BatchVerify pk m sig a.
Proof.
  intros pk m sig a. unfold fast_BatchVerify, BatchVerify.
  destruct (negb (len m =? len pk) || negb (len sig =? len pk) || negb (len a + 1 =? len pk));
    cbv iota; [reflexivity |].
  rewrite fast_batch_sums_eq.
  destruct (batch_sums (0, infinity) (1 :: a) pk m sig) as [[s T] |]; cbn [option_bind]; [| reflexivity].
  rewrite fast_point_mul_eq. reflexivity.
Qed.
