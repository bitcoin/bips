(** Lean propositions (imported into SProp) against Rocq propositions and
    booleans; Lean's [Decidable], [ite], [dite] and [Bool]. *)
From LeanEquiv Require Import Prelude.

Abbreviation LFalse := Imported.False.
Abbreviation LNot := Imported.Not.
Abbreviation LBool := Imported.Bool.

(** An SProp and a Prop that imply each other. *)
Inductive Exposed (P : SProp) (Q : Prop) : Prop :=
  expose : (P -> Q) -> (Q -> P) -> Exposed P Q.

Lemma LFalse_elim {A : Type} : LFalse -> A.
Proof. intros H; destruct H. Qed.

Lemma Leq_eq {A : Type} (a b : A) : Lean.eq a b -> a = b.
Proof. intros H; destruct H; reflexivity. Qed.

Lemma eq_Leq {A : Type} (a b : A) : a = b -> Lean.eq a b.
Proof. intros H; subst; constructor. Qed.

Lemma exposed_eq {A : Type} (a b : A) : Exposed (Lean.eq a b) (a = b).
Proof. split; [apply Leq_eq | apply eq_Leq]. Qed.

Lemma exposed_iff P Q Q' : (Q <-> Q') -> Exposed P Q -> Exposed P Q'.
Proof. intros HQ [H1 H2]; split; intros; [apply HQ, H1 | apply H2, HQ]; assumption. Qed.

Lemma exposed_not P Q : Exposed P Q -> Exposed (LNot P) (~ Q).
Proof.
  intros [H1 H2]; split.
  - intros HN HQ. exact (LFalse_elim (HN (H2 HQ))).
  - intros HN HP. destruct (HN (H1 HP)).
Qed.

Lemma exposed_and P1 P2 Q1 Q2 :
  Exposed P1 Q1 -> Exposed P2 Q2 -> Exposed (And P1 P2) (Q1 /\ Q2).
Proof.
  intros [A1 A2] [B1 B2]; split.
  - intros H; split; [apply A1, (Lean.left _ _ H) | apply B1, (Lean.right _ _ H)].
  - intros [H1 H2]; split; [apply A2 | apply B2]; assumption.
Qed.

(** The boolean a [Decidable] instance stands for. *)
Definition decb {p : SProp} (d : Decidable p) : bool :=
  match d with Decidable_isTrue _ _ => true | Decidable_isFalse _ _ => false end.

Lemma ite_decb (A : Type) (c : SProp) (d : Decidable c) (t e : A) :
  ite A c d t e = if decb d then t else e.
Proof. destruct d; reflexivity. Qed.

Lemma dite_decb (A : Type) (c : SProp) (d : Decidable c) (t e : A) :
  dite A c d (fun _ => t) (fun _ => e) = if decb d then t else e.
Proof. destruct d; reflexivity. Qed.

(** For a proposition that can be exposed, the boolean is its truth value;
    this is how the instances for atomic propositions are characterised. *)
Lemma decb_true (p : SProp) (d : Decidable p) (Q : Prop) :
  Exposed p Q -> (decb d = true <-> Q).
Proof.
  intros [H1 H2]. destruct d as [n|y]; cbn; split; intros H; auto; try discriminate.
  exact (LFalse_elim (n (H2 H))).
Qed.

Lemma decb_eq (p : SProp) (d : Decidable p) (Q : Prop) (b : bool) :
  Exposed p Q -> (b = true <-> Q) -> decb d = b.
Proof.
  intros HE Hb. apply (decb_true p d) in HE.
  destruct (decb d), b; intuition congruence.
Qed.

Lemma dite_elim {A : Type} (c : SProp) (d : Decidable c) (t : c -> A)
    (e : LNot c -> A) (R : A -> Prop) :
  (forall h, decb d = true -> R (t h)) -> (forall h, decb d = false -> R (e h)) ->
  R (dite A c d t e).
Proof. intros Ht He. destruct d as [n|y]; cbn; [apply He | apply Ht]; reflexivity. Qed.

(** The instances for the connectives compute on the instances of their
    arguments. *)
Lemma decb_not p dp : decb (instDecidableNot p dp) = negb (decb dp).
Proof. destruct dp; reflexivity. Qed.

Lemma decb_and p q dp dq : decb (instDecidableAnd p q dp dq) = decb dp && decb dq.
Proof. destruct dp, dq; reflexivity. Qed.

Lemma decb_or p q dp dq : decb (instDecidableOr p q dp dq) = decb dp || decb dq.
Proof. destruct dp, dq; reflexivity. Qed.

(** Lean's [Bool]. *)
Definition Ebool (b : LBool) : bool :=
  match b with Bool_true => true | Bool_false => false end.

Lemma Ebool_inj a b : Ebool a = Ebool b -> a = b.
Proof. destruct a, b; cbn; congruence. Qed.

Lemma decb_eqBool (a b : LBool) :
  decb (instDecidableEqBool a b) = Bool.eqb (Ebool a) (Ebool b).
Proof. destruct a, b; reflexivity. Qed.

Lemma Ebool_decide (p : SProp) (d : Decidable p) : Ebool (Decidable_decide p d) = decb d.
Proof. destruct d; reflexivity. Qed.

Lemma Ebool_not b : Ebool (Bool_not b) = negb (Ebool b).
Proof. destruct b; reflexivity. Qed.

Lemma Ebool_and a b : Ebool (Bool_and a b) = Ebool a && Ebool b.
Proof. destruct a, b; reflexivity. Qed.

Lemma Ebool_or a b : Ebool (Bool_or a b) = Ebool a || Ebool b.
Proof. destruct a, b; reflexivity. Qed.

Lemma apply_if {A B : Type} (f : A -> B) (b : bool) (x y : A) :
  f (if b then x else y) = if b then f x else f y.
Proof. destruct b; reflexivity. Qed.
