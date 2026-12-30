(** Lean's lists, options and pairs against Rocq's. *)
From LeanEquiv Require Import Prelude Logic NatLemmas NatBits.

Module R := Secp521r1Schnorr.

Abbreviation LList := Imported.List_inst1.
Abbreviation lnil := Imported.List_nil_inst1.
Abbreviation lcons := Imported.List_cons_inst1.
Abbreviation lapp A :=
  (HAppend_hAppend_inst7 (LList A) (LList A) (LList A)
     (instHAppendOfAppend_inst1 (LList A) (List_instAppend_inst1 A))).

(** The embedding of a Lean list, given one for its elements. *)
Fixpoint EL {A A' : Type} (E : A -> A') (l : LList A) : list A' :=
  match l with
  | List_nil_inst1 _ => []
  | List_cons_inst1 _ a l => E a :: EL E l
  end.

(** Its inverse, given one for the elements. *)
Fixpoint LE {A A' : Type} (D : A' -> A) (l : list A') : LList A :=
  match l with
  | [] => lnil A
  | a :: l => lcons A (D a) (LE D l)
  end.

Lemma EL_inj {A A'} (E : A -> A') :
  (forall a b, E a = E b -> a = b) -> forall l1 l2, EL E l1 = EL E l2 -> l1 = l2.
Proof.
  intros HE. induction l1 as [|a l1 IH]; intros [|b l2] H; try discriminate; [reflexivity|].
  cbn in H. injection H as H1 H2. f_equal; [apply HE, H1 | apply IH, H2].
Qed.

Lemma EL_LE {A A'} (E : A -> A') (D : A' -> A) (P : A' -> Prop) :
  (forall a, P a -> E (D a) = a) -> forall l, Forall P l -> EL E (LE D l) = l.
Proof.
  intros HD. induction 1 as [|a l Ha Hl IH]; cbn; [reflexivity|].
  rewrite HD, IH by assumption. reflexivity.
Qed.

Lemma EL_Forall {A A'} (E : A -> A') (P : A' -> Prop) :
  (forall a, P (E a)) -> forall l, Forall P (EL E l).
Proof. intros HP. induction l; cbn; constructor; auto. Qed.

Lemma EL_cons {A A'} (E : A -> A') a l : EL E (lcons A a l) = E a :: EL E l.
Proof. reflexivity. Qed.

Lemma EL_nil {A A'} (E : A -> A') : EL E (lnil A) = [].
Proof. reflexivity. Qed.

Lemma EL_app {A A'} (E : A -> A') l1 l2 : EL E (lapp A l1 l2) = EL E l1 ++ EL E l2.
Proof.
  change (EL E (List_append_inst1 A l1 l2) = EL E l1 ++ EL E l2).
  induction l1 as [|a l1 IH]; [reflexivity|].
  change (E a :: EL E (List_append_inst1 A l1 l2) = E a :: (EL E l1 ++ EL E l2)).
  rewrite IH. reflexivity.
Qed.

Lemma EL_map {A B A' B'} (EA : A -> A') (EB : B -> B') (f : A -> B) (f' : A' -> B') l :
  (forall a, In (EA a) (EL EA l) -> EB (f a) = f' (EA a)) ->
  EL EB (List_map_inst3 A B f l) = map f' (EL EA l).
Proof.
  induction l as [|a l IH]; intros H; [reflexivity|].
  change (EB (f a) :: EL EB (List_map_inst3 A B f l) = f' (EA a) :: map f' (EL EA l)).
  rewrite IH, H; [reflexivity | left; reflexivity | intros; apply H; right; assumption].
Qed.

Lemma EL_foldl {A B A' B'} (EA : A -> A') (EB : B -> B') (f : A -> B -> A)
    (f' : A' -> B' -> A') l :
  (forall a b, In (EB b) (EL EB l) -> EA (f a b) = f' (EA a) (EB b)) ->
  forall a, EA (List_foldl_inst3 A B f a l) = fold_left f' (EL EB l) (EA a).
Proof.
  induction l as [|b l IH]; intros H a; [reflexivity|].
  change (EA (List_foldl_inst3 A B f (f a b) l) = fold_left f' (EL EB l) (f' (EA a) (EB b))).
  rewrite IH, H; [reflexivity | left; reflexivity | intros; apply H; right; assumption].
Qed.

Lemma EL_range_loop n : forall acc,
  EL Zn (List_range_loop n acc) = map Z.of_nat (seq 0 (val n)) ++ EL Zn acc.
Proof.
  induction n as [|n IH]; intros acc; [reflexivity|].
  change (EL Zn (List_range_loop n (lcons LNat n acc))
          = map Z.of_nat (seq 0 (S (val n))) ++ EL Zn acc).
  rewrite IH, seq_S, map_app, <- app_assoc. reflexivity.
Qed.

Lemma EL_range n : EL Zn (List_range n) = R.range (Zn n).
Proof.
  unfold List_range, R.range. rewrite EL_range_loop, app_nil_r.
  unfold Zn. rewrite Nat2Z.id. reflexivity.
Qed.

Lemma In_range i n : In i (R.range n) <-> 0 <= i < n.
Proof.
  unfold R.range. rewrite in_map_iff. split.
  - intros (k & <- & Hk). apply in_seq in Hk. lia.
  - intros H. exists (Z.to_nat i). split; [lia | apply in_seq; lia].
Qed.

Lemma Zn_length {A A'} (E : A -> A') l : Zn (List_length_inst1 A l) = R.len (EL E l).
Proof.
  unfold R.len. induction l as [|a l IH]; [reflexivity|].
  change (Zn (Nat_succ (List_length_inst1 A l)) = Z.of_nat (S (length (EL E l)))).
  rewrite Zn_succ, IH. lia.
Qed.

Lemma EL_take {A A'} (E : A -> A') n : forall l,
  EL E (List_take_inst1 A n l) = firstn (val n) (EL E l).
Proof.
  induction n as [|n IH]; intros [|a l]; try reflexivity.
  change (E a :: EL E (List_take_inst1 A n l) = E a :: firstn (val n) (EL E l)).
  rewrite IH. reflexivity.
Qed.

Lemma EL_drop {A A'} (E : A -> A') n : forall l,
  EL E (List_drop_inst1 A n l) = skipn (val n) (EL E l).
Proof.
  induction n as [|n IH]; intros [|a l]; try reflexivity.
  change (EL E (List_drop_inst1 A n l) = skipn (val n) (EL E l)). apply IH.
Qed.

Lemma EL_extract {A A'} (E : A -> A') l i j :
  EL E (List_extract_inst1 A l i j) = R.slice (Zn i) (Zn j) (EL E l).
Proof.
  unfold List_extract_inst1, R.slice. rewrite EL_take, EL_drop.
  f_equal; [|f_equal]; unfold Zn; change (nsub j i) with (Nat_sub j i);
    rewrite ?val_sub; lia.
Qed.

Lemma EL_replicate {A A'} (E : A -> A') n a :
  EL E (List_replicate_inst1 A n a) = repeat (E a) (val n).
Proof.
  induction n as [|n IH]; [reflexivity|].
  change (E a :: EL E (List_replicate_inst1 A n a) = E a :: repeat (E a) (val n)).
  rewrite IH. reflexivity.
Qed.

Lemma EL_zipWith {A B C A' B' C'} (EA : A -> A') (EB : B -> B') (EC : C -> C')
    (f : A -> B -> C) (f' : A' -> B' -> C') :
  (forall a b, EC (f a b) = f' (EA a) (EB b)) ->
  forall l1 l2,
    EL EC (List_zipWith_inst7 A B C f l1 l2)
    = map (fun ab => f' (fst ab) (snd ab)) (combine (EL EA l1) (EL EB l2)).
Proof.
  intros H. induction l1 as [|a l1 IH]; intros [|b l2]; try reflexivity.
  change (EC (f a b) :: EL EC (List_zipWith_inst7 A B C f l1 l2)
          = f' (EA a) (EB b) :: map (fun ab => f' (fst ab) (snd ab)) (combine (EL EA l1) (EL EB l2))).
  rewrite IH, H. reflexivity.
Qed.

Lemma E_headD {A A'} (E : A -> A') l d : E (List_headD_inst1 A l d) = hd (E d) (EL E l).
Proof. destruct l; reflexivity. Qed.

Lemma nth_hd_skipn {A} n : forall (l : list A) d, nth n l d = hd d (skipn n l).
Proof. induction n as [|n IH]; intros [|a l] d; try reflexivity. apply IH. Qed.

Lemma EL_flatten {A A'} (E : A -> A') ll :
  EL E (List_flatten_inst1 A ll) = concat (EL (EL E) ll).
Proof.
  induction ll as [|l ll IH]; [reflexivity|].
  change (EL E (lapp A l (List_flatten_inst1 A ll)) = EL E l ++ concat (EL (EL E) ll)).
  rewrite EL_app, IH. reflexivity.
Qed.

Lemma EL_reverseAux {A A'} (E : A -> A') l : forall acc,
  EL E (List_reverseAux_inst1 A l acc) = rev (EL E l) ++ EL E acc.
Proof.
  induction l as [|a l IH]; intros acc; [reflexivity|].
  change (EL E (List_reverseAux_inst1 A l (lcons A a acc)) = (rev (EL E l) ++ [E a]) ++ EL E acc).
  rewrite IH, <- app_assoc. reflexivity.
Qed.

Lemma EL_reverse {A A'} (E : A -> A') l : EL E (List_reverse_inst1 A l) = rev (EL E l).
Proof. unfold List_reverse_inst1. rewrite EL_reverseAux, app_nil_r. reflexivity. Qed.

(** ** Options *)
Abbreviation LOption := Imported.Option_inst1.

Definition EO {A A' : Type} (E : A -> A') (o : LOption A) : option A' :=
  match o with
  | Option_none_inst1 _ => None
  | Option_some_inst1 _ a => Some (E a)
  end.

Abbreviation obind A B :=
  (Bind_bind_inst3 LOption (Monad_toBind_inst3 LOption instMonadOption_inst1) A B).
Abbreviation ofail A := (Alternative_failure_inst3 LOption instAlternativeOption_inst1 A).
Abbreviation opure A :=
  (Pure_pure_inst3 LOption
     (Applicative_toPure_inst3 LOption
        (Alternative_toApplicative_inst3 LOption instAlternativeOption_inst1)) A).

Lemma obind_none A B f : obind A B (Option_none_inst1 A) f = Option_none_inst1 B.
Proof. reflexivity. Qed.

Lemma obind_some A B a f : obind A B (Option_some_inst1 A a) f = f a.
Proof. reflexivity. Qed.

Lemma obind_fail A B f : obind A B (ofail A) f = Option_none_inst1 B.
Proof. reflexivity. Qed.

Lemma opure_some A a : opure A a = Option_some_inst1 A a.
Proof. reflexivity. Qed.

Lemma ofail_none A : ofail A = Option_none_inst1 A.
Proof. reflexivity. Qed.

Lemma EO_bind {A B A' B'} (EA : A -> A') (EB : B -> B') x f (f' : A' -> option B') :
  (forall a, EO EB (f a) = f' (EA a)) ->
  EO EB (obind A B x f) = match EO EA x with None => None | Some a => f' a end.
Proof. intros H. destruct x as [|a]; [reflexivity | apply H]. Qed.

Lemma Ebool_isSome {A A'} (E : A -> A') o :
  Ebool (Option_isSome_inst1 A o) = match EO E o with Some _ => true | None => false end.
Proof. destruct o; reflexivity. Qed.

(** ** Pairs *)
Abbreviation LProd := Imported.Prod_inst3.

Definition EPr {A B A' B' : Type} (EA : A -> A') (EB : B -> B') (x : LProd A B) : A' * B' :=
  (EA (Imported.fst3 _ _ x), EB (Imported.snd3 _ _ x)).

Lemma EPr_mk {A B A' B'} (EA : A -> A') (EB : B -> B') a b :
  EPr EA EB (Prod_mk_inst3 A B a b) = (EA a, EB b).
Proof. reflexivity. Qed.

(** ** Goal-directed forms, for proofs that follow both definitions in step *)
Lemma EL_map_eq {A B A' B'} (EA : A -> A') (EB : B -> B') (f : A -> B) (f' : A' -> B') l L' :
  EL EA l = L' ->
  (forall a, In (EA a) L' -> EB (f a) = f' (EA a)) ->
  EL EB (List_map_inst3 A B f l) = map f' L'.
Proof. intros <- H. apply EL_map, H. Qed.

Lemma EL_foldl_eq {A B A' B'} (EA : A -> A') (EB : B -> B') (f : A -> B -> A)
    (f' : A' -> B' -> A') l L' a a' :
  EL EB l = L' -> EA a = a' ->
  (forall a b, In (EB b) L' -> EA (f a b) = f' (EA a) (EB b)) ->
  EA (List_foldl_inst3 A B f a l) = fold_left f' L' a'.
Proof. intros <- <- H. apply EL_foldl, H. Qed.

(** A [let] on both sides: relate the bound values, then the bodies for an
    arbitrary value. *)
Lemma let_eq {A A' B B'} (EA : A -> A') (EB : B -> B') (a : A) (a' : A')
    (k : A -> B) (k' : A' -> B') :
  EA a = a' -> (forall x, EB (k x) = k' (EA x)) ->
  EB (let x := a in k x) = (let x := a' in k' x).
Proof. intros <- H. apply H. Qed.

Ltac step_let_with EA :=
  lazymatch goal with
  | |- ?EB (let x := ?a in @?k x) = (let y := ?a' in @?k' y) =>
      refine (let_eq EA EB a a' k k' _ _); [ | intro; cbv beta]
  end.
Tactic Notation "step_let" constr(EA) := step_let_with EA.


Lemma let_eq_keep {A A' B B'} (EA : A -> A') (EB : B -> B') (a : A) (a' : A')
    (k : A -> B) (k' : A' -> B') :
  EA a = a' -> (forall x, EA x = a' -> EB (k x) = k' (EA x)) ->
  EB (let x := a in k x) = (let x := a' in k' x).
Proof. intros H1 H. cbv zeta. rewrite <- H1. apply H, H1. Qed.

(** A [let] of a pair in Lean, against a [let] that names the parts of the pair in Rocq. *)
Lemma let_pair_eq {A B C A' B' C'} (EA : A -> A') (EB : B -> B') (EC : C -> C')
    (a : LProd A B) (a' : A' * B') (k : LProd A B -> C) (k' : A' -> B' -> C') :
  EPr EA EB a = a' ->
  (forall x, EC (k x) = k' (EA (Imported.fst3 _ _ x)) (EB (Imported.snd3 _ _ x))) ->
  EC (let x := a in k x) = (let '(u, v) := a' in k' u v).
Proof. intros <- H. apply H. Qed.

Ltac step_let_pair_with EA EB :=
  lazymatch goal with
  | |- ?EC (let x := ?a in @?k x) = (let '(u, v) := ?a' in @?k' u v) =>
      refine (let_pair_eq EA EB EC a a' k k' _ _); [ | intro; cbv beta]
  end.
Tactic Notation "step_let_pair" constr(EA) constr(EB) := step_let_pair_with EA EB.

(** As [step_let], but the body may use what the bound value is. *)
Ltac step_let_keep_with EA :=
  lazymatch goal with
  | |- ?EB (let x := ?a in @?k x) = (let y := ?a' in @?k' y) =>
      refine (let_eq_keep EA EB a a' k k' _ _); [ | intros ? ?; cbv beta]
  end.
Tactic Notation "step_let_keep" constr(EA) := step_let_keep_with EA.

(** ** [do] blocks in the [Option] monad *)
Abbreviation LUnit := Imported.Unit.

Lemma EO_pure {A A'} (E : A -> A') a : EO E (opure A a) = Some (E a).
Proof. reflexivity. Qed.

Lemma EO_some {A A'} (E : A -> A') a : EO E (Option_some_inst1 A a) = Some (E a).
Proof. reflexivity. Qed.

Lemma EO_none {A A'} (E : A -> A') : EO E (Option_none_inst1 A) = None.
Proof. reflexivity. Qed.

(** A step [fail if c] before [rest], as Lean elaborates it, against [fail if b in rest].
    [U] is the unit type of the Lean block. *)
Lemma do_fail_if {T T'} (E : T -> T') (U : Type) (u : U) (c : SProp) (d : Decidable c)
    (jp : U -> LOption T) (b : bool) (rest : option T') :
  decb d = b -> (b = false -> EO E (jp u) = rest) ->
  EO E (let j := jp in ite (LOption T) c d (obind U T (ofail U) (fun r => j r)) (j u))
  = if b then None else rest.
Proof.
  intros <- H. cbv zeta. rewrite ite_decb.
  destruct (decb d); [reflexivity | apply H; reflexivity].
Qed.

Ltac do_fail_if_step :=
  lazymatch goal with
  | |- EO ?E (let j := ?jp in ite _ ?c ?d _ _) = (if ?b then None else ?rest) =>
      first [ refine (do_fail_if E LUnit Unit_unit c d jp b rest _ _)
            | refine (do_fail_if E PUnit PUnit_unit c d jp b rest _ _) ];
      [ | intros ?; cbv beta]
  end.

(** The Rocq specification writes > and >= as [>?] and [>=?]. In Lean they are < and <= with
    the operands exchanged. *)
Ltac flip := rewrite ?Z.gtb_ltb, ?Z.geb_leb.

(** [let a ← x; f a]. *)
Lemma EO_bind_eq {A B A' B'} (EA : A -> A') (EB : B -> B') x f (x' : option A')
    (f' : A' -> option B') :
  EO EA x = x' -> (forall a, EO EB (f a) = f' (EA a)) ->
  EO EB (obind A B x f) = R.option_bind x' f'.
Proof. intros <- H. destruct x as [|a]; [reflexivity | apply H]. Qed.

Ltac bind_step_with EA :=
  lazymatch goal with
  | |- EO ?EB (Bind_bind_inst3 _ _ _ _ ?x ?f) = R.option_bind ?x' ?f' =>
      refine (EO_bind_eq EA EB x f x' f' _ _); [ | intros ?; cbv beta]
  end.
Tactic Notation "bind_step" constr(EA) := bind_step_with EA.
