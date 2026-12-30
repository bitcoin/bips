import Secp521r1Schnorr
import Restricted

/-!
# The Lean specification and its restricted form define the same functions

`Secp521r1Schnorr` is the Lean specification of `bip-schnorr-secp521r1.md`, and
`Restricted` (`Restricted.lean`) defines its functions a second time, in the
part of Lean that can be translated to Rocq. This file proves that the two define the same
functions.

The types of the two differ, and the theorems relate them as follows:

- A byte array `x : ByteArray` corresponds to the list of its bytes, `x.data.toList`, and an
  array of byte arrays or of numbers to the list of its elements.
- A name `name : String` corresponds to the list of the bytes of its UTF-8 encoding,
  `name.toUTF8.data.toList`.
- A word `w : UInt32` or `w : UInt64` corresponds to its value, `w.toNat`.
- A point `P` corresponds to the point `toR P` with the same coordinates.

Every theorem says that a function of the specification, followed by this correspondence on its
result, is the function of the restricted form applied to the corresponding arguments. The
theorems hold for all inputs, without any hypothesis. The main ones are `SecKeyGen_eq`,
`PubKey_eq`, `Verify_eq`, `Sign_eq`, `Sign_cshake128_eq`, `Sign_shake128_eq`, and
`BatchVerify_eq`, at the end of the file.
-/

namespace Secp521r1Schnorr.Equivalence

/-! ## Byte arrays -/

/-- Byte arrays with the same list of bytes are equal. -/
theorem bytes_injective {x y : ByteArray} (h : x.data.toList = y.data.toList) : x = y := by
  cases x; cases y; simp_all

/-- Every list of bytes is the list of the bytes of a byte array. -/
theorem bytes_surjective (l : List UInt8) : ∃ x : ByteArray, x.data.toList = l :=
  ⟨⟨l.toArray⟩, rfl⟩

/-- The loop of `ByteArray.foldl`, from position `j` and with fuel `i`. -/
theorem foldl_loop {β : Type} (f : β → UInt8 → β) (x : ByteArray) (i j : Nat) (b : β)
    (h : x.size ≤ j + i) :
    (ByteArray.foldlM.loop (m := Id) (fun b a => pure (f b a)) x x.size (Nat.le_refl _) i j b).run
      = (x.data.toList.drop j).foldl f b := by
  induction i generalizing j b with
  | zero =>
    unfold ByteArray.foldlM.loop
    have : x.data.toList.drop j = [] := by simpa using h
    split <;> simp [this]
  | succ i ih =>
    unfold ByteArray.foldlM.loop
    split
    · rename_i hlt
      have hlt' : j < x.data.toList.length := hlt
      rw [List.drop_eq_getElem_cons hlt', List.foldl_cons, ← ih (j + 1) _ (by omega)]
      rfl
    · rename_i hnlt
      have : x.data.toList.drop j = [] := by simpa using Nat.le_of_not_lt hnlt
      simp [this]

/-- A left fold over a byte array is the left fold over the list of its bytes. -/
theorem foldl_eq {β : Type} (f : β → UInt8 → β) (b : β) (x : ByteArray) :
    x.foldl f b = x.data.toList.foldl f b := by
  have := foldl_loop f x (x.size - 0) 0 b (by omega)
  simpa [ByteArray.foldl, ByteArray.foldlM] using this

/-- The length of a byte array. (This holds by definition, as do the lemmas about the constants
    of the curve below. Their proofs are not `rfl`, so that `simp` rewrites with them as with any
    other equation; with `rfl`, it would change the condition of an `if` without changing the
    instance that decides it.) -/
theorem size_eq (x : ByteArray) : x.size = x.data.toList.length := by
  rw [Array.length_toList]; rfl

theorem int_to_bytes_eq (l x : Nat) :
    (int_to_bytes x l).data.toList = Restricted.int_to_bytes x l := by
  simp [int_to_bytes, Restricted.int_to_bytes]

theorem int_from_bytes_eq (x : ByteArray) :
    int_from_bytes x = Restricted.int_from_bytes x.data.toList := by
  simp [int_from_bytes, Restricted.int_from_bytes, foldl_eq]

theorem xor_bytes_eq (x y : ByteArray) :
    (xor_bytes x y).data.toList = Restricted.xor_bytes x.data.toList y.data.toList := by
  simp [xor_bytes, Restricted.xor_bytes]

theorem append_eq (x y : ByteArray) : (x ++ y).data.toList = x.data.toList ++ y.data.toList := by
  simp

/-- (`simp` does not rewrite the first argument of `List.extract`, because the type of the default
    value of the last one depends on it. Where it has to, the proofs below unfold `List.extract`
    with `List.extract_eq_take_drop`.) -/
theorem extract_eq (x : ByteArray) (i j : Nat) :
    (x.extract i j).data.toList = x.data.toList.extract i j := by
  simp

theorem int_fold_lt (x : List UInt8) (acc : Nat) :
    x.foldl (fun acc byte => 256 * acc + byte.toNat) acc < (acc + 1) * 256 ^ x.length := by
  induction x generalizing acc with
  | nil => simp
  | cons byte x ih =>
    have h := ih (256 * acc + byte.toNat)
    have hb : byte.toNat < 256 := byte.toNat_lt
    have : (256 * acc + byte.toNat + 1) * 256 ^ x.length ≤ (acc + 1) * 256 * 256 ^ x.length :=
      Nat.mul_le_mul_right _ (by omega)
    simp only [List.foldl_cons, List.length_cons, Nat.pow_succ]
    rw [Nat.mul_comm (256 ^ x.length) 256, ← Nat.mul_assoc]
    omega

/-- The integer that `l` bytes encode is below 2^(8l). -/
theorem int_from_bytes_lt (x : List UInt8) : Restricted.int_from_bytes x < 256 ^ x.length := by
  simpa [Restricted.int_from_bytes] using int_fold_lt x 0

/-- The integer that the bytes `i..i+k-1` of a byte array encode is below 2^(8k). -/
theorem int_from_bytes_extract_lt (x : ByteArray) (i k : Nat) :
    int_from_bytes (x.extract i (i + k)) < 256 ^ k := by
  rw [int_from_bytes_eq]
  refine Nat.lt_of_lt_of_le (int_from_bytes_lt _) (Nat.pow_le_pow_right (by decide) ?_)
  rw [← size_eq, ByteArray.size_extract]
  omega

/-! ## Lists and loops -/

/-- `elem` on the list of the values of the words of an array is the indexing of the array. -/
theorem elem_eq {α : Type} [Inhabited α] (g : α → Nat) (hg : g default = 0) (W : Array α)
    (i : Nat) :
    Restricted.elem (W.toList.map g) i = g W[i]! := by
  simp only [Restricted.elem, List.headD_eq_head?_getD, List.head?_drop]
  by_cases h : i < W.size
  · simp [h]
  · simp [h, hg]

theorem elem_cons_zero (a : Nat) (l : List Nat) : Restricted.elem (a :: l) 0 = a := rfl

theorem elem_cons_succ (a : Nat) (l : List Nat) (i : Nat) :
    Restricted.elem (a :: l) (i + 1) = Restricted.elem l i := rfl

/-- Two folds over the same list whose steps preserve a relation between their states. -/
theorem foldl_rel {α β γ : Type} (R : α → β → Prop) (f : α → γ → α) (g : β → γ → β) (l : List γ)
    (a : α) (b : β) (h : R a b) (hstep : ∀ a b c, c ∈ l → R a b → R (f a c) (g b c)) :
    R (l.foldl f a) (l.foldl g b) := by
  induction l generalizing a b with
  | nil => exact h
  | cons c l ih =>
    exact ih _ _ (hstep a b c List.mem_cons_self h) fun a b c' hc' =>
      hstep a b c' (List.mem_cons_of_mem _ hc')

/-- The concatenation of byte arrays by a fold is the concatenation of their lists of bytes. -/
theorem foldl_append_eq {α : Type} (g : α → ByteArray) (l : List α) (acc : ByteArray) :
    (l.foldl (fun acc a => acc ++ g a) acc).data.toList
      = acc.data.toList ++ (l.map fun a => (g a).data.toList).flatten := by
  induction l generalizing acc with
  | nil => simp
  | cons a l ih => simp [ih, List.append_assoc]

/-! ## SHA256 -/

theorem K_eq : SHA256.K.toList.map UInt32.toNat = Restricted.SHA256.K := by decide
theorem H0_eq : SHA256.H0.toList.map UInt32.toNat = Restricted.SHA256.H0 := by decide

/-- The "and" of the complement of a word `x` and a word `z` is (x and z) xor z. -/
theorem not_and_eq32 (x z : UInt32) : (~~~x &&& z).toNat = (x.toNat &&& z.toNat) ^^^ z.toNat := by
  have h : (~~~x).toNat = x.toNat ^^^ (2 ^ 32 - 1) := by
    rw [← UInt32.xor_neg_one, UInt32.toNat_xor]; rfl
  rw [UInt32.toNat_and, h, Nat.and_xor_distrib_right, Nat.and_comm (2 ^ 32 - 1),
    Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt z.toNat_lt]

theorem Ch_eq (x y z : UInt32) :
    (SHA256.Ch x y z).toNat = Restricted.SHA256.Ch x.toNat y.toNat z.toNat := by
  rw [SHA256.Ch, Restricted.SHA256.Ch, UInt32.toNat_xor, UInt32.toNat_and, not_and_eq32]

theorem Maj_eq (x y z : UInt32) :
    (SHA256.Maj x y z).toNat = Restricted.SHA256.Maj x.toNat y.toNat z.toNat := by
  simp [SHA256.Maj, Restricted.SHA256.Maj]

theorem Sigma0_eq (x : UInt32) : (SHA256.Sigma0 x).toNat = Restricted.SHA256.Sigma0 x.toNat := by
  simp [SHA256.Sigma0, SHA256.rotr, Restricted.SHA256.Sigma0, Restricted.SHA256.rotr]

theorem Sigma1_eq (x : UInt32) : (SHA256.Sigma1 x).toNat = Restricted.SHA256.Sigma1 x.toNat := by
  simp [SHA256.Sigma1, SHA256.rotr, Restricted.SHA256.Sigma1, Restricted.SHA256.rotr]

theorem sigma0_eq (x : UInt32) : (SHA256.sigma0 x).toNat = Restricted.SHA256.sigma0 x.toNat := by
  simp [SHA256.sigma0, SHA256.rotr, Restricted.SHA256.sigma0, Restricted.SHA256.rotr]

theorem sigma1_eq (x : UInt32) : (SHA256.sigma1 x).toNat = Restricted.SHA256.sigma1 x.toNat := by
  simp [SHA256.sigma1, SHA256.rotr, Restricted.SHA256.sigma1, Restricted.SHA256.rotr]

/-- The relation between the working variables a, ..., h of both specifications. -/
def vars_rel (s : UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32 × UInt32)
    (v : List Nat) : Prop :=
  Restricted.elem v 0 = s.1.toNat ∧ Restricted.elem v 1 = s.2.1.toNat ∧
  Restricted.elem v 2 = s.2.2.1.toNat ∧ Restricted.elem v 3 = s.2.2.2.1.toNat ∧
  Restricted.elem v 4 = s.2.2.2.2.1.toNat ∧ Restricted.elem v 5 = s.2.2.2.2.2.1.toNat ∧
  Restricted.elem v 6 = s.2.2.2.2.2.2.1.toNat ∧ Restricted.elem v 7 = s.2.2.2.2.2.2.2.toNat

theorem compress_eq (H : Array UInt32) (block : ByteArray) :
    (SHA256.compress H block).toList.map UInt32.toNat
      = Restricted.SHA256.compress (H.toList.map UInt32.toNat) block.data.toList := by
  simp only [SHA256.compress, Restricted.SHA256.compress]
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    List.forIn_pure_yield_eq_foldl, bind_pure_comp, Id.run_pure, map_pure, List.range_eq_range',
    Nat.reduceSub, Nat.reduceAdd, Nat.reduceDiv]
  -- The message schedule.
  generalize hW' : List.foldl _ (List.map _ (List.range' 0 16)) (List.range' 0 48) = W'
  generalize hW : List.foldl _ (Array.map _ (Array.range 16)) _ = W
  have hWW : W.toList.map UInt32.toNat = W' := by
    rw [← hW, ← hW', show List.range' 16 48 = (List.range' 0 48).map (· + 16) by decide,
      List.foldl_map]
    refine foldl_rel (fun (W : Array UInt32) (W' : List Nat) => W.toList.map UInt32.toNat = W')
      _ _ _ _ _ ?_ ?_
    · simp only [Array.toList_map, Array.toList_range, List.map_map, List.range_eq_range']
      refine List.map_congr_left fun t _ => ?_
      rw [← extract_eq, ← int_from_bytes_eq]
      exact UInt32.toNat_ofNat'.trans (Nat.mod_eq_of_lt (int_from_bytes_extract_lt block (4 * t) 4))
    · intro W W' t _ h
      subst h
      simp [elem_eq UInt32.toNat rfl, sigma0_eq, sigma1_eq]
  subst hWW
  -- The working variables.
  generalize hs : List.foldl _ (H[0]!, H[1]!, H[2]!, H[3]!, H[4]!, H[5]!, H[6]!, H[7]!) _ = s
  generalize hv : List.foldl _ (List.map UInt32.toNat H.toList) (List.range' 0 64) = v
  have hsv : vars_rel s v := by
    rw [← hs, ← hv]
    refine foldl_rel vars_rel _ _ _ _ _ ?_ ?_
    · simp [vars_rel, elem_eq UInt32.toNat rfl]
    · intro s v t _ ⟨h0, h1, h2, h3, h4, h5, h6, h7⟩
      rw [← K_eq]
      simp [vars_rel, elem_cons_zero, elem_cons_succ, elem_eq UInt32.toNat rfl, h0, h1, h2, h3, h4,
        h5, h6, h7, Sigma0_eq, Sigma1_eq, Ch_eq, Maj_eq]
  obtain ⟨h0, h1, h2, h3, h4, h5, h6, h7⟩ := hsv
  simp [List.range', elem_eq UInt32.toNat rfl, h0, h1, h2, h3, h4, h5, h6, h7]

theorem SHA256_eq (x : ByteArray) : (SHA256 x).data.toList = Restricted.SHA256 x.data.toList := by
  simp only [SHA256, Restricted.SHA256]
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    List.forIn_pure_yield_eq_foldl, bind_pure_comp, Id.run_pure, map_pure, List.range_eq_range',
    Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one]
  generalize hp : x ++ int_to_bytes 128 1 ++ _ ++ _ = padded
  generalize hp' : x.data.toList ++ _ = padded'
  have hpp : padded.data.toList = padded' := by
    have h : (64 - (x.size + 9) % 64) % 64 = (119 - x.data.toList.length % 64) % 64 := by
      rw [← size_eq]; omega
    rw [← hp, ← hp', h]
    simp only [append_eq, int_to_bytes_eq, List.append_assoc, ← size_eq]
    rfl
  subst hpp
  rw [← Array.foldl_toList, foldl_append_eq, ← size_eq]
  generalize hH : List.foldl _ SHA256.H0 _ = Hc
  generalize hH' : List.foldl _ Restricted.SHA256.H0 _ = H'
  have hHH : Hc.toList.map UInt32.toNat = H' := by
    rw [← hH, ← hH']
    refine foldl_rel (fun (H : Array UInt32) (H' : List Nat) => H.toList.map UInt32.toNat = H')
      _ _ _ _ _ H0_eq ?_
    intro H H' i _ h
    subst h
    rw [compress_eq, extract_eq]
  subst hHH
  simp [int_to_bytes_eq, Function.comp_def]

/-! ## Keccak-f[1600], SHAKE128, and cSHAKE128 -/

theorem RC_eq : Keccak.RC.toList.map UInt64.toNat = Restricted.Keccak.RC := by decide
theorem rho_eq : Keccak.rho.toList.map UInt64.toNat = Restricted.Keccak.rho := by decide

theorem rho_lt (j : Nat) : (Keccak.rho[j]!).toNat < 64 := by
  by_cases h : j < 25
  · revert j; decide
  · have : ¬ j < Keccak.rho.size := h
    simp only [getElem!_neg Keccak.rho j this]
    decide

theorem rotl_eq (x r : UInt64) (h : r.toNat < 64) :
    (Keccak.rotl x r).toNat = Restricted.Keccak.rotl x.toNat r.toNat := by
  have hsub : (64 - r).toNat = 64 - r.toNat :=
    UInt64.toNat_sub_of_le 64 r (by rw [UInt64.le_iff_toNat_le]; exact Nat.le_of_lt h)
  simp only [Keccak.rotl, Restricted.Keccak.rotl, UInt64.toNat_or, UInt64.toNat_shiftLeft,
    UInt64.toNat_shiftRight, hsub, Nat.mod_eq_of_lt h]
  by_cases hr : r.toNat = 0
  · have : x.toNat >>> 64 = 0 := by
      rw [Nat.shiftRight_eq_div_pow]; exact Nat.div_eq_of_lt x.toNat_lt
    simp [hr, this, Nat.mod_eq_of_lt x.toNat_lt]
  · rw [Nat.mod_eq_of_lt (by omega : 64 - r.toNat < 64)]

/-- The values of the words of an array, from the values of its elements. -/
theorem map_toNat_eq (X : Array UInt64) (n : Nat) (F : Nat → Nat) (hsize : X.size = n)
    (h : ∀ k, k < n → (X[k]!).toNat = F k) : X.toList.map UInt64.toNat = (List.range n).map F := by
  refine List.ext_getElem (by simp [hsize]) fun k h1 h2 => ?_
  have hk : k < X.size := by simpa using h1
  simp [← h k (by omega), getElem!_pos X k hk]

/-- The "and" of the complement of a lane `x` and a lane `z` is (x and z) xor z. -/
theorem not_and_eq64 (x z : UInt64) : (~~~x &&& z).toNat = (x.toNat &&& z.toNat) ^^^ z.toNat := by
  have h : (~~~x).toNat = x.toNat ^^^ (2 ^ 64 - 1) := by
    rw [← UInt64.xor_neg_one, UInt64.toNat_xor]; rfl
  rw [UInt64.toNat_and, h, Nat.and_xor_distrib_right, Nat.and_comm (2 ^ 64 - 1),
    Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt z.toNat_lt]

theorem round_eq (A : Array UInt64) (rc : UInt64) :
    (Keccak.round A rc).toList.map UInt64.toNat
      = Restricted.Keccak.round (A.toList.map UInt64.toNat) rc.toNat := by
  unfold Keccak.round Restricted.Keccak.round
  extract_lets C D A1 B A2 C' D' A1' B' A2'
  have hC : C.toList.map UInt64.toNat = C' := by
    simp only [C, C', Array.toList_map, Array.toList_range, List.map_map]
    refine List.map_congr_left fun x _ => ?_
    simp [elem_eq UInt64.toNat rfl]
  have hD : D.toList.map UInt64.toNat = D' := by
    simp only [D, D', ← hC, Array.toList_map, Array.toList_range, List.map_map]
    refine List.map_congr_left fun x _ => ?_
    simp [elem_eq UInt64.toNat rfl, rotl_eq _ 1 (by decide)]
  have hA1 : A1.toList.map UInt64.toNat = A1' := by
    simp only [A1, A1', ← hD, Array.toList_map, Array.toList_range, List.map_map]
    refine List.map_congr_left fun i _ => ?_
    simp [elem_eq UInt64.toNat rfl]
  have hB : B.toList.map UInt64.toNat = B' := by
    simp only [B, B', ← hA1, ← rho_eq, Array.toList_map, Array.toList_range, List.map_map]
    refine List.map_congr_left fun i _ => ?_
    simp [elem_eq UInt64.toNat rfl, rotl_eq _ _ (rho_lt _)]
  have hA2 : A2.toList.map UInt64.toNat = A2' := by
    simp only [A2, A2', ← hB, Array.toList_map, Array.toList_range, List.map_map]
    refine List.map_congr_left fun i _ => ?_
    simp [elem_eq UInt64.toNat rfl, -UInt64.toNat_and, not_and_eq64]
  have hsize : A2.size = 25 := by simp [A2]
  rw [← hA2]
  refine map_toNat_eq _ 25 _ (by simpa using hsize) fun k hk => ?_
  rw [getElem!_pos _ k (by simpa [hsize] using hk), Array.getElem_modify]
  by_cases h : k = 0
  · subst h; simp [elem_eq UInt64.toNat rfl, getElem!_pos A2 0 (by omega)]
  · have h' : ¬ 0 = k := fun e => h e.symm
    simp [h, h', elem_eq UInt64.toNat rfl, getElem!_pos A2 k (by omega)]

theorem size_round (A : Array UInt64) (rc : UInt64) : (Keccak.round A rc).size = 25 := by
  simp [Keccak.round]

theorem size_keccak_f1600 (A : Array UInt64) : (keccak_f1600 A).size = 25 := by
  simp [keccak_f1600, Keccak.RC, size_round]

theorem keccak_f1600_eq (A : Array UInt64) :
    (keccak_f1600 A).toList.map UInt64.toNat
      = Restricted.keccak_f1600 (A.toList.map UInt64.toNat) := by
  rw [keccak_f1600, Restricted.keccak_f1600, ← RC_eq, List.foldl_map, ← Array.foldl_toList]
  refine foldl_rel (fun (A : Array UInt64) (A' : List Nat) => A.toList.map UInt64.toNat = A')
    _ _ _ _ _ rfl ?_
  intro A A' rc _ h
  subst h
  exact round_eq A rc


theorem getElem?_foldl_modify (g : Nat → UInt64) (A : Array UInt64) (n k : Nat) :
    ((List.range n).foldl (fun A j => A.modify j (· ^^^ g j)) A)[k]?
      = if k < n then A[k]?.map (· ^^^ g k) else A[k]? := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil,
      Array.getElem?_modify, ih]
    by_cases h : n = k
    · subst h; simp
    · have : k < n + 1 ↔ k < n := by omega
      simp [h, this]

theorem size_foldl_modify (g : Nat → UInt64) (A : Array UInt64) (n : Nat) :
    ((List.range n).foldl (fun A j => A.modify j (· ^^^ g j)) A).size = A.size := by
  induction n with
  | zero => simp
  | succ n ih => simp [List.range_succ, ih]

theorem lane_of_bytes_eq (x : ByteArray) (h : x.size ≤ 8) :
    (Keccak.lane_of_bytes x).toNat = Restricted.int_from_bytes x.data.toList.reverse := by
  have hlt : Restricted.int_from_bytes x.data.toList.reverse < 256 ^ 8 :=
    Nat.lt_of_lt_of_le (int_from_bytes_lt _) (Nat.pow_le_pow_right (by decide) (by simpa using h))
  rw [Keccak.lane_of_bytes, int_from_bytes_eq]
  simpa [Nat.toUInt64] using Nat.mod_eq_of_lt hlt

theorem bytes_of_lane_eq (a : UInt64) :
    (Keccak.bytes_of_lane a).data.toList = (Restricted.int_to_bytes a.toNat 8).reverse := by
  simp [Keccak.bytes_of_lane, int_to_bytes_eq]

theorem keccak_sponge_eq (rate : Nat) (data : ByteArray) (l : Nat) :
    (keccak_sponge rate data l).data.toList = Restricted.keccak_sponge rate data.data.toList l := by
  simp only [keccak_sponge, Restricted.keccak_sponge]
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    List.forIn_pure_yield_eq_foldl, bind_pure_comp, Id.run_pure, map_pure, ← List.range_eq_range',
    Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one]
  -- Absorbing.
  generalize hA : List.foldl _ (Array.replicate 25 (0 : UInt64)) _ = A
  generalize hA' : List.foldl _ (List.replicate 25 0) _ = A'
  have hAA : A.toList.map UInt64.toNat = A' ∧ A.size = 25 := by
    rw [← hA, ← hA', ← size_eq]
    refine foldl_rel
      (fun (A : Array UInt64) (A' : List Nat) => A.toList.map UInt64.toNat = A' ∧ A.size = 25)
      _ _ _ _ _ ⟨by simp, by simp⟩ ?_
    intro A A' i _ ⟨h, hsize⟩
    subst h
    refine ⟨?_, size_keccak_f1600 _⟩
    rw [keccak_f1600_eq]
    congr 1
    refine map_toNat_eq _ 25 _ (by rw [size_foldl_modify]; exact hsize) fun k hk => ?_
    rw [Array.getElem!_eq_getD, Array.getD_eq_getD_getElem?, getElem?_foldl_modify,
      Array.getElem?_eq_getElem (by omega), elem_eq UInt64.toNat rfl, getElem!_pos A k (by omega)]
    split
    · rename_i hk8
      rw [Option.map_some, Option.getD_some, UInt64.toNat_xor, ByteArray.extract_extract,
        Nat.min_eq_left (by omega), lane_of_bytes_eq _ (by rw [ByteArray.size_extract]; omega),
        extract_eq, Nat.add_assoc]
    · rfl
  obtain ⟨hAA, -⟩ := hAA
  subst hAA
  -- Squeezing.
  generalize hs : List.foldl _ (A, ByteArray.empty) _ = s
  generalize hs' : List.foldl _ (A.toList.map UInt64.toNat, []) _ = s'
  have hss : s.1.toList.map UInt64.toNat = s'.1 ∧ s.2.data.toList = s'.2 := by
    rw [← hs, ← hs']
    refine foldl_rel
      (fun (s : Array UInt64 × ByteArray) (s' : List Nat × List UInt8) =>
        s.1.toList.map UInt64.toNat = s'.1 ∧ s.2.data.toList = s'.2)
      _ _ _ _ _ ⟨rfl, rfl⟩ ?_
    intro s s' _ _ ⟨h1, h2⟩
    refine ⟨by rw [keccak_f1600_eq, h1], ?_⟩
    rw [append_eq, extract_eq, ← Array.foldl_toList, foldl_append_eq, h2, ← h1]
    simp [bytes_of_lane_eq, Function.comp_def]
  rw [extract_eq, hss.2]

/-- The q bytes of the padding of SHAKE128, for q in the range 1..168: the byte 0x1F, zero
    bytes, and the byte 0x80 are the little-endian encoding of 31 + 2^(8q-1). -/
theorem SHAKE128_pad_eq : ∀ q, q < 169 → 0 < q →
    ((Array.replicate q (0 : UInt8)).modify 0 (· ^^^ 0x1F) |>.modify (q - 1) (· ^^^ 0x80)).toList
      = (Restricted.int_to_bytes (31 + 2 ^ (8 * q - 1)) q).reverse := by
  decide +kernel

theorem SHAKE128_eq (M : ByteArray) (d : Nat) :
    (SHAKE128 M d).data.toList = Restricted.SHAKE128 M.data.toList d := by
  unfold SHAKE128 Restricted.SHAKE128
  extract_lets rate q pad q'
  have hq : q = q' := by simp only [q, q', size_eq]
  rw [keccak_sponge_eq, append_eq, ← hq]
  exact congrArg (fun pad => Restricted.keccak_sponge rate (M.data.toList ++ pad) (d / 8))
    (SHAKE128_pad_eq q (by simp only [q, rate]; omega) (by simp only [q, rate]; omega))

theorem left_encode_eq (x : Nat) : (left_encode x).data.toList = Restricted.left_encode x := by
  simp [left_encode, Restricted.left_encode, int_to_bytes_eq]

theorem encode_string_eq (S : ByteArray) :
    (encode_string S).data.toList = Restricted.encode_string S.data.toList := by
  rw [encode_string, Restricted.encode_string, append_eq, left_encode_eq, size_eq]

theorem bytepad_eq (X : ByteArray) (w : Nat) :
    (bytepad X w).data.toList = Restricted.bytepad X.data.toList w := by
  simp only [bytepad, Restricted.bytepad, append_eq, left_encode_eq, int_to_bytes_eq, size_eq,
    List.length_append]

/-- The q bytes of the padding of cSHAKE128, for q in the range 1..168: the byte 0x04, zero
    bytes, and the byte 0x80 are the little-endian encoding of 4 + 2^(8q-1). -/
theorem pad_eq : ∀ q, q < 169 → 0 < q →
    ((Array.replicate q (0 : UInt8)).modify 0 (· ^^^ 0x04) |>.modify (q - 1) (· ^^^ 0x80)).toList
      = (Restricted.int_to_bytes (4 + 2 ^ (8 * q - 1)) q).reverse := by
  decide +kernel

theorem cSHAKE128_eq (X : ByteArray) (L : Nat) (N S : ByteArray) :
    (cSHAKE128 X L N S).data.toList
      = Restricted.cSHAKE128 X.data.toList L N.data.toList S.data.toList := by
  unfold cSHAKE128 Restricted.cSHAKE128
  extract_lets rate data q pad data' q'
  have hdata : data.data.toList = data' := by
    simp only [data, data', append_eq, bytepad_eq, encode_string_eq]
  have hq : q = q' := by simp only [q, q', ← hdata, size_eq]
  rw [keccak_sponge_eq, append_eq, hdata, ← hq]
  exact congrArg (fun pad => Restricted.keccak_sponge rate (data' ++ pad) (L / 8))
    (pad_eq q (by simp only [q, rate]; omega) (by simp only [q, rate]; omega))

/-! ## The curve -/

/-- The point of the restricted form that corresponds to a point. -/
def toR : Point → Restricted.Point
  | .infinity => .infinity
  | .affine x y => .affine x y

theorem toR_inj {P Q : Point} : toR P = toR Q ↔ P = Q := by
  cases P <;> cases Q <;> simp [toR]

theorem toR_surjective (P' : Restricted.Point) : ∃ P, toR P = P' := by
  cases P' with
  | infinity => exact ⟨.infinity, rfl⟩
  | affine x y => exact ⟨.affine x y, rfl⟩

theorem p_eq : p = Restricted.p := by rw [p, Restricted.p]
theorem n_eq : n = Restricted.n := by rw [n, Restricted.n]
theorem b_eq : b = Restricted.b := by rw [b, Restricted.b]
theorem G_eq : toR G = Restricted.G := by rw [G, Restricted.G, toR]

theorem is_infinite_eq (P : Point) : is_infinite P = Restricted.is_infinite (toR P) := by
  cases P <;> rfl

theorem mod_p_eq (z : Int) : mod_p z = Restricted.mod_p z := by rw [mod_p, Restricted.mod_p, p_eq]

theorem pow_mod_p_eq (x e : Nat) : pow_mod_p x e = Restricted.pow_mod_p x e := by
  induction e using Nat.strongRecOn with
  | _ e ih =>
    unfold pow_mod_p Restricted.pow_mod_p
    split
    · rfl
    · rw [ih (e / 2) (Nat.div_lt_self (by omega) (by omega)), p_eq]

theorem inv_mod_p_eq (z : Int) : inv_mod_p z = Restricted.inv_mod_p z := by
  rw [inv_mod_p, Restricted.inv_mod_p, pow_mod_p_eq, mod_p_eq, p_eq]

theorem point_add_eq (P Q : Point) :
    toR (point_add P Q) = Restricted.point_add (toR P) (toR Q) := by
  cases P <;> cases Q <;>
    simp only [point_add, apply_ite toR, inv_mod_p_eq, mod_p_eq] <;>
    simp only [toR, Restricted.point_add]

theorem add_eq (P Q : Point) : toR (P + Q) = toR P + toR Q := point_add_eq P Q

theorem point_mul_eq (k : Nat) (P : Point) :
    toR (point_mul k P) = Restricted.point_mul k (toR P) := by
  induction k using Nat.strongRecOn generalizing P with
  | _ k ih =>
    unfold point_mul Restricted.point_mul
    split
    · rfl
    · have h := ih (k / 2) (Nat.div_lt_self (by omega) (by omega)) (P + P)
      rw [add_eq] at h
      split
      · rw [add_eq, h]
      · exact h

/-! ## Hash functions -/

theorem hash_eq (name : String) (x : ByteArray) :
    (hash name x).data.toList = Restricted.hash name.toUTF8.data.toList x.data.toList := by
  simp only [hash, Restricted.hash, SHA256_eq, append_eq, List.append_assoc]

theorem xSHA256_eq (name : String) (x : ByteArray) (l : Nat) :
    (xSHA256 name x l).data.toList
      = Restricted.xSHA256 name.toUTF8.data.toList x.data.toList l := by
  simp only [xSHA256, Restricted.xSHA256]
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    List.forIn_pure_yield_eq_foldl, bind_pure_comp, Id.run_pure, map_pure, ← List.range_eq_range',
    Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one]
  rw [extract_eq, foldl_append_eq]
  simp only [hash_eq, append_eq, int_to_bytes_eq, size_eq, ByteArray.data_empty, Array.toList_empty,
    List.nil_append, List.extract_eq_take_drop, List.append_assoc]

theorem cxof_cshake128_eq (name : String) (x : ByteArray) (l : Nat) :
    (cxof_cshake128 name x l).data.toList
      = Restricted.cxof_cshake128 name.toUTF8.data.toList x.data.toList l := by
  rw [cxof_cshake128, Restricted.cxof_cshake128, cSHAKE128_eq]
  rfl

theorem cxof_shake128_eq (name : String) (x : ByteArray) (l : Nat) :
    (cxof_shake128 name x l).data.toList
      = Restricted.cxof_shake128 name.toUTF8.data.toList x.data.toList l := by
  simp only [cxof_shake128, Restricted.cxof_shake128, SHAKE128_eq, append_eq, int_to_bytes_eq,
    size_eq, List.append_assoc]

theorem tag_aux_eq : "secp521r1-schnorr/aux".toUTF8.data.toList = Restricted.tag_aux := by decide
theorem tag_nonce_eq : "secp521r1-schnorr/nonce".toUTF8.data.toList = Restricted.tag_nonce := by
  decide
theorem tag_challenge_eq :
    "secp521r1-schnorr/challenge".toUTF8.data.toList = Restricted.tag_challenge := by decide

/-! ## Encodings -/

/-- A function applied to the result of a step that can fail. -/
theorem map_ite_none {α β : Type} (f : α → β) (c : Prop) [Decidable c] (x : Option α) :
    Option.map f (if c then none else x) = if c then none else Option.map f x := by
  split <;> rfl


theorem point_to_bytes_eq (P : Point) :
    (point_to_bytes P).data.toList = Restricted.point_to_bytes (toR P) := by
  cases P <;>
    simp only [point_to_bytes, Restricted.point_to_bytes, toR, append_eq, extract_eq,
      List.extract_eq_take_drop, int_to_bytes_eq, n_eq]

theorem scalar_to_bytes_eq (s : Nat) :
    (scalar_to_bytes s).data.toList = Restricted.scalar_to_bytes s := by
  simp only [scalar_to_bytes, Restricted.scalar_to_bytes, append_eq, extract_eq,
    List.extract_eq_take_drop, int_to_bytes_eq]

theorem sig_to_bytes_eq (R : Point) (s : Nat) :
    (sig_to_bytes R s).data.toList = Restricted.sig_to_bytes (toR R) s := by
  simp only [sig_to_bytes, Restricted.sig_to_bytes, append_eq, extract_eq,
    List.extract_eq_take_drop, int_to_bytes_eq, int_from_bytes_eq, point_to_bytes_eq,
    scalar_to_bytes_eq, List.append_assoc]

theorem point_from_bytes_eq (x : ByteArray) :
    (point_from_bytes x).map toR = Restricted.point_from_bytes x.data.toList := by
  simp only [point_from_bytes, Restricted.point_from_bytes, int_from_bytes_eq, append_eq,
    extract_eq, List.extract_eq_take_drop, int_to_bytes_eq, size_eq, p_eq, b_eq, mod_p_eq,
    pow_mod_p_eq]
  simp only [failure, map_ite_none, bind, Option.bind, pure, Option.map_some, toR]

theorem scalar_from_bytes_checked_eq (x : ByteArray) :
    scalar_from_bytes_checked x = Restricted.scalar_from_bytes_checked x.data.toList := by
  simp only [scalar_from_bytes_checked, Restricted.scalar_from_bytes_checked, int_from_bytes_eq,
    append_eq, extract_eq, List.extract_eq_take_drop, int_to_bytes_eq, size_eq, n_eq]

theorem scalar_from_bytes_nonzero_checked_eq (x : ByteArray) :
    scalar_from_bytes_nonzero_checked x
      = Restricted.scalar_from_bytes_nonzero_checked x.data.toList := by
  rw [scalar_from_bytes_nonzero_checked, Restricted.scalar_from_bytes_nonzero_checked,
    scalar_from_bytes_checked_eq]

theorem sig_from_bytes_eq (x : ByteArray) :
    (sig_from_bytes x).map (fun Rs => (toR Rs.1, Rs.2))
      = Restricted.sig_from_bytes x.data.toList := by
  have hR := point_from_bytes_eq
    (int_to_bytes (int_from_bytes (x.extract 0 1) &&& 11) 1 ++ x.extract 1 66)
  have hs := scalar_from_bytes_checked_eq
    (int_to_bytes (int_from_bytes (x.extract 0 1) &&& 20) 1 ++ x.extract 66 131)
  simp only [sig_from_bytes, Restricted.sig_from_bytes]
  simp only [int_from_bytes_eq, append_eq, extract_eq, List.extract_eq_take_drop, int_to_bytes_eq,
    size_eq] at hR hs ⊢
  rw [← hR, hs]
  generalize point_from_bytes _ = oR
  generalize Restricted.scalar_from_bytes_checked _ = os
  cases oR <;> cases os <;>
    simp only [failure, map_ite_none,
      Option.map_none, bind, Option.bind, pure, Option.map_some]

/-! ## Secret Key Generation, Public Key Generation, Verification, and Signing -/

theorem SecKeyGen_eq (d : Nat) :
    (SecKeyGen d).map (·.data.toList) = Restricted.SecKeyGen d := by
  simp only [SecKeyGen, Restricted.SecKeyGen, failure, map_ite_none, bind, Option.bind, pure,
    Option.map_some, scalar_to_bytes_eq, n_eq]

theorem PubKey_eq (sk : ByteArray) :
    (PubKey sk).map (·.data.toList) = Restricted.PubKey sk.data.toList := by
  rw [PubKey, Restricted.PubKey, ← scalar_from_bytes_nonzero_checked_eq]
  cases scalar_from_bytes_nonzero_checked sk <;>
    simp only [bind, Option.bind, pure, Option.map_none, Option.map_some, point_to_bytes_eq,
      point_mul_eq, G_eq]

theorem Verify_eq (pk m sig : ByteArray) :
    Verify pk m sig = Restricted.Verify pk.data.toList m.data.toList sig.data.toList := by
  rw [Verify, Restricted.Verify, ← point_from_bytes_eq, ← sig_from_bytes_eq]
  cases point_from_bytes pk with
  | none => rfl
  | some P =>
    cases sig_from_bytes sig with
    | none => rfl
    | some Rs =>
      obtain ⟨R, s⟩ := Rs
      simp only [bind, Option.bind, Option.map_some, int_from_bytes_eq, hash_eq, append_eq,
        point_to_bytes_eq, tag_challenge_eq, ← G_eq, ← point_mul_eq, ← add_eq, ne_eq, toR_inj,
        List.append_assoc]

/-- A cXOF of the restricted form that agrees with a cXOF. -/
def cxof_rel (cxof : CXOF) (cxof' : Restricted.CXOF) : Prop :=
  ∀ name x l, (cxof name x l).data.toList = cxof' name.toUTF8.data.toList x.data.toList l

theorem Sign_with_eq (sk m a : ByteArray) (cxof : CXOF) (cxof' : Restricted.CXOF)
    (h : cxof_rel cxof cxof') :
    (Sign sk m a cxof).map (·.data.toList)
      = Restricted.Sign sk.data.toList m.data.toList a.data.toList cxof' := by
  simp only [Sign, Restricted.Sign]
  rw [← scalar_from_bytes_nonzero_checked_eq]
  cases scalar_from_bytes_nonzero_checked sk with
  | none =>
    simp only [failure, map_ite_none, Option.map_none, bind, Option.bind, size_eq]
  | some d =>
    simp only [failure, map_ite_none, bind, Option.bind, pure, Option.map_some, size_eq,
      int_from_bytes_eq, h _ _ _, hash_eq,
      append_eq, xor_bytes_eq, int_to_bytes_eq, point_to_bytes_eq, sig_to_bytes_eq, point_mul_eq,
      G_eq, n_eq, tag_aux_eq, tag_nonce_eq, tag_challenge_eq, Verify_eq, List.append_assoc]

/-- The default signing algorithm, which uses xSHA256. -/
theorem Sign_eq (sk m a : ByteArray) :
    (Sign sk m a).map (·.data.toList)
      = Restricted.Sign sk.data.toList m.data.toList a.data.toList :=
  Sign_with_eq sk m a xSHA256 Restricted.xSHA256 xSHA256_eq

/-- The alternative signing algorithm that uses cSHAKE128. -/
theorem Sign_cshake128_eq (sk m a : ByteArray) :
    (Sign sk m a cxof_cshake128).map (·.data.toList)
      = Restricted.Sign sk.data.toList m.data.toList a.data.toList Restricted.cxof_cshake128 :=
  Sign_with_eq sk m a cxof_cshake128 Restricted.cxof_cshake128 cxof_cshake128_eq

/-- The alternative signing algorithm that uses SHAKE128. -/
theorem Sign_shake128_eq (sk m a : ByteArray) :
    (Sign sk m a cxof_shake128).map (·.data.toList)
      = Restricted.Sign sk.data.toList m.data.toList a.data.toList Restricted.cxof_shake128 :=
  Sign_with_eq sk m a cxof_shake128 Restricted.cxof_shake128 cxof_shake128_eq

/-! ## Batch Verification -/

/-- The sums of the restricted form that correspond to the sums `s` and `T`. -/
def sums_toR (acc : Nat × Point) : Nat × Restricted.Point := (acc.1, toR acc.2)

/-- The loop of `BatchVerify` over the signatures `k..k+j-1`, where `a` is the array of all
    randomizers a_1..a_u, and `body` is the body of the loop. -/
theorem batch_loop_eq (pk m sig : Array ByteArray) (a : Array Nat) (hm : m.size = pk.size)
    (hsig : sig.size = pk.size) (ha : a.size = pk.size)
    (body : Nat → Nat × Point → Option (ForInStep (Nat × Point)))
    (hbody : ∀ i acc, body i acc = do
      let P_i ← point_from_bytes pk[i]!
      let Rs_i ← sig_from_bytes sig[i]!
      pure (ForInStep.yield
        (acc.1 + a[i]! * Rs_i.2,
          acc.2 + a[i]! ⋅ Rs_i.1 +
            (a[i]! * int_from_bytes (hash "secp521r1-schnorr/challenge"
              (point_to_bytes Rs_i.1 ++ point_to_bytes P_i ++ m[i]!))) ⋅ P_i)))
    (j k : Nat) (acc : Nat × Point) (hk : k + j = pk.size) :
    (forIn (List.range' k j) acc body).map sums_toR
      = Restricted.batch_sums (sums_toR acc) (a.toList.drop k)
          ((pk.toList.map (·.data.toList)).drop k) ((m.toList.map (·.data.toList)).drop k)
          ((sig.toList.map (·.data.toList)).drop k) := by
  induction j generalizing k acc with
  | zero =>
    have h : a.toList.drop k = [] := by simp; omega
    rw [h]
    rfl
  | succ j ih =>
    have hk' : k < pk.size := by omega
    rw [List.range'_succ, List.forIn_cons, hbody,
      List.drop_eq_getElem_cons (l := a.toList) (by simp; omega),
      List.drop_eq_getElem_cons (l := pk.toList.map _) (by simp; omega),
      List.drop_eq_getElem_cons (l := m.toList.map _) (by simp; omega),
      List.drop_eq_getElem_cons (l := sig.toList.map _) (by simp; omega),
      Restricted.batch_sums, Restricted.batch_step]
    simp only [List.getElem_map, Array.getElem_toList, ← point_from_bytes_eq, ← sig_from_bytes_eq,
      getElem!_pos pk k hk', getElem!_pos sig k (by omega), getElem!_pos m k (by omega),
      getElem!_pos a k (by omega)]
    cases point_from_bytes pk[k] with
    | none => rfl
    | some P =>
      cases sig_from_bytes sig[k] with
      | none => rfl
      | some Rs =>
        simp only [bind, Option.bind, pure, Option.map_some]
        rw [ih (k + 1) _ (by omega)]
        simp only [sums_toR, add_eq, point_mul_eq, int_from_bytes_eq, hash_eq, append_eq,
          point_to_bytes_eq, tag_challenge_eq, List.append_assoc]

theorem BatchVerify_eq (pk m sig : Array ByteArray) (a : Array Nat) :
    BatchVerify pk m sig a
      = Restricted.BatchVerify (pk.toList.map (·.data.toList)) (m.toList.map (·.data.toList))
          (sig.toList.map (·.data.toList)) a.toList := by
  simp only [BatchVerify, Restricted.BatchVerify]
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size, Nat.sub_zero,
    Nat.add_sub_cancel, Nat.div_one, List.length_map, Array.length_toList]
  by_cases h : m.size ≠ pk.size ∨ sig.size ≠ pk.size ∨ a.size + 1 ≠ pk.size
  · simp only [h, ite_true]
    rfl
  · simp only [h, ite_false]
    have h' : m.size = pk.size ∧ sig.size = pk.size ∧ a.size + 1 = pk.size := by omega
    have hloop := batch_loop_eq pk m sig (#[1] ++ a) h'.1 h'.2.1 (by simp; omega) _
      (fun _ _ => rfl) pk.size 0 (0, .infinity) (by omega)
    simp only [List.drop_zero, Array.toList_append, List.cons_append, List.nil_append] at hloop
    rw [show ((0 : Nat), Restricted.Point.infinity) = sums_toR (0, Point.infinity) from rfl,
      ← hloop]
    generalize forIn (m := Option) (List.range' 0 pk.size) (0, Point.infinity) _ = r
    cases r with
    | none => rfl
    | some acc =>
      simp only [bind, Option.bind, Option.map_some, sums_toR, ← G_eq, ← point_mul_eq, toR_inj,
        ne_eq]

/-! ## Axioms

The theorems depend on no axioms other than the three standard ones of Lean. The commands below
fail if that changes. -/

/-- info: 'Secp521r1Schnorr.Equivalence.is_infinite_eq' does not depend on any axioms -/
#guard_msgs in #print axioms is_infinite_eq

/--
info: 'Secp521r1Schnorr.Equivalence.xSHA256_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms xSHA256_eq

/--
info: 'Secp521r1Schnorr.Equivalence.cxof_cshake128_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms cxof_cshake128_eq

/--
info: 'Secp521r1Schnorr.Equivalence.cxof_shake128_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms cxof_shake128_eq

/--
info: 'Secp521r1Schnorr.Equivalence.SecKeyGen_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms SecKeyGen_eq

/--
info: 'Secp521r1Schnorr.Equivalence.PubKey_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms PubKey_eq

/--
info: 'Secp521r1Schnorr.Equivalence.Verify_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms Verify_eq

/--
info: 'Secp521r1Schnorr.Equivalence.Sign_with_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms Sign_with_eq

/--
info: 'Secp521r1Schnorr.Equivalence.Sign_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms Sign_eq

/--
info: 'Secp521r1Schnorr.Equivalence.Sign_cshake128_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms Sign_cshake128_eq

/--
info: 'Secp521r1Schnorr.Equivalence.Sign_shake128_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms Sign_shake128_eq

/--
info: 'Secp521r1Schnorr.Equivalence.BatchVerify_eq' depends on axioms:
[propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in #print axioms BatchVerify_eq

end Secp521r1Schnorr.Equivalence
