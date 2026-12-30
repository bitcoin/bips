import Secp521r1Schnorr

/-!
Checks the formal specification in `Secp521r1Schnorr.lean` against the test
vectors in `../../test-vectors.csv` and `../../point-test-vectors.csv`.

Run `lake test` in this directory.
-/

open Secp521r1Schnorr

def unhex (s : String) : ByteArray :=
  let digit (c : Char) : Nat :=
    if c.isDigit then c.toNat - '0'.toNat else c.toLower.toNat - 'a'.toNat + 10
  let cs := s.toList.toArray
  ⟨(Array.range (cs.size / 2)).map fun i => (16 * digit cs[2 * i]! + digit cs[2 * i + 1]!).toUInt8⟩

/-- The rows of a CSV file without its header, split at commas. Only the last
    column (the comment) may contain commas. -/
def readRows (path : String) : IO (List (Array String)) := do
  let lines := ((← IO.FS.readFile path).splitOn "\n").filter (· ≠ "")
  return (lines.drop 1).map fun line => (line.splitOn ",").toArray

def main (args : List String) : IO UInt32 := do
  let (sigPath, pointPath) := match args with
    | [s, q] => (s, q)
    | _ => ("../../test-vectors.csv", "../../point-test-vectors.csv")
  let mut failures := 0
  let mut valid : Array (ByteArray × ByteArray × ByteArray) := #[]
  let mut invalid : Array (String × ByteArray × ByteArray × ByteArray) := #[]
  let sigRows ← readRows sigPath
  for row in sigRows do
    let (index, sk, pk, cxof, aux, msg, sig, result) :=
      (row[0]!, row[1]!, row[2]!, row[3]!, row[4]!, unhex row[5]!, unhex row[6]!, row[7]!)
    if pk == "" then
      -- An invalid secret key: PubKey fails, and so does Sign with every cXOF.
      if PubKey (unhex sk) ≠ none then
        IO.println s!"Test vector #{index}: PubKey succeeds for an invalid secret key"
        failures := failures + 1
      for cxof in [xSHA256, cxof_cshake128, cxof_shake128] do
        if Sign (unhex sk) msg (unhex aux) cxof ≠ none then
          IO.println s!"Test vector #{index}: Sign succeeds for an invalid secret key"
          failures := failures + 1
      continue
    let pk := unhex pk
    if sk ≠ "" then
      if PubKey (unhex sk) ≠ some pk then
        IO.println s!"Test vector #{index}: PubKey gives an unexpected result"
        failures := failures + 1
      let cxof :=
        if cxof == "cSHAKE128" then cxof_cshake128
        else if cxof == "SHAKE128" then cxof_shake128
        else xSHA256
      if Sign (unhex sk) msg (unhex aux) cxof ≠ some sig then
        IO.println s!"Test vector #{index}: Sign gives an unexpected result"
        failures := failures + 1
    let expected := result == "TRUE"
    if Verify pk msg sig ≠ expected then
      IO.println s!"Test vector #{index}: Verify gives {!expected} instead of {expected}"
      failures := failures + 1
    if expected then valid := valid.push (pk, msg, sig) else invalid := invalid.push (index, pk, msg, sig)
  -- Batch verification has no test vectors of its own. Check that it succeeds
  -- for all valid signatures together, and that it fails for every invalid
  -- signature together with a valid one.
  let randomizers (count : Nat) :=
    (Array.range count).map fun i => int_from_bytes (SHA256 (int_to_bytes i 4)) % 2 ^ 128
  if !BatchVerify (valid.map (·.1)) (valid.map (·.2.1)) (valid.map (·.2.2)) (randomizers (valid.size - 1)) then
    IO.println "BatchVerify fails for all valid signatures"
    failures := failures + 1
  if let some (pk₀, msg₀, sig₀) := valid[0]? then
    for (index, pk, msg, sig) in invalid do
      if BatchVerify #[pk₀, pk] #[msg₀, msg] #[sig₀, sig] (randomizers 1) then
        IO.println s!"Test vector #{index}: BatchVerify succeeds together with a valid signature"
        failures := failures + 1
  let pointRows ← readRows pointPath
  for row in pointRows do
    let (index, encoded, X, Y) := (row[0]!, unhex row[1]!, row[2]!, row[3]!)
    let expected := if X == "" then none else
      some (Point.affine (int_from_bytes (unhex X)) (int_from_bytes (unhex Y)))
    let P := point_from_bytes encoded
    if P ≠ expected ∨ (P.map point_to_bytes |>.getD encoded) ≠ encoded then
      IO.println s!"Point test vector #{index}: point_from_bytes gives an unexpected result"
      failures := failures + 1
  IO.println s!"{sigRows.length} test vectors and {pointRows.length} point test vectors checked, {failures} failures."
  return if failures = 0 then 0 else 1
