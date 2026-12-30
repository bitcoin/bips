# Checks the proofs that the formal specifications of the BIP in Rocq and in Lean 4 define the
# same functions. See README.md.
#
#   make LEAN4EXPORT=... ROCQ_LEAN_IMPORT=...
#
# Needs Rocq 9, Lean 4 with Lake, lean4export, and rocq-lean-import.

ROCQ ?= rocq
LAKE ?= lake
# The path of the lean4export executable, built with the Lean version of lean-toolchain.
LEAN4EXPORT ?=
# The path of the directory src/ of rocq-lean-import, compiled with $(ROCQ).
ROCQ_LEAN_IMPORT ?=

FLAGS = -w -default-output-directory -I $(ROCQ_LEAN_IMPORT) -Q $(ROCQ_LEAN_IMPORT) LeanImport \
	-Q ../../spec/rocq "" -Q . LeanEquiv

check: lean rocq

# The Lean specification and its restricted form define the same functions (Equivalence.lean).
lean:
	$(LAKE) build

# The restricted form and the Rocq specification define the same functions (Equivalence.v).
rocq: Equivalence.vo

# The algorithms of the restricted form; the export has everything that they depend on.
spec.out: Restricted.lean lakefile.toml lake-manifest.json lean-toolchain
	@test -n "$(LEAN4EXPORT)" || { echo "Set LEAN4EXPORT (see README.md)." >&2; exit 1; }
	$(LAKE) build Restricted
	$(LAKE) env $(abspath $(LEAN4EXPORT)) Restricted -- \
		Restricted.SecKeyGen Restricted.PubKey Restricted.Verify Restricted.Sign \
		Restricted.cxof_cshake128 Restricted.cxof_shake128 Restricted.xSHA256 \
		Restricted.BatchVerify Restricted.is_infinite > $@

../../spec/rocq/Secp521r1Schnorr.vo: ../../spec/rocq/Secp521r1Schnorr.v
	$(MAKE) -C ../../spec/rocq Secp521r1Schnorr.vo

%.vo: %.v
	@test -n "$(ROCQ_LEAN_IMPORT)" || { echo "Set ROCQ_LEAN_IMPORT (see README.md)." >&2; exit 1; }
	$(ROCQ) compile $(FLAGS) $<

Imported.vo: spec.out
Prelude.vo: Imported.vo ../../spec/rocq/Secp521r1Schnorr.vo
Logic.vo: Prelude.vo
NatLemmas.vo: Logic.vo
NatBits.vo: NatLemmas.vo
IntLemmas.vo ListLemmas.vo: NatBits.vo
Bytes.vo: IntLemmas.vo ListLemmas.vo
Sha256Equiv.vo: Bytes.vo
CurveEquiv.vo: Sha256Equiv.vo
EncodingEquiv.vo: CurveEquiv.vo
SchemeEquiv.vo: EncodingEquiv.vo
KeccakEquiv.vo: SchemeEquiv.vo
Equivalence.vo: KeccakEquiv.vo

clean:
	$(LAKE) clean
	rm -f *.vo *.vok *.vos *.glob .*.aux .lia.cache spec.out import.out

.DELETE_ON_ERROR:
.PHONY: check lean rocq clean
