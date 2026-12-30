# Checks the formal specification against the test vectors of the BIP.
#
# Needs Rocq 9 with the Bignums and Coqprime libraries, and Python 3.

ROCQ ?= rocq

test: TestVectors.vo

Secp521r1Schnorr.vo: Secp521r1Schnorr.v
	$(ROCQ) compile $<

Fast.vo: Fast.v Secp521r1Schnorr.vo
	$(ROCQ) compile $<

TestVectors.v: test-vectors-to-rocq.py ../../test-vectors.csv ../../point-test-vectors.csv
	python3 $^ > $@

TestVectors.vo: TestVectors.v Fast.vo
	$(ROCQ) compile $<
	@echo "$$(grep -c '^Lemma' $<) lemmas about the test vectors checked."

clean:
	rm -f *.vo *.vok *.vos *.glob .*.aux .lia.cache TestVectors.v

.PHONY: test clean
