# Work package LEDGER: keyless sequencer and three validators.

.PHONY: ledger-test ledger-test-fast

ledger-test:
	@$(MAKE) wp WP=LEDGER

ledger-test-fast:
	@K="not slow" $(MAKE) wp WP=LEDGER
