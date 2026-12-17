# Package CHAIN: Merkle trees, checkpoint blocks, validator quorum, equivocation evidence.

.PHONY: chain-test chain-test-fast

chain-test:
	@$(MAKE) wp WP=CHAIN

chain-test-fast:
	@K="not slow" $(MAKE) wp WP=CHAIN
