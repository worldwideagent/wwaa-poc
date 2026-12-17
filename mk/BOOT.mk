# Work package BOOT: genesis record, public-key hand-off and bootstrap one-shot.

.PHONY: boot-test boot-test-fast

boot-test:
	@$(MAKE) wp WP=BOOT

boot-test-fast:
	@K="not slow" $(MAKE) wp WP=BOOT
