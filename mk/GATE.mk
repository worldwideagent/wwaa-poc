.PHONY: gate-test gate-lint

gate-test:
	@$(MAKE) wp WP=GATE

gate-lint:
	@$(MAKE) wp WP=GATE WPFLAGS=--no-tests
