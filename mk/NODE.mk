# Work package NODE: agent node runtime, store, listeners, and end-to-end tests.
.PHONY: node-test node-test-fast

node-test:
	@$(MAKE) wp WP=NODE

node-test-fast:
	@K="not slow" $(MAKE) wp WP=NODE
