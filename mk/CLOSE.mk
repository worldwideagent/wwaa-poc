# Work package CLOSE: offline v5.6 commerce tests in the protocol image.
.PHONY: close-test

close-test:
	@$(MAKE) wp WP=CLOSE

# Native exercise on free loopback ports, independent of the Compose ledger.
CHECKOUT_PYTHON ?= $(if $(wildcard .venv/checkout/bin/python),.venv/checkout/bin/python,python3.12)
.PHONY: checkout checkout-check
checkout checkout-check:
	@$(CHECKOUT_PYTHON) -B tools/checkout_demo.py $(if $(filter checkout-check,$@),--check)

# Every suite of tools/ci/composition.yml. The deselected test needs an environment
# without protocol packages, so it runs only in the container of `make wp WP=0S`.
.PHONY: composition-check
composition-check: docs-check checkout-check t17-check
	@$(CHECKOUT_PYTHON) tools/gen_sdk.py --check --from-snapshot
	@PYTHONPATH=protocol $(CHECKOUT_PYTHON) -m pytest -q tests/protocol/commerce_close
	@PYTHONPATH=sdk:apps/openstay_host $(CHECKOUT_PYTHON) -m pytest -q \
		tests/apps/openstay_host/test_closure_ui.py tests/apps/openstay_host/test_fix_closure_client.py
	@PYTHONPATH=sdk:. $(CHECKOUT_PYTHON) -m pytest -q tests/sdk \
		-k 'not test_protocol_packages_are_not_importable_in_sdk_test_container'
	@PYTHONPATH=. $(CHECKOUT_PYTHON) -m pytest -q tests/docs

.PHONY: t17 t17-check
t17 t17-check:
	@$(CHECKOUT_PYTHON) -B tools/t17_demo.py $(if $(filter t17-check,$@),--check)
