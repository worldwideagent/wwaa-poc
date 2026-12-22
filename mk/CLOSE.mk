# Work package CLOSE: offline v5.6 commerce tests in the protocol image.
.PHONY: close-test

close-test:
	@$(MAKE) wp WP=CLOSE

# Native exercise on free loopback ports, independent of the Compose ledger.
CHECKOUT_PYTHON ?= $(if $(wildcard .venv/checkout/bin/python),.venv/checkout/bin/python,python3.12)
.PHONY: checkout checkout-check
checkout checkout-check:
	@$(CHECKOUT_PYTHON) -B tools/checkout_demo.py $(if $(filter checkout-check,$@),--check)

.PHONY: t17 t17-check
t17 t17-check:
	@$(CHECKOUT_PYTHON) -B tools/t17_demo.py $(if $(filter t17-check,$@),--check)
