.PHONY: golden-check MONEY-golden-check

golden-check:
	@tmp=$$(mktemp); trap 'rm -f "$$tmp"' EXIT; \
	python3 tools/golden_numbers.py --output "$$tmp"; \
	diff -u tests/fixtures/contract/golden_numbers.json "$$tmp"; \
	echo "golden numbers ok"

MONEY-golden-check: golden-check
