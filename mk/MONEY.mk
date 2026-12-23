.PHONY: golden-check MONEY-golden-check

## golden-check: regenerate the money fixture into a temporary file; any difference from the committed one fails.
# Each step is chained with &&: a failed generator run or a non-empty diff must be the recipe's exit status.
golden-check:
	@tmp=$$(mktemp) && trap 'rm -f "$$tmp"' EXIT && \
	python3 tools/golden_numbers.py --output "$$tmp" && \
	diff -u tests/fixtures/contract/golden_numbers.json "$$tmp" && \
	echo "golden numbers ok"

MONEY-golden-check: golden-check
