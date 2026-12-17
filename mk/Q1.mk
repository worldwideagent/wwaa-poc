# Work package Q1: scripted proposer and appendix Q payload catalogue.

.PHONY: q1-test q1-lint

## q1-test: run ownership, ruff, and proposer pytest in the offline app-test image
q1-test:
	@python3 tools/wp_check.py Q1

## q1-lint: run ownership and ruff only for package Q1
q1-lint:
	@python3 tools/wp_check.py Q1 --no-tests
