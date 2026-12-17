# Work package RUNNER: scripted users driving the Act 1 web pages.

.PHONY: runner-test runner-lint

## runner-test: run ownership, ruff, and narrative tests in the offline app-test image
runner-test:
	@python3 tools/wp_check.py RUNNER

## runner-lint: run ownership and ruff only for package RUNNER
runner-lint:
	@python3 tools/wp_check.py RUNNER --no-tests
