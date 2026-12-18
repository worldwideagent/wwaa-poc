# Work package RUNNER: scripted users driving the Act 1 web pages.

.PHONY: runner-test runner-lint act1

## runner-test: run ownership, ruff, and narrative tests in the offline app-test image
runner-test:
	@python3 tools/wp_check.py RUNNER

## runner-lint: run ownership and ruff only for package RUNNER
runner-lint:
	@python3 tools/wp_check.py RUNNER --no-tests

## act1: drive the Act 1 story through the real pages of a running `make web` stack (needs a fresh stack: make down VOLUMES=1 && make web)
act1:
	@docker exec wwaa-poc-scenario-runner-1 python -m scenarios.narrative act1 --report /tmp/act1-report.json
