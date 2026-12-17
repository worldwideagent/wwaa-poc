# Work package CTRL: demo control page (harness plane).

.PHONY: ctrl-test ctrl-lint

## ctrl-test: run ownership, ruff, and pytest for package CTRL in the offline app-test image
ctrl-test:
	@python3 tools/wp_check.py CTRL

## ctrl-lint: run ownership and ruff only for package CTRL
ctrl-lint:
	@python3 tools/wp_check.py CTRL --no-tests
