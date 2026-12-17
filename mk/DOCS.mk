.PHONY: docs-check docs-register

## docs-check: check document paths, targets, claims, citations, and generated register
docs-check:
	python3 tools/docs_check.py

## docs-register: regenerate the Markdown reconciliation register from JSON
docs-register:
	python3 tools/docs_check.py --write-register
