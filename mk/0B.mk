# Package 0B. Schema bytes are generated; contracts-check fails on drift.
.PHONY: contracts-check schemas-update

schemas-update:
	python3 tools/gen_schemas.py

contracts-check:
	python3 tools/gen_schemas.py --check
