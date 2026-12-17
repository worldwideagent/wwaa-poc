# Package 0S: Local Agent API OpenAPI snapshot and generated SDK.
# Adds prerequisites onto schemas-update and contracts-check without overriding 0B's recipes.
.PHONY: sdk-update sdk-check schemas-update contracts-check

sdk-update:
	python3 tools/gen_sdk.py

sdk-check:
	python3 tools/gen_sdk.py --check

schemas-update: sdk-update
contracts-check: sdk-check
