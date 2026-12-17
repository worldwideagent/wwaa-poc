# Package 0S: Local Agent API OpenAPI snapshot, generated SDK, and internal service OpenAPI snapshots.
# Adds prerequisites onto schemas-update and contracts-check without overriding 0B's recipes.
.PHONY: sdk-update sdk-check service-openapi-update service-openapi-check schemas-update contracts-check

sdk-update:
	python3 tools/gen_sdk.py

sdk-check:
	python3 tools/gen_sdk.py --check

service-openapi-update:
	python3 tools/gen_service_openapi.py

service-openapi-check:
	python3 tools/gen_service_openapi.py --check

schemas-update: sdk-update service-openapi-update
contracts-check: sdk-check service-openapi-check
