.PHONY: boundaries-static

## boundaries-static: plane map, dependency and import contracts, AST/vocab lints, htmx and canaries
boundaries-static:
	@PYTHONDONTWRITEBYTECODE=1 python3 tools/boundary_static.py
