# Package 0D. Host checks for the deployment skeleton.
# `make wp` does not run these; they need the Docker CLI.

.PHONY: doctor manifest-check render-compose topo-smoke

doctor:
	python3 tools/doctor.py

manifest-check:
	python3 tools/manifest_check.py

render-compose:
	python3 tools/gen_compose.py --check

topo-smoke:
	python3 deploy/smoke/topo_smoke.py
