# Package 0D. Host checks for the deployment skeleton and final images.
# `make wp` does not run these; they need the Docker CLI.

.PHONY: doctor manifest-check render-compose images images-check topo-smoke

doctor:
	python3 tools/doctor.py

manifest-check:
	python3 tools/manifest_check.py

render-compose:
	python3 tools/gen_compose.py --check

images:
	python3 deploy/images/build.py

images-check:
	python3 tools/image_check.py

topo-smoke:
	python3 deploy/smoke/topo_smoke.py
