# Package 0D. Host checks and stack lifecycle targets.
# `make wp` does not run these; they need the Docker CLI.

.PHONY: doctor manifest-check render-compose images images-check topo-smoke up web down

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

up:
	docker compose -p wwaa-poc -f docker-compose.yml up -d --wait --wait-timeout 240 --no-build --pull never
	@python3 -c 'import importlib.util, os; spec = importlib.util.spec_from_file_location("mc", "tools/manifest_check.py"); mc = importlib.util.module_from_spec(spec); spec.loader.exec_module(mc); m = mc.load_manifest("."); env = mc.interpolation_env("."); print("Local pages (127.0.0.1):"); [print("  %-22s http://127.0.0.1:%s  (%s)" % (p["backend"], env.get(p["env"]) or p["default"], p["alias"])) for p in m["published_ports"]]'

web:
	@echo "Starting demo-ready stack (WWAA_DEMO_HOOKS=1, ephemeral WWAA_HOOKS_TOKEN); switching an existing hooks-off stack needs 'make down VOLUMES=1' first."
	@WWAA_DEMO_HOOKS=1 WWAA_HOOKS_TOKEN=$$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))') $(MAKE) up

down:
	docker compose -p wwaa-poc -f docker-compose.yml down $(if $(filter 1,$(VOLUMES)),-v,) --remove-orphans
