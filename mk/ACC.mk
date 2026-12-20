# Work package ACC: application-side end-to-end acceptance tests.

ACC_E2E_RUN = docker run --rm --network none --read-only --tmpfs /tmp:exec,mode=1777 \
	--user 10001:10001 --memory 2g --cpus 2 --pids-limit 512 \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/work/sdk:/work -w /work \
	-v "$(CURDIR)/sdk:/work/sdk:ro" \
	-v "$(CURDIR)/scenarios:/work/scenarios:ro" \
	-v "$(CURDIR)/tests/e2e:/work/tests/e2e:ro" \
	-v "$(CURDIR)/tests/stubnode:/work/tests/stubnode:ro" \
	-v "$(CURDIR)/tools/live_acceptance.py:/work/tools/live_acceptance.py:ro" \
	-v "$(CURDIR)/tools/stack_probe:/work/tools/stack_probe:ro" \
	-v "$(CURDIR)/pyproject.toml:/work/pyproject.toml:ro" \
	$(IMAGE_PREFIX)/app-test:local

.PHONY: acc-e2e

## acc-e2e: run offline SDK acceptance tests. Live cases run through make test-stack.
acc-e2e:
	$(ACC_E2E_RUN) python -m pytest -p no:cacheprovider tests/e2e
