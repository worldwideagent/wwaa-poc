# wwaa-poc. Root Makefile: sole writer is the integrator; work packages extend via mk/<ID>.mk.
# Host-side requirements: make, docker (with compose), python3 (3.9+ standard library only).
SHELL := /bin/bash
include deploy/versions.env
export PY_IMAGE LIBOQS_VERSION LIBOQS_COMMIT IMAGE_PREFIX

BASE_TARGETS := protocol-base protocol-svc protocol-test app-base app-test
DOCKER_RUN_OFFLINE := docker run --rm --network none --read-only --tmpfs /tmp:exec,mode=1777

.PHONY: help lock base smoke bench wp g0 test test-all boundaries setup story story-audit demo demo-web demo-act1 demo-down audit test-stack
help:
	@echo "Exists now:  doctor lock base smoke bench | g0 test test-all boundaries | wp WP=<ID>"
	@echo "             checkout (OpenStay v5.6), checkout-check (live recovery), close-test (offline)"
	@echo "             t17 (simulated payment race), t17-check (cross-repository replay)"
	@echo "             contracts-check golden-check vectors-check strings-check docs-check"
	@echo "             boundaries-static manifest-check render-compose topo-smoke"
	@echo "             images images-check (final per-plane images and their content lock)"
	@echo "             up down (start and stop the stack from built images; down VOLUMES=1 also removes volumes)"
	@echo "             web (the stack with demo controls on and a per-run hooks token; switching needs down VOLUMES=1)"
	@echo "             boundaries-stack (runtime boundary probes against the running stack)"
	@echo "             act1 (the scripted Act 1 story through the real pages; needs a fresh make web stack)"
	@echo "             setup (build, check and benchmark the images)"
	@echo "             demo (fresh isolated Act 1 + audit), test-stack (isolated live tests and probes)"
	@echo "             demo-web (fresh isolated web), demo-act1 (story only), audit (read-only), demo-down"
	@echo "             story (four acts), story-audit (read-only replay of the three bookings)"
	@echo "             RUN_ID=demo selects the managed run, independent of make web"

## setup: networked build from committed pins followed by offline checks and timings
setup:
	@$(MAKE) --no-print-directory base
	@$(MAKE) --no-print-directory smoke
	@$(MAKE) --no-print-directory images
	@$(MAKE) --no-print-directory images-check
	@$(MAKE) --no-print-directory bench

RUN_ID ?= $(if $(filter story story-audit,$(MAKECMDGOALS)),story,demo)
story: images
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/run_demo.py story
export RUN_ID
demo demo-web demo-act1 demo-down audit story-audit test-stack:
	@PYTHONDONTWRITEBYTECODE=1 python3 scripts/run_demo.py $@

## lock: resolve and hash-pin Python dependencies (network; part of setup)
lock:
	docker run --rm -v "$(CURDIR)/deploy/base:/b" -v "$(CURDIR)/tools:/t:ro" -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
	  -e PIP_ROOT_USER_ACTION=ignore $(PY_IMAGE) python /t/make_locks.py /b/requirements /b/locks

## base: build the five base images (network: apt, liboqs source at a pinned commit, PyPI by hash)
base:
	@for t in $(BASE_TARGETS); do \
	  echo "== building $$t"; \
	  docker build --pull=false -f deploy/base/Dockerfile --target $$t \
	    --build-arg PY_IMAGE=$(PY_IMAGE) --build-arg LIBOQS_COMMIT=$(LIBOQS_COMMIT) \
	    --build-arg LIBOQS_VERSION=$(LIBOQS_VERSION) \
	    -t $(IMAGE_PREFIX)/$$t:local deploy/base || exit 1; \
	done

## smoke: post-quantum self-test with no network; app images must NOT be able to import oqs
smoke:
	$(DOCKER_RUN_OFFLINE) -e LIBOQS_VERSION=$(LIBOQS_VERSION) $(IMAGE_PREFIX)/protocol-base:local python /opt/wwaa/selftest_oqs.py
	$(DOCKER_RUN_OFFLINE) $(IMAGE_PREFIX)/app-base:local python -c "import importlib.util as u, glob, sys; bad=[m for m in ('oqs','cryptography','rfc8785','wwaa_core','wwaa_ledger','wwaa_services') if u.find_spec(m)]; libs=glob.glob('/opt/oqs*')+glob.glob('/usr/**/liboqs*', recursive=True); sys.exit('app image contains protocol material: %r %r' % (bad, libs)) if (bad or libs) else print('app-base ok: no protocol material')"

## wp: done-check for one work package (ownership, lint, tests in a network-less container)
wp:
	@test -n "$(WP)" || (echo "usage: make wp WP=<ID>"; exit 2)
	@python3 tools/wp_check.py $(WP) $(WPFLAGS)

## boundaries: every boundary check that exists today (static rules, topology declaration, image
## contents; run `make images` first; the runtime probes join at M1)
boundaries: boundaries-static manifest-check render-compose images-check

## g0: the foundation gate. Every command must exit 0.
g0: smoke contracts-check golden-check vectors-check strings-check docs-check boundaries-static manifest-check render-compose
	@python3 tools/wp_check.py INTEG --no-lint
	@echo "g0: all foundation checks passed (run 'make topo-smoke' and 'make bench' separately: they start containers)"

## test: the fast tier (measured; the whole run is held to 60 s; TIER_NO_TIMEBOX=1 on a busy machine).
test:
	@$(MAKE) --no-print-directory test-fast

## test-all: every test of every package, each in its own network-less container.
test-all:
	@$(MAKE) --no-print-directory test-full

-include mk/*.mk
