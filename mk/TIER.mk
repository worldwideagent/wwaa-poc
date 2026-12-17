.PHONY: tier-measure tier-plan test-fast test-full

## tier-measure: serially measure every package; print the temp measurement-file path
tier-measure:
	@python3 tools/tier_measure.py $(if $(PACKAGES),--packages "$(PACKAGES)") $(if $(MEASUREMENT),--output "$(MEASUREMENT)")

## tier-plan: regenerate tests/tiers.json (DATE=YYYY-MM-DD, TARGET=40, MEASUREMENT=<path>)
tier-plan:
	@test -n "$(DATE)" || (echo "usage: make tier-plan DATE=YYYY-MM-DD [TARGET=40] [MEASUREMENT=<path>]"; exit 2)
	@python3 tools/tier_plan.py $(if $(MEASUREMENT),"$(MEASUREMENT)") --date "$(DATE)" --target "$(or $(TARGET),40)"

## test-fast: measured fast tier; only this whole-run Makefile wrapper enforces the 60 s limit
test-fast:
	@start=$$(python3 -c 'import time; print(time.time())'); \
	  python3 tools/test_all.py --tier fast --slots "$(or $(SLOTS),4)"; rc=$$?; \
	  elapsed=$$(python3 -c "import time; print(time.time() - $$start)"); \
	  printf 'test-fast measured wall clock: %s s\n' "$$elapsed"; \
	  if [ "$$rc" -ne 0 ]; then exit "$$rc"; fi; \
	  if [ "$(TIER_NO_TIMEBOX)" != "1" ]; then \
	    python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) <= 60 else 1)' "$$elapsed" || \
	      (echo "test-fast exceeded 60 s (use TIER_NO_TIMEBOX=1 on a loaded machine)"; exit 1); \
	  fi

## test-full: every package test, with no fast-tier deselection
test-full:
	@python3 tools/test_all.py --tier full --slots "$(or $(SLOTS),3)"
