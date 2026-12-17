# Work package P1: post-quantum cryptography benchmark target.
# Runs inside wwaa-poc/protocol-base:local with no network and read-only mounts.

BENCH_RUNS ?= 5
BENCH_ARGS ?= --runs $(BENCH_RUNS)

.PHONY: bench p1-bench
## bench: measure PQ keygen, sign, verify, 3-process 128s sign, and FrodoKEM timings in protocol-base (no network)
bench: p1-bench

p1-bench:
	@$(DOCKER_RUN_OFFLINE) \
	  --user 10001:10001 \
	  -e HOME=/tmp \
	  -e PYTHONDONTWRITEBYTECODE=1 \
	  -e PYTHONPATH=/work/protocol \
	  -v "$(CURDIR)/protocol:/work/protocol:ro" \
	  -v "$(CURDIR)/tools/bench_pq.py:/work/bench_pq.py:ro" \
	  $(IMAGE_PREFIX)/protocol-base:local \
	  python /work/bench_pq.py $(BENCH_ARGS)
