# Package Y1: independent verify-only primitives and known-answer vectors.

.PHONY: vectors-check y1-vectors-check
vectors-check:
	python3 tools/vectors.py check

y1-vectors-check: vectors-check
