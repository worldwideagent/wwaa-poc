.PHONY: strings-check FIX-strings-check

## strings-check: reject loose copies of the design brief's fixed scenario strings
strings-check:
	@python3 tools/strings_check.py

FIX-strings-check: strings-check
