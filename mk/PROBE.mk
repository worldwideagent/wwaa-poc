.PHONY: boundaries-stack boundaries-stack-list

## boundaries-stack: runtime rules 7-11, 14 and 15 against the already-running project
boundaries-stack:
	@PYTHONDONTWRITEBYTECODE=1 python3 tools/boundary_stack.py --seed-approval $(foreach rule,$(RULE),--rule $(rule)) $(if $(K),-k "$(K)")

## boundaries-stack-list: public probe names without contacting Docker
boundaries-stack-list:
	@PYTHONDONTWRITEBYTECODE=1 python3 tools/boundary_stack.py --list
