PYTHON ?= python3

.PHONY: help test lint check
help:
	@printf "Targets: test lint check\n"

test:
	$(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

lint:
	$(PYTHON) -m compileall -q core security integrations tests

check: lint test
