PYTHON ?= python3

.PHONY: help test lint check native-linux
help:
	@printf "Targets: test lint check\n"

test:
	$(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

lint:
	$(PYTHON) -m compileall -q core security integrations tests

check: lint test

native-linux:
	$(CC) -Wall -Wextra -Werror -O2 -D_GNU_SOURCE native/linux/axyron_ns_launcher.c -o native/linux/axyron-ns-launcher
