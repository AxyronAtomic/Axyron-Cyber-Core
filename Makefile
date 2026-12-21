PYTHON ?= python3

.PHONY: help test lint check cli native-linux native-linux-test
help:
	@printf "Targets: test lint check cli native-linux native-linux-test\n"

cli:
	$(PYTHON) scripts/release/build_cli.py

test:
	$(PYTHON) -m unittest discover -s tests -t . -p "test_*.py" -v

lint:
	$(PYTHON) -m compileall -q core security integrations tests

check: lint test

native-linux:
	$(CC) -Wall -Wextra -Werror -O2 -D_GNU_SOURCE native/linux/axyron_namespace_launcher.c -o native/linux/axyron-ns-launcher

native-linux-test: native-linux
	python3 -m unittest tests.test_native_layout tests.test_native_adversarial -v
