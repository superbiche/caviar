# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas

PYTHON ?= python3
export GOTOOLCHAIN = local
export GOPROXY = off

.PHONY: test build build-python build-node
build: build-python
	$(PYTHON) scripts/build_node.py

build-python:
	$(PYTHON) scripts/build.py

build-node:
	$(PYTHON) scripts/build_node.py

# Unittest imports caviar_redact from the binding the caller selects through
# PYTHONPATH (an installed wheel, for qualification). Without one it tests the
# source tree, which needs the worker that `build` places in
# python/caviar_redact/_bin and node/_bin. A caller who selects a binding
# provides those artifacts, as before, and nothing is built. The recipe's shell
# makes both choices from the same value, and no path is spliced into its text.
test:
	if [ -z "$$PYTHONPATH" ]; then $(MAKE) --no-print-directory build; fi
	$(PYTHON) scripts/prepare.py
	$(PYTHON) scripts/check_provenance.py
	go test ./...
	go vet ./...
	PYTHONPATH="$${PYTHONPATH:-$$(pwd -P)/python}" $(PYTHON) -m unittest discover -s tests -v
	$(PYTHON) scripts/test_node.py
