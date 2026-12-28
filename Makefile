PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest

.PHONY: setup reset test test-hostile demo attacks attacks-weak economics serve verify-all clean

setup:
	uv venv --python 3.12 .venv
	uv pip install --python .venv/bin/python -e ".[dev]"

reset:
	$(PYTHON) -m countersign.cli reset

test:
	$(PYTEST)

test-hostile:
	$(PYTEST) tests/test_hostile.py

demo:
	$(PYTHON) -m countersign.cli demo

attacks:
	./attacks/run.sh all --offline --fuzz

attacks-weak:
	./attacks/run.sh all --target weak

economics:
	$(PYTHON) -m countersign.cli economics

serve:
	$(PYTHON) -m countersign.cli serve

verify-all: reset demo attacks test-hostile economics test
	./demo/tamper.sh
	./demo/stop.sh
	./demo/witness.sh
	.venv/bin/verify_receipt .runtime/portable_receipt.json --head .runtime/tree_head.json

clean:
	rm -rf .runtime .pytest_cache __pycache__
