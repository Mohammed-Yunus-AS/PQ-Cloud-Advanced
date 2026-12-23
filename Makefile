.PHONY: install test test-core compile web bench-quick bench package

install:
	python -m pip install -r requirements-dev.txt
	python -m pip install -e .

compile:
	python -m compileall -q pqcloud benchmarks tests

test:
	pytest -q

test-core:
	pytest -q tests/test_core.py tests/test_attacks.py tests/test_misc.py tests/test_vault.py

web:
	python -m pqcloud.webapp

bench-quick:
	./scripts/run_benchmarks.sh --quick

bench:
	./scripts/run_benchmarks.sh

package:
	python -m build
