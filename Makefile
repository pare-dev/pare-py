.PHONY: lint typecheck test test-memory dogfood check

UV ?= uv run
PYTHON ?= python

lint:
	$(UV) ruff check .

typecheck:
	$(UV) mypy src

test:
	$(UV) pytest -v -m "not memory" --cov=pare_py --cov-branch --cov-report=json --cov-report=term-missing

test-memory:
	$(UV) pytest -v --no-cov -m memory tests/memory

dogfood:
	$(UV) pare-py check

check: lint typecheck test dogfood