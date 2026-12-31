.PHONY: install test lint format clean demo demo-clean demo-capture

install:
	python -m pip install -e ".[dev]"

test:
	python -m pytest

lint:
	ruff check .
	ruff format --check .
	mypy

demo:
	python scripts/demo.py $(DEMO_ARGS)

demo-capture:
	python scripts/capture_demo.py $(CAPTURE_ARGS)

demo-clean:
	python scripts/demo.py --cleanup

format:
	ruff check --fix .
	ruff format .

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache .mypy_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
