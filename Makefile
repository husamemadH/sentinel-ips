.PHONY: setup build demo check e2e
setup:
	uv sync --locked
	cd frontend && npm ci
build:
	cd frontend && npm run build
demo: build
	PYTHONPATH=src .venv/bin/python -m sentinel
check: build
	.venv/bin/ruff check src tests
	.venv/bin/pytest -q
e2e: build
	PYTHONPATH=src .venv/bin/python tests/browser.py
