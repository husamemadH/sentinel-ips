.PHONY: setup build contract check e2e screenshots evaluate demo replay observe lab lab-check units
export PYTHONPATH := $(CURDIR)/src:$(CURDIR)/scripts
export FILE DEST CONFIG
PY := .venv/bin/python

setup:
	uv sync --locked
	cd frontend && npm ci
	@command -v chromium >/dev/null || .venv/bin/playwright install chromium

build:
	cd frontend && npm run build

contract:
	$(PY) scripts/contract.py

check: build
	.venv/bin/ruff check src tests scripts
	.venv/bin/ruff format --check src tests scripts
	.venv/bin/mypy src/sentinel
	$(PY) scripts/contract.py --check
	cd frontend && npm test
	.venv/bin/pytest -q

demo: build
	$(PY) -m sentinel

replay: build
	@test -n "$$FILE" && test -n "$$DEST" || { echo 'Usage: make replay FILE=sample.pcap DEST=192.0.2.1'; exit 2; }
	$(PY) -m sentinel replay --file "$$FILE" --dest "$$DEST"

observe: build
	@test -n "$$CONFIG" || { echo 'Usage: make observe CONFIG=/path/to/private.yaml'; exit 2; }
	$(PY) -m sentinel observe --config "$$CONFIG"

lab: build
	$(PY) -m sentinel enforce --enable-enforcement --lab

e2e: build
	$(PY) tests/browser.py

screenshots: build
	SCREENSHOTS=1 $(PY) tests/browser.py

lab-check: build
	$(PY) scripts/lab_check.py

evaluate: build
	$(PY) scripts/evaluate.py

units:
	systemd-analyze verify deploy/*.service
