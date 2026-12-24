.PHONY: smoke setup build contract check e2e offline-check screenshots evaluate presentation demo replay observe lab lab-peers lab-peer lab-simulate lab-check units
export PYTHONPATH := $(CURDIR)/src:$(CURDIR)/scripts
CONFIG ?= $(HOME)/.config/sentinel-course/observe.yaml
export FILE DEST CONFIG PEER ACTION SCENARIO
PY := .venv/bin/python
ASSETS := frontend/dist/index.html

setup:
	uv sync --locked
	cd frontend && npm ci --no-fund --no-audit
	@if [ "$$SENTINEL_BUNDLED_CHROMIUM" = 1 ] || ! command -v chromium >/dev/null; then .venv/bin/playwright install chromium; fi

build:
	cd frontend && npm run build

$(ASSETS): $(wildcard frontend/src/*) frontend/package-lock.json frontend/index.html frontend/tsconfig.json frontend/vite.config.ts
	$(MAKE) build

contract:
	$(PY) scripts/contract.py

check: build
	.venv/bin/ruff check src tests scripts
	.venv/bin/ruff format --check src tests scripts
	.venv/bin/mypy src/sentinel
	$(PY) scripts/contract.py --check
	cd frontend && npm test
	.venv/bin/pytest -q

demo: $(ASSETS)
	$(PY) -m sentinel

replay: $(ASSETS)
	@test -n "$$FILE" && test -n "$$DEST" || { echo 'Usage: make replay FILE=sample.pcap DEST=192.0.2.1'; exit 2; }
	$(PY) -m sentinel replay --file "$$FILE" --dest "$$DEST"

observe: $(ASSETS)
	@test -n "$$CONFIG" || { echo 'Usage: make observe CONFIG=/path/to/private.yaml'; exit 2; }
	$(PY) -m sentinel observe --config "$$CONFIG"

lab: $(ASSETS)
	$(PY) -m sentinel enforce --enable-enforcement --lab

lab-peers:
	$(PY) -m sentinel.lab_control list

lab-peer:
	$(PY) -m sentinel.lab_control "$$ACTION" "$$PEER"

lab-simulate:
	$(PY) -m sentinel.lab_control simulate "$$PEER" "$$SCENARIO"

smoke: build
	$(PY) scripts/smoke.py

e2e: build
	$(PY) tests/browser.py

# Rehearse with only loopback available inside a fresh unprivileged namespace.
offline-check: build
	unshare --map-current-user --net --keep-caps sh -ec 'ip link set lo up; exec setpriv --bounding-set=-all --no-new-privs $(PY) scripts/rehearse.py'

screenshots: build
	SCREENSHOTS=1 $(PY) tests/browser.py

lab-check: build
	$(PY) scripts/lab_check.py

evaluate: build
	$(PY) scripts/evaluate.py

presentation:
	$(PY) scripts/presentation.py

units:
	systemd-analyze verify deploy/*.service
