# Sentinel 1.0 acceptance ledger

The [original implementation contract](docs/spec/SENTINEL.md) and its [initial checklist](docs/spec/milestones.json) are preserved as design inputs. This ledger tracks the working project. Commands assume the repository root. The original offline demo was expanded to all four profiles.

| ID | Implementation | Verification and outcome |
|---|---|---|
| M01 | [CLI](src/sentinel/__main__.py), [configuration](src/sentinel/config.py), lockfiles and [Makefile](Makefile) | `make setup`, `make check` and `make smoke` install the locked packages, validate strict configuration and start an unprivileged server. |
| M02 | [Engine](src/sentinel/engine.py) and [fixtures](src/sentinel/fixtures.py) | `.venv/bin/pytest -q tests/test_engine.py tests/test_decisions.py tests/test_limits.py` passes all nine oracles, expiry at 607,000 ms, boundary, interleaving, decay, repeat and capacity tests. |
| M03 | [Coordinator](src/sentinel/coordinator.py), [storage](src/sentinel/storage.py) and [schema](src/sentinel/schema.sql) | `.venv/bin/pytest -q tests/test_storage.py tests/test_runtime.py tests/test_recovery.py` passes migration, rollback, lock contention, retention, recovery, unavailable helper and queue tests. |
| M04 | [HTTP and WebSocket](src/sentinel/web.py), [DTOs](src/sentinel/models.py) and [generated types](frontend/src/generated.d.ts) | `make check` verifies the generated contract, authenticated walkthrough, CSRF and origin checks, revocation, idempotency, run isolation and stream gap handling. |
| M05 | [Overview](frontend/src/Overview.tsx), [traffic chart](frontend/src/TrafficChart.tsx) and [source investigation](frontend/src/Investigation.tsx) | `make e2e` opens the real dashboard, checks 30 + 35 + 25 = 90, confirms one simulated drop and verifies expiry after a page reload. |
| M06 | [Policy views](frontend/src/Policy.tsx), [reports](frontend/src/Investigation.tsx), [client transport](frontend/src/transport.ts) and [browser test](tests/browser.py) | `make e2e` covers controls, dialogs, settings revisions, filtered exports, listener resolution, streaming recovery and a 390 px viewport. |
| M07 | [PCAP parser and redaction](src/sentinel/observations.py), [example writer](scripts/sample.py) | `make check e2e smoke` verifies ordered replay parity, malformed and backward-time input, opt-in labels and an invented marker absent from output, storage, logs, DOM and CSV. |
| M08 | [Collectors](src/sentinel/sensors.py), [IPC](src/sentinel/ipc.py) and [CLI smoke test](scripts/smoke.py) | The opt-in command below received 47 packets over a five-second passive sample with zero application losses. Capture and journal were available. TCP listener process attribution was limited. Observe reported its firewall disabled. |
| M09 | [Firewall helper](src/sentinel/firewall.py), [lab](src/sentinel/lab.py) and [deployment examples](deploy/README.md) | `make units` verified the six example units. The account configuration passed a dry run. `make lab-check` exercised readback, expiry, release, exclusions and ownership checks in disposable namespaces. |
| M10 | [Demo guide](docs/demo.md), [operator guide](docs/operations.md), [presentation](docs/presentation.pdf), [evaluation](docs/evaluation.md) | `make offline-check` passed two full rehearsals and both offline CLI smoke tests with loopback only. `make lab-check evaluate presentation` records the separate kernel evidence, three timed browser trials, replay throughput and 400 synthetic episodes. |

## Reproducible checks

The release passed 74 Python tests, two client transport tests, Ruff lint and formatting, mypy, TypeScript, the production build and OpenAPI drift checks. The [timed report](docs/results.json) and [lab evidence](docs/lab-results.json) both identify the tested runtime revision. The browser suite covers demo, replay and observe using local fixtures. The separate lab suite uses real kernel filtering.

```sh
make setup
make check e2e smoke units
make offline-check
make lab-check evaluate presentation
```

The [GitHub job](.github/workflows/verify.yml) runs only the first two commands. It never captures traffic or changes filtering. The third command uses a loopback-only namespace. The fourth requires a machine that supports the disposable lab. This order regenerates the measured reports before the slides.

To repeat the opt-in passive and isolated CLI smoke checks on an authorized Linux machine, prepare a private configuration as described in [Operations](docs/operations.md#observe-this-linux-host). Stop other Sentinel instances.

```sh
PYTHONPATH=src:scripts .venv/bin/python scripts/smoke.py --observe-config "$HOME/.config/sentinel-course/observe.yaml" --include-lab
```

## Verification boundaries

- The smoke run used existing capture and journal permissions. The enabled journal reader and parser tests do not establish that every SSH configuration emits matching English records. SSH events in the demonstrations are fabricated.
- The integrated [kernel test](docs/lab-results.json) used three actual drops of benign messages in isolated networks. Its automatic override was triggered by normalized synthetic observations supplied directly to the coordinator. A separate helper-only run checked two additional drops, TTL and cleanup. No attack traffic was sent.
- The [optional system services](deploy/README.md) were syntax-checked and their account declarations exercised in a temporary dry run. They were not installed on the host. The verified prevention path is the user-launched disposable lab.
- The [architecture notes](docs/architecture.md) describe the implementation choices, scope and limitations. The current release has no external reputation service, IPv6 traffic filtering, stream reassembly or production throughput claim.
