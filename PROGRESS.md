# Implementation progress

First working offline demo. The full specification is the target for subsequent iterations.

| Milestone | Status | Evidence and next check |
|---|---|---|
| M01 | Partial | Locked uv and npm dependencies, Make targets and rule validation. Complete whole-file config validation and profile separation next. |
| M02 | Demo implemented | tests/test_engine.py covers nine scenarios, boundary timing, cursor deduplication, redaction, exemptions, scoring and expiry. Extend coverage for incomplete service polls and resource caps. |
| M03 | Partial | SQLite findings and persistent demo blacklist. Still need migrations, bounded event queues, retention and durable action reconciliation. |
| M04 | Partial | Local session, CSRF and origin checks, demo commands, full snapshots and CSV. tests/test_web.py covers authentication, duplicate commands and protected addresses. Add versioned API DTOs, logout and the remaining resource routes. |
| M05 | Demo implemented | tests/browser.py exercises login, critical finding, evidence, CSV, reload, expiry, mobile width and reset. Add keyboard and reconnection fault tests. |
| M06 | Partial | Incidents, traffic, block management and service views. Pending detailed settings, reports, risk list, audit and full filter controls. |
| M07 | Partial | Synthetic payload classification only. Next add offline PCAP normalization and parity tests. |
| M08 | Pending | SSH fixture parser only. Live adapters and Linux permission checks have not been implemented. |
| M09 | Pending | No privileged helper or live firewall operations. |
| M10 | Partial | Local walkthrough and screenshot. Full evaluation and isolated lab verification remain outstanding. |

Local verification on Linux with Python 3.12 and Node 26

- `make check` builds TypeScript and Vite, checks Ruff and runs 17 passing Python tests.
- `make e2e` passes in Chromium using temporary SQLite state. The browser test caught an ordering bug in the expired status display. The API test caught an address conversion bug during blacklist validation. Both were fixed and retested.
- Build warnings concern bundle size and third-party client directives. The test client warns about a deprecated HTTP dependency.

## Integration pass

Rechecked the original 17-test suite and Chromium walkthrough. A preliminary isolated lab connected two disposable namespaces, delivered a benign application message, confirmed two kernel drops and restored delivery. The following tasks move this proof into the complete release.

- [ ] Validate full profiles, observation formats, replay and window lifecycle.
- [ ] Add durable storage, serialized coordination and recovery.
- [ ] Integrate passive sensors and the isolated firewall helper.
- [ ] Finish authenticated endpoints, generated contracts and dashboard workflows.
- [ ] Run edge tests, fresh-copy rehearsal, evaluation and release checks.
