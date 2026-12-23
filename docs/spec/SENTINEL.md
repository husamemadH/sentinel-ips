# Sentinel • Course IPS implementation contract
Version 1.0 | Linux | Single protected host | Offline-first presentation

## 01 • Implementer instructions

Build a working system from this document. The deliverable includes code, locked dependencies, tests, example configuration, reversible installation, an offline presentation and measured evaluation. The project is complete when every required milestone in §10 passes. The companion JSON checklist is optional for reading this document. Recreate it from §10 if missing.

**First run.** Inspect existing files and applicable project instructions. Preserve unrelated work. Read §§01–03 and §10, then the sections named by the earliest incomplete milestone. Write a short checklist in PROGRESS.md. Implement the first failing acceptance test, make it pass, integrate the feature, run regression checks and record evidence. Continue sequentially while resources permit. Do not stop after scaffolding or a written plan.

**Resuming.** Read PROGRESS.md, inspect actual changes and run the last passing smoke test. Use the same contracts in every milestone. Each progress entry records ID, changed paths, command, result, known gaps and next test. Mark unavailable privileged checks BLOCKED with the exact dependency. Continue independent work. Never weaken a test, use a static success response, claim an unrun check passed or substitute demo output for real enforcement. If a contract is infeasible, document the conflict and resolve it consistently across code, tests and docs. Preserve safety and user requirements first.

**Essential demonstration.** A student starts Sentinel offline without privileges. Within one browser session they explain a scan signal worth 30 points, five SSH failures adding 35, a redacted payload finding adding 25, a resulting simulated 90-point block, a suppressed observation and automatic expiry. They can repeat this without waiting for real time. The same engine accepts passive Linux observations. Only an explicitly configured lab installation can change filtering.

**Scope.** IPv4 incoming traffic on one selected Linux interface to a fixed list of that host's own addresses. IPv6 listeners appear in inventory, with no IPv6 protection claim. Local single-operator dashboard. No remote deployment, forwarding, packet generation, active probing, authentication attempts, traffic decryption, raw payload storage, cloud services, ML or external reputation feeds. A local blacklist is the only reputation source. Score means policy points for observed indicators associated with a source, never probability or verified attacker identity. Service warnings belong to the host. The system reacts to observations and may miss packets before enforcement. It cannot guarantee upstream availability or line-rate filtering.

### Required environments

| Profile | Sources | Decision sink | State |
|---|---|---|---|
| demo, default | deterministic in-memory fixtures only | simulated set | demo.sqlite3 |
| replay | local offline PCAP only, CLI selected | simulated set | replay.sqlite3 |
| observe | passive collector, local journal, socket inventory | record would-block | observe.sqlite3 |
| enforce | same as observe | restricted nftables helper | enforce.sqlite3 |

One immutable profile per process. For replay require an explicit local destination IPv4 list via --dest. For observe require interface and local_ipv4. For enforce additionally require management_cidrs and enforcement_scope. A browser cannot switch profiles. No live adapters imported for side effects. Offline runs must work on a machine without nft, root, journal access or a network connection after dependency installation. Never run live enforcement as part of development, startup defaults or regular tests.

## 02 • Architecture and repository

Use Python 3.12, FastAPI, Uvicorn with one worker, Pydantic v2, PyYAML safe loading, standard sqlite3, Scapy and psutil. Use React, TypeScript strict mode, Vite, Tailwind and Recharts. All business logic is Python. Use pytest, Ruff, mypy, Vitest and Playwright Chromium. Resolve compatible stable releases once and commit uv.lock and package-lock.json. Record tested Python, Node LTS, Linux kernel, nft and SQLite versions in README. Serve built assets and API from one loopback origin. Bundle fonts, icons and scripts locally. No external database or container prerequisite.

Suggested paths, with responsibilities fixed even if filenames change

    pyproject.toml  Makefile  README.md  PROGRESS.md  config/example.yaml
    src/sentinel/
      __main__.py       CLI, lockfile, startup and shutdown
      model.py          validated wire DTOs and enums
      clock.py          monotonic and virtual implementations
      engine/           windows, detectors, scoring, policy, coordinator
      sources/          synthetic, replay, packet, journal, listeners
      sinks/            simulated, audit_only, helper_client
      storage/          migrations, queries, retention, export
      web/              app, auth, endpoints, event stream
    helper/             separate restricted executable and protocol tests
    frontend/src/       generated API types, transport, views, components
    deploy/             example units, lab config, rollback instructions
    tests/              unit, contract, integration, fixtures, browser, isolated_lab
    docs/               architecture, operator guide, demo, evaluation

Data path

    sensors -> bounded queue -> one coordinator -> pure rule engine
                                             -> SQLite + pending decisions
                                             -> sink -> verified outcome
                                             -> committed events -> UI
    UI commands -> same coordinator          -> audit history

Keep network I/O, SQLite, subprocesses and clocks out of the pure engine. Define typed interfaces Clock.now_ms(), Source.start/stop(), Engine.ingest(obs, now_ms), Engine.advance(now_ms), Sink.apply(intent), Sink.snapshot(), Store.commit(batch). Engine returns new findings, score changes and intents in order. Test with a fake clock and in-memory sink. Do not create a task or database row for each packet.

One coordinator owns mutable state. Capture the run ID on every asynchronous job and discard completions for retired runs. Order commands and observations through a single consumer. Use one dedicated SQLite writer, bounded batches (100 items or 100 ms), read-only connections for queries and a serial worker for helper calls. Commit pending actions before dispatch. Apply results via the coordinator. Ignore stale responses by request ID and reconcile uncertain results. Never hold a database transaction open while awaiting a helper or browser. No second server worker or hot reload in a demo.

### Resource contract

* Cap queued observations at 8192. Drop newest on overflow, count losses and show degraded coverage. Reserve a separate bounded control lane of 128 for commands and completions. Reject excess commands with 503. Never silently discard a completion.
* Limit active source windows to 4096 keys. Evict idle unblocked zero-score keys first, otherwise reject new keys and count them. Keep only the last threshold timestamps per rate rule and the most recent threshold distinct ports per source. Bound the score ledger as described in §04. Maintain active blocks independently, maximum 1024 per origin. Expire idle state after 15 minutes with no points or windows.
* Service timers at least every 250 ms live. Publish metrics at 1 Hz and sample at most 20 packet summaries per second into a 200-row memory ring. Record capture loss separately from application drops. Use null for unavailable kernel statistics. Never infer packet drops from a risk score.
* On persistence failure stop issuing new firewall changes, flag unhealthy, retain existing kernel timeouts, expose an operator recovery message and require a successful state reload before resuming. Shutdown stops producers, drains up to 3 seconds, commits, closes streams and releases the profile lock.

## 03 • Data and configuration contracts

Use integer milliseconds. Each run has a UUID, a UTC start and a monotonic elapsed time starting at zero. Live detection uses coordinator receipt time from monotonic clock. Display UTC derived from run start plus elapsed time. Preserve original journal/PCAP event time separately if present. Order ties by ingestion sequence. Virtual time advances only via scenario playback, explicit steps or replay. Never compare a persisted monotonic timestamp across boots.

Validated observation union, before entering the engine

| kind | Required fields beyond kind, elapsed_ms and sequence |
|---|---|
| packet | src, dst, protocol (tcp/udp/icmp/other), wire_bytes, nullable sport and dport, syn, ack, nullable icmp_type and icmp_code, payload_labels[] |
| ssh_failure | src, unique journal cursor or fixture ID, method=password |
| listeners | complete boolean, rows of family, transport, bind_address, port, nullable pid and process, visibility |
| health | component, state (ok/degraded/down/disabled), reason_code, lost_count |

Validate IPs using ipaddress, integer ports 0–65535 on packets, 1–65535 on listeners, nonnegative byte length, ICMP fields 0–255. Canonicalize addresses. Never trust a client-supplied finding, score or action. Only trusted adapters produce observations. Do not serialize raw packet objects. Example normalized fixture

    {"kind":"packet","elapsed_ms":100,"sequence":1,"src":"192.0.2.10","dst":"192.0.2.1","protocol":"tcp","wire_bytes":60,"sport":41000,"dport":443,"syn":true,"ack":false,"icmp_type":null,"icmp_code":null,"payload_labels":[]}

Use the following defaults in config/example.yaml. Null interface and empty live fields are intentional. Fail closed on invalid configuration by refusing to start the selected live profile. Never guess the protected interface.

    live:
      interface: null
      local_ipv4: []
      management_cidrs: []
      allowed_sources: []
      enforcement_scope: []
    rules:
      syn:  {count: 100, window_ms: 1000, cooldown_ms: 30000, points: 60}
      icmp: {count: 50, window_ms: 1000, cooldown_ms: 30000, points: 50}
      scan: {count: 15, window_ms: 10000, cooldown_ms: 30000, points: 30}
      ssh:  {count: 5, window_ms: 60000, cooldown_ms: 60000, points: 35}
      payload: {cooldown_ms: 30000, points: 25}
    policy:
      block_at: 75
      ban_seconds: 600
      decay_seconds: 60
      decay_points: 10
      repeat_points: 15
      repeat_window_seconds: 300
      inspect_payload: false
      review_tcp_ports: [21, 23, 445, 3389, 6379]
      approved_listeners: []
    storage:
      retention_days: 7

Use strict types, forbid unknown fields, duplicate YAML keys, overlapping protected and deny entries, invalid CIDRs, wildcard enforcement scope and non-finite values. Counts 2–1000, windows 100–120000 ms, cooldowns 1000–300000 ms, points 0–100, block_at 75–100, ban_seconds 10–3600, decay_seconds 10–600, decay_points 1–100, repeat_window_seconds 1–900, retention_days 1–30. Deduplicate ports. Approved listeners are exact (family, transport, bind_address, port) tuples. Keep live setup, allowlists, inspection consent and helper policy read-only in the UI. Allow editing only rule counts, windows, cooldowns, weights, block_at and ban_seconds. Settings are versioned per profile. Persist overrides, show effective config and hash, reject stale revisions with 409. Apply changes to future observations, clear affected detection windows, retain scores, cooldowns already earned and existing expiries. Demo reset restores defaults including synthetic inspection enabled. Replay inspection requires explicit CLI opt-in.

## 04 • Rules, correlation and decisions

### Normalization and windows

Live packet collector uses Scapy AsyncSniffer with store=False, one configured interface, promiscuous mode off, an IPv4 destination filter and a second destination check in Python. Exclude loopback, local-origin traffic, broadcast and multicast. Count unsupported fragments, malformed frames and unsupported address families separately when visible. Skip fragmented datagrams for transport rules. Parse only the outer packet, never nested ICMP quotations. Normalize in the collector and discard packet references immediately. Replay uses the same parser with fixture destinations. Limit replay to a regular local file up to 100 MiB, 100,000 records and 24 hours of trace duration. Stream with PcapReader, derive elapsed time from first record, clamp regressions to previous time and count them. No transmission, file upload or shell invocation.

For each accepted event at t, advance timers first, then update counts. All windows use (t − window_ms, t]. Remove entries at or before the left edge. A rule fires on count >= threshold, once per (source, rule) cooldown. Keep tracking during cooldown. At its exact end a fresh qualifying observation is required. Never re-emit on an idle timer. Counts capped at threshold must be labeled “at least” in evidence.

| Rule ID | Input and algorithm | Default decision |
|---|---|---|
| SYN | TCP with SYN set and ACK clear, count by source across local destinations. Retransmits count. | 100 in 1 s adds 60, immediate temporary source ban |
| ICMP | IPv4 echo request type 8 code 0 only, count by source | 50 in 1 s adds 50, immediate temporary source ban |
| SCAN | Same TCP candidates as SYN. Track latest time per distinct destination port per source across protected addresses. Refresh existing port on repeat. | 15 in 10 s adds 30 |
| SSH | Unique failed password journal entries per source, independent of account | 5 in 60 s adds 35 |
| PAYLOAD | One or more allowed sensitive-data labels on a packet. Combine labels into one finding. | adds 25 once per cooldown, no immediate override |
| DENY | Exact canonical IPv4 match in operator blacklist | Effective score 100 and persistent deny until removed |
| SERVICE | New non-loopback TCP listener on a review port without approval | Host warning only, no remote IP points |

ICMP uses a timed source block for v1, with the same implementation as SYN. Clearly label that it affects all inbound IPv4 from that source in scope. Protocol-specific rate limiting is optional future work. Source spoofing and shared addresses can cause collateral blocking. Restrict enforcement to an isolated lab.

**SSH adapter.** Follow current-boot journal records from startup using journalctl JSON output, zero initial backlog, configured ssh.service or sshd.service and trusted process metadata for sshd or sshd-session. Use fixed arguments and no shell. Require the trusted unit and process match before parsing. Recognize English OpenSSH “Failed password for [invalid user ]… from <IPv4> port <number> ssh2” records only. Extract the remote address from the anchored suffix. Drop username, message and any other fields immediately. Ignore accepted logins, PAM duplicates, disconnects and malformed addresses. Deduplicate cursors with a 4096-entry LRU and resume after the last cursor on same-run reconnect. If cursor is invalid, resume at tail and mark a gap. Permission failure or unsupported log format must show limited coverage. Test using fabricated log records only.

**Payload adapter.** Opt-in live and replay, synthetic fixtures enabled. Examine at most the first 2048 bytes of one TCP or UDP application payload on configured plaintext service ports (v1 fixed TCP 80/8080, UDP 514). Skip non-text and known encrypted protocols. Accept ASCII printable bytes plus tab/CR/LF. Use bounded, case-insensitive line/field matching for Authorization with a nonempty value (AUTH_HEADER), password or api_key with a nonempty assignment (SENSITIVE_FIELD), and a private-key PEM opening marker (KEY_MARKER). Use fixed tokens, no arbitrary user regex. Redact before queueing. Retain only labels and the inspected port. Never retain matched values, hashes, snippets or original messages in logs, exceptions, exports, SQLite, telemetry or UI. Test with invented canaries. No stream reassembly, encrypted inspection or claim that a match proves malice.

**Service inventory.** Every 15 s use psutil.net_connections(kind="tcp") filtered to LISTEN. Normalize wildcard, loopback and specific bindings for IPv4/IPv6. Resolve PID/name best effort, never command line. Compare by binding tuple, warn once on appearance, resolve on disappearance in a complete poll and reopen on recurrence. On incomplete polls keep unseen rows marked stale. Show “bound locally, reachability unknown” and recommend reviewing necessity, binding scope, authentication and firewall policy. Never probe remote hosts or disable services.

### Scoring state machine

1. For each source keep score 0–100, next decay time, last firing per rule, cooldown deadlines, last 50 contributions plus older signed balance, and current action. Apply decay in complete intervals since last positive contribution. Subtract 10 every 60 seconds until zero, even while blocked. Positive credit restarts the decay timer. Compute large time jumps arithmetically. Audit actual signed changes after clamping. Display base score separately from blacklist override.
2. Evaluate all eligible rules for one observation in SYN, ICMP, SCAN, SSH, PAYLOAD order. Credit each once. Add one +15 repeat bonus per observation if any firing rule previously fired for this source within the preceding 300 seconds inclusive, after its cooldown. Different rules alone do not qualify. No bonus for DENY or SERVICE. Store all fired reasons. Clamp after each change. One policy decision per observation.
3. Severity uses the effective score. Low 0–24, medium 25–49, high 50 through block_at−1, critical block_at–100. A flood can be high and still prompt an immediate ban. Record reason FLOOD_OVERRIDE, SCORE_THRESHOLD, MANUAL or BLACKLIST. Only a fresh firing, manual command or blacklist change can start a ban.
4. Precedence is protected address → persistent deny → active temporary ban → flood override → threshold → alert/log. Protected sources may produce findings and scores but always record EXEMPT. Reject conflicting manual or blacklist requests. Live sources outside the enforcement scope are audit-only. A deny addition applies immediately without waiting for traffic. DENY is a membership override, never add points on every packet. Log first matching observation per source per run. Removing a deny restores base score. A pre-existing unexpired temporary ban remains independent.
5. While an actual or simulated block is active, count observations but skip scoring that source. A simulated packet increments simulated_dropped. Live capture may still see filtered traffic. Show only verified nft counters for real drops. Observe mode records WOULD_BLOCK, continues scoring and deduplicates identical pending recommendations for ban_seconds. It never counts a blocked source. A new explicit operator command always gets its own audit record. In observe, DENY records WOULD_BLOCK without suppressing incoming observations. A failed or pending live deny must likewise leave observation processing active.
6. Temporary bans are half-open [start, expiry). No silent extension on repeats. Manual release applies only to temporary bans. On confirmed release or expiry clear short-term rate windows, keep cooldowns and decaying score. No reblock on timer alone. A fresh finding can re-trigger. Never treat an unverified live expiry as a confirmed release.
7. Every decision records source, rule IDs, actual score before/after, threshold, policy revision, desired action, outcome, timestamp and optional expiry. Status vocabulary is LOGGED, ALERTED, EXEMPT, WOULD_BLOCK, SIMULATED, PENDING, APPLIED, FAILED, UNKNOWN, RELEASED, EXPIRED. An incident's historical result remains alongside current status. A failed sink does not erase the incident.

## 05 • Linux enforcement and operational safety

**Installation boundary.** A local single-user development session can run demo/replay. For live mode use an unprivileged API/engine, separate restricted capture process with only required packet capture capability and journal reader with journal access. Send normalized observations over permission-restricted Unix sockets with peer credential checks and length limits. Never give the web server root, sudo, raw sockets or journal privileges. Never set capabilities on a general Python interpreter. Use dedicated service identities, root-owned deployed code and systemd service restrictions. Disable unnecessary network access for helpers. Document platform requirements and verify unit syntax.

Only enforce uses a separate local helper with CAP_NET_ADMIN inside the lab network namespace. It reads root-owned configuration independently. Require an explicit enable flag, matching interface, verified local addresses, management exclusions and a bounded lab source subnet. Restrict to an isolated private lab subnet, no broader than /24. Protect loopback, local addresses, management sources, gateway, network/broadcast, multicast, unspecified, reserved and configured allowlist. Revalidate every request in the helper. If addresses, routes or exclusions change unexpectedly suspend new bans and signal recovery. Demo uses documentation addresses with its own protection rules.

**Helper protocol.** One newline-delimited JSON request per Unix stream, 4 KiB max, 2 s deadline, peer UID verification, socket mode 0660 restricted group. Allowed operations snapshot, add_temp, remove_temp, add_deny, remove_deny. Fields request_id UUID, op, canonical individual IPv4 when applicable, ttl_seconds only for add_temp. Reject unknown fields, CIDRs in requests and arbitrary commands. Reply with request_id, status, reason_code, observed membership and remaining_ms when applicable. Snapshot returns bounded lists and aggregate drop counters, max 256 KiB. Use fixed executable paths, no shell, validated typed nft input, bounded output and timeout. Never pass request text as rules. Cache recent request outcomes by ID. Repeated adds must not renew timers.

**Owned objects.** Dedicated inet sentinel_course table with deployment identifier, input hook at filter priority −5 and accept policy. Limit matches to configured input interface and protected IPv4 destinations. Return from this chain for protected sources before any drops. Use separate IPv4 address sets for persistent denies and temporary entries with kernel timeouts. Count then drop matches, persistent first. Leave other traffic untouched. Do not change other tables, policy defaults or existing SSH configuration. Refuse to adopt a table with unknown ownership or structure. Validate a batch with nft check mode, apply atomically, read back JSON membership and report APPLIED only after verification. A timeout after submission means UNKNOWN until readback. Never flush the global ruleset.

**Recovery.** Poll owned state every 2 seconds and after commands. On startup create a new run, reset volatile scoring, load persistent blacklist and settings, inspect owned objects, adopt confirmed outstanding timed entries with remaining kernel TTL and reconcile pending requests. Never re-create a missing temporary ban automatically. Reconcile missing desired persistent entries only after safety preflight. Report unexpected entries for operator review. On reboot persistent means restored from the database when explicitly enabled enforcement starts. On helper outage show last verification time, mark membership unknown, stop new writes and recover by snapshot. Normal shutdown leaves timed entries to expire and persistent entries in place. Provide a local operator-only cleanup command with dry-run and explicit confirmation that verifies deployment identity and removes only the owned table. Stop enforcement before cleanup. Explain how to disable restart and clear desired denies before re-enabling. Include recovery if the API is unavailable.

**Verification boundary.** Privileged integration tests run only in a disposable, explicitly selected network namespace with no external route, using benign fixture addresses and operator consent. Verify insertion, expiry, release, exclusions, unrelated table preservation and rollback via snapshots. Where available, use an ordinary benign application connection between lab peers to confirm counter increments and release. No test should target the host firewall or require generating hostile traffic.

## 06 • Storage and audit

Local SQLite on local disk, restricted state directory 0700, files 0600. Use foreign keys, WAL, 5 s busy timeout, parameterized queries, numbered transactional migrations via user_version and rollback on migration failure. Test upgrades from a populated earlier schema. Use UUID text IDs for runs/commands, increasing integer IDs for historical rows and integer time columns. All run-scoped rows reference runs. JSON columns contain validated, bounded objects only.

| Table | Minimum fields |
|---|---|
| runs | id, profile, start_utc_ms, end_utc_ms nullable, config_hash, end_reason |
| findings | id, run_id, elapsed_ms, src nullable, rule, severity, observed_count, window_ms, evidence_json, revision, decision_id nullable |
| score_changes | id, run_id, elapsed_ms, src, reason, delta, before, after, decision_id nullable |
| decisions | id, run_id, elapsed_ms, src, reasons_json, before_score, after_score, threshold, revision, requested_action, result, request_id unique |
| actions | id, decision_id, elapsed_ms, status, reason_code, verified_utc_ms nullable, expires_utc_ms nullable |
| blacklist | ip primary key, reason, created_utc_ms, desired, revision, sync_status |
| settings | revision primary key, effective_json, hash, changed_utc_ms |
| services | run_id, binding_key, first_ms, last_ms, status, warning, process nullable, primary key (run_id,binding_key) |
| metrics | run_id, second, packets, wire_bytes, findings, queue_losses, simulated_drops, kernel_drops nullable, primary key (run_id,second) |
| audit | id, run_id, elapsed_ms, actor, operation, target, request_id, sanitized_result |
| commands | request_id primary key, run_id, request_hash, response_json, status |

Index findings by (run_id,id), (run_id,src,id), (run_id,rule,id) and decisions by (run_id,src,id). Maintain active scores and current membership in memory, backed by change history and verified sink state. Store decision, findings, score changes and initial action in one transaction. Service warnings and standalone decay need no decision. A DENY match on a blocked packet is the sole exception to skipping findings while blocked. Store subsequent transitions append-only with decision reference. Collect one-second metrics, fill empty seconds with zeros when healthy and gaps when unknown. Sweep hourly in bounded chunks after retention cutoff by UTC. Keep current config, desired blacklist and outstanding actions with their references. Never store every packet.

## 07 • HTTP and streaming contract

Serve at http://127.0.0.1:8765 with strict Host validation, no cross-origin access, no public bind. Use a locally generated high-entropy, short-lived one-use login code presented to the operator via private terminal or 0600 runtime file, never logged or sent in URLs. Exchange via POST /api/v1/session with {code}. Limit failed attempts to five per minute. Return {csrf,profile,run_id} and a random HttpOnly SameSite=Strict session cookie scoped to /, expiry 2 hours. GET session restores UI state. DELETE session revokes session and streams. Restrict all other routes including WebSocket to authenticated sessions. Require exact matching Origin on browser mutations and WebSocket handshake, X-CSRF-Token on mutations after login and JSON content type for bodies. Reject invalid Host, use CSP with locally bundled assets, no framing, no HTML rendering of event content and no caching sensitive responses. Disable public API docs in live profiles. Loopback HTTP is for local operation only.

Below, paths are relative to /api/v1. Generate TypeScript DTOs from exported OpenAPI and check for drift. IDs for historical rows are numeric, command IDs UUID strings. Mutations except session require Idempotency-Key UUID and X-Run-Id. Replay same key and body returns original response without side effects. Changed body or stale run returns 409. Check duplicate reset requests before rejecting stale run. Cap request bodies at 16 KiB. Validate all input server-side.

| Method and path | Request → success response |
|---|---|
| GET /snapshot | run_id, profile, elapsed_ms, revision, last_seq, health[], totals, series[60], recent_findings[20], active_blocks[], scenario |
| GET /findings | optional src, rule, severity, from_ms inclusive, to_ms exclusive, before_id, limit → items, next_before_id |
| GET /findings/{id} | finding, linked decision, actions[], score_changes[] |
| GET /sources | sort by descending effective score then IP, optional src and limit → items of src, base, effective, severity, membership, last_seen_ms |
| GET /sources/{ip} | source summary, older_balance, contributions[], next_decay_ms, recent_findings[], actions[] |
| GET /blocks | items of ip, origin (temporary/deny), status, reason, started_ms, remaining_ms nullable, verified_utc_ms nullable |
| POST /blocks | {ip,ttl_seconds,reason} → decision receipt |
| DELETE /blocks/{ip} | release temporary only → decision receipt |
| GET /blacklist | items of ip, reason, desired, sync_status, revision |
| POST /blacklist | {ip,reason} → desired membership and decision receipt |
| DELETE /blacklist/{ip} | remove deny only → desired membership and decision receipt |
| GET /services | items of binding, process, pid, approved, warning, status, last_ms plus visibility and last_poll_ms |
| GET /settings | effective, revision, editable_fields, defaults |
| PATCH /settings | {revision,changes} with nested partial editable fields → new effective config and revision |
| GET /audit | before_id, limit → paginated sanitized audit items |
| GET /reports/events.csv | same filters as findings, all matching rows in current run |
| GET /demo | scenarios with ID, duration, expected outcome under defaults, running, paused, speed |
| POST /demo/start | {scenario,speed} with speed 1, 5 or 20 → playback state |
| POST /demo/pause or /demo/resume | empty object → playback state |
| POST /demo/advance | {ms} from 1 to 3600000 while paused or idle → state after processing due events |
| POST /demo/reset | {confirm:true} → fresh snapshot with new run_id |
| GET /events via WebSocket upgrade | authenticated server-to-client updates |

Queries default to current run. Findings and audit newest first, default limit 50, max 200. Evidence fields allow only counts, thresholds, elapsed windows, labels, up to 15 port numbers, binding tuples and reason codes. Reasons supplied by operators are 1–120 printable characters, reject control characters. CSV uses UTF-8 with quoted fields, escapes formula-leading values, columns time_utc, profile, src, rule, severity, score_after, reason_code, action, evidence_summary. Keep source IPs local and document deletion. No PDF required.

200 for completed commands, 202 for pending with {decision_id,status,request_id}, follow via events or refreshed blocks and audit. Failure shape {error:{code,message,field,request_id}}. Use 401 unauthenticated, 403 protected or forbidden profile, 404 missing, 409 conflicting state, 422 invalid fields, 429 rate limit and 503 unavailable. Demo commands outside demo return 403. Disable manual changes in replay. Observe permits policy decisions with WOULD_BLOCK only.

**Stream.** Connect before snapshot, receive ready, buffer messages, fetch snapshot then apply only newer sequences. Use a single increasing run-local sequence for all published frames. Snapshot and watermark must represent one consistent coordinator state. Envelope example

    {"run_id":"00000000-0000-4000-8000-000000000001","seq":42,"elapsed_ms":7000,"type":"finding","data":{"id":3,"src":"192.0.2.10","rule":"PAYLOAD","severity":"critical","score_after":90}}

Types finding, score, action, services, health, metrics, traffic, scenario, reset, heartbeat. Use matching REST summaries for entity data. Traffic carries sampled elapsed_ms, src, dst, protocol, dport and wire_bytes only. Metrics contains current totals and latest series point. Heartbeat every 10 real seconds even when paused. Close slow consumers after 128 queued frames. On gap, reset, changed run, reconnect or 25 seconds silence mark stale, reconnect with 1/2/4/8/15 s capped backoff, refetch snapshot and visible lists, deduplicate by sequence. Revoke on session expiry. HTTP polling every 5 seconds is a visibly degraded fallback.

## 08 • Dashboard specification

Design for a projector at 1366×768 and usable at 390 px. Dark navy canvas, lighter panels, teal primary controls, amber warnings, red critical, monospace IPs, tabular digits, text and icons alongside color. Visible keyboard focus, labeled inputs, reduced motion support and meaningful chart summaries. Use a collapsible sidebar and persistent header with profile badge, protection status, sensor health, freshness and real/virtual clock. A paused demo must look paused. Separate transport connectivity from firewall health. No fake metrics or hidden scenario-specific frontend logic.

| View | Required behavior |
|---|---|
| Overview | Four cards showing observed packets, findings, distinct currently blocked IPs and degraded sensors. Label simulated counts explicitly. Show 60 s packets/s trend, finding counts by rule and latest clickable events. Count an IP once across sets. Observe replaces blocks card with recommendations. |
| Live feed | Sampled metadata table, protocol/source filter, pause rendering without stopping detection, clear sample label and loss counters |
| Incidents | Filterable findings table, severity and status badges, detail drawer with rule arithmetic, sanitized evidence, action history and link to source |
| Risk profiles | Ranked sources, 0–100 meter, signed contribution ledger, override, decay countdown and active enforcement reason |
| Blocks and blacklist | Separate temporary and persistent tabs, expiry, last verification, add/release/remove dialogs with scope and effect, errors inline, pending controls disabled |
| Services | Group by binding scope, show process visibility, stale state, policy reason and local recommendation |
| Settings | Edit validated fields, preview resulting thresholds, save with revision check, explain effect on running windows |
| Reports | Filter, preview, download CSV and inspect audit timeline |
| Demo center | Scenario picker, start, pause, resume, speed, advance 10 s, jump to next expiry and confirmed reset. Show progress and observed results. Hide outside demo. |

Keep scenario controls accessible while watching Overview. Empty, loading, error, stale and permission-limited states are required. A disconnected UI never claims protection is current. Countdown uses server time and stops on pause. Refresh the server before displaying a confirmed live release. Use toasts for transitions, coalescing repeated alerts. Confirm destructive actions with the IP and effect in the dialog.

## 09 • Deterministic demonstrations and tests

Use only local in-memory observations, no sockets except dashboard and test transport. Synthetic packet fixtures pass through the same normalization and label extraction functions. Synthetic journal fixtures use the real parser with fabricated trusted metadata. Listeners use the same policy evaluator. Scenario data contains inputs and timestamps only. Never inject a finding, action, computed score or chart value.

Use 192.0.2.1 as host, 192.0.2.254 as protected management source and 192.0.2.10 as default source. Demo clock starts paused at 0. Scenario timestamps are relative to start. Start processes t=0 immediately. Stop playback at last observation, leave virtual time paused. Process all due observations in timestamp then fixture order when advancing, including during large jumps. Expiry precedes observations at the same time. Reset is a demo-only exception to append-only history. Reset clears demo state, settings overrides, mock sets, histories, samples and pending tasks atomically, preserves login and reset idempotency, then publishes reset. Never touch other profiles. Reject overlapping playbacks. Offer reset before running another scenario. Expected results below assume a clean reset.

| Scenario ID | Input schedule | Oracle |
|---|---|---|
| normal | 1 ordinary ACK packet per 100 ms for 10 s, t=0 through 9900 | 100 packets, zero findings or actions |
| syn | 100 SYN observations same port 443 spaced 5 ms from 0 | one SYN at 495 ms, 60 high, simulated immediate block |
| icmp | 50 echo requests spaced 10 ms from 0 | one ICMP at 490 ms, 50 high, simulated immediate block |
| scan | 15 distinct TCP SYN destination ports 8000–8014 at 100 ms intervals from 0 | one SCAN at 1400 ms, 30 medium, no ban |
| ssh | five unique failure records at 0, 1, 2, 3, 4 seconds | one SSH, 35 medium, zero captured packets |
| payload | invented nonempty api_key assignment on TCP 8080 at 0 | one PAYLOAD, 25 medium, label only |
| services | complete polls at 0 and 15 s with wildcard TCP 23 and loopback TCP 6379, empty complete poll at 30 s | one warning at 0, no duplicate, resolved at 30 s, zero source points |
| deny | synthetic operator adds 192.0.2.10 to blacklist at 0 through normal command handler, ordinary packet at 1 s | 100 effective, 0 base, one simulated drop, persists until removal |
| correlated | scan steps above, failures at 2000, 3000, 4000, 5000, 6000 ms, payload at 7000 ms, ordinary ACK at 8000 ms | exact timeline below |

### Presentation script • 3 minutes

1. Open Overview, point out DEMO and virtual clock. Play normal at 5×. Explain packet count versus security findings.
2. Reset. Start correlated at 1×. At 1.4 s SCAN adds 30. At 6 s SSH adds 35 for 65 high. At 7 s PAYLOAD adds 25 for 90 critical. Open the incident drawer. Show the label and lack of sensitive value.
3. At 8 s there are 17 packets, 5 authentication observations, 3 findings, 1 simulated blocked IP and 1 simulated drop. Open the source ledger. The timer shows 599 seconds remaining. Advance 598999 ms to 606999 ms and confirm still blocked with base score zero. Advance 1 ms to 607000 ms and show EXPIRED. A subsequent ordinary packet would be allowed. Verify this in the engine test.
4. Reset, run syn. Explain the immediate flood override at 60. Reset, run services and pause before 30 s to show the host warning. Export the relevant CSV before any reset. Explain why this does not establish external reachability.
5. Close by distinguishing offline policy verification from kernel evidence. Show the independent isolated-lab test report only if actually obtained.

### Mandatory edge tests

* For each counted rule test threshold−1, threshold, threshold+1, left boundary excluded, one millisecond inside, exact cooldown end with fresh events and two interleaved sources. Include SYN+ACK, ACK-only, repeated ports, echo reply, duplicate cursor, successful login, invalid user, malformed packets and incomplete polls.
* Payload at 0, 29999 and 30000 ms yields 25, 25 and 65 including repeat bonus. At 90000 ms score is 55 without new events. Test clamping, decay to zero, 24/25, 49/50 and 74/75 cutoffs, changed threshold, known deny removal and concurrent rule matches producing one decision.
* Put a unique invented marker inside test data. Search serialized DTOs, captured logs, exceptions, database and WAL bytes, WebSocket frames, DOM and CSV for that value. It must never appear. Verify truncation, binary skip, disabled inspection and multiple labels.
* Validate protected addresses, duplicate commands, failed readback, helper timeout after apply, unexpected helper peer, stale revision, wrong origin, invalid session, CSRF rejection, profile isolation, queue overflow, database lock, restart with pending action, WebSocket gaps and delayed completions after reset.
* Replay a tiny generated offline fixture via local file writing only. Compare ordered rule IDs, scores and actions with equivalent demo packets. Validate empty, truncated and backward-time files. No send functions or external connections.
* Browser test uses only visible controls for the correlated walkthrough, checks score arithmetic, detail drawer, simulated status, expiry, CSV, reset and reconnection. Add empty states, keyboard navigation, mobile layout and blocked/unblocked dialogs. Assert no uncaught browser errors.

## 10 • Build sequence and definition of done

Provide these stable targets. make setup installs locked dependencies and browser test tooling. make demo builds locally if necessary, starts the default server and gives local login instructions. make check runs lint, types, unit/integration, contract checks and production frontend build. make e2e runs browser tests against an isolated temporary demo database. make replay FILE=... DEST=... validates local inputs and serves results. make evaluate writes measured reports. make lab-check is a separately gated isolated test. Document equivalent direct commands. CI runs check and e2e on a clean runner, never lab-check. No network dependency during the presentation.

Each row is a required milestone. The acceptance column is the minimum evidence to record, in addition to related edge tests in §09. Complete in order except for independent work when a prerequisite is externally blocked.

| ID | Read | Implement | Acceptance gate |
|---|---|---|---|
| M01 | 01–03 | Repository, dependency locks, typed settings, clock, profile paths, CLI, tests | Clean setup, valid defaults load, invalid fields rejected, demo starts without privileges |
| M02 | 03–04,09 | Pure rules, scoring, simulated sink and fixtures | Exact correlated timeline and all individual scenario oracles pass under virtual time |
| M03 | 02,06 | Coordinator, queue limits, migrations, audit, recovery | Restart keeps desired denies, resets volatile score, no duplicate intents, overflow visible |
| M04 | 07,09 | Session, snapshot, demo controls, findings, stream, OpenAPI | Authenticated HTTP walkthrough, invalid origin rejected, gap recovery tested |
| M05 | 08–09 | Real frontend vertical slice with overview, source drawer, demo and expiry | Browser completes correlated scenario from clean launch using actual API |
| M06 | 06–08 | Remaining routes and pages, policies, CSV, audit and responsive states | Every control works, duplicate mutations safe, filters match export, no mock results |
| M07 | 03–04,09 | Scapy normalization, redaction, offline PCAP replay | Replay parity and privacy tests pass without transmission or live access |
| M08 | 02–05 | Passive Linux sources, journal, listeners and observe profile | Fixtures plus documented live sensor smoke result, limited visibility explicit, no firewall writes |
| M09 | 04–05 | Restricted helper, lifecycle and deployment units | Fake helper fault suite and unit validation pass, isolated kernel test recorded separately |
| M10 | 05,09–10 | Isolated installation verification, evaluation, docs and presentation rehearsal | Clean offline demo, check and e2e pass, lab verification and rollback documented, measured report attached |

### Evaluation protocol

Freeze defaults and record config hash, dependency versions, hardware and git revision if available. Separate tuning fixtures from a held-out labeled offline set. Use reproducible seed 42 and at least 20 independent positive and 20 negative episodes per counted rule and payload. Include below-threshold bursts and legitimate service changes. Assign labels independently of detector outputs. Evaluate each source/rule episode once, count duplicates separately. Report TP, FP, TN, FN, precision TP/(TP+FP), recall TP/(TP+FN), false positive rate FP/(FP+TN), undefined denominators as N/A. Include a confusion table and discuss synthetic-data limitations. Evaluate blacklist and service transitions as correctness tests separately.

Measure observation receipt to finding commit, commit to verified sink response and commit to browser render separately using compatible clocks or an instrumented test harness. Distinguish virtual elapsed time from real performance timings. Report sample sizes, median and p95, CPU, peak RSS, queue losses and replay throughput over three runs. Aim for p95 visible alert under 1 second at 100 normalized observations/s over 60 seconds on the presentation machine. Report misses honestly. No performance target substitutes for correctness. Include test of a benign isolated connection before, during and after enforcement when authorized. If unavailable, mark live prevention unverified.

### Release checklist

- [ ] README includes installation, supported Linux assumptions, commands, security boundaries, troubleshooting, reset, private data deletion and complete uninstall.
- [ ] Architecture diagram follows one observation through scoring, durable decision, sink verification and UI.
- [ ] All eight requested functions trace to §04 rules or scoring, §08 screens and §09 tests.
- [ ] Every required milestone includes command output or a specific blocker. No TODOs on required paths, unused buttons, hardcoded analytics or passing tests by omission.
- [ ] Clean checkout succeeds with documented setup. Rehearsal runs twice offline with repeatable counts. Include screenshots of normal, critical and expired states using synthetic data.
- [ ] Supply docs/evaluation.md, machine-readable measured results, limitations, a 3-minute script and a separate live-lab evidence section. Distinguish “demo ready” from “live verified”.

## 11 • Reference notes

The task order and progress ledger adapt [GitHub's spec-driven workflow](https://github.blog/ai-and-ml/generative-ai/spec-driven-development-using-markdown-as-a-programming-language-when-building-with-ai/) and [Anthropic's guidance on incremental coding and browser verification](https://www.anthropic.com/research/effective-harnesses-for-long-running-agents). The project-specific thresholds, scores, limits, architecture and acceptance targets are design choices for this course prototype.

* For §04 consult [Scapy capture options](https://scapy.readthedocs.io/en/latest/api/scapy.sendrecv.html), [journalctl output and cursors](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) and [psutil connection visibility](https://psutil.readthedocs.io/stable/index.html#psutil.net_connections).
* For §05 use the [nft command manual](https://netfilter.org/projects/nftables/manpage.html) and [nftables element timeout semantics](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts). Validate syntax and permissions on the selected lab image.
* For §§06–07 consult [SQLite WAL](https://www.sqlite.org/wal.html), [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) and [OWASP WebSocket security](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html).

