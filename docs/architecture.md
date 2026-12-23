# Inside Sentinel

Sentinel observes traffic destined for a single Linux host. Demo and replay use the same rule engine with virtual time. Observe and enforce use elapsed monotonic time. Only an explicitly enabled, independently verified laboratory helper changes filtering.

```mermaid
flowchart LR
  D[Demo fixtures] --> E
  R[Local PCAP] -->|Stream normalized records at startup| E
  C[Passive collector] --> N[Scapy metadata and redaction]
  N --> Q[Bounded observation queue]
  SSH[SSH journal reader] --> Q
  P[Listener inventory] --> Q
  Q --> E[Single coordinator and rules]
  UI[React dashboard] -->|Authenticated commands| A[FastAPI on loopback]
  A -->|Control queue| E
  E -->|Atomic audit and pending intent| DB[(SQLite WAL)]
  E -->|After commit| W[Serial helper worker]
  W -->|Unix socket| H[Lab helper]
  H -->|Validate, apply and read back| K[nftables]
  W -->|Verified result or unknown| E
  E -->|Committed snapshots| A
  A -->|WebSocket or HTTP| UI
  DB -->|Read-only queries and CSV| A
```

## Trace a decision

Take the correlated demo. The first 15 TCP connection observations have different destination ports, all inside ten seconds. The distinct-port rule contributes 30 at 1,400 ms. Five unique failed SSH log records contribute 35 at 6,000 ms. The next synthetic packet on TCP 8080 includes an invented field. The label extractor yields `SENSITIVE_FIELD` and discards the value. At 7,000 ms the source has 90 points. It crosses the 75-point threshold.

The coordinator commits the finding, signed score changes, policy revision, decision and initial action together. The simulation adds the address to an in-memory set. An observation at 8,000 ms counts as one simulated drop. Score decay removes ten points per complete minute. The score falls to zero before the timed block ends. At 607,000 ms the block expires independently of the score.

In observe mode the decision records `WOULD_BLOCK` and scoring continues. In enforce mode the initial result is `PENDING`. A separate worker sends a typed operation to the Unix socket after the transaction commits. The helper rechecks the namespace, exclusions, table shape and desired membership. It submits a checked batch and reads back JSON. Only matching membership results in `APPLIED`. A lost response suspends further changes. The dashboard shows unknown state until the next successful snapshot. A pre-filter capture can still see blocked packets. The kernel drop count comes from nftables counters alone.

## Rules and boundaries

| Function | Evidence | Default policy | Verification |
|---|---|---|---|
| SYN flood | TCP SYN with ACK clear, retransmits included | 100 per second, +60 and immediate block request | `test_engine`, `test_limits` |
| ICMP flood | IPv4 type 8, code 0 | 50 per second, +50 and immediate block request | `test_limits`, `lab_check` |
| Port scan | Distinct TCP destination ports per source | 15 in 10 seconds, +30 | `test_replay`, `test_limits` |
| SSH failures | Unique trusted OpenSSH failed password records | 5 in 60 seconds, +35 | `test_limits`, `test_engine` |
| Blacklist | Canonical individual IPv4 address | Override to 100, independent of timed membership | `test_decisions`, `test_recovery` |
| Service exposure | Local non-loopback TCP listener on an unapproved review port | Host warning, no source points | `test_decisions`, `test_limits` |
| Sensitive fields | Authorization header, nonempty password or API key assignment, private key opening marker | +25 once per cooldown | `test_replay`, `test_storage` |
| Indicator scoring | Shared source ledger with clamping, decay and repeat bonus | +15 for a repeated rule within five minutes, maximum 100 | `test_engine`, `test_decisions` |

A window is open at its left boundary and closed at its right. The latest timestamp for each port is refreshed on repeat. Only a fresh qualifying observation can fire after cooldown. One observation can match several rules and produces at most one block request. The ledger retains the latest 50 signed contributions plus an earlier balance. Risk points describe policy decisions. They cannot establish a probability or prove identity.

The engine holds up to 4,096 active source windows. At capacity it searches for idle sources with no score or block at most once per second. If all entries are in use it counts new admissions as losses. A separate limit of 1,024 applies to each block set. Missing capture intervals and new application losses appear as gaps on the chart. Zero is reserved for healthy quiet intervals.

## Process and storage boundaries

- The CLI fixes the profile before startup. It locks a separate local SQLite file for each profile. Journal, capture and inventory processes normalize input before sending bounded JSON through sockets that check peer UIDs. The optional systemd installation separates the accounts. The single-user launcher uses the operator's existing permissions.
- Packet classification covers the outer, unfragmented IPv4 datagram. Capture uses a destination filter plus a second address check. Only TCP 80 and 8080 and UDP 514 are eligible for optional payload labeling. The first 2,048 printable bytes of one payload are considered. Encrypted streams, fragments and application reassembly are outside the model.
- The writer serializes controls and batches observations. The 8,192-item observation lane drops new items on overflow. The separate 128-item command lane rejects excess work. A helper completion is consumed directly from the one outstanding future. SQLite reads use independent read-only connections. One run records finding history, score changes, command receipts, service states, settings revisions, actions, audit rows and per-second metrics.
- Pending helper intents survive a restart. Timed membership comes from kernel readback and missing timers are never recreated from historical records. Desired persistent entries are checked after startup preflight. Unknown persistent entries are shown for review. SQLite write failure prevents new submissions and requires a restart after repair.
- Capture samples are capped at 20 per second and 200 in memory. Only metadata and sanitized findings leave the sensors. The dashboard never downloads the source PCAP. Application losses and sensor reports are separate from simulated and kernel drops.
- The browser authenticates with a one-use code. Writes use a session cookie, same-origin and CSRF checks, the current run UUID and an idempotency UUID. WebSockets require a matching origin and session. Each committed batch carries a full bounded snapshot and a sequence. A gap, new run or reconnect triggers an HTTP refresh. After 25 seconds of silence the UI reconnects. HTTP fallback is labeled.

## Implementation choices

The original [implementation contract](spec/SENTINEL.md) is the design reference. This release uses a full snapshot per change batch for simpler classroom recovery, with typed REST queries for older findings and detailed views. The web process and coordinator use separate threads in the same unprivileged process. The standalone lab uses temporary namespaces and a private table seal. Destroying the namespace also destroys its kernel state. The optional service deployment retains the table until expiry or explicit cleanup.

The personal observe launcher uses an existing [dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html) installation and an in-memory classic PCAP pipe. The lab and dedicated collector use Scapy's non-promiscuous sniffer. The [journal reader](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) follows the current boot. The [nftables helper](https://netfilter.org/projects/nftables/manpage.html) controls a single input chain and two address sets. [SQLite WAL](https://www.sqlite.org/wal.html) supports the read-only views while the writer commits.
