# Sentinel IPS

[![Offline verification](https://github.com/husamemadH/sentinel-ips/actions/workflows/verify.yml/badge.svg)](https://github.com/husamemadH/sentinel-ips/actions/workflows/verify.yml)

A Python network intrusion prevention project for a single Linux host. Follow a packet or SSH failure from detection to its score, policy decision, and eventual release in a local React dashboard.

**Start with the offline demo.** Nine repeatable scenarios run on a virtual clock. Passive observation uses the machine's existing permissions. Real packet filtering is available only in a separate, isolated Linux network namespace.

![The correlated scenario with 90 risk points, three findings, one simulated block and one simulated drop](docs/dashboard.png)

## Run the project

Use an unprivileged Linux account with Git, GNU Make, [uv](https://docs.astral.sh/uv/), Node.js 24 or 26, npm, and the system libraries for Chromium. Setup downloads the locked dependencies and uses Python 3.12. If `chromium` is unavailable on PATH, setup installs Playwright's Chromium.

```sh
git clone https://github.com/husamemadH/sentinel-ips.git
cd sentinel-ips
make setup
make demo
```

Open [127.0.0.1:8765](http://127.0.0.1:8765) and enter the terminal's one-use code within five minutes. Keep the terminal private when projecting. The session lasts two hours. Ctrl+C stops the server. After setup, the presentation runs offline.

### The eight-second demo

1. Select **Correlated threats** at 1× and click **Run scenario**.
2. Watch the source gain 30 points for distinct destination ports, 35 for five failed SSH records and 25 for a sensitive field. Its score of 90 crosses the 75-point threshold.
3. Open **Sensitive data**. The evidence shows a field label and port. Open the source to see the signed contributions.
4. At eight seconds, check for **17 packets, 3 findings, 1 simulated block and 1 simulated drop**. Use **Jump to expiry** to advance to 607 seconds.
5. Download **CSV** before **Reset**. Reset clears demo history, scoring, blacklist and policy edits. Run the other scenarios after independent resets.

Use the [six-slide presentation](docs/presentation.pdf) with the [three-minute guide](docs/demo.md). The guide also covers a separate demonstration of kernel filtering.

## Choose a mode

Run one mode at a time. All four use the same Python policy engine and separate SQLite databases.

| Command | Input | Prevention |
|---|---|---|
| `make demo` | Synthetic fixtures | Simulates blocks and expiry |
| `make replay FILE=sample.pcap DEST=192.0.2.1` | Read-only local classic PCAP | Simulates decisions, with payload labels opt-in |
| `make observe` | Passive inbound capture, SSH journal, TCP listeners | Records recommendations, leaves filtering unchanged |
| `make lab` | Disposable network and two controllable test peers | Applies and verifies nftables rules inside the lab |

[Operator instructions](docs/operations.md) cover the sample PCAP, private observe configuration, lab dependencies, overrides, recovery, deletion and uninstall. The [optional systemd deployment](deploy/README.md) documents separate service identities and rollback.

## What Sentinel detects

| Function | Default behavior |
|---|---|
| SYN flood | 100 SYN packets with ACK clear in one second, +60 and immediate block request |
| ICMP flood | 50 echo requests in one second, +50 and immediate block request |
| Port scanning | 15 distinct TCP destination ports in ten seconds, +30 |
| Repeated SSH failures | Five distinct failed password journal entries in one minute, +35 |
| IP blacklist | Persistent individual-address membership with a 100-point override |
| Sensitive listening ports | Local warning for unapproved non-loopback TCP bindings on 21, 23, 445, 3389 or 6379 |
| Sensitive plaintext | +25 for a recognized field, authorization header or private-key opening marker. Only labels and metadata are retained |
| IOC scoring | Per-source 0–100 ledger, cooldowns, repeat bonus, decay and explainable threshold decisions |

A score is a policy judgment. Shared addresses, spoofed sources and legitimate bursts can cause false positives. Listener warnings indicate a local binding. External reachability is unknown. Capture handles incoming, unfragmented IPv4 on one interface. The project does not decrypt traffic, reconstruct streams, attempt logins, generate attacks, probe networks or protect upstream capacity. A lab ban affects all inbound IPv4 from that source to the configured destinations. This is a course prototype.

## Verify and evaluate

```sh
make check e2e smoke       # build, lint, type checks, API contract, tests and browser walkthrough
make offline-check         # two rehearsals with only loopback available
make units                 # syntax check for the example systemd units
make lab-check             # opt-in, disposable Linux kernel test
make evaluate              # three timed runs and the synthetic classification report
make presentation          # regenerate the slides from the results and screenshots
```

The default CI job runs the first and third commands. The offline rehearsal needs unprivileged user and network namespaces. The kernel test additionally needs nftables, iproute2, util-linux, libpcap and veth support. Keep port 8765 free during checks. The last three commands regenerate tracked evidence and slides.

- [Architecture diagrams and traffic flow](docs/architecture-flow.md)
- [Architecture, rules and data flow](docs/architecture.md)
- [Measured evaluation](docs/evaluation.md) and [raw results](docs/results.json)
- [Isolated kernel evidence](docs/lab-results.json)
- [Acceptance ledger](PROGRESS.md) and [original implementation specification](docs/spec/SENTINEL.md)

The presentation host used Linux 7.2.4-arch1-2, Python 3.12.13, SQLite 3.53.1, Node.js 26.8.1, npm 12.0.2, uv 0.12.10 and nftables 1.1.7. The GitHub workflow uses Node.js 24 on Ubuntu 24.04.

## Troubleshooting and removal

A missing or expired login code requires a restart. If the dashboard cannot start, check that port 8765 is free and the state directory is private. When an address changes, update the observe configuration before restarting. A degraded sensor means coverage is incomplete.

For a local-only install, stop the launcher, save any reports you need and remove the checkout, `~/.config/sentinel-course` and `~/.local/state/sentinel-course`. Delete exported CSVs and captures separately. Review [the full removal checklist](docs/operations.md#remove-a-local-installation) for custom paths and optional services.
