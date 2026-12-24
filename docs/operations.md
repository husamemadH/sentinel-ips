# Operator guide

## First launch

Run commands from the checkout as your normal Linux user. Install Git, GNU Make, uv, Node.js 24 or 26, npm and a working Chromium runtime. The [setup target](../Makefile) uses `uv sync --locked` and `npm ci`, and fetches Playwright Chromium if it cannot find `chromium`. On a desktop with a nonfunctional Chromium wrapper, use `SENTINEL_BUNDLED_CHROMIUM=1 make setup` and export the same variable when running browser tests.

```sh
make setup
make check e2e smoke
make demo
```

The server binds `127.0.0.1:8765`. Use [that exact local address](http://127.0.0.1:8765) and enter the code from the private terminal. A code expires after five minutes and can be used once. Five incorrect attempts in a minute trigger a rate limit. The browser session lasts two hours. Reloading the page restores a valid session. Sign-out revokes it. Restart for a new code. Avoid exposing the terminal or live data on a projector.

The dashboard never switches profiles. Stop with Ctrl+C before starting a different mode. The CLI refuses root. Keep one worker and avoid public binding, port forwarding and reverse proxies. The production assets and API share one local origin.

## Rehearse without external connectivity

`make demo` needs no elevated permissions, live adapters, internet, SSH daemon or installed firewall. The first run builds the dashboard using local dependencies. Later runs reuse the assets until a source file changes. The [walkthrough](demo.md) includes expected counts.

- **Run scenario** starts from the current clock and carries over existing cooldowns and scores. **Reset** clears only demo data and returns to default policy. Export before resetting.
- **Pause** freezes the virtual clock. **10 s** advances exactly ten seconds. **Jump to expiry** advances to the next active temporary block deadline.
- In **Demo center**, choose a different scenario or advance an exact number of milliseconds. Rates of 1×, 5× and 20× affect playback speed only.
- `make offline-check` launches a fresh network namespace with loopback as its only interface. It checks the two offline CLI profiles, then runs the full browser walkthrough twice. This optional test needs unprivileged namespaces, iproute2 and util-linux. The ordinary demo runs independently of that test.

## Replay a capture

Create a benign example file with 40 records and one invented field. The writer refuses to replace an existing file.

```sh
.venv/bin/python scripts/sample.py sample.pcap
make replay FILE=sample.pcap DEST=192.0.2.1
```

Expect 40 packets and no payload finding. Stop the server, then opt into inspecting this synthetic sample.

```sh
PYTHONPATH=src .venv/bin/python -m sentinel replay --file sample.pcap --dest 192.0.2.1 --inspect
```

Now expect one sensitive-field finding. The original file stays local and unchanged. Only use captures you have permission to inspect. A PCAP may already contain private values. Delete the input file separately when finished.

The CLI accepts uncompressed classic PCAP and one or more explicit `--dest` IPv4 arguments. It reads a regular, non-symlink file of at most 100 MiB and 100,000 records covering up to 24 hours. Use Ethernet, raw IPv4 or Linux cooked records. Regressing timestamps are clamped and counted. Replay processes the records at startup, then serves a read-only report. There is no upload or packet transmission.

## Observe this Linux host

A single-user session uses separate passive collectors with the operator's existing permissions. For packet coverage the installed `/usr/bin/dumpcap` must already be authorized for this user and interface. The [dumpcap manual](https://www.wireshark.org/docs/man-pages/dumpcap.html) describes capture filters, snapshot length and non-promiscuous mode. SSH monitoring uses [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) and requires read access to the system journal. Listener inventory uses [psutil](https://psutil.readthedocs.io/stable/index.html#psutil.net_connections). Restricted process names can be unavailable even with visible bindings.

Check the addresses of the local machine. On first use only, copy the template into a private directory.

```sh
ip -br -4 address
install -d -m 700 "$HOME/.config/sentinel-course"
test -e "$HOME/.config/sentinel-course/observe.yaml" || install -m 600 config/example.yaml "$HOME/.config/sentinel-course/observe.yaml"
```

Edit `~/.config/sentinel-course/observe.yaml`. Set `live.interface` to the chosen non-loopback interface and `live.local_ipv4` to the list of addresses currently assigned to it. Keep individual addresses as quoted strings without subnet suffixes. This illustrative example uses a documentation address. Replace both values with your own.

```yaml
live:
  interface: eth0
  local_ipv4: ["192.0.2.1"]
  management_cidrs: []
  allowed_sources: []
  enforcement_scope: []
```

Retain the other template sections. Keep `policy.inspect_payload` false unless inspection is authorized. Use `make observe` or `make observe CONFIG=/path/to/private.yaml`. Keep private configuration files outside the repository.

1. Review **Coverage** on Overview. A starting or disconnected sensor can leave gaps in the graph. Unknown packet counts are gaps. Measured quiet periods are zero.
2. **Traffic** shows metadata for a sample of at most 20 packets per second. Its pause control freezes the display while detection continues. Monitor both application and sensor loss counters.
3. **Services** inventories local TCP listeners every 15 seconds. Limited visibility can hide process names. Incomplete polls retain unseen entries as stale. Check necessity, binding scope, authentication and firewall policy locally before changing a service.
4. **Blocks** records recommendations in observe mode. A recommendation never activates filtering. A blacklist override affects scoring without suppressing observations in this mode.

SSH input follows new records from the current boot. Matching requires trusted OpenSSH unit and process metadata and an English failed-password record. Coverage varies with logging configuration. Automated checks use fabricated records. No account names, raw messages or captured field values are stored.

## Run the isolated prevention lab

Use `make lab` on Linux with permissions for unprivileged user and network namespaces, veth, libpcap, nftables, iproute2, and util-linux. Sentinel expects `ip`, `nft`, `setpriv`, `nsenter` and `unshare` under `/usr/bin`. The default `config/lab.yaml` must be owned by the user launching the lab and must not be group- or world-writable. That user is mapped to UID 0 only within a fresh user namespace. The dashboard remains outside as the invoking account.

- The launcher creates a protected namespace at `10.77.0.1` and two peers, `peer-a` at `10.77.0.2` and `peer-b` at `10.77.0.3`. A private bridge connects their veth links. The peers start idle, and the lab has no external route. No SSH service runs in this lab. The journal sensor is marked disabled.
- Wait for **Kernel verified** and send a message from another terminal. Follow the [live demonstration](demo.md#optional-live-prevention-demonstration). The helper counts kernel drops independently of packet capture. A capture may see an inbound packet before the filter drops it.
- A timed ban affects all inbound IPv4 from that source to the lab address. Only the two peer IPs are eligible for blocking under the supplied lab configuration. Temporary and blacklist membership are independent. Removing one can leave the other active.
- A pending operation must be confirmed by a kernel readback. If verification fails, the UI displays unknown membership and suspends changes. Wait for a successful readback. Never infer that a countdown reaching zero released a live block.
- Remove persistent blacklist entries in the dashboard before exit if you want a clean next run. Ctrl+C requests a verified cleanup of the owned table and terminates the disposable namespaces. The enforce database keeps desired blacklist entries and policy overrides across launches. A new lab never recreates a missing timed entry from history.

`make lab-check` uses separate temporary state. It verifies benign delivery before and after filtering, drop counters, exclusions, duplicate adds, timeout, release and cleanup. The integrated test also feeds synthetic metadata directly to the coordinator. Read [lab-results.json](lab-results.json) and the [evaluation](evaluation.md) for the distinct measurements.

Run these commands from a second terminal in the checkout. The same Linux account that launched the lab can use its local control socket.

| Command | Effect |
|---|---|
| `make lab-peers` | List both peer IPs and whether periodic sending is active |
| `make lab-peer PEER=peer-a ACTION=send` | Send one UDP message and report whether the receiver got it |
| `make lab-peer PEER=peer-a ACTION=start` | Send one UDP message about every two seconds |
| `make lab-peer PEER=peer-a ACTION=stop` | Stop periodic messages |
| `make lab-simulate PEER=peer-a SCENARIO=icmp-flood` | Feed labeled synthetic observations to the detection engine |

The simulator accepts `normal-traffic`, `icmp-flood`, `syn-flood`, `port-scan`, `ssh-failures`, `sensitive-data`, `service-exposure`, `blacklisted-source` and `correlated-threats` for either peer. The blacklist scenario creates a real persistent lab entry that must be removed in Blocks. The service scenario creates a simulated finding without altering the live service inventory. Synthetic sensitive-field labels are evaluated even when real payload inspection is disabled. It submits the existing default scenarios as a batch, so custom rule thresholds, cooldowns and current scores affect the result. Synthetic observations are labeled in findings and excluded from the packet totals and traffic feed. Block decisions go through the real lab firewall and its kernel counters.

## Change policy and review evidence

Use **Settings** to adjust counts, windows, cooldowns, weights, block threshold or lifetime. The UI shows a policy revision and hash. A stale save is rejected. Reload current settings before applying your changes. Affected detection windows reset. Existing scores, earned cooldowns and active expiries remain. Inspecting real payloads and changing the protected network require a private file and a restart.

Only the first 2,048 bytes of printable plaintext on TCP 80/8080 or UDP 514 can yield labels. There is no stream reconstruction or encrypted traffic inspection. Pattern matches can be benign. Keep secrets and personal information out of operator-supplied reason fields.

Use **Incidents** or **Reports** to filter findings by time, address, rule or severity. Open a finding to follow its decision, evidence, score changes and action history. A source profile shows signed contributions, decay and membership. CSV exports use the current run and matching filters. Time is UTC derived from run start and elapsed time. Exports, logs and screenshots can contain local IPs. Keep them private.

## Recovery and data retention

| Symptom | Recovery |
|---|---|
| Port 8765 unavailable | Stop the other local instance before launching another profile or a browser test. |
| Private directory or profile lock error | Use a directory owned by the launching account with mode 0700. Stop the existing writer. Avoid deleting a database lock or WAL while it is open. |
| Capture unavailable or address changed | Recheck the selected interface and address, existing dumpcap permission and libpcap installation. Update the private file and restart. |
| Missing journal access or listener names | Read the coverage reason. Treat unobserved events as unknown. Keep the dashboard unprivileged. |
| Browser disconnected | The UI retries its stream and can fall back to HTTP. Confirm the local process is running and reload the exact address. |
| Writer or database failure | Changes stop. Stop the launcher, preserve the database and sidecars together, resolve disk space, ownership or lock issues, then restart. The next run reconciles pending work from kernel state. |
| Isolated lab cannot start | Check user namespaces, veth and required binaries. Use the offline demo when the host disallows this environment. Keep the namespace checks enabled. |
| Helper reports unexpected membership | Review the current readback and desired entries in Blocks. Remove an unexpected entry only after confirming its origin. Use [service rollback](../deploy/README.md#rollback) for a dedicated installation. |

The default state directory is `~/.local/state/sentinel-course`. The four files are `demo.sqlite3`, `replay.sqlite3`, `observe.sqlite3` and `enforce.sqlite3`. The directory is 0700 and databases are 0600. A fresh run resets volatile scoring. The current configuration, desired blacklist and pending actions persist. The hourly retention sweep defaults to seven days. It removes old completed runs and ages historical rows in long live runs in bounded batches. Current-run command receipts support idempotency. Retention is independent of downloaded files and backups.

For a single-profile reset outside demo, stop the process and archive or delete only that profile's database with its matching `-wal` and `-shm` files. This discards the profile's saved policy, blacklist and audit history. With a persistent helper, perform the [rollback](../deploy/README.md#rollback) first. Deleting SQLite data cannot release kernel membership.

## Equivalent direct commands

Build once with `make build`. The following are alternatives to the launch targets. Stop each server before trying the next command.

```sh
export PYTHONPATH="$PWD/src:$PWD/scripts"
.venv/bin/python -m sentinel demo
.venv/bin/python -m sentinel replay --file sample.pcap --dest 192.0.2.1
.venv/bin/python -m sentinel observe --config "$HOME/.config/sentinel-course/observe.yaml"
.venv/bin/python -m sentinel enforce --enable-enforcement --lab
```

Use `--state /path/to/private-directory` for a custom state location. `--code-file /path/to/private-directory/code` writes a new 0600 file instead of printing a code. The file must be absent at startup. Normal shutdown removes it.

The test entry points are `.venv/bin/pytest -q`, `.venv/bin/python tests/browser.py`, `.venv/bin/python scripts/smoke.py`, `.venv/bin/python scripts/lab_check.py` and `.venv/bin/python scripts/evaluate.py` with the same environment. Run `make contract` after a schema change. `make check` verifies generated TypeScript definitions against the actual FastAPI schema. `make screenshots` refreshes the three synthetic demo images.

## Remove a local installation

1. Stop the launcher and close the browser session. A local installation creates no startup service. Perform the separate [systemd removal procedure](../deploy/README.md#remove-the-optional-installation) if you installed the units.
2. Export anything needed, then delete the dedicated state and private configuration directories, including any alternate `--state` or `--code-file` locations. Delete sample files, private PCAPs, downloaded CSVs, screenshots and backups as appropriate.
3. Remove the checkout including `.venv`, `frontend/node_modules` and `frontend/dist`. Tools and package caches such as uv, npm and Chromium may be shared with other projects. A dedicated Playwright browser installation can be removed with `.venv/bin/playwright uninstall` before deleting the environment.
