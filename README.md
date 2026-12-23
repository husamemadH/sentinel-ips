# Sentinel IPS

An offline classroom demonstration of intrusion detection, indicator scoring and simulated prevention. The Python engine evaluates synthetic observations. A React dashboard shows the evidence, running score, simulated blocks and their expiry.

**Current release · simulation only.** No packet capture, attack generation, SSH login attempts or firewall changes. It does not protect a live host.

![Sentinel dashboard showing the correlated scenario at 90 points](docs/dashboard.png)

## Run locally

Use Linux with Make, uv, Node.js 24 or newer and npm. The initial setup needs network access. uv manages Python 3.12.

```sh
git clone https://github.com/husamemadH/sentinel-ips.git
cd sentinel-ips
make setup
make demo
```

Open [the local dashboard](http://127.0.0.1:8765) and paste the one-time code printed by the terminal within five minutes. Use the exact address shown. Sessions expire after two hours. Restart the server for another code. Stop it with Ctrl+C.

## Try the eight-second walkthrough

1. Choose **Correlated threats** at 1× and click **Run scenario**.
2. A port scan adds 30 points, five failed SSH records add 35 and a synthetic sensitive field adds 25. The resulting 90 exceeds the configured threshold of 75.
3. Open **Sensitive data** in the events table. The finding retains the label and port. The sample value is discarded.
4. At eight seconds expect 17 packets, three findings, one simulated block and one simulated drop. Click **Jump to expiry** to advance the virtual clock to 607 seconds.
5. Download **CSV** before using **Reset**. Reset clears demo history and the demo blacklist. Run the other scenarios individually after a reset to avoid carrying over points and cooldowns.

The SYN and ICMP scenarios demonstrate immediate flood overrides. The service scenario shows a local listener warning, with no source score. The blacklist UI accepts individual demo addresses in 192.0.2.0/24 excluding the protected host, management address, network and broadcast. Scores and thresholds are illustrative course settings.

## Implementation

- [Engine](src/sentinel/engine.py) evaluates rolling windows, distinct ports, SSH log records, sensitive-field labels, service bindings, blacklist membership, repeat bonuses, cooldowns and decay.
- [Fixtures](src/sentinel/fixtures.py) produce deterministic observations on a virtual clock.
- [Local server](src/sentinel/__main__.py) runs FastAPI with one in-process coordinator, SQLite, same-origin authentication, CSV export and WebSocket snapshots.
- [Dashboard](frontend/src/main.tsx) uses TypeScript, React, Tailwind and Recharts. Assets are bundled locally.

Findings and demo blacklist entries live in `~/.local/state/sentinel-course/demo.sqlite3`. A restart starts a fresh scoring run and retains the blacklist. Export covers the current run. To remove the application and all data, stop it, remove the checkout and delete that dedicated state directory.

## Verify

```sh
make check
make e2e
```

The browser test requires a free port 8765 and Chromium on PATH or a local Playwright Chromium installation (`.venv/bin/playwright install chromium`). It uses temporary state and refreshes the dashboard screenshot.

See [progress](PROGRESS.md) for implementation gaps and the [full target specification](docs/spec/SENTINEL.md) for the roadmap.
