import { useState, useEffect } from "react";
import { createRoot } from "react-dom/client";
import {
  Shield,
  Activity,
  ShieldBan,
  Radio,
  LayoutDashboard,
  ListFilter,
  ShieldAlert,
  Play,
  Pause,
  RotateCcw,
  FastForward,
  Download,
  Clock3,
  Server,
  ChevronRight,
  X,
  ScanLine,
  ArrowDownToLine,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from "recharts";
import "./style.css";

type Finding = {
  id: number;
  ms: number;
  src: string | null;
  rule: string;
  score: number;
  evidence: Record<string, unknown>;
  status: string;
};
type Snapshot = {
  run_id: string;
  seq: number;
  ms: number;
  scenario: string;
  playing: boolean;
  pending: boolean;
  packets: number;
  drops: number;
  total: number;
  findings: Finding[];
  series: { second: number; packets: number }[];
  feed: { ms: number; src: string; port: number; protocol: string }[];
  services: { bind: string; port: number }[];
  sources: {
    ip: string;
    score: number;
    end: number | null;
    deny: boolean;
    ledger: { ms: number; reason: string; score: number; delta: number }[];
  }[];
  actions: { ms: number; src: string; status: string }[];
};
const api = "/api/v1/";
const scenarios = {
  correlated: "Correlated threats",
  normal: "Normal traffic",
  syn: "SYN flood",
  icmp: "ICMP flood",
  scan: "Port scan",
  ssh: "SSH failures",
  payload: "Sensitive data",
  services: "Service exposure",
  deny: "Blacklisted source",
};
const rules: Record<string, string> = {
  SYN: "SYN flood",
  ICMP: "ICMP flood",
  SCAN: "Port scan",
  SSH: "SSH failures",
  PAYLOAD: "Sensitive data",
  SERVICE: "Exposed service",
  DENY: "Blacklist match",
};
const pages = ["Overview", "Incidents", "Traffic", "Blocks", "Services"];
const icons = [LayoutDashboard, ListFilter, Radio, ShieldBan, Server];
const clock = (ms: number) =>
  [
    Math.floor(ms / 3600000),
    Math.floor(ms / 60000) % 60,
    Math.floor(ms / 1000) % 60,
  ]
    .map((n) => String(n).padStart(2, "0"))
    .join(":");
function Brand() {
  return (
    <strong className="brand">
      <Shield size={27} color="#3ce2c4" /> Sentinel
    </strong>
  );
}
function App() {
  const [csrf, auth] = useState(""),
    [error, fail] = useState(""),
    [data, set] = useState<Snapshot>(),
    [online, connect] = useState(false);
  const [page, open] = useState(0),
    [scenario, pick] = useState("correlated"),
    [speed, rate] = useState(1),
    [focus, inspect] = useState<Finding>(),
    [filter, search] = useState(""),
    [busy, wait] = useState(false);
  async function session(code?: string) {
    try {
      const res = await fetch(
        api + "session",
        code === undefined
          ? {}
          : {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ code }),
            },
      );
      if (res.ok) {
        auth((await res.json()).csrf);
        fail("");
      } else if (code !== undefined) fail((await res.json()).detail);
    } catch {
      fail("Cannot reach Sentinel");
    }
  }
  useEffect(() => {
    void session();
  }, []);
  useEffect(() => {
    if (!csrf) return;
    let stopped = false,
      ws: WebSocket,
      timer: number;
    function start() {
      ws = new WebSocket("ws://" + location.host + api + "events");
      ws.onmessage = (e) => {
        connect(true);
        set(JSON.parse(e.data));
      };
      ws.onclose = () => {
        connect(false);
        if (!stopped) timer = window.setTimeout(start, 1500);
      };
    }
    start();
    return () => {
      stopped = true;
      clearTimeout(timer);
      ws.close();
    };
  }, [csrf]);
  async function send(op: string, body: object = {}) {
    if (!data || busy) return;
    wait(true);
    fail("");
    try {
      const res = await fetch(api + "demo/" + op, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          "X-Run-Id": data.run_id,
          "Idempotency-Key": crypto.randomUUID(),
        },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        fail((await res.json()).detail || "Request failed");
        return;
      }
      const value: Snapshot = await res.json();
      set((prev) =>
        prev && prev.run_id === value.run_id && prev.seq > value.seq
          ? prev
          : value,
      );
      if (op === "reset") {
        inspect(undefined);
        search("");
      }
    } catch {
      fail("Connection lost. Refresh the page.");
    } finally {
      wait(false);
    }
  }
  if (!csrf)
    return (
      <main className="login">
        <form
          className="panel"
          onSubmit={(e) => {
            e.preventDefault();
            void session(
              String(new FormData(e.currentTarget).get("code")).trim(),
            );
          }}
        >
          <Brand />
          <h1>Open the demo</h1>
          <p>Enter the one-time code from your terminal.</p>
          <input
            name="code"
            aria-label="One-time code"
            required
            autoFocus
            autoComplete="off"
            placeholder="One-time code"
          />
          <button className="primary">
            Continue <ChevronRight size={16} />
          </button>
          <small role="alert">{error}</small>
        </form>
      </main>
    );
  if (!data) return <main className="login">Connecting to local engine…</main>;
  const d = data,
    active = d.sources.filter((s) => s.end || s.deny),
    next = Math.min(...active.map((s) => s.end || Infinity));
  const source =
    d.sources.find((s) => s.ip === focus?.src) ||
    [...d.sources].sort((a, b) => b.score - a.score)[0];
  const score = source?.score || 0;
  const color = score >= 75 ? "#ff7786" : score >= 50 ? "#ffbc68" : "#46dfc5";
  const rows = d.findings.filter((f) =>
    JSON.stringify(f).toLowerCase().includes(filter.toLowerCase()),
  );
  const incidents = (
    <section className="panel wide">
      <header>
        <h2>Security events</h2>
        {page === 0 ? (
          <button onClick={() => open(1)}>
            View all <ChevronRight size={14} />
          </button>
        ) : (
          <input
            placeholder="Filter events"
            aria-label="Filter events"
            value={filter}
            onChange={(e) => search(e.target.value)}
          />
        )}
      </header>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              {["Time", "Detection", "Source", "Score", "Outcome", ""].map(
                (h) => (
                  <th key={h}>{h}</th>
                ),
              )}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, page ? 500 : 6).map((f) => (
              <tr key={f.id} onClick={() => inspect(f)}>
                <td>{clock(f.ms)}</td>
                <td>
                  <button className="plain">{rules[f.rule]}</button>
                </td>
                <td>{f.src || "Local host"}</td>
                <td>{f.src ? f.score : "—"}</td>
                <td>
                  <span className={f.status === "SIMULATED" ? "red" : "amber"}>
                    {f.status === "SIMULATED"
                      ? "Simulated block"
                      : f.status.toLowerCase()}
                  </span>
                </td>
                <td>
                  <ChevronRight size={15} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!rows.length && (
        <p className="empty">
          {filter
            ? "No matching events"
            : "No findings yet. Run a scenario to see detections."}
        </p>
      )}
    </section>
  );
  return (
    <>
      <nav>
        <Brand />
        <label>Workspace</label>
        {pages.map((name, i) => {
          const Icon = icons[i];
          return (
            <button
              key={name}
              className={page === i ? "selected" : ""}
              onClick={() => {
                open(i);
                search("");
              }}
            >
              <Icon size={18} />
              {name}
            </button>
          );
        })}
        <div className="foot">
          <Shield size={18} /> Offline simulation
          <br />
          No firewall changes
        </div>
      </nav>
      <main className="workspace">
        <header>
          <div>
            <label className="cyan">NETWORK DEFENSE</label>
            <h1>{pages[page]}</h1>
          </div>
          <div className="group">
            <span className={online ? "cyan" : "red"}>
              ● {online ? "Demo connected" : "Disconnected · stale"}
            </span>
            <code>
              <Clock3 size={15} />
              {clock(d.ms)} · {d.playing ? "Running" : "Paused"}
            </code>
            <a href={api + "reports/events.csv"}>
              <Download size={15} />
              CSV
            </a>
          </div>
        </header>
        {error && (
          <p className="red" role="alert">
            {error}
          </p>
        )}
        <fieldset className="panel controls" disabled={!online || busy}>
          <ScanLine size={20} className="cyan" />
          <select
            aria-label="Scenario"
            value={scenario}
            disabled={d.pending}
            onChange={(e) => pick(e.target.value)}
          >
            {Object.entries(scenarios).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
          <select
            aria-label="Speed"
            value={speed}
            disabled={d.pending}
            onChange={(e) => rate(Number(e.target.value))}
          >
            {[1, 5, 20].map((s) => (
              <option key={s} value={s}>
                {s}×
              </option>
            ))}
          </select>
          <button
            className="primary"
            onClick={() =>
              d.pending
                ? send(d.playing ? "pause" : "resume")
                : send("start", { scenario, speed })
            }
          >
            {d.playing ? <Pause size={15} /> : <Play size={15} />}
            {d.playing ? "Pause" : d.pending ? "Resume" : "Run scenario"}
          </button>
          <button
            disabled={d.playing}
            onClick={() => send("advance", { ms: 10000 })}
          >
            <FastForward size={15} />
            10 s
          </button>
          <button
            disabled={d.playing || !isFinite(next)}
            onClick={() => send("advance", { ms: next - d.ms })}
          >
            Jump to expiry
          </button>
          <button
            onClick={() =>
              confirm("Clear all demo history, scores and blocks?") &&
              send("reset", { confirm: true })
            }
          >
            <RotateCcw size={15} />
            Reset
          </button>
        </fieldset>
        {page === 0 && (
          <>
            <div className="metrics">
              {[
                "Packets observed",
                "Findings",
                "Blocked IPs",
                "Simulated drops",
              ].map((name, i) => {
                const Icon = [
                  Activity,
                  ShieldAlert,
                  ShieldBan,
                  ArrowDownToLine,
                ][i];
                return (
                  <section className="panel" key={name}>
                    <header>
                      {name}
                      <Icon
                        size={18}
                        color={["#42dec7", "#ffb963", "#fa798a", "#91abff"][i]}
                      />
                    </header>
                    <b>{[d.packets, d.total, active.length, d.drops][i]}</b>
                  </section>
                );
              })}
            </div>
            <div className="split">
              <section className="panel">
                <header>
                  <h2>Network traffic</h2>
                  <span>Packets / second</span>
                </header>
                <div className="chart">
                  <ResponsiveContainer>
                    <AreaChart data={d.series} margin={{ right: 12, top: 8 }}>
                      <defs>
                        <linearGradient id="fill" x1="0" y1="0" x2="0" y2="1">
                          <stop
                            offset="0%"
                            stopColor="#30d9bf"
                            stopOpacity={0.4}
                          />
                          <stop
                            offset="100%"
                            stopColor="#30d9bf"
                            stopOpacity={0}
                          />
                        </linearGradient>
                      </defs>
                      <CartesianGrid
                        vertical={false}
                        stroke="#273548"
                        strokeDasharray="4 5"
                      />
                      <XAxis
                        dataKey="second"
                        tickFormatter={(v) => v + "s"}
                        tickLine={false}
                        axisLine={false}
                      />
                      <YAxis
                        width={32}
                        allowDecimals={false}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        contentStyle={{
                          background: "#101b2b",
                          borderColor: "#2b4054",
                        }}
                      />
                      <Area
                        dataKey="packets"
                        type="linear"
                        isAnimationActive={false}
                        stroke="#35dbc0"
                        fill="url(#fill)"
                        strokeWidth={2}
                        dot={{ r: 2 }}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </section>
              <section className="panel risk">
                <header>
                  <h2>Source risk</h2>
                  <span>{source?.ip || "No source"}</span>
                </header>
                <b style={{ color }}>{score}</b> / 100{" "}
                <span style={{ color }}>
                  {score >= 75
                    ? "Critical"
                    : score >= 50
                      ? "High"
                      : score >= 25
                        ? "Medium"
                        : "Low"}
                </span>
                <div className="bar">
                  <div style={{ width: score + "%", background: color }} />
                </div>
                {source?.ledger.slice(-3).map((l, i) => (
                  <header key={i}>
                    <span>{rules[l.reason] || l.reason}</span>
                    <strong>
                      {l.delta > 0 ? "+" : ""}
                      {l.delta}
                    </strong>
                  </header>
                ))}
                {source?.deny ? (
                  <p className="red">Blacklist override</p>
                ) : source?.end ? (
                  <p className="red">
                    Simulated block · {clock(source.end - d.ms)} left
                  </p>
                ) : (
                  <p>
                    {d.actions[0]?.status === "EXPIRED"
                      ? "Block expired"
                      : "No active ban for this source"}
                  </p>
                )}
              </section>
            </div>
          </>
        )}
        {page < 2 && incidents}
        {page === 2 && (
          <section className="panel">
            <h2>Recent packets · latest 200</h2>
            {!d.feed.length && <p>No packets observed</p>}
            {d.feed.map((v, i) => (
              <header key={i}>
                <code>{v.ms} ms</code>
                <code>{v.src}</code>
                <span>
                  {v.protocol} {v.port}
                </span>
              </header>
            ))}
          </section>
        )}
        {page === 3 && (
          <section className="panel">
            <h2>Simulated blocks</h2>
            <form
              className="group"
              onSubmit={(e) => {
                e.preventDefault();
                const ip = String(new FormData(e.currentTarget).get("ip"));
                if (confirm("Blacklist " + ip + " in this demo?"))
                  send("deny", { ip });
              }}
            >
              <input name="ip" aria-label="Demo IP" defaultValue="192.0.2.10" />
              <button>Add to blacklist</button>
            </form>
            {active.map((s) => (
              <header key={s.ip}>
                <code>{s.ip}</code>
                {s.end && (
                  <button
                    onClick={() =>
                      confirm("Release " + s.ip + "?") &&
                      send("release", { ip: s.ip })
                    }
                  >
                    Release · {clock(s.end - d.ms)}
                  </button>
                )}
                {s.deny && (
                  <button
                    onClick={() =>
                      confirm("Remove " + s.ip + " from blacklist?") &&
                      send("remove", { ip: s.ip })
                    }
                  >
                    Remove from blacklist
                  </button>
                )}
              </header>
            ))}
            <h2>Action history</h2>
            {d.actions.map((a, i) => (
              <header key={i}>
                {clock(a.ms)} <code>{a.src}</code> {a.status}
              </header>
            ))}
          </section>
        )}
        {page === 4 && (
          <section className="panel">
            <h2>Simulated TCP listeners</h2>
            <p>Local bindings only. External reachability is unknown.</p>
            {d.services.map((s) => (
              <header key={s.port}>
                {s.bind}:{s.port}{" "}
                <span>
                  {s.bind === "0.0.0.0" ? "Review exposure" : "Loopback"}
                </span>
              </header>
            ))}
            {!d.services.length && <p>No current listeners</p>}
          </section>
        )}
      </main>
      {focus && (
        <aside className="panel">
          <header>
            <h2>{rules[focus.rule]}</h2>
            <button aria-label="Close" onClick={() => inspect(undefined)}>
              <X size={18} />
            </button>
          </header>
          <p>
            {focus.src || "Local host"} · {focus.ms} ms
          </p>
          <h2>Detection evidence</h2>
          <pre>{JSON.stringify(focus.evidence, null, 2)}</pre>
          <p>
            {focus.status} · {focus.score} points at detection
          </p>
          {focus.src && (
            <>
              <h2>Source ledger</h2>
              {source?.ledger.map((l, i) => (
                <header key={i}>
                  {l.ms} ms · {l.reason}
                  <code>
                    {l.delta} → {l.score}
                  </code>
                </header>
              ))}
            </>
          )}
        </aside>
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
