import {
  ArrowDownToLine,
  RadioTower,
  ShieldAlert,
  ShieldBan,
  Activity,
  ArrowUpRight,
  ArrowRight,
  Play,
  Pause,
  RotateCcw,
  FastForward,
  StepForward,
  FlaskConical,
  Timer,
} from "lucide-react";
import {
  AreaChart,
  Area,
  ResponsiveContainer,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from "recharts";
import { useState } from "react";
import { useQuery, type Snapshot, type Send, type Finding } from "./transport";
import {
  scenarios,
  rules,
  clock,
  title,
  n,
  Meter,
  Events,
  Contributions,
  Empty,
  ErrorBox,
} from "./ui";

type DemoProps = { d: Snapshot; send: Send; disabled: boolean };
type Catalog = {
  scenarios: { id: string; duration_ms: number; expected: string }[];
};
export function DemoControls({
  d,
  send,
  disabled,
  expanded,
}: DemoProps & { expanded: boolean }) {
  const [chosen, pick] = useState(d.scenario || "correlated"),
    [speed, rate] = useState(d.speed || 1);
  const choices = useQuery<Catalog>("demo", d.run_id);
  const next = Math.min(
    ...d.blocks
      .filter((x) => x.remaining_ms !== null)
      .map((x) => x.remaining_ms!),
  );
  const { start_ms, stop_ms } = d.playback;
  const progress = d.scenario
    ? stop_ms === start_ms
      ? 100
      : Math.min(100, (100 * (d.ms - start_ms)) / (stop_ms - start_ms))
    : 0;
  const item = d.pending ? d.scenario : chosen;
  return (
    <>
      <fieldset className="panel controls" disabled={disabled}>
        <div className="inline">
          <FlaskConical size={18} className="accent" />
          <select
            aria-label="Scenario"
            disabled={d.pending}
            value={item}
            onChange={(e) => pick(e.target.value)}
          >
            {Object.entries(scenarios).map(([value, name]) => (
              <option value={value} key={value}>
                {name}
              </option>
            ))}
          </select>
          <select
            aria-label="Speed"
            value={d.pending ? d.speed : speed}
            disabled={d.pending}
            onChange={(e) => rate(Number(e.target.value))}
          >
            {[1, 5, 20].map((s) => (
              <option key={s} value={s}>
                {s}×
              </option>
            ))}
          </select>
        </div>
        <div className="inline">
          <button
            className="primary"
            onClick={() =>
              d.pending
                ? send(d.playing ? "demo/pause" : "demo/resume")
                : send("demo/start", { scenario: item, speed })
            }
          >
            {d.playing ? <Pause size={15} /> : <Play size={15} />}{" "}
            {d.playing ? "Pause" : d.pending ? "Resume" : "Run scenario"}
          </button>
          <button
            disabled={d.playing}
            onClick={() => send("demo/advance", { ms: 10000 })}
          >
            <FastForward size={15} />
            10 s
          </button>
          <button
            disabled={d.playing || !Number.isFinite(next)}
            onClick={() => send("demo/advance", { ms: next })}
          >
            <StepForward size={15} />
            Jump to expiry
          </button>
          <button
            onClick={() =>
              confirm(
                "Clear the entire demo history, policy overrides and blocks?",
              ) && send("demo/reset", { confirm: true })
            }
          >
            <RotateCcw size={15} />
            Reset
          </button>
        </div>
        <div
          className="progress"
          role="progressbar"
          aria-label="Playback"
          aria-valuenow={Math.round(progress)}
        >
          <div style={{ width: progress + "%" }} />
        </div>
      </fieldset>
      {expanded && (
        <section className="panel">
          <header>
            <h2>Scenario library</h2>
            <span>Expected results with default policy</span>
          </header>
          <p>
            Reset between runs for independent results. Playing another scenario
            keeps the current scores, cooldowns and active blocks.
          </p>
          <ErrorBox text={choices.error} />
          <div className="library">
            {choices.data?.scenarios.map((row) => (
              <button
                className={row.id === item ? "chosen" : ""}
                key={row.id}
                disabled={d.pending}
                onClick={() => pick(row.id)}
              >
                <strong>{scenarios[row.id]}</strong>
                <span>{row.expected}</span>
                <code>{row.duration_ms / 1000} s</code>
              </button>
            ))}
          </div>
          <header>
            <h3>Virtual clock</h3>
            <form
              className="inline"
              onSubmit={(e) => {
                e.preventDefault();
                send("demo/advance", {
                  ms: Number(new FormData(e.currentTarget).get("ms")),
                });
              }}
            >
              <input
                name="ms"
                aria-label="Milliseconds"
                required
                type="number"
                min={1}
                max={3600000}
                defaultValue={1000}
              />
              <button disabled={disabled || d.playing}>
                <Timer size={15} />
                Advance ms
              </button>
            </form>
          </header>
          <p>
            {d.scenario
              ? scenarios[d.scenario] +
                " · " +
                Math.round(progress) +
                "% · " +
                d.total +
                " findings in this run"
              : "Select a scenario, then click Run scenario."}
          </p>
        </section>
      )}
    </>
  );
}

export function Overview({
  d,
  select,
  open,
  viewSource,
  fresh,
}: {
  d: Snapshot;
  select: (f: Finding) => void;
  open: (name: string) => void;
  viewSource: (ip: string) => void;
  fresh: boolean;
}) {
  const simulated = d.profile === "demo" || d.profile === "replay",
    observe = d.profile === "observe";
  const source = d.sources[0];
  const t = d.totals;
  const reliable = fresh && d.verified;
  const summary = [
    ["Observed packets", t.packets, Activity, "teal"],
    ["Findings", t.findings, ShieldAlert, "gold"],
    [
      observe
        ? "Recommendations"
        : simulated
          ? "Simulated blocks"
          : "Blocked IPs",
      observe ? t.recommendations : reliable ? t.blocked : null,
      ShieldBan,
      "rose",
    ],
    [
      observe ? "Sources" : simulated ? "Simulated drops" : "Kernel drops",
      observe
        ? t.sources
        : simulated
          ? t.simulated_drops
          : reliable
            ? t.kernel_drops
            : null,
      ArrowDownToLine,
      "purple",
    ],
    ["Degraded sensors", t.degraded, RadioTower, "blue"],
  ] as const;
  const bands = Object.entries(t.distribution).sort((a, b) => b[1] - a[1]);
  const graph =
    d.series.length > 1
      ? d.series
      : [...d.series, { second: 1, packets: null }];
  return (
    <>
      <div className="metrics">
        {summary.map(([name, value, Icon, color]) => (
          <article key={name} className={"panel metric " + color}>
            <header>
              {name}
              <Icon size={17} />
            </header>
            <b>{n(value)}</b>
          </article>
        ))}
      </div>
      <div className="split">
        <section className="panel traffic">
          <header>
            <h2>Network traffic</h2>
            <span className="sub">Packets / second</span>
          </header>
          <div
            className="chart"
            role="img"
            aria-label={
              "Observed packets per second, peak " +
              Math.max(...graph.map((x) => x.packets || 0))
            }
          >
            <ResponsiveContainer minWidth={0}>
              <AreaChart data={graph} margin={{ top: 12, left: 0, right: 14 }}>
                <defs>
                  <linearGradient id="fill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#2ce1ba" stopOpacity={0.4} />
                    <stop
                      offset="100%"
                      stopColor="#2ce1ba"
                      stopOpacity={0.015}
                    />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  vertical={false}
                  stroke="#253341"
                  strokeDasharray="3 4"
                />
                <XAxis
                  dataKey="second"
                  minTickGap={28}
                  tickLine={false}
                  tickFormatter={(x) => x + "s"}
                  axisLine={false}
                />
                <YAxis
                  width={39}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip
                  labelFormatter={(v) => v + "s"}
                  contentStyle={{
                    background: "#101d2b",
                    borderColor: "#34465b",
                    borderRadius: 8,
                  }}
                />
                <Area
                  dataKey="packets"
                  isAnimationActive={false}
                  stroke="#3de4be"
                  fill="url(#fill)"
                  strokeWidth={2.1}
                  dot={
                    d.series.length <= 12 ? { r: 2.5, fill: "#3de4be" } : false
                  }
                />
              </AreaChart>
            </ResponsiveContainer>
            {!d.packets && <span className="waiting">Waiting for traffic</span>}
          </div>
          <div className="bands">
            {bands.length ? (
              bands.map(([k, v], i) => (
                <span key={k}>
                  <i className={"dot c" + i} />
                  {rules[k]} <strong>{v}</strong>
                </span>
              ))
            ) : (
              <span>Detections by rule will appear here</span>
            )}
          </div>
        </section>
        <section className="panel risk">
          <header>
            <h2>Source risk</h2>
            {source && (
              <button className="link" onClick={() => viewSource(source.ip)}>
                <code>{source.ip}</code>
                <ArrowUpRight size={14} />
              </button>
            )}
          </header>
          <Meter source={source} />
          {source?.ledger.length ? (
            <Contributions entries={source.ledger.slice(-3)} compact />
          ) : (
            <Empty>No indicator points yet</Empty>
          )}
          <div className="risk-result">
            {!reliable && !observe ? (
              <span>Last known state · awaiting verification</span>
            ) : source?.deny ? (
              <span className="danger">
                {observe ? "Blacklist recommendation" : "Blacklist override"}
              </span>
            ) : source?.end ? (
              <span className="danger">
                {simulated ? "Simulated block" : "Kernel block"} ·{" "}
                {clock(source.end - d.ms)} left
              </span>
            ) : (
              <span>
                {d.actions.find((a) => a.src === source?.ip)?.status ===
                "EXPIRED"
                  ? "Block expired"
                  : observe
                    ? "Audit only"
                    : source
                      ? "No active block"
                      : "Waiting for a source"}
              </span>
            )}
          </div>
        </section>
      </div>
      <section className="panel events">
        <header>
          <h2>Security events</h2>
          <button className="link accent" onClick={() => open("Incidents")}>
            View all <ArrowRight size={14} />
          </button>
        </header>
        <Events
          rows={d.recent_findings.slice(0, 6)}
          select={select}
          empty={
            d.profile === "demo"
              ? "No findings yet. Run a scenario to see detections."
              : "No findings yet."
          }
        />
      </section>
      <Health d={d} />
    </>
  );
}

export function Health({ d }: { d: Snapshot }) {
  return (
    <section className="panel">
      <header>
        <h2>Coverage</h2>
        <small>{d.totals.queue_losses} application losses</small>
      </header>
      <div className="coverage">
        {d.health
          .filter(
            (h) =>
              h.state !== "disabled" ||
              d.profile === "observe" ||
              d.profile === "enforce",
          )
          .map((h) => (
            <div key={h.component}>
              <strong>
                <i className={"dot " + h.state} />
                {title(h.component)}
              </strong>
              <span>{title(h.reason_code)}</span>
              {!!h.lost_count && <span>{h.lost_count} losses</span>}
              {Object.entries(h.counters || {}).map(([key, v]) => (
                <small key={key}>
                  {key} · {v}
                </small>
              ))}
            </div>
          ))}
      </div>
    </section>
  );
}
