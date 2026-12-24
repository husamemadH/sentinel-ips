import { useState } from "react";
import {
  ChevronRight,
  Download,
  Filter,
  Pause,
  Play,
  RotateCcw,
} from "lucide-react";
import {
  type Snapshot,
  type Schema,
  type Finding,
  useQuery,
  api,
} from "./transport";
import {
  rules,
  clock,
  title,
  utc,
  outcome,
  Drawer,
  Empty,
  Events,
  ErrorBox,
  Contributions,
  Meter,
} from "./ui";

export function Feed({ d }: { d: Snapshot }) {
  const [paused, hold] = useState<Snapshot["feed"]>(),
    [ip, search] = useState(""),
    [protocol, choose] = useState("");
  const items = (paused || d.feed).filter(
    (x) => (!protocol || x.protocol === protocol) && x.src.includes(ip),
  );
  return (
    <section className="panel">
      <header>
        <h2>Packet samples</h2>
        <button onClick={() => hold(paused ? undefined : d.feed)}>
          {paused ? <Play size={15} /> : <Pause size={15} />}
          {paused ? "Resume display" : "Pause display"}
        </button>
      </header>
      <p>
        Latest 200 samples · up to 20 per second · {d.totals.queue_losses}{" "}
        application losses. Pausing this table keeps detection running.
      </p>
      <div className="inline filters">
        <input
          value={ip}
          placeholder="Filter source IP"
          aria-label="Source IP"
          onChange={(e) => search(e.target.value)}
        />
        <select
          value={protocol}
          onChange={(e) => choose(e.target.value)}
          aria-label="Protocol"
        >
          <option value="">All protocols</option>
          {["TCP", "UDP", "ICMP", "OTHER"].map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
      </div>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {[
                "Elapsed (ms)",
                "Source",
                "Destination",
                "Protocol",
                "Port",
                "Bytes",
              ].map((k) => (
                <th key={k}>{k}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {items.map((v, i) => (
              <tr key={i}>
                <td>{v.ms}</td>
                <td>
                  <code>{v.src}</code>
                </td>
                <td>
                  <code>{v.dst}</code>
                </td>
                <td>{v.protocol}</td>
                <td>{v.port ?? "—"}</td>
                <td>{v.wire_bytes}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!items.length && <Empty>No matching packets</Empty>}
    </section>
  );
}

function PageButtons({
  stack,
  next,
  change,
}: {
  stack: number[];
  next?: number | null;
  change: (ids: number[]) => void;
}) {
  return (
    <footer className="inline">
      <button
        disabled={!stack.length}
        onClick={() => change(stack.slice(0, -1))}
      >
        Newer
      </button>
      <span>Page {stack.length + 1}</span>
      <button disabled={!next} onClick={() => next && change([...stack, next])}>
        Older
      </button>
    </footer>
  );
}

function AuditLog({ d }: { d: Snapshot }) {
  const [stack, page] = useState<number[]>([]);
  const log = useQuery<Schema["Page_Audit_"]>(
    "audit?limit=20" + (stack.length ? "&before_id=" + stack.at(-1) : ""),
    d.seq,
  );
  return (
    <section className="panel">
      <header>
        <h2>Audit log</h2>
        <span>Current run</span>
      </header>
      <ErrorBox text={log.error} />
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {["Time", "Actor", "Action", "Target", "Result"].map((k) => (
                <th key={k}>{k}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {log.data?.items.map((row) => (
              <tr key={row.id}>
                <td>
                  <code>{clock(row.elapsed_ms)}</code>
                </td>
                <td>{title(row.actor)}</td>
                <td>{title(row.operation)}</td>
                <td>
                  <code>{row.target || "—"}</code>
                </td>
                <td>{title(row.sanitized_result)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <PageButtons
        stack={stack}
        next={log.data?.next_before_id}
        change={page}
      />
    </section>
  );
}

export function Investigate({
  d,
  select,
  reports,
}: {
  d: Snapshot;
  select: (f: Finding) => void;
  reports: boolean;
}) {
  const [query, apply] = useState(""),
    [stack, page] = useState<number[]>([]);
  const url =
    "findings?limit=25&" +
    query +
    (stack.length ? "&before_id=" + stack.at(-1) : "");
  const list = useQuery<Schema["Page_Finding_"]>(url, d.total);
  return (
    <>
      <section className="panel events">
        <header>
          <h2>{reports ? "Report preview" : "All security events"}</h2>
          <a className="button" href={api + "reports/events.csv?" + query}>
            <Download size={15} />
            Export matching CSV
          </a>
        </header>
        <form
          className="inline filters"
          onSubmit={(e) => {
            e.preventDefault();
            const params = new URLSearchParams();
            new FormData(e.currentTarget).forEach((value, key) => {
              if (value) params.set(key, String(value));
            });
            apply(params.toString());
            page([]);
          }}
          onReset={() => {
            apply("");
            page([]);
          }}
        >
          <input
            name="src"
            placeholder="Exact source IP"
            aria-label="Exact source IP"
          />
          <select name="rule" aria-label="Detection">
            <option value="">All detections</option>
            {Object.entries(rules)
              .filter(([k]) => k !== "DECAY" && k !== "REPEAT")
              .map(([k, v]) => (
                <option value={k} key={k}>
                  {v}
                </option>
              ))}
          </select>
          <select name="severity" aria-label="Severity">
            <option value="">All severities</option>
            {["low", "medium", "high", "critical"].map((k) => (
              <option value={k} key={k}>
                {title(k)}
              </option>
            ))}
          </select>
          <input
            name="from_ms"
            aria-label="From ms"
            type="number"
            min={0}
            placeholder="From ms"
          />
          <input
            name="to_ms"
            aria-label="Until ms"
            type="number"
            min={1}
            placeholder="Until ms"
          />
          <button className="primary">
            <Filter size={14} />
            Apply
          </button>
          <button type="reset" aria-label="Clear filters">
            <RotateCcw size={14} />
          </button>
        </form>
        <ErrorBox text={list.error} />
        {list.data ? (
          <Events
            rows={list.data.items}
            select={select}
            empty="No matching events"
          />
        ) : (
          <Empty>{list.loading ? "Loading events…" : "No results"}</Empty>
        )}
        <PageButtons
          change={page}
          next={list.data?.next_before_id}
          stack={stack}
        />
        {reports && (
          <p>
            Export includes every matching event in the current run, including
            earlier pages. Elapsed time filters include the start and exclude
            the end.
          </p>
        )}
      </section>
      {reports && <AuditLog d={d} />}
    </>
  );
}

export function Profiles({
  d,
  view,
}: {
  d: Snapshot;
  view: (ip: string) => void;
}) {
  const [src, set] = useState(""),
    [offset, move] = useState(0);
  const list = useQuery<Schema["ListPage_SourceInfo_"]>(
    "sources?limit=50&offset=" +
      offset +
      (src ? "&src=" + encodeURIComponent(src) : ""),
    d.seq,
  );
  return (
    <section className="panel">
      <header>
        <h2>Source risk profiles</h2>
        <form
          className="inline"
          onSubmit={(e) => {
            e.preventDefault();
            set(String(new FormData(e.currentTarget).get("ip") || ""));
            move(0);
          }}
        >
          <input
            name="ip"
            aria-label="Exact source IP"
            placeholder="Exact source IP"
          />
          <button>Search</button>
        </form>
      </header>
      <ErrorBox text={list.error} />
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {[
                "Source",
                "Base score",
                "Effective score",
                "Severity",
                "Last seen",
                "Membership",
                "",
              ].map((k) => (
                <th key={k}>{k}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {list.data?.items.map((s) => (
              <tr className="clickable" key={s.ip} onClick={() => view(s.ip)}>
                <td>
                  <button className="link">
                    <code>{s.ip}</code>
                  </button>
                </td>
                <td>{s.base}</td>
                <td>
                  {s.score} {s.deny ? "· blacklist" : ""}
                </td>
                <td>
                  <span className={"badge " + s.severity}>{s.severity}</span>
                </td>
                <td>{s.last_seen_ms === null ? "—" : clock(s.last_seen_ms)}</td>
                <td>{title(s.membership)}</td>
                <td>
                  <ChevronRight size={14} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!list.data?.items.length && (
        <Empty>{list.loading ? "Loading…" : "No matching sources"}</Empty>
      )}
      <footer className="inline">
        <button disabled={!offset} onClick={() => move(offset - 50)}>
          Previous
        </button>
        <span>Page {1 + offset / 50}</span>
        <button
          disabled={!!src || offset + 50 >= d.totals.sources}
          onClick={() => move(offset + 50)}
        >
          Next
        </button>
      </footer>
    </section>
  );
}

export function SourceDrawer({
  ip,
  d,
  close,
  select,
}: {
  ip: string;
  d: Snapshot;
  close: () => void;
  select: (f: Finding) => void;
}) {
  const data = useQuery<Schema["SourceDetail"]>("sources/" + ip, d.seq);
  const s = data.data;
  return (
    <Drawer heading={ip} close={close}>
      <ErrorBox text={data.error} />
      {s ? (
        <>
          <Meter source={s} />
          <p>
            Base {s.base} · Effective {s.effective} · {title(s.membership)}
          </p>
          {s.deny && <p>Blacklist overrides the base score until removal.</p>}
          {s.next_decay_ms !== null && (
            <p>Next decay in {clock(s.next_decay_ms - d.ms)}</p>
          )}
          {d.blocks
            .filter((b) => b.ip === ip)
            .map((b) => (
              <p key={b.origin}>
                {title(b.origin)} · {b.reason} · {title(b.status)}
              </p>
            ))}
          <h3>Score history</h3>
          {s.older_balance !== 0 && <p>Earlier balance {s.older_balance}</p>}
          <Contributions entries={s.contributions} />
          {!s.ledger.length && <p>No indicators on record</p>}
          <h3>Recent findings</h3>
          {s.recent_findings.map((f) => (
            <button key={f.id} className="pair link" onClick={() => select(f)}>
              {rules[f.rule]} <code>{clock(f.ms)}</code>
            </button>
          ))}
          <h3>Action history</h3>
          {s.actions.map((a, i) => (
            <div className="pair" key={i}>
              <code>{clock(a.ms)}</code>
              {outcome(a.status)}
            </div>
          ))}
        </>
      ) : (
        data.loading && <p>Loading profile…</p>
      )}
    </Drawer>
  );
}

export function EventDrawer({
  f,
  d,
  close,
  view,
}: {
  f: Finding;
  d: Snapshot;
  close: () => void;
  view: (ip: string) => void;
}) {
  const detail = useQuery<Schema["FindingDetail"]>(
    "findings/" + f.id,
    d.actions.length + ":" + d.actions[0]?.ms,
  );
  const decision = detail.data?.decision;
  return (
    <Drawer heading={rules[f.rule] || f.rule} close={close}>
      <div className="inline">
        <span className={"badge " + f.severity}>{f.severity}</span>
        <code>{f.ms} ms</code>
        <span>{utc(d.start_utc_ms + f.ms)}</span>
      </div>
      {f.src ? (
        <button className="link accent" onClick={() => view(f.src!)}>
          View {f.src} <ChevronRight size={14} />
        </button>
      ) : (
        <p>Local binding · reachability unknown</p>
      )}
      <h3>Detection evidence</h3>
      {f.evidence.input === "simulated" && (
        <p>Simulated input from the lab CLI.</p>
      )}
      <pre>{JSON.stringify(f.evidence, null, 2)}</pre>
      {f.rule === "PAYLOAD" && (
        <p>
          The sensor retained field labels only. Application values were
          discarded.
        </p>
      )}
      <ErrorBox text={detail.error} />
      <h3>Decision</h3>
      <p>
        {title(f.reason)} · revision {f.revision}
      </p>
      {decision && (
        <p>
          Score {String(decision.before_score)} → {String(decision.after_score)}{" "}
          · block threshold {String(decision.threshold)}
        </p>
      )}
      {detail.data?.score_changes.map((c, i) => (
        <div key={i} className="pair">
          {title(String(c.reason))}
          <code>
            {Number(c.delta) > 0 ? "+" : ""}
            {Number(c.delta)}
          </code>
        </div>
      ))}
      <h3>Outcome history</h3>
      {detail.data?.actions.length ? (
        detail.data.actions.map((a, i) => (
          <div key={i} className="pair">
            <code>{clock(Number(a.elapsed_ms))}</code>
            <span>{outcome(String(a.status))}</span>
          </div>
        ))
      ) : (
        <p>{outcome(f.status)}</p>
      )}
    </Drawer>
  );
}
