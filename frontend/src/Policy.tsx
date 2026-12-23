import { useState } from "react";
import { RotateCcw, Save, Plus, ShieldAlert } from "lucide-react";
import { useQuery, type Send, type Snapshot, type Schema } from "./transport";
import { rules, clock, utc, title, Empty, outcome, ErrorBox } from "./ui";
import { Health } from "./Overview";

type Controls = { d: Snapshot; send: Send; disabled: boolean };
export function Blocks({ d, send, disabled }: Controls) {
  const [deny, choose] = useState(false);
  const lab = d.profile === "enforce",
    observe = d.profile === "observe",
    read = d.profile === "replay";
  const allowed = !disabled && !read && d.verified;
  const temporary = d.blocks.filter((b) => b.origin === "temporary");
  const targets = deny ? d.blacklist : temporary;
  const scope = lab
    ? "Isolated lab only. Blocks affect all inbound IPv4 from this source to the protected lab address."
    : observe
      ? "Audit only. These decisions will not change filtering."
      : "Simulation only. No operating system changes.";
  const defaultIP = lab ? "10.77.0.2" : observe ? "" : "192.0.2.10";
  function remove(ip: string, permanent: boolean) {
    if (
      !confirm(
        (permanent ? "Remove from blacklist" : "Release temporary block") +
          " for " +
          ip +
          "? " +
          scope +
          " Other block types remain in effect.",
      )
    )
      return;
    void send((permanent ? "blacklist/" : "blocks/") + ip, {}, "DELETE");
  }
  return (
    <>
      <section className="panel">
        <header>
          <h2>
            {lab
              ? "Lab firewall"
              : observe
                ? "Recommendations"
                : "Simulated blocks"}
          </h2>
          {lab && (
            <span>
              {d.last_verified
                ? "Verified at " + utc(d.last_verified)
                : "Awaiting readback"}
            </span>
          )}
        </header>
        <p>{scope}</p>
        <div className="tabs">
          <button
            className={!deny ? "chosen" : ""}
            onClick={() => choose(false)}
          >
            Temporary · {temporary.length}
          </button>
          <button className={deny ? "chosen" : ""} onClick={() => choose(true)}>
            Blacklist · {d.blacklist.length}
          </button>
        </div>
        {!read && (
          <form
            className="inline filters"
            onSubmit={async (e) => {
              e.preventDefault();
              const values = new FormData(e.currentTarget);
              const ip = String(values.get("ip")),
                reason = String(values.get("reason")),
                ttl_seconds = Number(values.get("ttl"));
              const prompt =
                (deny
                  ? "Blacklist " + ip + " until removal?"
                  : "Request a " +
                    ttl_seconds +
                    " second block for " +
                    ip +
                    "?") +
                " " +
                scope;
              if (confirm(prompt))
                await send(
                  deny ? "blacklist" : "blocks",
                  deny ? { ip, reason } : { ip, reason, ttl_seconds },
                );
            }}
          >
            <input
              name="ip"
              aria-label="Source IPv4"
              required
              defaultValue={defaultIP}
              placeholder="Source IPv4"
            />
            <input
              name="reason"
              aria-label="Reason"
              required
              maxLength={120}
              placeholder="Reason for action"
            />
            {!deny && (
              <label className="inline">
                Seconds
                <input
                  name="ttl"
                  aria-label="Duration seconds"
                  type="number"
                  min={10}
                  max={3600}
                  defaultValue={lab ? 30 : 600}
                  required
                />
              </label>
            )}
            <button
              disabled={!allowed || d.pending_actions.length > 0}
              className="primary"
            >
              <Plus size={16} />
              {deny
                ? "Add to blacklist"
                : observe
                  ? "Log recommendation"
                  : "Add block"}
            </button>
          </form>
        )}
        {d.pending_actions.map((p) => (
          <p className="warn" key={p.ip + p.origin}>
            {p.ip} · {title(p.op)} awaiting verification
          </p>
        ))}
        {!d.verified && (
          <p className="danger">
            Firewall state unknown. Last recorded membership is shown below.
          </p>
        )}
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  "IP address",
                  "Reason",
                  deny ? "Revision" : "Remaining",
                  "Status",
                  "",
                ].map((k) => (
                  <th key={k}>{k}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {targets.map((row) => (
                <tr key={row.ip}>
                  <td>
                    <code>{row.ip}</code>
                  </td>
                  <td>{row.reason}</td>
                  <td>
                    {"revision" in row
                      ? row.revision
                      : row.remaining_ms === 0 && lab
                        ? "Verifying expiry"
                        : clock(row.remaining_ms || 0)}
                  </td>
                  <td>
                    {!d.verified
                      ? "Unknown"
                      : outcome(
                          "sync_status" in row ? row.sync_status : row.status,
                        )}
                  </td>
                  <td>
                    {!read && (
                      <button
                        disabled={
                          !allowed ||
                          d.pending_actions.some((p) => p.ip === row.ip)
                        }
                        onClick={() => remove(row.ip, deny)}
                      >
                        {deny ? "Remove" : "Release"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!targets.length && (
          <Empty>
            {deny
              ? "No blacklisted addresses"
              : observe
                ? "Review recommendations in the action history."
                : "No active temporary blocks"}
          </Empty>
        )}
        {lab &&
          d.blocks
            .filter(
              (b) =>
                b.origin === "deny" &&
                !d.blacklist.some((a) => a.ip === b.ip) &&
                !d.pending_actions.some(
                  (p) => p.ip === b.ip && p.op === "remove",
                ),
            )
            .map((b) => (
              <div className="pair" key={b.ip}>
                <span className="warn">Unexpected deny · {b.ip}</span>
                <button disabled={!allowed} onClick={() => remove(b.ip, true)}>
                  Remove
                </button>
              </div>
            ))}
      </section>
      <section className="panel">
        <header>
          <h2>Action history</h2>
          <span>Latest 100 transitions</span>
        </header>
        {!d.actions.length && <Empty>No actions yet</Empty>}
        {d.actions.map((v, i) => (
          <div className="pair" key={i}>
            <code>
              {clock(v.ms)} · {v.src}
            </code>
            <span>{title(v.reason)}</span>
            <strong>{outcome(v.status)}</strong>
          </div>
        ))}
      </section>
    </>
  );
}

export function Services({ d }: { d: Snapshot }) {
  return (
    <>
      <section className="panel">
        <header>
          <h2>
            {d.profile === "demo" ? "Simulated TCP listeners" : "TCP listeners"}
          </h2>
          <span>
            {d.last_poll_ms === null ? "No poll" : clock(d.last_poll_ms)} ·{" "}
            {title(d.visibility)} visibility
          </span>
        </header>
        <p>
          Bindings are local to the monitored host. External reachability is
          unknown. Review whether flagged services are necessary, who can
          connect and which authentication and firewall controls apply.
        </p>
        {!d.services.length && (
          <Empty>
            {d.profile === "replay"
              ? "PCAP replay does not inventory host services."
              : "No current bindings"}
          </Empty>
        )}
        {["wildcard", "specific", "loopback"].map((scope) => {
          const list = d.services.filter((x) => x.scope === scope);
          return list.length ? (
            <div key={scope}>
              <h3>{title(scope)} bindings</h3>
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      {[
                        "Address",
                        "Port",
                        "Process",
                        "PID",
                        "Policy",
                        "Last observed",
                      ].map((h) => (
                        <th key={h}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((s) => (
                      <tr key={s.bind + "/" + s.port}>
                        <td>
                          <code>{s.bind}</code>
                        </td>
                        <td>{s.port}</td>
                        <td>{s.process || "Unavailable"}</td>
                        <td>{s.pid || "—"}</td>
                        <td>
                          {s.stale ? "Stale · " : ""}
                          {s.warning ? (
                            <span className="warn">Review exposed port</span>
                          ) : s.approved ? (
                            "Approved"
                          ) : s.scope === "loopback" ? (
                            "Local only"
                          ) : (
                            "No review rule"
                          )}
                        </td>
                        <td>{clock(s.last_ms)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null;
        })}
      </section>
      <Health d={d} />
    </>
  );
}
const limits: Record<string, [number, number]> = {
  count: [2, 1000],
  window_ms: [100, 120000],
  cooldown_ms: [1000, 300000],
  points: [0, 100],
  block_at: [75, 100],
  ban_seconds: [10, 3600],
};
function Form({
  settings,
  d,
  send,
  disabled,
}: Controls & { settings: Schema["Settings"] }) {
  const [draft, update] = useState(settings.editable_fields);
  const read = d.profile === "replay";
  const dirty =
    JSON.stringify(draft) !== JSON.stringify(settings.editable_fields);
  const { policy, live, storage } = settings.effective;
  function field(key: string, rule?: string) {
    const label = rule ? rules[rule.toUpperCase()] + " " + key : title(key);
    return (
      <input
        aria-label={label}
        type="number"
        min={limits[key][0]}
        max={limits[key][1]}
        required
        value={(rule ? draft.rules[rule][key] : draft.policy[key]) ?? ""}
        onChange={(e) => {
          const val = e.target.valueAsNumber;
          const next = structuredClone(draft);
          const section = rule ? next.rules[rule] : next.policy;
          if (isNaN(val)) delete section[key];
          else section[key] = val;
          update(next);
        }}
      />
    );
  }
  return (
    <>
      <form
        className="panel settings"
        onSubmit={(e) => {
          e.preventDefault();
          if (
            confirm(
              "Apply policy to future observations? Affected detection windows will restart.",
            )
          )
            send(
              "settings",
              { revision: settings.revision, changes: draft },
              "PATCH",
            );
        }}
      >
        <header>
          <h2>Detection policy</h2>
          <code title={settings.hash}>
            v{settings.revision} · {settings.hash.slice(0, 12)}
          </code>
        </header>
        <p>
          Changing a rule starts a fresh window for that rule. Current scores,
          cooldown deadlines and active block timers remain in place.
        </p>
        <fieldset disabled={disabled || read}>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "Rule",
                    "Count",
                    "Window (ms)",
                    "Cooldown (ms)",
                    "Points",
                  ].map((k) => (
                    <th key={k}>{k}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {Object.keys(draft.rules).map((key) => (
                  <tr key={key}>
                    <td>{rules[key.toUpperCase()]}</td>
                    {["count", "window_ms", "cooldown_ms", "points"].map(
                      (name) => (
                        <td key={name}>
                          {key === "payload" &&
                          (name === "count" || name === "window_ms")
                            ? "—"
                            : field(name, key)}
                        </td>
                      ),
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="inline filters">
            <label>Critical threshold {field("block_at")}</label>
            <label>Block duration (s) {field("ban_seconds")}</label>
          </div>
          <p>
            <ShieldAlert size={15} /> High from 50 · Critical from{" "}
            {draft.policy.block_at ?? "—"} · SYN and ICMP flood overrides apply
            immediately.
          </p>
          {!read && (
            <footer className="inline">
              <button className="primary" disabled={!dirty}>
                <Save size={16} />
                Save settings
              </button>
              <button type="button" onClick={() => update(settings.defaults)}>
                <RotateCcw size={15} />
                Load defaults
              </button>
              <button
                type="button"
                disabled={!dirty}
                onClick={() => update(settings.editable_fields)}
              >
                Discard
              </button>
            </footer>
          )}
        </fieldset>
      </form>
      <section className="panel">
        <header>
          <h2>Runtime configuration</h2>
          <span>Read only</span>
        </header>
        {Object.entries({
          Interface: live.interface ?? "Offline",
          "Local addresses": live.local_ipv4.join(", ") || "—",
          "Management exclusions": live.management_cidrs.join(", ") || "—",
          "Allowed sources": live.allowed_sources.join(", ") || "—",
          "Enforcement scope": live.enforcement_scope.join(", ") || "—",
          "Payload inspection": policy.inspect_payload
            ? "Labels only"
            : "Disabled",
          "Score decay":
            policy.decay_points +
            " points every " +
            policy.decay_seconds +
            " s",
          "Repeat bonus":
            policy.repeat_points +
            " points within " +
            policy.repeat_window_seconds +
            " s",
          "Review TCP ports": policy.review_tcp_ports.join(", "),
          Retention: storage.retention_days + " days",
        }).map(([k, v]) => (
          <div key={k} className="pair">
            <span>{k}</span>
            <strong>{v}</strong>
          </div>
        ))}
      </section>
    </>
  );
}
export function Settings(props: Controls) {
  const { d } = props;
  const query = useQuery<Schema["Settings"]>("settings", d.revision);
  if (query.error) return <ErrorBox text={query.error} />;
  if (!query.data) return <Empty>Loading settings…</Empty>;
  return (
    <>
      <Form key={query.data.revision} settings={query.data} {...props} />
      <Health d={d} />
    </>
  );
}
