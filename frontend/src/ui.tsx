import { useEffect, useRef, type ReactNode } from "react";
import { ChevronRight, X, Shield, WifiOff } from "lucide-react";
import type { Finding, Schema, Source } from "./transport";
export const rules: Record<string, string> = {
  SYN: "SYN flood",
  ICMP: "ICMP flood",
  SCAN: "Port scan",
  SSH: "SSH failures",
  PAYLOAD: "Sensitive data",
  SERVICE: "Exposed service",
  DENY: "Blacklist match",
  REPEAT: "Repeat event",
  DECAY: "Score decay",
};
export const scenarios: Record<string, string> = {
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
export const clock = (ms: number) =>
  [
    Math.floor(Math.max(ms, 0) / 3600000),
    Math.floor(Math.max(ms, 0) / 60000) % 60,
    Math.floor(Math.max(ms, 0) / 1000) % 60,
  ]
    .map((v) => String(v).padStart(2, "0"))
    .join(":");
export const utc = (ms: number) =>
  new Date(ms).toISOString().slice(11, 19) + " UTC";
export const title = (s: string) =>
  s.charAt(0).toUpperCase() + s.slice(1).toLowerCase().replaceAll("_", " ");
export const outcome = (s: string) =>
  s === "SIMULATED" ? "Simulated block" : title(s);
export const n = (value: number | null) =>
  value === null ? "—" : value.toLocaleString("en-US");
export function Brand() {
  return (
    <div className="brand">
      <div className="mark">
        <Shield strokeWidth={2.4} size={21} />
      </div>
      Sentinel
    </div>
  );
}
export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}
export function ErrorBox({ text }: { text: string }) {
  return text ? (
    <div role="alert" className="notice error">
      <WifiOff size={16} />
      {text}
    </div>
  ) : null;
}
export function Drawer({
  heading,
  close,
  children,
}: {
  heading: string;
  close: () => void;
  children: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const node = dialog.current;
    node?.showModal();
    return () => node?.close();
  }, []);
  return (
    <dialog
      ref={dialog}
      aria-label={heading}
      onCancel={close}
      onClick={(e) => {
        if (e.target === dialog.current) close();
      }}
    >
      <section>
        <header>
          <h2>{heading}</h2>
          <button aria-label="Close" onClick={close}>
            <X size={17} />
          </button>
        </header>
        {children}
      </section>
    </dialog>
  );
}
export function Meter({ source }: { source?: Source }) {
  const level = source?.severity || "low",
    score = source?.score || 0;
  return (
    <div className={"meter " + level}>
      <div>
        <b>{score}</b>
        <span>/ 100</span>
        <span className="badge">{title(level)}</span>
      </div>
      <div className="track">
        <div style={{ width: score + "%" }} />
      </div>
    </div>
  );
}
export function Contributions({
  entries,
  compact = false,
}: {
  entries: Schema["Ledger"][];
  compact?: boolean;
}) {
  return (
    <div className="ledger">
      {entries.map((l, i) => (
        <div className="pair" key={i}>
          <span>
            {!compact && <code>{clock(l.ms)} </code>}
            {rules[l.reason] || l.reason}
          </span>
          <strong>
            {l.delta > 0 ? "+" : ""}
            {l.delta}
            {!compact && " → " + l.score}
          </strong>
        </div>
      ))}
    </div>
  );
}
export function Events({
  rows,
  select,
  empty = "No findings in this run.",
  revision,
}: {
  rows: Finding[];
  select: (f: Finding) => void;
  empty?: string;
  revision?: number;
}) {
  return (
    <div className="scroll">
      <table aria-label="Security events">
        <thead>
          <tr>
            {[
              "Elapsed",
              "Detection",
              "Source IP",
              "Score",
              "Severity",
              "Outcome",
              "",
            ].map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((f) => (
            <tr
              key={f.id}
              data-event-id={f.id}
              className="clickable"
              onClick={() => select(f)}
            >
              <td>
                <code>{clock(f.ms)}</code>
              </td>
              <td>
                <button className="link">{rules[f.rule] || f.rule}</button>
              </td>
              <td>
                <code>{f.src || "Local host"}</code>
              </td>
              <td>{f.src ? f.score : "—"}</td>
              <td>
                <span className={"badge " + f.severity}>{f.severity}</span>
              </td>
              <td>
                <span
                  className={
                    ["SIMULATED", "APPLIED", "FAILED"].includes(f.status)
                      ? "danger"
                      : ""
                  }
                >
                  {outcome(f.status)}
                </span>
              </td>
              <td>
                <ChevronRight size={15} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <Empty>{empty}</Empty>}
      {revision !== undefined && (
        <span className="sr-only">Revision {revision}</span>
      )}
    </div>
  );
}
