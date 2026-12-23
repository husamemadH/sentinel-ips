import { useState, useEffect } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  ListFilter,
  Radio,
  ShieldBan,
  Server,
  UsersRound,
  FileChartColumn,
  SlidersHorizontal,
  FlaskConical,
  Download,
  Clock3,
  LogOut,
  PanelLeft,
  ArrowRight,
  KeyRound,
  LockKeyhole,
  ShieldCheck,
  ShieldOff,
  ChevronRight,
} from "lucide-react";
import { useConnection, type Finding } from "./transport";
import { api } from "./transport";
import { Brand, ErrorBox, clock, utc, title } from "./ui";
import { DemoControls, Overview } from "./Overview";
import {
  Investigate,
  Feed,
  Profiles,
  SourceDrawer,
  EventDrawer,
} from "./Investigation";
import { Blocks, Services, Settings } from "./Policy";
import "@fontsource-variable/geist/index.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "./style.css";

const pages = [
  ["Overview", LayoutDashboard],
  ["Incidents", ListFilter],
  ["Traffic", Radio],
  ["Risk profiles", UsersRound],
  ["Blocks", ShieldBan],
  ["Services", Server],
  ["Reports", FileChartColumn],
  ["Settings", SlidersHorizontal],
  ["Demo center", FlaskConical],
] as const;

function App() {
  const {
    session,
    data: d,
    state,
    busy,
    error,
    fail,
    login,
    send,
    attempted,
    toast,
  } = useConnection();
  const [page, open] = useState("Overview"),
    [collapsed, fold] = useState(false),
    [menu, toggle] = useState(false);
  const [focus, select] = useState<Finding>(),
    [ip, view] = useState<string>();
  useEffect(() => {
    select(undefined);
    view(undefined);
  }, [d?.run_id]);
  function navigate(name: string) {
    open(name);
    toggle(false);
    fail("");
    select(undefined);
    view(undefined);
  }
  function showIP(value: string) {
    select(undefined);
    view(value);
  }
  function showFinding(f: Finding) {
    view(undefined);
    select(f);
  }
  if (!session)
    return (
      <main className="login">
        <form
          className="panel"
          onSubmit={(e) => {
            e.preventDefault();
            void login(
              String(new FormData(e.currentTarget).get("code")).trim(),
            );
          }}
        >
          <Brand />
          <div>
            <label className="eyebrow">Local workspace</label>
            <h1>Open your dashboard</h1>
            <p>
              Enter the one-time code from your terminal to access this session.
            </p>
          </div>
          <label className="key">
            <KeyRound size={18} />
            <input
              name="code"
              type="password"
              aria-label="One-time code"
              autoComplete="off"
              placeholder="One-time code"
              required
              autoFocus
            />
          </label>
          <button className="primary" disabled={!attempted}>
            Continue <ArrowRight size={16} />
          </button>
          <ErrorBox text={error} />
          <span className="inline">
            <LockKeyhole size={13} />
            Local access only · Code valid for 5 minutes
          </span>
        </form>
      </main>
    );
  if (!d)
    return (
      <main className="login">
        <div>
          <Brand />
          <p>
            {state === "stale"
              ? "Connection lost. Reconnecting…"
              : "Connecting to local engine…"}
          </p>
        </div>
      </main>
    );
  const fresh = state === "connected" || state === "polling";
  const { profile } = d,
    demo = profile === "demo",
    enforce = profile === "enforce",
    virtual = demo || profile === "replay";
  const mode = enforce ? "Lab enforcement" : demo ? "Demo" : title(profile);
  const props = {
    d,
    send,
    disabled:
      busy ||
      !fresh ||
      d.health.some((x) => x.component === "database" && x.state === "down"),
  };
  return (
    <div
      className={
        "shell " + (collapsed ? "compact " : "") + (menu ? "show-menu" : "")
      }
    >
      {menu && (
        <button
          className="backdrop"
          aria-label="Dismiss menu"
          onClick={() => toggle(false)}
        />
      )}
      <nav aria-label="Workspace">
        <Brand />
        {pages.map(([name, Icon], i) => {
          if (!demo && name === "Demo center") return null;
          return (
            <div key={name}>
              {(i === 0 || i === 4 || i === 6) && (
                <div className="section-title">
                  {i === 0 ? "Monitor" : i === 4 ? "Protection" : "Workspace"}
                </div>
              )}
              <button
                key={name}
                title={name}
                aria-label={name}
                aria-current={page === name ? "page" : undefined}
                onClick={() => navigate(name)}
              >
                <Icon size={18} />
                <span>{name}</span>
                {name === "Incidents" && d.total > 0 && (
                  <small>{d.total}</small>
                )}
              </button>
            </div>
          );
        })}
        <div className="foot">
          <div className="mini">
            <ShieldCheck size={17} />
            <div>
              <strong>
                {enforce
                  ? fresh && d.verified
                    ? "Kernel verified"
                    : "Unverified"
                  : profile === "observe"
                    ? "Audit only"
                    : "Simulation"}
              </strong>
              <span>
                {enforce ? "Isolated network" : "No firewall changes"}
              </span>
            </div>
          </div>
          <button
            aria-label="Sign out"
            title="Sign out"
            onClick={() =>
              confirm(
                "Sign out? A new session will require a server restart.",
              ) && send("session", {}, "DELETE")
            }
          >
            <LogOut size={17} />
            <span>Sign out</span>
          </button>
        </div>
      </nav>
      <main className="workspace">
        <header className="top">
          <div className="inline">
            <button
              className="icon toggle"
              aria-label="Toggle navigation"
              onClick={() =>
                window.innerWidth <= 900 ? toggle(!menu) : fold(!collapsed)
              }
            >
              <PanelLeft size={18} />
            </button>
            <span className="crumb">Network defense</span>
            <ChevronRight className="crumb" size={14} />
            <h1>{page}</h1>
          </div>
          <div className="inline status">
            <span className={"mode " + profile}>{mode}</span>
            <span className={state === "connected" ? "accent" : "warn"}>
              <i
                className={"dot " + (state === "connected" ? "ok" : "degraded")}
              />
              {state === "connected"
                ? "Connected"
                : state === "polling"
                  ? "Polling · degraded"
                  : "Stale · reconnecting"}
            </span>
            <code>
              <Clock3 size={14} />
              {virtual
                ? clock(d.ms) + " · " + (d.playing ? "Running" : "Paused")
                : utc(d.start_utc_ms + d.ms)}
            </code>
            <a className="button" href={api + "reports/events.csv"}>
              <Download size={15} />
              CSV
            </a>
          </div>
        </header>
        <div className="content">
          <ErrorBox text={error} />
          {!fresh && (
            <div className="notice error">
              Disconnected. Last known data only. Live membership is unverified.
            </div>
          )}
          {enforce && (
            <div className="notice">
              {fresh && d.verified ? (
                <ShieldCheck size={18} />
              ) : (
                <ShieldOff size={18} />
              )}{" "}
              {d.lab
                ? "Disposable lab · 10.77.0.2 is the isolated application peer."
                : "Isolated lab enforcement."}{" "}
              {d.verified && fresh
                ? "Last kernel verification " +
                  (d.last_verified ? utc(d.last_verified) : "—")
                : "Membership unknown. Changes suspended."}
            </div>
          )}
          {profile === "observe" && (
            <div className="notice">
              Passive observation · Recommendations are recorded locally.
              Firewall changes are disabled.
            </div>
          )}
          {profile === "replay" && (
            <div className="notice">
              Offline capture · Read-only results at the last accepted record.
              Blocks and drops are simulated.
            </div>
          )}
          {demo && ["Overview", "Demo center"].includes(page) && (
            <DemoControls
              key={d.run_id}
              {...props}
              expanded={page === "Demo center"}
            />
          )}
          {(page === "Overview" || page === "Demo center") && (
            <Overview
              d={d}
              select={showFinding}
              open={navigate}
              viewSource={showIP}
              fresh={fresh}
            />
          )}
          {(page === "Reports" || page === "Incidents") && (
            <Investigate
              key={page + d.run_id}
              d={d}
              select={showFinding}
              reports={page === "Reports"}
            />
          )}
          {page === "Traffic" && <Feed key={d.run_id} d={d} />}
          {page === "Risk profiles" && (
            <Profiles key={d.run_id} d={d} view={showIP} />
          )}
          {page === "Blocks" && <Blocks {...props} />}
          {page === "Services" && <Services d={d} />}
          {page === "Settings" && <Settings key={d.run_id} {...props} />}
        </div>
      </main>
      {focus && (
        <EventDrawer
          f={focus}
          d={d}
          close={() => select(undefined)}
          view={showIP}
        />
      )}
      {ip && (
        <SourceDrawer
          ip={ip}
          d={d}
          close={() => view(undefined)}
          select={showFinding}
        />
      )}
      {toast && (
        <div className="toast" role="status">
          {toast}
        </div>
      )}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
