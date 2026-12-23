import { useCallback, useEffect, useRef, useState } from "react";
import type { components } from "./generated";
export type Schema = components["schemas"];
export type Snapshot = Schema["Snapshot"];
export type Finding = Schema["Finding"];
export type Source = Schema["SourceInfo"];
export type Connection = "connecting" | "connected" | "polling" | "stale";
export const api = "/api/v1/";
export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
  ) {
    super(message);
  }
}
export async function request<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const res = await fetch(api + path, {
    cache: "no-store",
    signal: AbortSignal.timeout(12000),
    ...init,
  });
  const data = await res.json().catch(() => null);
  if (!res.ok)
    throw new ApiError(
      data?.error?.message ||
        data?.detail ||
        "The server could not complete the request.",
      res.status,
    );
  return data;
}
type Frame = { run_id: string; seq: number; type: string; data: Snapshot };
export function action(
  last: Pick<Snapshot, "run_id" | "seq"> | undefined,
  f: Omit<Frame, "data">,
) {
  if (
    !last ||
    f.type === "ready" ||
    f.run_id !== last.run_id ||
    f.seq > last.seq + 1
  )
    return "refresh";
  if (f.type === "heartbeat") return f.seq === last.seq ? "ignore" : "refresh";
  return f.seq <= last.seq ? "ignore" : "apply";
}
export function useConnection() {
  const [session, auth] = useState<Schema["SessionInfo"]>();
  const [data, publish] = useState<Snapshot>();
  const [state, status] = useState<Connection>("connecting");
  const [error, fail] = useState(""),
    [busy, wait] = useState(false),
    [attempted, checked] = useState(false);
  const [toast, note] = useState("");
  const current = useRef<Snapshot | undefined>(undefined);
  const inflight = useRef(false);
  const accept = useCallback((s: Snapshot) => {
    const prev = current.current;
    if (prev?.run_id === s.run_id && prev.seq > s.seq) return;
    if (prev?.run_id === s.run_id && prev.total < s.total)
      note(
        s.total -
          prev.total +
          " new finding" +
          (s.total - prev.total === 1 ? "" : "s"),
      );
    current.current = s;
    publish(s);
  }, []);
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => note(""), 3200);
    return () => clearTimeout(t);
  }, [toast]);
  const login = useCallback(async (code?: string) => {
    try {
      const user = await request<Schema["SessionInfo"]>(
        "session",
        code === undefined
          ? {}
          : {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ code }),
            },
      );
      auth(user);
      fail("");
    } catch (e) {
      if (code !== undefined || !(e instanceof ApiError && e.status === 401))
        fail((e as Error).message);
    } finally {
      checked(true);
    }
  }, []);
  useEffect(() => {
    void login();
  }, [login]);
  const forget = useCallback((msg: string) => {
    auth(undefined);
    publish(undefined);
    current.current = undefined;
    fail(msg);
    status("connecting");
  }, []);
  useEffect(() => {
    if (!session) return;
    let stopped = false,
      socket: WebSocket | undefined,
      retry = 0,
      timer = 0,
      last = Date.now(),
      refreshing = false,
      version = 0;
    let buffered: Frame[] = [];
    const refresh = async () => {
      if (stopped || refreshing) return;
      const generation = version;
      refreshing = true;
      try {
        const value = await request<Snapshot>("snapshot");
        if (stopped || generation !== version) return;
        accept(value);
        const list = buffered;
        buffered = [];
        let gap = false;
        for (const msg of list) {
          const op = action(current.current, msg);
          if (op === "refresh") {
            gap = true;
            break;
          }
          if (op === "apply") accept(msg.data);
        }
        if (gap) {
          socket?.close();
          return;
        }
        last = Date.now();
        status(socket?.readyState === WebSocket.OPEN ? "connected" : "polling");
      } catch (e) {
        if (stopped) return;
        if (e instanceof ApiError && e.status === 401) {
          forget(e.message);
          return;
        }
        status("stale");
        if (socket?.readyState === WebSocket.OPEN) socket.close();
      } finally {
        refreshing = false;
      }
    };
    function reconnect() {
      if (stopped) return;
      const ws = new WebSocket("ws://" + location.host + api + "events");
      socket = ws;
      ws.onmessage = (e) => {
        if (stopped || socket !== ws) return;
        last = Date.now();
        retry = 0;
        const msg: Frame = JSON.parse(e.data);
        if (refreshing) {
          if (buffered.length < 128) buffered.push(msg);
          else ws.close();
          return;
        }
        const op = action(current.current, msg);
        if (op === "refresh") {
          status("stale");
          void refresh();
        }
        if (op === "apply") {
          accept(msg.data);
          status("connected");
        }
      };
      ws.onclose = () => {
        if (stopped || socket !== ws) return;
        version++;
        buffered = [];
        status("stale");
        timer = window.setTimeout(
          reconnect,
          [1, 2, 4, 8, 15][Math.min(4, retry++)] * 1000,
        );
        void refresh();
      };
    }
    reconnect();
    // Reverify localhost on a network transition. A disconnected WAN alone
    // must never disable an otherwise functional offline presentation.
    function recheck() {
      status("stale");
      socket?.close();
    }
    window.addEventListener("offline", recheck);
    const watchdog = window.setInterval(() => {
      if (!socket || socket.readyState !== WebSocket.OPEN) void refresh();
      else if (Date.now() - last > 25000) {
        status("stale");
        socket.close();
      }
    }, 5000);
    return () => {
      stopped = true;
      window.removeEventListener("offline", recheck);
      clearInterval(watchdog);
      clearTimeout(timer);
      socket?.close();
    };
  }, [session, accept, forget]);
  const send = useCallback(
    async (
      path: string,
      body: object = {},
      method = "POST",
    ): Promise<boolean> => {
      if (!session || !current.current || inflight.current) return false;
      inflight.current = true;
      wait(true);
      fail("");
      try {
        const response = await request<
          Snapshot | Schema["Receipt"] | Schema["Settings"]
        >(path, {
          method,
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": session.csrf,
            "X-Run-Id": current.current.run_id,
            "Idempotency-Key": crypto.randomUUID(),
          },
          body: JSON.stringify(body),
        });
        if (path === "session") {
          forget("Signed out. Restart Sentinel for another one-time code.");
          return true;
        }
        if ("run_id" in response) accept(response);
        else {
          if ("status" in response)
            note(
              response.status === "PENDING"
                ? "Waiting for firewall verification"
                : response.status.replaceAll("_", " "),
            );
          else note("Policy saved");
          accept(await request<Snapshot>("snapshot"));
        }
        return true;
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) forget(e.message);
        else fail((e as Error).message);
        return false;
      } finally {
        wait(false);
        inflight.current = false;
      }
    },
    [session, accept, forget],
  );
  return {
    session,
    data,
    state,
    busy,
    error,
    fail,
    login,
    send,
    attempted,
    toast,
  };
}
export type Send = ReturnType<typeof useConnection>["send"];

export function useQuery<T>(path: string, revision: string | number) {
  const [data, set] = useState<T>(),
    [error, fail] = useState("");
  const [loading, load] = useState(true);
  const last = useRef(path);
  useEffect(() => {
    if (!path) return;
    const abort = new AbortController();
    if (last.current !== path) {
      set(undefined);
      last.current = path;
    }
    load(true);
    request<T>(path, {
      signal: AbortSignal.any([abort.signal, AbortSignal.timeout(10000)]),
    })
      .then((value) => {
        if (!abort.signal.aborted) {
          set(value);
          fail("");
        }
      })
      .catch((e) => {
        if (!abort.signal.aborted) fail(e.message);
      })
      .finally(() => {
        if (!abort.signal.aborted) load(false);
      });
    return () => abort.abort();
  }, [path, revision]);
  return { data, error, loading };
}
