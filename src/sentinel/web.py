"""Local, authenticated HTTP transport. The coordinator owns all mutations."""

import asyncio
import secrets
import sqlite3
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query, Request, Response, WebSocket
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.websockets import WebSocketDisconnect

from . import models as m
from .config import BASE, Profile
from .coordinator import Conflict, Coordinator, Options, Unavailable
from .fixtures import scenarios
from .storage import encode

ORIGIN = "http://127.0.0.1:8765"
API = "/api/v1/"


class Hub:
    """Coalesce the changes in a committed batch into a single sequenced frame."""

    def __init__(self):
        self.listeners: dict[asyncio.Queue, str] = {}
        self.previous: dict = {}

    def revoke(self, sid: str):
        for q, owner in list(self.listeners.items()):
            if owner == sid:
                self.end(q)

    def end(self, q):
        self.listeners.pop(q, None)
        while not q.empty():
            q.get_nowait()
        q.put_nowait(None)

    def send(self, snap: dict):
        prev = self.previous
        if prev and prev["run_id"] == snap["run_id"] and snap["seq"] <= prev["seq"]:
            return
        self.previous = snap
        if not self.listeners:
            return
        kind = "metrics"
        if snap["run_id"] != prev.get("run_id"):
            kind = "reset"
        elif snap["total"] != prev.get("total"):
            kind = "finding"
        elif snap["actions"] != prev.get("actions"):
            kind = "action"
        elif snap["services"] != prev.get("services"):
            kind = "services"
        elif snap["health"] != prev.get("health"):
            kind = "health"
        elif snap["scenario"] != prev.get("scenario") or snap["playing"] != prev.get(
            "playing"
        ):
            kind = "scenario"
        elif snap["feed"] != prev.get("feed"):
            kind = "traffic"
        elif snap["sources"] != prev.get("sources"):
            kind = "score"
        body = encode(self.envelope(snap, kind, snap))
        for q in list(self.listeners):
            if q.full():
                self.end(q)
            else:
                q.put_nowait(body)

    @staticmethod
    def envelope(s: dict, kind: str, data: dict) -> dict:
        return dict(
            run_id=s["run_id"], seq=s["seq"], elapsed_ms=s["ms"], type=kind, data=data
        )


def failure(status: int, message: str, field: str | None = None):
    return JSONResponse(
        dict(
            detail=message,
            error=dict(
                code=status, message=message, field=field, request_id=str(uuid.uuid4())
            ),
        ),
        status_code=status,
    )


def create_app(path: Path, code: str, options: Options | None = None) -> FastAPI:
    sessions: dict[str, tuple[float, str]] = {}
    attempts: deque[float] = deque()
    expires = time.monotonic() + 300
    runtime = Coordinator(path, options)
    hub = Hub()

    @asynccontextmanager
    async def lifespan(app):
        loop = asyncio.get_running_loop()

        def send(snap):
            loop.call_soon_threadsafe(hub.send, snap)

        runtime.notify = send
        await asyncio.to_thread(runtime.__enter__)
        app.state.coordinator = runtime
        try:
            yield
        finally:
            runtime.notify = None
            await asyncio.to_thread(runtime.__exit__, None, None, None)

    app = FastAPI(
        title="Sentinel",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])

    def valid(r):
        sid = r.cookies.get("sentinel", "")
        return sid in sessions and sessions[sid][0] > time.monotonic()

    @app.exception_handler(RequestValidationError)
    async def validation_error(req, exc):
        details = exc.errors()
        field = str(details[0].get("loc", ["input"])[-1])[:48] if details else None
        return failure(
            422,
            "Invalid request. Check the values and try again.",
            field if field and field.isidentifier() else None,
        )

    @app.exception_handler(HTTPException)
    async def api_error(req, exc):
        return failure(exc.status_code, exc.detail)

    @app.exception_handler(sqlite3.Error)
    async def database_error(req, exc):
        return failure(503, "Storage unavailable. Check the local state directory.")

    @app.middleware("http")
    async def guard(r: Request, call_next):
        if r.url.path.startswith("/api/"):
            if r.headers.get("host") != "127.0.0.1:8765":
                return failure(403, "Invalid host")
            if r.method != "GET":
                if (
                    r.headers.get("origin") != ORIGIN
                    or r.headers.get("content-type", "").split(";")[0]
                    != "application/json"
                ):
                    return failure(403, "Invalid origin or content type")
                length = r.headers.get("content-length", "")
                if (
                    not length.isascii()
                    or not length.isdigit()
                    or len(length) > 6
                    or int(length) > 16384
                ):
                    return failure(413, "Request exceeds 16 KiB")
            if not (r.url.path == API + "session" and r.method == "POST"):
                if not valid(r):
                    return failure(
                        401, "Session expired. Restart Sentinel for a new code."
                    )
                if (
                    r.method != "GET"
                    and r.headers.get("x-csrf-token")
                    != sessions[r.cookies["sentinel"]][1]
                ):
                    return failure(403, "Invalid CSRF token")
        response = await call_next(r)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://127.0.0.1:8765; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
        )
        return response

    def session_info(sid: str):
        return dict(
            csrf=sessions[sid][1],
            run_id=runtime.snapshot["run_id"],
            profile=runtime.options.profile,
        )

    @app.post(API + "session", response_model=m.SessionInfo)
    async def login(body: m.Login, response: Response):
        nonlocal code
        now = time.monotonic()
        while attempts and attempts[0] <= now - 60:
            attempts.popleft()
        if len(attempts) >= 5:
            raise HTTPException(429, "Try again in one minute")
        if (
            not code
            or now >= expires
            or not secrets.compare_digest(body.code.encode(), code.encode())
        ):
            attempts.append(now)
            raise HTTPException(
                401, "Invalid or expired code. Restart Sentinel for a fresh code."
            )
        code = ""
        sid = secrets.token_urlsafe()
        sessions[sid] = (now + 7200, secrets.token_urlsafe())
        response.set_cookie(
            "sentinel", sid, max_age=7200, httponly=True, samesite="strict", path="/"
        )
        return session_info(sid)

    @app.get(API + "session", response_model=m.SessionInfo)
    async def restore(r: Request):
        return session_info(r.cookies["sentinel"])

    @app.delete(API + "session")
    async def logout(r: Request, response: Response):
        sid = r.cookies["sentinel"]
        sessions.pop(sid, None)
        hub.revoke(sid)
        response.delete_cookie("sentinel", path="/")
        return {"revoked": True}

    def mutate(r: Request, response: Response, op: str, body: dict):
        try:
            key = str(uuid.UUID(r.headers.get("idempotency-key", "")))
            run = str(uuid.UUID(r.headers.get("x-run-id", "")))
        except ValueError:
            raise HTTPException(422, "Expected UUID command and run headers") from None
        try:
            status, result = runtime.command(op, body, run, key)
            response.status_code = status
            return result
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from None
        except Conflict as exc:
            raise HTTPException(409, str(exc)) from None
        except ValueError:
            raise HTTPException(
                422, "Invalid address, action or policy value"
            ) from None
        except Unavailable as exc:
            raise HTTPException(503, str(exc)) from None

    @app.get(API + "snapshot", response_model=m.Snapshot)
    def snapshot():
        return runtime.snapshot

    @app.get(API + "demo")
    def demo():
        if runtime.options.profile != Profile.DEMO:
            raise HTTPException(403, "Only in demo")
        outcomes = dict(
            normal="No findings",
            syn="60 · flood override",
            icmp="50 · flood override",
            scan="30 · medium",
            ssh="35 · medium",
            payload="25 · medium",
            services="One warning, then resolution",
            deny="100 · deny",
            correlated="90 · one simulated drop",
        )
        state = runtime.snapshot
        return dict(
            scenarios=[
                dict(id=k, duration_ms=v[-1][0], expected=outcomes[k])
                for k, v in scenarios().items()
            ],
            running=state["playing"],
            paused=not state["playing"],
            speed=state["speed"],
        )

    @app.post(API + "demo/{op}", response_model=m.Snapshot)
    def playback(op: str, b: m.DemoCommand, r: Request, response: Response):
        try:
            body = b.for_operation(op)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        return mutate(r, response, "demo/" + op, body)

    @app.get(API + "findings", response_model=m.Page[m.Finding])
    def findings(filters: Annotated[m.Filters, Query()]):
        return runtime.reader.findings(
            runtime.snapshot["run_id"], **filters.model_dump()
        )

    @app.get(API + "findings/{item_id}", response_model=m.FindingDetail)
    def detail(item_id: int):
        if not 0 < item_id < 2**63:
            raise HTTPException(422, "Invalid event ID")
        result = runtime.reader.detail(runtime.snapshot["run_id"], item_id)
        if not result:
            raise HTTPException(404, "Finding no longer in this run")
        return result

    @app.get(API + "reports/events.csv", response_class=StreamingResponse)
    def report(filters: Annotated[m.Filters, Query()]):
        return StreamingResponse(
            runtime.reader.export(runtime.snapshot["run_id"], **filters.model_dump()),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="sentinel.csv"'},
        )

    @app.get(API + "audit", response_model=m.Page[m.Audit])
    def audit(
        before_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ):
        return runtime.reader.audit(runtime.snapshot["run_id"], before_id, limit)

    @app.get(API + "sources", response_model=m.ListPage[m.SourceInfo])
    def sources(
        src: IPv4Address | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0, le=8192)] = 0,
    ):
        return dict(
            items=[s for s in runtime.sources if not src or s["ip"] == str(src)][
                offset : offset + limit
            ]
        )

    @app.get(API + "sources/{ip}", response_model=m.SourceDetail)
    def source(ip: IPv4Address):
        s = next((row for row in runtime.sources if row["ip"] == str(ip)), None)
        if not s:
            raise HTTPException(404, "No current profile for this address")
        snap = runtime.snapshot
        return dict(
            s,
            contributions=s["ledger"],
            recent_findings=runtime.reader.findings(
                snap["run_id"], src=str(ip), limit=20
            )["items"],
            actions=[row for row in snap["actions"] if row["src"] == str(ip)],
        )

    @app.get(API + "blocks", response_model=m.ListPage[m.Block])
    def blocks():
        return dict(items=runtime.snapshot["blocks"])

    @app.get(API + "blacklist", response_model=m.ListPage[m.Blacklist])
    def blacklist():
        return dict(items=runtime.snapshot["blacklist"])

    @app.post(API + "blocks", response_model=m.Receipt)
    def block(b: m.Ban, r: Request, response: Response):
        return mutate(r, response, "block", b.model_dump())

    @app.post(API + "blacklist", response_model=m.Receipt)
    def deny(b: m.Deny, r: Request, response: Response):
        return mutate(r, response, "deny", b.model_dump())

    @app.delete(API + "blocks/{ip}", response_model=m.Receipt)
    def release(ip: IPv4Address, r: Request, response: Response):
        return mutate(r, response, "release", dict(ip=str(ip)))

    @app.delete(API + "blacklist/{ip}", response_model=m.Receipt)
    def remove(ip: IPv4Address, r: Request, response: Response):
        return mutate(r, response, "remove", dict(ip=str(ip)))

    @app.get(API + "services", response_model=m.Services)
    def services():
        snap = runtime.snapshot
        return dict(
            items=snap["services"],
            visibility=snap["visibility"],
            last_poll_ms=snap["last_poll_ms"],
        )

    @app.get(API + "settings", response_model=m.Settings)
    def settings():
        return runtime.settings

    @app.patch(API + "settings", response_model=m.Settings)
    def configure(b: m.Change, r: Request, response: Response):
        return mutate(r, response, "settings", b.model_dump())

    @app.websocket(API + "events")
    async def events(ws: WebSocket):
        if (
            not valid(ws)
            or ws.headers.get("origin") != ORIGIN
            or ws.headers.get("host") != "127.0.0.1:8765"
        ):
            await ws.close()
            return
        await ws.accept()
        frames: asyncio.Queue = asyncio.Queue(maxsize=128)
        hub.listeners[frames] = ws.cookies["sentinel"]
        read = asyncio.create_task(ws.receive())
        outgoing = asyncio.create_task(frames.get())
        try:
            await ws.send_json(hub.envelope(runtime.snapshot, "ready", {}))
            while valid(ws):
                done, _ = await asyncio.wait(
                    [read, outgoing], timeout=10, return_when=asyncio.FIRST_COMPLETED
                )
                if read in done:
                    if read.result()["type"] != "websocket.disconnect":
                        await ws.close(code=1008)
                    return
                if outgoing in done:
                    payload = outgoing.result()
                    if payload is None:
                        break
                    outgoing = asyncio.create_task(frames.get())
                else:
                    payload = encode(hub.envelope(runtime.snapshot, "heartbeat", {}))
                await asyncio.wait_for(ws.send_text(payload), timeout=2)
            await ws.close()
        except (WebSocketDisconnect, OSError, TimeoutError, RuntimeError):
            pass
        finally:
            hub.listeners.pop(frames, None)
            read.cancel()
            outgoing.cancel()
            await asyncio.gather(read, outgoing, return_exceptions=True)

    app.mount(
        "/", StaticFiles(directory=BASE / "frontend/dist", html=True, check_dir=False)
    )
    return app
