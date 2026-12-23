import asyncio
import csv
import io
import json
import os
import secrets
import sqlite3
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Request, WebSocket
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.websockets import WebSocketDisconnect

from .engine import Engine
from .fixtures import scenarios

ORIGIN = "http://127.0.0.1:8765"


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scenario: str = ""
    speed: Literal[1, 5, 20] = 1
    ms: int = Field(default=0, ge=0, le=3600000)
    ip: str = ""
    confirm: bool = False


class Demo:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
  PRAGMA journal_mode=WAL;
  CREATE TABLE IF NOT EXISTS history(run TEXT, id INTEGER, body TEXT, PRIMARY KEY(run,id));
  CREATE TABLE IF NOT EXISTS deny(ip TEXT PRIMARY KEY);
  """)
        self.reset(False)

    def reset(self, clear=True):
        self.e = Engine()
        if clear:
            with self.db:
                self.db.executescript("DELETE FROM history; DELETE FROM deny;")
        self.e.deny = {r[0] for r in self.db.execute("select ip from deny")}
        self.run = str(uuid.uuid4())
        self.pending = deque()
        self.playing = False
        self.name = ""
        self.speed = 1
        self.seq = 0
        self.saved = 0
        self.keys = {}
        self.publish()

    def publish(self):
        if self.e.total > self.saved:
            with self.db:
                self.db.executemany(
                    "insert into history values(?,?,?)",
                    [
                        (self.run, f["id"], json.dumps(f))
                        for f in self.e.findings
                        if f["id"] > self.saved
                    ],
                )
            self.saved = self.e.total
        self.seq += 1

    def step(self, target):
        while self.pending and self.pending[0][0] <= target:
            t, o = self.pending.popleft()
            self.e.ingest(t, o)
            if o["kind"] == "deny":
                with self.db:
                    self.db.execute("insert or ignore into deny values(?)", (o["src"],))
        self.e.advance(target)
        if not self.pending:
            self.playing = False
        self.publish()

    def tick(self):
        if self.playing:
            self.step(
                min(
                    self.pending[-1][0],
                    self.base
                    + int((time.monotonic() - self.anchor) * 1000 * self.speed),
                )
            )

    def command(self, op, b):
        if op == "reset" and b.confirm:
            self.reset()
        elif op == "start" and b.scenario in scenarios() and not self.pending:
            self.name = b.scenario
            self.speed = b.speed
            self.pending = deque(
                (self.e.ms + t, o) for t, o in scenarios(str(uuid.uuid4()))[b.scenario]
            )
            self.playing = True
            self.anchor = time.monotonic()
            self.base = self.e.ms
            self.step(self.base)
        elif op == "pause" and self.playing:
            self.tick()
            self.playing = False
        elif op == "resume" and self.pending and not self.playing:
            self.anchor = time.monotonic()
            self.base = self.e.ms
            self.playing = True
        elif op == "advance" and not self.playing and b.ms:
            self.step(self.e.ms + b.ms)
        elif op in ("release", "deny", "remove"):
            try:
                ip = str(IPv4Address(b.ip))
            except ValueError:
                raise HTTPException(422, "Invalid address")
            if (
                IPv4Address(ip) not in IPv4Network("192.0.2.0/24")
                or ip in self.e.protected
                or ip.split(".")[-1] in ("0", "255")
            ):
                raise HTTPException(
                    403, "Choose an unprotected demo address in 192.0.2.0/24"
                )
            if op == "release" and ip in self.e.bans:
                self.e.release(ip)
            elif op == "deny":
                with self.db:
                    self.db.execute("insert or ignore into deny values(?)", (ip,))
                self.e.ingest(self.e.ms, dict(kind="deny", src=ip))
            elif op == "remove":
                with self.db:
                    self.db.execute("delete from deny where ip=?", (ip,))
                self.e.deny.discard(ip)
                self.e.seen.discard(ip)
                self.e.actions.append(dict(ms=self.e.ms, src=ip, status="REMOVED"))
            else:
                raise HTTPException(409, "No active ban")
        else:
            raise HTTPException(409, "Action unavailable in the current state")
        self.publish()

    def snapshot(self):
        e = self.e
        return dict(
            run_id=self.run,
            seq=self.seq,
            ms=e.ms,
            scenario=self.name,
            playing=self.playing,
            pending=bool(self.pending),
            speed=self.speed,
            packets=e.packets,
            drops=e.drops,
            total=e.total,
            series=[
                dict(second=i, packets=e.series[i])
                for i in range(max(0, e.ms // 1000 - 59), e.ms // 1000 + 1)
            ],
            findings=list(reversed(e.findings)),
            feed=list(reversed(e.feed)),
            actions=list(reversed(e.actions)),
            services=e.services,
            sources=[
                dict(
                    ip=ip,
                    score=e.score(ip),
                    ledger=list(e.sources[ip].ledger) if ip in e.sources else [],
                    end=e.bans.get(ip),
                    deny=ip in e.deny,
                )
                for ip in sorted(set(e.sources) | e.deny | set(e.bans))
            ],
        )


def create_app(path, code):
    sessions = {}
    attempts = deque()
    expires = time.monotonic() + 300

    @asynccontextmanager
    async def lifespan(app):
        demo = Demo(path)
        app.state.demo = demo

        async def play():
            while True:
                await asyncio.sleep(0.1)
                demo.tick()

        task = asyncio.create_task(play())
        try:
            yield
        finally:
            task.cancel()
            demo.db.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])

    def valid(r):
        sid = r.cookies.get("sentinel", "")
        return sid in sessions and sessions[sid][0] > time.monotonic()

    @app.middleware("http")
    async def guard(r, call_next):
        if r.url.path.startswith("/api/"):
            if r.method != "GET":
                if (
                    r.headers.get("origin") != ORIGIN
                    or r.headers.get("content-type") != "application/json"
                ):
                    return Response(status_code=403)
                if (
                    not r.headers.get("content-length", "").isdigit()
                    or int(r.headers["content-length"]) > 16384
                ):
                    return Response(status_code=413)
            if not (r.url.path == "/api/v1/session" and r.method == "POST"):
                if not valid(r):
                    return Response(status_code=401)
                if (
                    r.method != "GET"
                    and r.headers.get("x-csrf-token")
                    != sessions[r.cookies["sentinel"]][1]
                ):
                    return Response(status_code=403)
        res = await call_next(r)
        res.headers["Cache-Control"] = "no-store"
        res.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://127.0.0.1:8765; frame-ancestors 'none'; base-uri 'none'"
        )
        return res

    @app.post("/api/v1/session")
    async def login(body: dict, response: Response):
        nonlocal code
        now = time.monotonic()
        while attempts and attempts[0] <= now - 60:
            attempts.popleft()
        if len(attempts) >= 5:
            raise HTTPException(429, "Try again in one minute")
        if (
            not code
            or now >= expires
            or not secrets.compare_digest(
                str(body.get("code", "")).encode(), code.encode()
            )
        ):
            attempts.append(now)
            raise HTTPException(
                401, "Invalid or expired code. Restart make demo for a fresh code."
            )
        code = None
        sid = secrets.token_urlsafe()
        sessions[sid] = (now + 7200, secrets.token_urlsafe())
        response.set_cookie(
            "sentinel", sid, max_age=7200, httponly=True, samesite="strict"
        )
        return dict(csrf=sessions[sid][1])

    @app.get("/api/v1/session")
    async def restore(r: Request):
        return dict(csrf=sessions[r.cookies["sentinel"]][1])

    @app.get("/api/v1/snapshot")
    async def snapshot():
        return app.state.demo.snapshot()

    @app.post("/api/v1/demo/{op}")
    async def command(op: str, b: Command, r: Request):
        d = app.state.demo
        key = r.headers.get("idempotency-key", "")
        try:
            uuid.UUID(key)
        except ValueError:
            raise HTTPException(422, "Missing command ID")
        signature = (op, b, r.headers.get("x-run-id"))
        if key in d.keys:
            if d.keys[key] != signature:
                raise HTTPException(409, "Conflicting command")
        else:
            if signature[-1] != d.run:
                raise HTTPException(409, "Refresh this run")
            d.command(op, b)
            d.keys[key] = signature
            if len(d.keys) > 2048:
                d.keys.pop(next(iter(d.keys)))
        return d.snapshot()

    @app.get("/api/v1/reports/events.csv")
    async def report():
        d = app.state.demo
        f = io.StringIO()
        w = csv.writer(f)
        w.writerow(
            ["elapsed_ms", "profile", "src", "rule", "score", "action", "evidence"]
        )
        for (row,) in d.db.execute(
            "select body from history where run=? order by id", (d.run,)
        ):
            v = json.loads(row)
            w.writerow(
                [
                    v["ms"],
                    "demo",
                    v["src"],
                    v["rule"],
                    v["score"],
                    v["status"],
                    json.dumps(v["evidence"]),
                ]
            )
        return Response(
            f.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="sentinel.csv"'},
        )

    @app.websocket("/api/v1/events")
    async def events(ws: WebSocket):
        if not valid(ws) or ws.headers.get("origin") != ORIGIN:
            await ws.close()
            return
        await ws.accept()
        last = None
        sent = 0
        try:
            while valid(ws):
                d = app.state.demo
                if last != (d.run, d.seq) or time.monotonic() - sent >= 10:
                    await asyncio.wait_for(ws.send_json(d.snapshot()), 2)
                    last = (d.run, d.seq)
                    sent = time.monotonic()
                try:
                    if (await asyncio.wait_for(ws.receive(), 0.12))[
                        "type"
                    ] == "websocket.disconnect":
                        return
                except TimeoutError:
                    pass
            await ws.close()
        except (WebSocketDisconnect, OSError, TimeoutError, RuntimeError):
            return

    app.mount("/", StaticFiles(directory="frontend/dist", html=True))
    return app


if __name__ == "__main__":
    os.umask(0o077)
    state = Path.home() / ".local/state/sentinel-course"
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    code = secrets.token_urlsafe(12)
    print(f"Open {ORIGIN}   One-time code (5 min): {code}", flush=True)
    uvicorn.run(
        create_app(state / "demo.sqlite3", code),
        host="127.0.0.1",
        port=8765,
        access_log=False,
    )
