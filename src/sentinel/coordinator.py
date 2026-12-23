"""Single consumer for observations, commands, virtual time and verified outcomes."""

import json
import queue
import sqlite3
import threading
import time
import uuid
from collections import Counter, deque
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Callable, Protocol

from .config import Config, Profile, config_for, defaults
from .engine import Engine, Row, severity
from .fixtures import scenarios
from .observations import replay
from .sensors import Endpoint, subscribe
from .storage import Reader, Store, wall_ms


class Sink(Protocol):
    def request(self, intent: dict | None = None) -> dict: ...


class Conflict(ValueError):
    pass


class Unavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Options:
    profile: Profile = Profile.DEMO
    config: Config = field(default_factory=defaults)
    capture: Path | None = None
    destinations: tuple[str, ...] = ()
    inspect: bool = False
    helper: Sink | None = None
    sensors: tuple[Endpoint, ...] = ()
    lab: bool = False

    def __post_init__(self):
        if (self.profile == Profile.ENFORCE) != (self.helper is not None):
            raise ValueError("Enforcement requires a dedicated helper")
        if not self.profile.live and self.sensors:
            raise ValueError("Offline profiles cannot start live collectors")
        if self.profile == Profile.REPLAY and (
            not self.destinations or not self.capture
        ):
            raise ValueError("Replay requires a local file and destination")
        if self.profile != Profile.REPLAY and (
            self.capture or self.destinations or self.inspect
        ):
            raise ValueError("Replay options require replay profile")


class Session:
    """Only called on the coordinator thread. Snapshots are published after commit."""

    def __init__(self, store: Store, options: Options):
        self.store, self.options = store, options
        self.profile = options.profile
        self.base = config_for(self.profile, options.config, options.inspect)
        self.jobs: deque[Row] = deque()
        self.uncertain: Row | None = None
        self.last_verified: int | None = None
        self.health: dict[str, Row] = {}
        self.counts: Counter = Counter()
        self.losses = 0
        self.accounted_source_losses = 0
        self.gaps: set[int] = set()
        self.verified_start = False
        self.sensor_roles = {e.role for e in options.sensors}
        with self.store.transaction():
            self.reset(False)
        if options.capture:
            self.load_replay(options.capture)
        for role in ("capture", "journal", "listeners"):
            if self.profile.live and role in self.sensor_roles:
                self.status(role, "degraded", "connecting")
            else:
                self.status(
                    role,
                    "disabled",
                    "offline" if not self.profile.live else "not_configured",
                )
        self.status("database", "ok", "writable")
        if self.profile == Profile.DEMO:
            self.status("input", "ok", "synthetic_fixtures")
        if self.profile == Profile.ENFORCE:
            self.status("firewall", "degraded", "awaiting_readback")
        else:
            self.status(
                "firewall",
                "disabled",
                "audit_only" if self.profile.live else "simulation",
            )

    def reset(self, clear: bool):
        self.gaps.clear()
        self.losses = self.accounted_source_losses = 0
        self.health.pop("queue", None)
        cfg, revision = self.store.start(self.base, clear)
        self.run = self.store.run
        self.started = time.monotonic_ns()
        self.e = Engine(cfg, self.profile, revision)
        self.denied = self.store.denied()
        if any(
            self.e.exempt(ip)
            or (self.profile == Profile.ENFORCE and not cfg.live.in_scope(ip))
            for ip in self.denied
        ):
            raise PermissionError("A persisted deny conflicts with the protected scope")
        self.e.deny = set(self.denied)
        if not self.profile.live:
            self.e.confirmed = set(self.e.deny)
        if self.profile == Profile.ENFORCE:
            for d in self.store.outstanding():
                self.e.pending[
                    (d["src"], "deny" if d["op"] in ("deny", "remove") else "temporary")
                ] = d
        self.scenario = ""
        self.start_ms = self.stop_ms = 0
        self.scheduled: deque[tuple[int, dict]] = deque()
        self.playing = False
        self.speed = 1
        self.anchor = 0.0
        self.from_ms = 0
        self.seq = 0

    def now(self) -> int:
        return (time.monotonic_ns() - self.started) // 1_000_000

    def load_replay(self, path: Path):
        self.e.protected.update(self.options.destinations)
        for index, (t, event) in enumerate(
            replay(
                path, set(self.options.destinations), self.options.inspect, self.counts
            )
        ):
            self.e.ingest(t, event)
            if index % 100 == 99:
                with self.store.transaction():
                    self.store.flush(self.e)
        with self.store.transaction():
            self.store.flush(self.e)
            self.store.audit(self.e.ms, "replay", None, "COMPLETE")
        self.status(
            "replay",
            "degraded" if self.counts else "ok",
            "complete",
            counters=dict(self.counts),
        )

    def status(self, role, state, reason, **details):
        self.health[role] = dict(
            component=role, state=state, reason_code=reason, **details
        )

    def step(self, target: int):
        while self.scheduled and self.scheduled[0][0] <= target:
            t, o = self.scheduled.popleft()
            self.e.ingest(t, o)
        self.e.advance(target)
        if not self.scheduled:
            self.playing = False

    def tick(self):
        if self.profile.live:
            self.e.advance(self.now())
        elif self.playing:
            t = self.from_ms + int((time.monotonic() - self.anchor) * 1000 * self.speed)
            self.step(min(self.stop_ms, t))

    def resume(self):
        self.playing = True
        self.anchor = time.monotonic()
        self.from_ms = self.e.ms

    def demo(self, op: str, b: Row):
        if self.profile != Profile.DEMO:
            raise PermissionError("Demo controls unavailable")
        if op == "reset" and b.get("confirm") is True:
            self.reset(True)
        elif op == "start" and not self.scheduled:
            choices = scenarios(str(uuid.uuid4()))
            name = b.get("scenario", "")
            if name not in choices:
                raise ValueError("Unknown scenario")
            self.scenario = name
            self.speed = b.get("speed", 1)
            self.start_ms = self.e.ms
            self.scheduled = deque((self.start_ms + t, o) for t, o in choices[name])
            self.stop_ms = self.scheduled[-1][0]
            self.resume()
            self.step(self.start_ms)
        elif op == "pause" and self.playing:
            self.playing = False
        elif op == "resume" and self.scheduled and not self.playing:
            self.resume()
        elif op == "advance" and not self.playing and b.get("ms", 0) > 0:
            self.step(self.e.ms + b["ms"])
        else:
            raise Conflict("Action unavailable in current playback state")

    def settings(self) -> Row:
        return dict(
            effective=self.e.config.model_dump(),
            revision=self.e.revision,
            editable_fields=self.e.config.editable(),
            defaults=self.base.editable(),
            hash=self.e.config.digest,
        )

    def update_settings(self, b: Row):
        if self.profile == Profile.REPLAY:
            raise PermissionError("Replay is read-only")
        if b["revision"] != self.e.revision:
            raise Conflict("Settings changed. Reload the current revision.")
        updated = self.e.config.tune(b["changes"])
        overrides = {}
        for section, children in updated.editable().items():
            delta = {
                key: value
                for key, value in children.items()
                if value != self.base.editable()[section][key]
            }
            if delta:
                overrides[section] = delta
        self.e.configure(updated, self.e.revision + 1)
        self.store.save_config(updated, self.e.revision, overrides)

    def observe(self, obs: Row):
        if obs["kind"] == "health":
            self.e.advance(self.now())
            role = obs["component"]
            if role == "capture" and obs["state"] in ("degraded", "down"):
                self.gaps.add(self.e.ms // 1000)
            if (
                role == "listeners"
                and obs["state"] == "down"
                and self.e.visibility != "unavailable"
            ):
                # Preserve the last successful poll's timestamp and bindings.
                self.e.visibility = "unavailable"
                self.e.services = [dict(row, stale=True) for row in self.e.services]
                self.e.effects.append(
                    ("inventory", dict(rows=self.e.services, ms=self.e.ms))
                )
            self.health[role] = {k: v for k, v in obs.items() if k != "kind"}
        else:
            self.e.ingest(self.now(), obs)

    def flush(self, losses: int = 0) -> list[Row]:
        new_losses = losses + self.e.lost - self.accounted_source_losses
        self.accounted_source_losses = self.e.lost
        if new_losses:
            self.losses += losses
            self.status(
                "queue", "degraded", "capacity", lost_count=self.losses + self.e.lost
            )
        current = self.e.ms // 1000
        self.gaps = {sec for sec in self.gaps if sec >= current - 59}
        if new_losses or self.health.get("capture", {}).get("state") in (
            "down",
            "degraded",
        ):
            self.gaps.add(current)
        coverage = "gap" if current in self.gaps else "ok"
        transitioned = any(kind == "transition" for kind, _ in self.e.effects)
        intents = self.store.flush(self.e, new_losses, coverage)
        if transitioned or self.e.deny != self.denied.keys() or intents:
            self.denied = self.store.denied()
        self.store.sweep(self.e.config.storage.retention_days)
        return intents

    def complete(self, d: Row | None, state: Row | None):
        if state is None:
            self.uncertain = d or self.uncertain
            self.e.uncertain(d)
            self.status("firewall", "down", "membership_unknown")
            self.store.audit(self.e.ms, "readback", None, "UNKNOWN")
            return
        live = self.e.config.live
        for ip in [*state["temporary"], *state["deny"]]:
            if not live.in_scope(ip) or live.protected(ip):
                self.complete(d, None)
                return
        first = not self.verified_start
        self.e.reconcile(state, d or self.uncertain, recovery=first)
        self.uncertain = None
        self.verified_start = True
        self.last_verified = wall_ms()
        unexpected = self.e.confirmed - self.e.deny
        if first:
            for ip in self.e.deny - self.e.confirmed:
                self.e.manual("deny", ip, self.denied[ip]["reason"])
        if unexpected:
            self.status("firewall", "degraded", "unexpected_membership")
        elif self.e.deny - self.e.confirmed:
            self.status("firewall", "degraded", "deny_unconfirmed")
        else:
            self.status("firewall", "ok", "verified")

    def command(self, op: str, b: Row, run: str, key: str) -> tuple[int, Row]:
        signature = sha256(
            json.dumps([op, b, run], sort_keys=True).encode()
        ).hexdigest()
        try:
            old = self.store.command(key, signature)
        except ValueError as exc:
            raise Conflict(str(exc)) from exc
        if old and (
            run == self.run
            or (op in ("reset", "demo/reset") and old[1].get("run_id") == self.run)
        ):
            return old
        if run != self.run:
            raise Conflict("Run has changed. Refresh the page.")
        if self.profile == Profile.REPLAY:
            raise PermissionError("Replay is read-only")
        legacy = op.startswith("demo/")
        if legacy:
            if self.profile != Profile.DEMO:
                raise PermissionError("Demo controls unavailable")
            op = op[5:]
        decision = None
        with self.store.transaction():
            if op == "settings":
                self.update_settings(b)
            elif op in ("block", "deny", "remove", "release"):
                ip = str(IPv4Address(b["ip"]))
                if self.profile == Profile.DEMO and (
                    IPv4Address(ip) not in IPv4Network("192.0.2.0/24")
                    or ip.split(".")[-1] in ("0", "255")
                ):
                    raise PermissionError("Select a demo address in 192.0.2.0/24")
                if self.profile == Profile.ENFORCE and not self.e.verified:
                    raise Unavailable("Waiting for a verified kernel snapshot")
                try:
                    decision = self.e.manual(
                        op, ip, b.get("reason", "Operator"), b.get("ttl_seconds")
                    )
                except ValueError as exc:
                    raise Conflict(str(exc)) from exc
                decision["request_id"] = key
            else:
                self.demo(op, b)
            intents = self.flush()
            self.denied = self.store.denied()
            self.store.audit(
                self.e.ms,
                op,
                b.get("ip") or b.get("scenario"),
                decision["status"] if decision else "OK",
                key,
                "operator",
            )
            self.seq += 1
            code = 202 if decision and decision["status"] == "PENDING" else 200
            if op == "settings":
                response = self.settings()
            elif decision and not legacy:
                response = dict(
                    request_id=key,
                    decision_id=decision["decision_id"],
                    status=decision["status"],
                )
            else:
                response = self.snapshot()
            self.store.remember(key, signature, code, response)
        self.jobs.extend(intents)
        return code, response

    def blocks(self) -> list[Row]:
        e = self.e
        rows = []
        for origin, addresses in (("temporary", e.bans.keys()), ("deny", e.confirmed)):
            for ip in sorted(addresses):
                d = e.origins.get((ip, origin), {})
                rows.append(
                    dict(
                        ip=ip,
                        origin=origin,
                        reason=d.get("note")
                        or d.get("reason")
                        or ("BLACKLIST" if origin == "deny" else "ADOPTED"),
                        status="UNKNOWN"
                        if not e.verified
                        else "APPLIED"
                        if self.profile.live
                        else "SIMULATED",
                        started_ms=d.get("ms"),
                        remaining_ms=max(0, e.bans[ip] - e.ms)
                        if origin == "temporary"
                        else None,
                        verified_utc_ms=self.last_verified,
                    )
                )
        return rows

    def sources(self) -> list[Row]:
        e = self.e
        rows = []
        for ip in e.sources.keys() | e.deny | e.confirmed | e.bans.keys():
            s = e.sources.get(ip)
            score = e.score(ip)
            rows.append(
                dict(
                    ip=ip,
                    src=ip,
                    score=score,
                    effective=score,
                    base=s.points if s else 0,
                    severity=severity(score, e.policy.block_at),
                    end=e.bans.get(ip),
                    deny=ip in e.deny,
                    last_seen_ms=s.last_seen if s else None,
                    older_balance=s.older_balance if s else 0,
                    next_decay_ms=s.decay if s and s.points else None,
                    ledger=list(s.ledger) if s else [],
                    membership="unknown"
                    if not e.verified
                    else "blocked"
                    if e.blocked(ip)
                    else "clear",
                )
            )
        return sorted(rows, key=lambda r: (-r["score"], IPv4Address(r["ip"])))

    def snapshot(self, all_sources: list[Row] | None = None) -> Row:
        e = self.e
        src = self.sources() if all_sources is None else all_sources
        blocks = self.blocks()
        health = list(self.health.values())
        degraded = sum(item["state"] in ("down", "degraded") for item in health)
        totals = dict(
            packets=e.packets,
            wire_bytes=e.wire_bytes,
            findings=e.total,
            blocked=len({x["ip"] for x in blocks}) if e.verified else None,
            recommendations=len(e.recommendations),
            queue_losses=self.losses + e.lost,
            simulated_drops=e.drops,
            kernel_drops=e.kernel_drops,
            degraded=degraded,
            sources=len(src),
            distribution=dict(e.distribution),
        )
        timing = dict(
            name=self.scenario,
            start_ms=self.start_ms,
            stop_ms=self.stop_ms,
            paused=not self.playing,
        )
        findings = list(reversed(e.findings))
        return dict(
            run_id=self.run,
            seq=self.seq,
            last_seq=self.seq,
            ms=e.ms,
            elapsed_ms=e.ms,
            start_utc_ms=self.store.start_ms,
            profile=self.profile.value,
            lab=self.options.lab,
            revision=e.revision,
            block_at=e.policy.block_at,
            config_hash=e.config.digest,
            playback=timing,
            scenario=self.scenario,
            playing=self.playing,
            pending=bool(self.scheduled),
            speed=self.speed,
            packets=e.packets,
            drops=e.drops,
            total=e.total,
            totals=totals,
            verified=e.verified,
            last_verified=self.last_verified,
            series=[
                dict(second=i, packets=None if i in self.gaps else e.series.get(i, 0))
                for i in range(max(0, e.ms // 1000 - 59), e.ms // 1000 + 1)
            ],
            findings=findings[:100],
            recent_findings=findings[:20],
            feed=list(reversed(e.feed)),
            actions=list(reversed(e.actions))[:100],
            services=e.services,
            visibility=e.visibility,
            last_poll_ms=e.last_poll,
            sources=src[:50],
            health=health,
            blocks=blocks,
            active_blocks=blocks,
            blacklist=list(self.denied.values()),
            pending_actions=[
                dict(ip=ip, origin=origin, op=d["op"])
                for (ip, origin), d in e.pending.items()
            ],
        )


@dataclass
class Work:
    op: str
    body: Row
    run: str
    key: str
    future: Future = field(default_factory=Future)


class Coordinator:
    def __init__(self, path: Path, options: Options | None = None):
        self.path = path
        self.options = options or Options()
        self.reader = Reader(path)
        self.controls: queue.Queue[Work] = queue.Queue(128)
        self.observations: queue.Queue[Row] = queue.Queue(8192)
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.ready: Future = Future()
        self.thread = threading.Thread(
            target=self.loop, name="sentinel-writer", daemon=True
        )
        self.losses = 0
        self.loss_lock = threading.Lock()
        self.state: tuple[Row, list[Row], Row] = ({}, [], {})
        self.notify: Callable[[Row], None] | None = None
        self.failed = False
        self.producers: list[threading.Thread] = []

    @property
    def snapshot(self) -> Row:
        return self.state[0]

    @property
    def sources(self) -> list[Row]:
        return self.state[1]

    @property
    def settings(self) -> Row:
        return self.state[2]

    def __enter__(self):
        self.thread.start()
        self.ready.result()
        for endpoint in self.options.sensors:
            t = threading.Thread(
                target=subscribe,
                args=(endpoint, self.stop, self.submit, self.options.config),
                daemon=True,
            )
            self.producers.append(t)
            t.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.wake.set()
        self.thread.join(8)
        if self.thread.is_alive():
            raise RuntimeError("Writer shutdown timeout")

    def submit(self, obs: Row):
        if self.stop.is_set():
            return
        try:
            self.observations.put_nowait(obs)
        except queue.Full:
            with self.loss_lock:
                self.losses += 1
        self.wake.set()

    def command(self, op: str, b: Row, run: str, key: str) -> tuple[int, Row]:
        if self.failed or self.stop.is_set():
            raise Unavailable("Storage offline. Resolve the error and restart.")
        work = Work(op, b, run, key)
        try:
            self.controls.put_nowait(work)
        except queue.Full:
            raise Unavailable("Command lane at capacity") from None
        self.wake.set()
        try:
            return work.future.result(timeout=7)
        except TimeoutError:
            raise Unavailable("Timed out. Check status before retrying.") from None

    def publish(self, s: Session):
        sources = s.sources()
        snap = s.snapshot(sources)
        self.state = (snap, sources, s.settings())
        if self.notify:
            self.notify(snap)

    def loop(self):
        try:
            with (
                Store(self.path, self.options.profile) as store,
                ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix="readback"
                ) as pool,
            ):
                s = Session(store, self.options)
                self.publish(s)
                self.ready.set_result(True)
                self.consume(s, pool)
                store.finish()
        except BaseException as exc:
            self.failed = True
            if not self.ready.done():
                self.ready.set_exception(exc)
                return
            current = dict(self.snapshot)
            current["verified"] = False
            current["health"] = [
                h for h in current["health"] if h["component"] != "database"
            ] + [
                dict(component="database", state="down", reason_code="restart_required")
            ]
            current["seq"] += 1
            current["last_seq"] = current["seq"]
            current["totals"] = dict(
                current["totals"],
                blocked=None,
                kernel_drops=None,
                degraded=current["totals"]["degraded"] + 1,
            )
            self.state = (current, self.sources, self.settings)
            if self.notify:
                self.notify(current)
            while not self.controls.empty():
                self.controls.get_nowait().future.set_exception(
                    Unavailable("Writer stopped")
                )
            if not isinstance(exc, sqlite3.Error):
                raise

    def consume(self, s: Session, pool: ThreadPoolExecutor):
        helper = self.options.helper
        flight: Future | None = None
        intent = None
        job_run = ""
        next_poll = next_tick = next_flush = 0.0
        batch_size = 0
        last_second = -1
        seen_losses = 0
        deadline = None
        while True:
            now = time.monotonic()
            if self.stop.is_set():
                if deadline is None:
                    deadline = now + 3
                if now >= deadline or (
                    self.observations.empty() and self.controls.empty() and not flight
                ):
                    break
            self.wake.clear()
            dirty = False
            if (s.playing or s.profile.live) and now >= next_tick:
                next_tick = now + 0.1
                s.tick()
                dirty = (
                    not s.profile.live
                    or s.e.ms // 1000 != last_second
                    or bool(s.e.effects)
                )
                last_second = s.e.ms // 1000
            for _ in range(max(1, 100 - batch_size)):
                try:
                    obs = self.observations.get_nowait()
                except queue.Empty:
                    break
                if s.profile.live:
                    batch_size += 1
                    s.observe(obs)
                    dirty = dirty or obs["kind"] != "packet"
            completed = bool(flight and flight.done())
            dirty = (
                dirty or completed or bool(s.e.effects) or seen_losses != self.losses
            )
            if dirty or (s.e.metrics and (now >= next_flush or batch_size >= 100)):
                next_flush = now + 0.1
                batch_size = 0
                with s.store.transaction():
                    if completed and flight:
                        if job_run == s.run:
                            try:
                                state = flight.result()
                            except (OSError, ValueError):
                                state = None
                            s.complete(intent, state)
                            next_poll = now + (2 if state else 1)
                        flight = None
                    delta = self.losses - seen_losses
                    intents = s.flush(delta)
                    seen_losses += delta
                s.jobs.extend(intents)
                if dirty:
                    s.seq += 1
                    self.publish(s)
            try:
                work = self.controls.get_nowait()
            except queue.Empty:
                work = None
            if work:
                try:
                    response = s.command(work.op, work.body, work.run, work.key)
                    self.publish(s)
                    work.future.set_result(response)
                except (ValueError, PermissionError, Unavailable) as exc:
                    work.future.set_exception(exc)
                except Exception:
                    work.future.set_exception(Unavailable("Storage transaction failed"))
                    raise
            if (
                helper
                and not flight
                and not self.stop.is_set()
                and ((s.jobs and s.e.verified) or now >= next_poll)
            ):
                intent = s.jobs.popleft() if s.jobs and s.e.verified else None
                job_run = s.run
                flight = pool.submit(helper.request, intent)
                flight.add_done_callback(lambda _: self.wake.set())
            if self.observations.empty() and self.controls.empty():
                self.wake.wait(0.05)
        with s.store.transaction():
            s.flush(self.losses - seen_losses)
