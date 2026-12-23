"""Single-writer audit log, bounded retention and independent read snapshots."""

import csv
import fcntl
import io
import json
import os
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .config import Config, Profile
from .engine import Engine, Row, severity


def wall_ms() -> int:
    return time.time_ns() // 1_000_000


def stamp(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat(
        timespec="milliseconds"
    )


def encode(data) -> str:
    return json.dumps(data, separators=(",", ":"), allow_nan=False)


class Store:
    def __init__(self, path: Path, profile: Profile):
        self.path, self.profile = path, profile
        self.run = ""
        self.start_ms = 0
        self.last_second = -1
        self.last_sweep = 0
        self.lock = os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.lock)
            raise RuntimeError("Profile is already running") from None
        try:
            os.fchmod(self.lock, 0o600)
            self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.migrate()
        except Exception:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        if hasattr(self, "db"):
            self.db.close()
        os.close(self.lock)

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def migrate(self):
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version > 1:
            raise ValueError("Database is newer than this application")
        if version == 0:
            old = {
                x[0]
                for x in self.db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if old and (old != {"history", "deny"} or self.profile != Profile.DEMO):
                raise ValueError("Unrecognized database")
            with self.transaction():
                for sql in (
                    Path(__file__).with_name("schema.sql").read_text().split(";")
                ):
                    if sql.strip():
                        self.db.execute(sql)
                self.db.execute("INSERT INTO identity VALUES(?)", (self.profile,))
                if old:
                    self.db.execute(
                        "INSERT INTO blacklist SELECT ip,'Imported',?,1,1,'SIMULATED' FROM deny",
                        (wall_ms(),),
                    )
                    for legacy in self.db.execute(
                        "SELECT run,body FROM history ORDER BY rowid"
                    ):
                        self.run = legacy["run"]
                        self.db.execute(
                            "INSERT OR IGNORE INTO runs VALUES(?,?,?,?,?,?)",
                            (
                                self.run,
                                self.profile,
                                wall_ms(),
                                wall_ms(),
                                "legacy",
                                "upgrade",
                            ),
                        )
                        value = json.loads(legacy["body"])
                        self.finding(
                            dict(
                                value, severity=severity(value["score"], 75), revision=1
                            )
                        )
                    self.db.execute("DROP TABLE history")
                    self.db.execute("DROP TABLE deny")
                self.db.execute("PRAGMA user_version=1")
        if (
            self.db.execute("SELECT profile FROM identity").fetchone()[0]
            != self.profile
        ):
            raise ValueError("Profile mismatch")

    def start(self, base: Config, reset: bool = False) -> tuple[Config, int]:
        if reset:
            if self.profile != Profile.DEMO:
                raise PermissionError
            for table in ("runs", "blacklist", "settings"):
                self.db.execute(f"DELETE FROM {table}")
        self.run = str(uuid.uuid4())
        self.start_ms = wall_ms()
        self.last_second = -1
        latest = self.db.execute(
            "SELECT * FROM settings ORDER BY revision DESC LIMIT 1"
        ).fetchone()
        config = base
        revision = 1
        if latest:
            revision = latest["revision"]
            saved = json.loads(latest["effective_json"])
            for_admin = saved["overrides"]
            if for_admin:
                config = base.tune(for_admin)
            if config.digest != latest["hash"]:
                revision += 1
                self.save_config(config, revision, for_admin)
        else:
            self.save_config(base, revision, {})
        self.db.execute(
            "UPDATE runs SET end_utc_ms=?,end_reason='interrupted' WHERE end_utc_ms IS NULL",
            (self.start_ms,),
        )
        self.db.execute(
            "INSERT INTO runs(id,profile,start_utc_ms,config_hash) VALUES(?,?,?,?)",
            (self.run, self.profile, self.start_ms, config.digest),
        )
        self.audit(0, "start", self.profile, "READY")
        return config, revision

    def finish(self):
        self.db.execute(
            "UPDATE runs SET end_utc_ms=?,end_reason='shutdown' WHERE id=?",
            (wall_ms(), self.run),
        )

    def save_config(self, config: Config, revision: int, overrides: Row):
        self.db.execute(
            "INSERT INTO settings VALUES(?,?,?,?)",
            (
                revision,
                encode(dict(config=config.model_dump(), overrides=overrides)),
                config.digest,
                wall_ms(),
            ),
        )

    def denied(self) -> dict[str, Row]:
        return {
            r["ip"]: dict(r)
            for r in self.db.execute("SELECT * FROM blacklist WHERE desired=1")
        }

    def outstanding(self) -> list[Row]:
        return [
            dict(
                decision_id=r["id"],
                src=r["src"],
                op=r["requested_action"],
                request_id=r["request_id"],
                reason=r["reason"],
                ms=0,
            )
            for r in self.db.execute(
                "SELECT * FROM decisions WHERE result IN ('PENDING','UNKNOWN') ORDER BY id"
            )
        ]

    def command(self, key: str, signature: str) -> tuple[int, Row] | None:
        existing = self.db.execute(
            "SELECT * FROM commands WHERE request_id=?", (key,)
        ).fetchone()
        if existing is None:
            return None
        if existing["request_hash"] != signature:
            raise ValueError("Conflicting command ID")
        return existing["status"], json.loads(existing["response_json"])

    def remember(self, key: str, signature: str, code: int, response: Row):
        self.db.execute(
            "INSERT INTO commands VALUES(?,?,?,?,?)",
            (key, self.run, signature, encode(response), code),
        )

    def audit(
        self,
        ms: int,
        operation: str,
        target: str | None,
        result: str,
        request_id: str | None = None,
        actor: str = "engine",
    ):
        self.db.execute(
            "INSERT INTO audit(run_id,elapsed_ms,actor,operation,target,request_id,sanitized_result) VALUES(?,?,?,?,?,?,?)",
            (self.run, ms, actor, operation, target, request_id, result),
        )

    def finding(self, f: Row, d: Row | None = None):
        evidence = f["evidence"]
        f["decision_id"] = d["decision_id"] if d else None
        f["reason"] = (
            d["reason"]
            if d
            else "BLACKLIST"
            if f["rule"] == "DENY"
            else "LISTENER_POLICY"
        )
        f["id"] = self.db.execute(
            """INSERT INTO findings(run_id,elapsed_ms,src,rule,severity,observed_count,window_ms,
        evidence_json,revision,decision_id,score,status,reason,original_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                self.run,
                f["ms"],
                f["src"],
                f["rule"],
                f["severity"],
                evidence.get("at_least"),
                evidence.get("window_ms"),
                encode(evidence),
                f["revision"],
                f["decision_id"],
                f["score"],
                f["status"],
                f["reason"],
                f.get("original_ms"),
            ),
        ).lastrowid

    def score(self, c: Row, decision_id: int | None = None):
        self.db.execute(
            "INSERT INTO score_changes(run_id,elapsed_ms,src,reason,delta,before,after,decision_id) VALUES(?,?,?,?,?,?,?,?)",
            (
                self.run,
                c["ms"],
                c["src"],
                c["reason"],
                c["delta"],
                c["before"],
                c["score"],
                decision_id,
            ),
        )

    def action(self, d: Row | None, a: Row):
        if not d:
            # Adopted kernel timers may outlive the deciding process.
            self.audit(a["ms"], "membership", a["src"], a["status"])
            return
        result = a["status"]
        verified = (
            wall_ms()
            if self.profile == Profile.ENFORCE
            and a is not d
            and result in ("APPLIED", "RELEASED", "EXPIRED", "FAILED")
            else None
        )
        a["decision_id"] = d["decision_id"]
        self.db.execute(
            "INSERT INTO actions(decision_id,elapsed_ms,status,reason_code,verified_utc_ms,expires_utc_ms) VALUES(?,?,?,?,?,?)",
            (
                d["decision_id"],
                a["ms"],
                result,
                a["reason"],
                verified,
                d.get("expires_utc_ms"),
            ),
        )
        self.db.execute(
            "UPDATE decisions SET result=? WHERE id=?", (result, d["decision_id"])
        )
        if a is not d and result in ("APPLIED", "UNKNOWN", "FAILED"):
            self.db.execute(
                "UPDATE findings SET status=? WHERE decision_id=? AND status IN ('PENDING','UNKNOWN')",
                (result, d["decision_id"]),
            )
        if d["op"] in ("deny", "remove"):
            self.db.execute(
                "UPDATE blacklist SET sync_status=? WHERE ip=?", (result, d["src"])
            )
        self.audit(a["ms"], d["op"], d["src"], result, d["request_id"])

    def decision(self, group: Row):
        d = group["decision"]
        key = d.setdefault("request_id", str(uuid.uuid4()))
        d["expires_utc_ms"] = self.start_ms + d["end"] if d["end"] is not None else None
        d["decision_id"] = self.db.execute(
            """INSERT INTO decisions(run_id,elapsed_ms,src,reasons_json,reason,
        before_score,after_score,threshold,revision,requested_action,result,request_id,expires_utc_ms,note)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                self.run,
                d["ms"],
                d["src"],
                encode(d["rules"]),
                d["reason"],
                d["before"],
                d["score"],
                d["threshold"],
                d["revision"],
                d["op"],
                d["status"],
                key,
                d["expires_utc_ms"],
                d["note"],
            ),
        ).lastrowid
        if d["op"] in ("deny", "remove"):
            self.db.execute(
                """INSERT INTO blacklist VALUES(?,?,?,?,1,?) ON CONFLICT(ip) DO UPDATE SET
            reason=excluded.reason,created_utc_ms=excluded.created_utc_ms,desired=excluded.desired,
            revision=blacklist.revision+1,sync_status=excluded.sync_status""",
                (d["src"], d["note"], wall_ms(), int(d["op"] == "deny"), d["status"]),
            )
        for f in group["findings"]:
            self.finding(f, d)
        for c in group["changes"]:
            self.score(c, d["decision_id"])
        self.action(d, d)

    def flush(
        self, e: Engine, queue_losses: int = 0, coverage: str = "ok"
    ) -> list[Row]:
        intents = []
        for kind, item in e.drain():
            if kind == "decision":
                self.decision(item)
                if item["decision"]["status"] == "PENDING":
                    intents.append(item["decision"])
            elif kind == "score":
                self.score(item)
            elif kind == "transition":
                self.action(item["decision"], item["action"])
            elif kind == "finding":
                self.finding(item)
            elif kind == "inventory":
                self.db.execute(
                    "UPDATE services SET status='resolved' WHERE run_id=?", (self.run,)
                )
                self.db.executemany(
                    "INSERT OR REPLACE INTO services VALUES(?,?,?,?,?,?,?)",
                    [
                        (
                            self.run,
                            f"{s['family']}/{s['bind']}/{s['port']}",
                            s["first_ms"],
                            s["last_ms"],
                            "stale" if s["stale"] else "open",
                            s["warning"],
                            s.get("process"),
                        )
                        for s in item["rows"]
                    ],
                )
        current = e.ms // 1000
        if current > self.last_second:
            # Long virtual jumps are compressed to a minute of visible empty buckets.
            # Event-bearing buckets are always retained.
            for sec in range(max(self.last_second + 1, current - 59), current + 1):
                e.metrics[sec]
            self.last_second = current
        if queue_losses:
            e.metrics[current]["queue_losses"] += queue_losses
        if coverage == "gap":
            e.metrics[current]
        self.db.executemany(
            """INSERT INTO metrics VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(run_id,second) DO UPDATE SET packets=packets+excluded.packets,wire_bytes=wire_bytes+excluded.wire_bytes,
            findings=findings+excluded.findings,queue_losses=queue_losses+excluded.queue_losses,
            simulated_drops=simulated_drops+excluded.simulated_drops,kernel_drops=excluded.kernel_drops,
            coverage=CASE WHEN metrics.coverage='gap' THEN 'gap' ELSE excluded.coverage END""",
            [
                (
                    self.run,
                    sec,
                    v["packets"],
                    v["wire_bytes"],
                    v["findings"],
                    v["queue_losses"],
                    v["simulated_drops"],
                    e.kernel_drops,
                    coverage,
                )
                for sec, v in e.metrics.items()
            ],
        )
        e.metrics.clear()
        return intents

    def sweep(self, days: int):
        now = wall_ms()
        if now - self.last_sweep < 3600000:
            return
        self.last_sweep = now
        cutoff = now - 86400000 * days
        if self.profile.live and self.run and cutoff > self.start_ms:
            # An always-on collector may have no completed runs for weeks.
            # Do not apply wall-clock ageing to the virtual demonstration clock.
            elapsed = cutoff - self.start_ms
            self.db.execute(
                """DELETE FROM decisions WHERE id IN (
                   SELECT id FROM decisions WHERE run_id=? AND elapsed_ms<?
                   AND result NOT IN ('PENDING','UNKNOWN') AND coalesce(expires_utc_ms,0)<=?
                   LIMIT 4096)""",
                (self.run, elapsed, now),
            )
            # Deleting a decision cascades to its actions, findings and credits.
            # Standalone rows have their own retention timestamp.
            for table, clock, before, condition in (
                ("findings", "elapsed_ms", elapsed, "decision_id IS NULL"),
                ("score_changes", "elapsed_ms", elapsed, "decision_id IS NULL"),
                ("services", "last_ms", elapsed, "status='resolved'"),
                ("metrics", "second", elapsed // 1000, "1"),
                (
                    "audit",
                    "elapsed_ms",
                    elapsed,
                    "NOT EXISTS (SELECT 1 FROM decisions d WHERE d.request_id=audit.request_id AND d.result IN ('PENDING','UNKNOWN'))",
                ),
            ):
                self.db.execute(
                    f"""DELETE FROM {table} WHERE rowid IN (
                    SELECT rowid FROM {table} WHERE run_id=? AND {clock}<? AND {condition}
                    LIMIT 4096)""",
                    (self.run, before),
                )
        self.db.execute(
            """DELETE FROM runs WHERE id IN (SELECT id FROM runs WHERE end_utc_ms<? AND id NOT IN
        (SELECT run_id FROM decisions WHERE result IN ('PENDING','UNKNOWN') OR expires_utc_ms>?) LIMIT 16)""",
            (cutoff, now),
        )
        self.db.execute(
            "DELETE FROM blacklist WHERE desired=0 AND created_utc_ms<? AND sync_status NOT IN ('UNKNOWN','PENDING')",
            (cutoff,),
        )
        self.db.execute(
            "DELETE FROM settings WHERE changed_utc_ms<? AND revision<(SELECT max(revision) FROM settings)",
            (cutoff,),
        )


class Reader:
    def __init__(self, path: Path):
        self.path = path

    @contextmanager
    def connection(self):
        with closing(
            sqlite3.connect(
                self.path.resolve().as_uri() + "?mode=ro",
                uri=True,
                check_same_thread=False,
            )
        ) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            yield db

    @staticmethod
    def select(run: str, filters: Row) -> tuple[str, list]:
        conditions = ["run_id=?"]
        args = [run]
        for field, clause in (
            ("src", "src=?"),
            ("rule", "rule=?"),
            ("severity", "severity=?"),
            ("from_ms", "elapsed_ms>=?"),
            ("to_ms", "elapsed_ms<?"),
            ("before_id", "id<?"),
        ):
            if filters.get(field) is not None:
                conditions.append(clause)
                args.append(filters[field])
        return " AND ".join(conditions), args

    @staticmethod
    def finding(r) -> Row:
        return dict(
            id=r["id"],
            ms=r["elapsed_ms"],
            src=r["src"],
            rule=r["rule"],
            severity=r["severity"],
            score=r["score"],
            evidence=json.loads(r["evidence_json"]),
            status=r["status"],
            revision=r["revision"],
            decision_id=r["decision_id"],
            reason=r["reason"],
            original_ms=r["original_ms"],
        )

    def findings(self, run: str, limit: int = 50, **filters) -> Row:
        where, args = self.select(run, filters)
        with self.connection() as db:
            items = [
                self.finding(r)
                for r in db.execute(
                    f"SELECT * FROM findings WHERE {where} ORDER BY id DESC LIMIT ?",
                    [*args, limit + 1],
                )
            ]
        return dict(
            items=items[:limit],
            next_before_id=items[limit - 1]["id"] if len(items) > limit else None,
        )

    def detail(self, run: str, item_id: int) -> Row | None:
        with self.connection() as db:
            row = db.execute(
                "SELECT * FROM findings WHERE run_id=? AND id=?", (run, item_id)
            ).fetchone()
            if row is None:
                return None
            args = (row["decision_id"],)
            d = db.execute("SELECT * FROM decisions WHERE id=?", args).fetchone()
            return dict(
                finding=self.finding(row),
                decision=dict(d) if d else None,
                actions=[
                    dict(r)
                    for r in db.execute(
                        "SELECT * FROM actions WHERE decision_id=? ORDER BY id", args
                    )
                ],
                score_changes=[
                    dict(r)
                    for r in db.execute(
                        "SELECT * FROM score_changes WHERE decision_id=? ORDER BY id",
                        args,
                    )
                ],
            )

    def audit(self, run: str, before_id: int | None = None, limit: int = 50) -> Row:
        where, args = self.select(run, dict(before_id=before_id))
        with self.connection() as db:
            rows = [
                dict(r)
                for r in db.execute(
                    f"SELECT * FROM audit WHERE {where} ORDER BY id DESC LIMIT ?",
                    [*args, limit + 1],
                )
            ]
        return dict(
            items=rows[:limit],
            next_before_id=rows[limit - 1]["id"] if len(rows) > limit else None,
        )

    def export(self, run: str, **filters):
        where, args = self.select(run, filters)

        def line(*values):
            stream = io.StringIO()
            csv.writer(stream, quoting=csv.QUOTE_ALL).writerow(
                "'" + v
                if isinstance(v, str) and v.lstrip().startswith(("=", "-", "+", "@"))
                else v
                for v in values
            )
            return stream.getvalue()

        with self.connection() as db:
            context = db.execute(
                "SELECT start_utc_ms,profile FROM runs WHERE id=?", (run,)
            ).fetchone()
            yield line(
                "time_utc",
                "profile",
                "src",
                "rule",
                "severity",
                "score_after",
                "reason_code",
                "action",
                "evidence_summary",
            )
            for r in db.execute(
                f"SELECT * FROM findings WHERE {where} ORDER BY id DESC", args
            ):
                yield line(
                    stamp(context[0] + r["elapsed_ms"]),
                    context[1],
                    r["src"],
                    r["rule"],
                    r["severity"],
                    r["score"],
                    r["reason"],
                    r["status"],
                    r["evidence_json"],
                )
