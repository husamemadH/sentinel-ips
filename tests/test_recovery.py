import sqlite3
import time
import uuid
from pathlib import Path

import pytest

from sentinel.config import Profile, load_config
from sentinel.coordinator import Conflict, Coordinator, Options, Unavailable
from sentinel.engine import Engine
from sentinel.fixtures import IP
from sentinel.storage import Store

LAB = load_config(Path("config/lab.yaml"))
PEER = "10.77.0.2"


def wait(check):
    end = time.monotonic() + 6
    while not check():
        if time.monotonic() >= end:
            pytest.fail("Recovery timed out")
        time.sleep(0.02)


class Helper:
    def __init__(self):
        self.calls = []
        self.state = dict(temporary={}, deny=[], drops=0)
        self.fail = False

    def request(self, d=None):
        if self.fail:
            raise TimeoutError
        if d:
            self.calls.append(d["op"])
            if d["op"] == "deny":
                self.state["deny"].append(d["src"])
        return self.state


def options(h):
    return Options(Profile.ENFORCE, LAB, helper=h)


def create_pending(path, op):
    with Store(path, Profile.ENFORCE) as db:
        with db.transaction():
            db.start(LAB)
            e = Engine(LAB, Profile.ENFORCE)
            e.verified = True
            d = e.manual(op, PEER, "interrupted", 10 if op == "block" else None)
            intents = db.flush(e)
            assert intents == [d] and d["status"] == "PENDING"


@pytest.mark.parametrize("present", [True, False])
def test_pending_recovery_never_recreates_temporary(tmp_path, present):
    h = Helper()
    path = tmp_path / "enforce.db"
    create_pending(path, "block")
    if present:
        h.state["temporary"][PEER] = 2000
    with Coordinator(path, options(h)) as c:
        wait(lambda: c.snapshot["verified"])
        assert bool(c.snapshot["blocks"]) == present
        assert not h.calls
        assert c.snapshot["actions"][0]["status"] == (
            "APPLIED" if present else "FAILED"
        )


def test_deny_recovery_only_after_preflight(tmp_path):
    path = tmp_path / "enforce.db"
    create_pending(path, "deny")
    h = Helper()
    h.fail = True
    with Coordinator(path, options(h)) as c:
        wait(lambda: any(x["state"] == "down" for x in c.snapshot["health"]))
        with pytest.raises(Unavailable):
            c.command(
                "deny",
                dict(ip=PEER, reason="manual"),
                c.snapshot["run_id"],
                str(uuid.uuid4()),
            )
        assert not h.calls
        h.fail = False
        wait(lambda: bool(c.snapshot["blocks"]))
        assert (
            h.calls == ["deny"]
            and c.snapshot["blacklist"][0]["sync_status"] == "APPLIED"
        )
    with Coordinator(path, options(h)) as c:
        wait(lambda: bool(c.snapshot["blocks"]))
        assert h.calls == ["deny"]


def test_unverified_helper_result(tmp_path):
    h = Helper()
    with Coordinator(tmp_path / "enforce.db", options(h)) as c:
        wait(lambda: c.snapshot["verified"])
        c.command(
            "block",
            dict(ip=PEER, ttl_seconds=15, reason="manual"),
            c.snapshot["run_id"],
            str(uuid.uuid4()),
        )
        wait(lambda: c.snapshot["actions"][0]["status"] == "FAILED")
        assert c.snapshot["blocks"] == []


def test_no_dispatch_when_writes_fail(tmp_path):
    h = Helper()
    path = tmp_path / "locked.db"
    with Coordinator(path, options(h)) as c:
        wait(lambda: c.snapshot["verified"])
        with sqlite3.connect(path) as db:
            db.execute("BEGIN IMMEDIATE")
            with pytest.raises(Unavailable):
                c.command(
                    "deny",
                    dict(ip=PEER, reason="test"),
                    c.snapshot["run_id"],
                    str(uuid.uuid4()),
                )
            wait(lambda: c.failed)
        assert not h.calls and not c.snapshot["verified"]
    with Coordinator(path, options(h)) as c:
        wait(lambda: c.snapshot["verified"])
        assert not c.snapshot["blacklist"] and not h.calls


def test_retention_and_stale_command(tmp_path):
    path = tmp_path / "demo.db"
    request = str(uuid.uuid4())
    with Coordinator(path) as c:
        old = c.snapshot["run_id"]
        c.command("deny", dict(ip=IP), old, request)
    with Coordinator(path) as c:
        with pytest.raises(Conflict):
            c.command("deny", dict(ip=IP), old, request)
    with Store(path, Profile.DEMO) as db:
        with db.transaction():
            db.db.execute("UPDATE runs SET end_utc_ms=0")
            db.sweep(1)
            assert not db.db.execute("SELECT * FROM runs").fetchall()
            assert IP in db.denied()


def test_missing_coverage_and_listener_disconnect(tmp_path, monkeypatch):
    from sentinel.coordinator import Session
    from sentinel.fixtures import scenarios
    from sentinel.sensors import inserts

    with Store(tmp_path / "observe.db", Profile.OBSERVE) as store:
        s = Session(store, Options(Profile.OBSERVE, LAB))
        now = 0
        monkeypatch.setattr(s, "now", lambda: now)
        s.observe(scenarios()["services"][0][1])
        s.observe(inserts("capture", "down", "sensor_disconnected"))
        s.observe(inserts("capture", "ok", "listening"))
        with store.transaction():
            s.flush()
        now = 1500
        s.observe(inserts("listeners", "down", "sensor_disconnected"))
        with store.transaction():
            s.flush()
        view = s.snapshot()
        assert all(row["stale"] for row in view["services"])
        assert view["visibility"] == "unavailable" and view["last_poll_ms"] == 0
        assert view["series"] == [
            dict(second=0, packets=None),
            dict(second=1, packets=0),
        ]
        assert [
            row["coverage"]
            for row in store.db.execute("SELECT * FROM metrics ORDER BY second")
        ] == ["gap", "ok"]
        now = 2100
        s.e.advance(now)
        with store.transaction():
            s.flush(3)
            s.flush()
        assert s.snapshot()["series"][-1]["packets"] is None
        assert s.snapshot()["totals"]["queue_losses"] == 3
        assert (
            store.db.execute("SELECT SUM(queue_losses) FROM metrics").fetchone()[0] == 3
        )


def test_no_request_means_no_pending_decision(tmp_path):
    from sentinel.fixtures import scenarios

    with Store(tmp_path / "enforce.db", Profile.ENFORCE) as store:
        e = Engine(LAB, Profile.ENFORCE)
        for t, obs in scenarios()["syn"]:
            e.ingest(t, dict(obs, src=PEER))
        with store.transaction():
            store.start(LAB)
            assert store.flush(e) == []
        assert not store.outstanding()
        assert e.actions[-1]["status"] == "FAILED"
        row = store.db.execute("SELECT * FROM actions").fetchone()
        assert row["verified_utc_ms"] is None


def test_implicit_release_of_adopted_timer_is_audited(tmp_path):
    with Store(tmp_path / "enforce.db", Profile.ENFORCE) as store:
        e = Engine(LAB, Profile.ENFORCE)
        e.reconcile(dict(temporary={PEER: 9000}, deny=[], drops=0))
        e.advance(10000)
        e.reconcile(dict(temporary={}, deny=[], drops=0))
        with store.transaction():
            store.start(LAB)
            store.flush(e)
        row = store.db.execute("SELECT * FROM audit ORDER BY id DESC").fetchone()
        assert row["sanitized_result"] == "EXPIRED" and row["target"] == PEER


def test_long_running_retention_preserves_inflight_actions(tmp_path, monkeypatch):
    from sentinel import storage
    from sentinel.fixtures import scenarios

    with Store(tmp_path / "enforce.db", Profile.ENFORCE) as store:
        with store.transaction():
            store.start(LAB)
            e = Engine(LAB, Profile.ENFORCE)
            e.verified = True
            for t, obs in scenarios()["scan"]:
                e.ingest(t, dict(obs, src=PEER))
            e.manual("deny", PEER, "test")
            store.flush(e)
            assert store.db.execute("SELECT count(*) FROM findings").fetchone()[0] == 1
            monkeypatch.setattr(
                storage, "wall_ms", lambda: store.start_ms + 2 * 86400000
            )
            store.sweep(1)
            assert store.db.execute("SELECT count(*) FROM findings").fetchone()[0] == 0
            assert store.db.execute("SELECT count(*) FROM metrics").fetchone()[0] == 0
            assert (
                store.db.execute("SELECT count(*) FROM score_changes").fetchone()[0]
                == 0
            )
            assert len(store.outstanding()) == 1 and PEER in store.denied()
            assert store.db.execute("SELECT count(*) FROM actions").fetchone()[0] == 1
            assert store.db.execute("PRAGMA foreign_key_check").fetchall() == []
