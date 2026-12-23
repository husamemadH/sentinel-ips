import json
import sqlite3
from contextlib import closing

import pytest

from sentinel.config import Profile, defaults
from sentinel.engine import Engine
from sentinel.fixtures import IP, scenarios
from sentinel.storage import Reader, Store


def test_upgrade_and_reopen(tmp_path):
    path = tmp_path / "demo.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(
            "create table deny(ip text primary key);create table history(run text,id int,body text);"
        )
        db.execute("insert into deny values(?)", (IP,))
        db.execute(
            "insert into history values(?,?,?)",
            (
                "legacy",
                1,
                json.dumps(
                    dict(
                        ms=30,
                        src=IP,
                        rule="SYN",
                        score=60,
                        evidence={},
                        status="SIMULATED",
                    )
                ),
            ),
        )
        db.commit()
    with Store(path, Profile.DEMO) as store:
        with store.transaction():
            store.start(defaults())
        assert IP in store.denied()
        assert Reader(path).findings("legacy")["items"][0]["score"] == 60
        with pytest.raises(RuntimeError):
            with Store(path, Profile.DEMO):
                pass
    with pytest.raises(ValueError):
        with Store(path, Profile.REPLAY):
            pass


def test_transactions_and_filters(tmp_path):
    path = tmp_path / "state.db"
    with Store(path, Profile.DEMO) as store:
        with store.transaction():
            store.start(defaults())
        e = Engine()
        for t, o in scenarios()["correlated"]:
            e.ingest(t, o)
        with store.transaction():
            store.flush(e)
        view = Reader(path)
        a = view.findings(store.run, limit=2)
        assert a["next_before_id"] and len(a["items"]) == 2
        b = view.findings(store.run, before_id=a["next_before_id"])
        assert len(b["items"]) == 1
        assert len(view.findings(store.run, from_ms=6000, to_ms=7000)["items"]) == 1
        f = view.findings(store.run, rule="PAYLOAD")["items"][0]
        details = view.detail(store.run, f["id"])
        assert details["decision"]["reason"] == "SCORE_THRESHOLD"
        assert details["score_changes"][0]["delta"] == 25
        e.advance(607000)
        with store.transaction():
            store.flush(e)
        assert view.detail(store.run, f["id"])["actions"][-1]["status"] == "EXPIRED"
        with pytest.raises(ValueError):
            with store.transaction():
                store.db.execute("delete from findings")
                raise ValueError("abort")
        assert len(view.findings(store.run)["items"]) == 3
        assert b"invented-fixture" not in b"".join(
            p.read_bytes() for p in tmp_path.glob("state.db*")
        )
