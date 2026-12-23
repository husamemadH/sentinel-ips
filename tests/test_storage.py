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


def test_malformed_legacy_history_rolls_back_migration(tmp_path):
    path = tmp_path / "legacy.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(
            "CREATE TABLE history(run TEXT,id INT,body TEXT);"
            "CREATE TABLE deny(ip TEXT PRIMARY KEY);"
            "INSERT INTO history VALUES('demo',1,'broken');"
        )
    with pytest.raises(ValueError):
        Store(path, Profile.DEMO)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 0
        assert db.execute("SELECT body FROM history").fetchall() == [("broken",)]
        assert not db.execute(
            "SELECT name FROM sqlite_master WHERE name='settings'"
        ).fetchall()


def test_pagination_across_controlled_reset(tmp_path):
    path = tmp_path / "audit.db"
    with Store(path, Profile.DEMO) as store:
        with store.transaction():
            store.start(defaults())
            for ms in range(6):
                store.audit(ms, "test", IP, "LOGGED")
        reader = Reader(path)
        first = reader.audit(store.run, limit=3)
        with store.transaction():
            store.audit(7, "test", IP, "LOGGED")
        second = reader.audit(store.run, before_id=first["next_before_id"], limit=3)
        assert [row["elapsed_ms"] for row in first["items"] + second["items"]] == [
            5,
            4,
            3,
            2,
            1,
            0,
        ]
        previous = store.run
        with store.transaction():
            store.start(defaults(), reset=True)
        assert not reader.audit(previous)["items"]
        assert len(reader.audit(store.run)["items"]) == 1
