import csv
import uuid
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel.config import Profile, load_config
from sentinel.coordinator import Options
from sentinel.web import ORIGIN, create_app

API = "/api/v1/"


def renew(c):
    c.headers["idempotency-key"] = str(uuid.uuid4())


@contextmanager
def client(tmp_path, options=None):
    with TestClient(
        create_app(tmp_path / "api.db", "sample", options), base_url=ORIGIN
    ) as c:
        c.headers.update({"origin": ORIGIN})
        session = c.post(API + "session", json={"code": "sample"}).json()
        c.headers.update(
            {"x-run-id": session["run_id"], "x-csrf-token": session["csrf"]}
        )
        renew(c)
        yield c


def test_views(tmp_path):
    with client(tmp_path) as c:
        assert len(c.get(API + "demo").json()["scenarios"]) == 9
        for action, body in [
            ("start", {"scenario": "correlated"}),
            ("pause", {}),
            ("advance", {"ms": 8000}),
        ]:
            renew(c)
            assert c.post(API + "demo/" + action, json=body).status_code == 200
        for route in [
            "snapshot",
            "findings",
            "sources",
            "sources/192.0.2.10",
            "blocks",
            "blacklist",
            "services",
            "audit",
            "settings",
        ]:
            assert c.get(API + route).status_code == 200
        query = "?severity=critical&from_ms=6000"
        f = c.get(API + "findings" + query).json()["items"][0]
        assert (
            c.get(API + "findings/" + str(f["id"])).json()["decision"]["after_score"]
            == 90
        )
        lines = c.get(API + "reports/events.csv" + query).text.splitlines()
        assert lines[0] == (
            '"time_utc","profile","src","rule","severity","score_after",'
            '"reason_code","action","evidence_summary"'
        )
        assert len(lines) == 2 and list(csv.DictReader(lines))[0]["rule"] == f["rule"]
        assert c.get(API + "findings?limit=201").status_code == 422
        renew(c)
        assert (
            c.request("DELETE", API + "blocks/192.0.2.10", json={}).json()["status"]
            == "RELEASED"
        )
        renew(c)
        assert (
            c.post(
                API + "blocks",
                json=dict(ip="192.0.2.20", ttl_seconds=30, reason="test"),
            ).json()["status"]
            == "SIMULATED"
        )
        renew(c)
        assert (
            c.post(
                API + "blacklist", json=dict(ip="192.0.2.21", reason="review")
            ).status_code
            == 200
        )
        assert len(c.get(API + "blocks").json()["items"]) == 2
        renew(c)
        assert (
            c.request("DELETE", API + "blacklist/192.0.2.21", json={}).status_code
            == 200
        )
        renew(c)
        assert (
            c.patch(
                API + "settings",
                json=dict(revision=1, changes={"policy": {"ban_seconds": 30}}),
            ).json()["revision"]
            == 2
        )
        renew(c)
        assert (
            c.patch(
                API + "settings",
                json=dict(revision=1, changes={"policy": {"ban_seconds": 20}}),
            ).status_code
            == 409
        )
        assert (
            c.patch(
                API + "settings",
                json=dict(revision=2, changes={"live": {"interface": "lo"}}),
            ).status_code
            == 422
        )


def test_security_and_websocket(tmp_path):
    with client(tmp_path) as c:
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect(
                "ws://127.0.0.1:8765" + API + "events",
                headers={"origin": "http://example.test"},
            ):
                pass
        with c.websocket_connect(
            "ws://127.0.0.1:8765" + API + "events", headers={"origin": ORIGIN}
        ) as ws:
            assert ws.receive_json()["type"] == "ready"
            response = c.post(API + "demo/start", json={"scenario": "payload"})
            assert (
                response.status_code == 200 and "invented-fixture" not in response.text
            )
            frame = ws.receive_json()
            assert "invented-fixture" not in repr(frame) and frame["type"] == "finding"
            assert frame["seq"] == response.json()["seq"]
            assert c.request("DELETE", API + "session", json={}).status_code == 200
            with pytest.raises(WebSocketDisconnect):
                ws.receive_json()
        assert c.get(API + "snapshot").status_code == 401


def test_observe_guard(tmp_path):
    with client(
        tmp_path, Options(Profile.OBSERVE, load_config(Path("config/lab.yaml")))
    ) as c:
        assert c.post(API + "demo/reset", json=dict(confirm=True)).status_code == 403
        assert c.get(API + "demo").status_code == 403
        assert (
            c.post(
                API + "blacklist", json={"ip": "10.77.0.1", "reason": "review"}
            ).status_code
            == 403
        )
        renew(c)
        assert (
            c.post(
                API + "blacklist", json={"ip": "10.77.0.2", "reason": "review"}
            ).json()["status"]
            == "WOULD_BLOCK"
        )
        assert not c.get(API + "blocks").json()["items"]


def test_private_data_is_absent_throughout_the_pipeline(tmp_path, caplog, capsys):
    marker = "invented-fixture"
    with client(tmp_path) as c:
        with c.websocket_connect(
            "ws://127.0.0.1:8765" + API + "events", headers={"origin": ORIGIN}
        ) as ws:
            ws.receive_json()
            started = c.post(API + "demo/start", json={"scenario": "payload"})
            frame = ws.receive_json()
            assert frame["data"]["findings"][0]["evidence"]["labels"] == [
                "SENSITIVE_FIELD"
            ]
            assert marker not in repr(frame)
            assert marker not in started.text
        finding = started.json()["recent_findings"][0]
        for view in (
            "snapshot",
            "sources/192.0.2.10",
            "findings",
            "audit",
            f"findings/{finding['id']}",
            "reports/events.csv",
        ):
            response = c.get(API + view)
            assert response.is_success and marker not in response.text
        assert marker.encode() not in b"".join(
            p.read_bytes() for p in tmp_path.glob("api.db*")
        )
    assert marker not in caplog.text and marker not in repr(capsys.readouterr())


def test_demo_command_schema_and_request_size(tmp_path):
    with client(tmp_path) as c:
        for body in (
            dict(scenario="normal", speed=True),
            dict(scenario="normal", ms=10),
        ):
            renew(c)
            assert c.post(API + "demo/start", json=body).status_code == 422
        assert (
            c.post(API + "demo/start", json={"scenario": "a" * 17000}).status_code
            == 413
        )
        response = c.get(API + "snapshot")
        assert response.headers["cache-control"] == "no-store"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert not response.json()["playing"]


def test_controlled_profile_isolation(tmp_path):
    with client(tmp_path) as c:
        for reason in ("", "  ", "line\nbreak", "x" * 121):
            renew(c)
            assert (
                c.post(
                    API + "blacklist", json={"ip": "192.0.2.10", "reason": reason}
                ).status_code
                == 422
            )
        assert c.get(API + "blacklist").json()["items"] == []
        assert c.post(
            API + "blacklist", json={"ip": "192.0.2.10", "reason": "example"}
        ).is_success
        c.headers["x-run-id"] = str(uuid.uuid4())
        renew(c)
        assert c.post(API + "demo/reset", json={"confirm": True}).status_code == 409
        assert len(c.get(API + "blacklist").json()["items"]) == 1
