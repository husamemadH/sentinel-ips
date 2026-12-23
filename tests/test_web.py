import uuid

from fastapi.testclient import TestClient

from sentinel.__main__ import ORIGIN, create_app


def test_http(tmp_path):
    path = tmp_path / "db"
    with TestClient(create_app(path, "demo"), base_url=ORIGIN) as c:
        api = "/api/v1/"
        assert c.get(api + "snapshot").status_code == 401
        assert c.post(api + "session", json={"code": "demo"}).status_code == 403
        c.headers.update({"origin": ORIGIN})
        csrf = c.post(api + "session", json={"code": "demo"}).json()["csrf"]
        assert c.post(api + "session", json={"code": "demo"}).status_code == 401
        assert c.post(api + "demo/advance", json={"ms": 1}).status_code == 403
        run = c.get(api + "snapshot").json()["run_id"]
        c.headers.update(
            {
                "x-csrf-token": csrf,
                "x-run-id": run,
                "idempotency-key": str(uuid.uuid4()),
            }
        )
        for _ in range(2):
            assert c.post(api + "demo/advance", json={"ms": 1}).json()["ms"] == 1
        assert c.post(api + "demo/advance", json={"ms": 2}).status_code == 409
        c.headers["idempotency-key"] = str(uuid.uuid4())
        assert c.post(api + "demo/deny", json={"ip": "192.0.2.254"}).status_code == 403
        assert (
            c.post(api + "demo/deny", json={"ip": "192.0.2.10"}).json()["sources"][0][
                "score"
            ]
            == 100
        )
    with TestClient(create_app(path, "restart"), base_url=ORIGIN) as c:
        c.headers.update({"origin": ORIGIN})
        c.post(api + "session", json={"code": "restart"})
        assert c.get(api + "snapshot").json()["sources"][0]["deny"]
