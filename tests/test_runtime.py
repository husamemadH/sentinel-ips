import time
import uuid
from pathlib import Path

import pytest

from sentinel.config import Profile, load_config
from sentinel.coordinator import Conflict, Coordinator, Options
from sentinel.fixtures import IP, scenarios


def key():
    return str(uuid.uuid4())


def wait(until):
    end = time.monotonic() + 4
    while not until():
        if time.monotonic() > end:
            pytest.fail("coordinator timeout")
        time.sleep(0.01)


class Helper:
    def __init__(self):
        self.calls = []
        self.state = dict(deny=[], temporary={}, drops=0)
        self.raise_after = False
        self.offline = False

    def request(self, d=None):
        if self.offline:
            raise OSError
        if d:
            self.calls.append(d["op"])
            if d["op"] == "deny":
                self.state["deny"].append(d["src"])
            if d["op"] == "block":
                self.state["temporary"][d["src"]] = d["ttl"] * 1000
            if self.raise_after:
                raise TimeoutError
        return self.state


def test_duplicate_reset_and_settings(tmp_path):
    path = tmp_path / "demo.db"
    with Coordinator(path) as app:
        run = app.snapshot["run_id"]
        request = key()
        cmd = {"changes": {"rules": {"scan": {"count": 9}}}, "revision": 1}
        assert app.command("settings", cmd, run, request)[1]["revision"] == 2
        with pytest.raises(Conflict):
            app.command("settings", cmd, run, key())
        assert app.command("settings", cmd, run, request)[1]["revision"] == 2
        app.command("deny", dict(ip=IP, reason="test"), run, key())
    with Coordinator(path) as app:
        assert app.snapshot["revision"] == 2
        assert IP in [s["ip"] for s in app.snapshot["sources"]]
        before = app.snapshot["run_id"]
        request = key()
        for _ in range(2):
            app.command("reset", {"confirm": True}, before, request)
        assert not app.snapshot["sources"] and app.snapshot["revision"] == 1
        with pytest.raises(Conflict):
            app.command("advance", {"ms": 3}, before, key())


def test_queue_boundaries(tmp_path):
    c = Coordinator(tmp_path / "demo.db")
    for _ in range(8194):
        c.submit({})
    assert c.observations.qsize() == 8192 and c.losses == 2


def test_timeout_and_reconciliation(tmp_path):
    helper = Helper()
    options = Options(
        profile=Profile.ENFORCE,
        config=load_config(Path("config/lab.yaml")),
        helper=helper,
    )
    with Coordinator(tmp_path / "enforce.db", options) as app:
        wait(lambda: app.snapshot["verified"])
        helper.raise_after = True
        for t, o in scenarios()["syn"]:
            app.submit(dict(o, src="10.77.0.2", dst="10.77.0.1"))
        wait(lambda: any(a["status"] == "UNKNOWN" for a in app.snapshot["actions"]))
        wait(lambda: any(a["status"] == "APPLIED" for a in app.snapshot["actions"]))
        assert app.snapshot["findings"][0]["status"] == "APPLIED"
        assert helper.calls == ["block"]
        assert app.snapshot["drops"] == 0 and app.snapshot["verified"]
        assert app.snapshot["sources"][0]["end"] is not None


def test_observe_profile(tmp_path):
    cfg = load_config(Path("config/lab.yaml"))
    with Coordinator(
        tmp_path / "observe.db", Options(profile=Profile.OBSERVE, config=cfg)
    ) as app:
        with pytest.raises(PermissionError):
            app.command("start", {"scenario": "scan"}, app.snapshot["run_id"], key())
        for _, o in scenarios()["icmp"]:
            app.submit(dict(o, src="10.77.0.2", dst="10.77.0.1"))
        wait(lambda: app.snapshot["total"] > 0)
        assert app.snapshot["findings"][0]["status"] == "WOULD_BLOCK"
        assert not app.snapshot["blocks"] and app.snapshot["drops"] == 0


@pytest.mark.parametrize(
    ("scenario", "rules", "score", "blocked"),
    [
        ("normal-traffic", [], 0, False),
        ("syn-flood", ["SYN"], 60, True),
        ("icmp-flood", ["ICMP"], 50, True),
        ("port-scan", ["SCAN"], 30, False),
        ("ssh-failures", ["SSH"], 35, False),
        ("sensitive-data", ["PAYLOAD"], 25, False),
        ("service-exposure", ["SERVICE"], 0, False),
        ("correlated-threats", ["SCAN", "SSH", "PAYLOAD"], 90, True),
        ("blacklisted-source", [], 100, True),
    ],
)
def test_all_lab_scenarios(tmp_path, scenario, rules, score, blocked):
    from sentinel.lab_control import dispatch

    helper = Helper()
    opts = Options(
        Profile.ENFORCE, load_config(Path("config/lab.yaml")), helper=helper, lab=True
    )
    with Coordinator(tmp_path / "state.db", opts) as app:
        wait(lambda: app.snapshot["verified"])
        response = dispatch(f"simulate peer-a {scenario}\n".encode(), None, lambda: app)
        assert response["scenario"] == scenario
        if scenario == "normal-traffic":
            wait(lambda: app.observations.empty())
        elif scenario == "blacklisted-source":
            wait(lambda: bool(app.snapshot["blocks"]))
        else:
            wait(lambda: len(app.snapshot["findings"]) == len(rules))
            assert set(f["rule"] for f in app.snapshot["findings"]) == set(rules)
            assert all(
                f["evidence"]["input"] == "simulated" for f in app.snapshot["findings"]
            )
            if blocked:
                wait(lambda: bool(app.snapshot["blocks"]))
        assert bool(app.snapshot["blocks"]) is blocked
        source = next(
            (x for x in app.snapshot["sources"] if x["ip"] == "10.77.0.2"), None
        )
        assert (source["score"] if source else 0) == score
        assert app.snapshot["packets"] == 0
        if scenario == "service-exposure":
            assert not app.snapshot["services"]
