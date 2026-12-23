import os
import socket
import uuid
from pathlib import Path

import pytest

from sentinel.config import load_config
from sentinel.firewall import Client, Firewall, Request
from sentinel.ipc import verify_peer


def cmd(**kw):
    return Request(request_id=str(uuid.uuid4()), **kw)


def test_restricted_protocol():
    for kw in (
        dict(op="add_temp", ip="10.77.0.2"),
        dict(op="add_deny", ip="10.77.0.2", ttl_seconds=30),
        dict(op="snapshot", ip="10.77.0.2"),
        dict(op="snapshot", arg="foo"),
        dict(op="remove_temp", ip="10.77.0.2/32"),
        dict(op="raw"),
    ):
        with pytest.raises(ValueError):
            cmd(**kw)
    cfg = load_config(Path("config/lab.yaml"))
    for ip in (
        "10.77.0.1",
        "10.77.0.254",
        "10.77.0.0",
        "10.77.0.255",
        "127.0.0.1",
        "10.0.0.1",
    ):
        with pytest.raises(PermissionError):
            Firewall.allowed(cfg.live, ip)
    Firewall.allowed(cfg.live, "10.77.0.2")
    a, b = socket.socketpair()
    with a, b:
        verify_peer(a, os.getuid())
        with pytest.raises(PermissionError):
            verify_peer(a, os.getuid() + 1)


def test_bad_response():
    req = cmd(op="snapshot")
    with pytest.raises(ValueError):
        Client.decode(req, b"{}")
    with pytest.raises(ValueError):
        Client.decode(req, b'{"request_id":"wrong","status":"APPLIED"}')


def test_snapshot_detects_drift_and_preserves_counters(monkeypatch):
    from sentinel.firewall import shape

    fw = Firewall.__new__(Firewall)
    fw.live = load_config(Path("config/lab.yaml")).live
    fw.tag = "sentinel-example"
    entries = [
        {"table": {"name": "sentinel_course", "comment": fw.tag}},
        {"set": {"name": "persistent", "elem": ["10.77.0.2"]}},
        {
            "set": {
                "name": "temporary",
                "elem": [{"elem": {"val": "10.77.0.3", "expires": 6}}],
            }
        },
        {"rule": {"expr": [{"counter": {"packets": 4, "bytes": 120}}, {"drop": None}]}},
    ]
    fw.digest = shape(entries)
    monkeypatch.setattr(fw, "items", lambda: entries)
    snap = fw.snapshot()
    assert snap.drops == 4 and snap.temporary == {"10.77.0.3": 6000}
    entries[3]["rule"]["expr"][0]["counter"]["packets"] = 6
    assert fw.snapshot().drops == 6
    entries[1]["set"]["elem"] = ["10.77.0.254"]
    with pytest.raises(PermissionError):
        fw.snapshot()
    entries[1]["set"]["elem"] = []
    entries[3]["rule"]["expr"].pop()
    with pytest.raises(PermissionError):
        fw.snapshot()


def test_no_changes_after_topology_drift(monkeypatch):
    from sentinel import firewall

    live = load_config(Path("config/lab.yaml")).live
    calls = []

    def topology_data(*args):
        calls.append(args)
        if "link" in args:
            return '[{"ifname":"lo"},{"ifname":"lab0","flags":["UP"],"linkinfo":{"info_kind":"veth"}}]'
        if "route" in args:
            return '[{"dst":"default","gateway":"10.77.0.254"}]'
        pytest.fail("Preflight should stop before any other operation")

    monkeypatch.setattr(firewall, "run", topology_data)
    with pytest.raises(PermissionError):
        firewall.topology(live)
    assert len(calls) == 2 and all(args[0] == firewall.IP for args in calls)
