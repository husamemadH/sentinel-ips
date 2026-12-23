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
