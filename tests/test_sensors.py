"""Exercise Linux sensor boundaries with local metadata only."""

import json
import os
import socket
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinel import sensors
from sentinel.config import load_config
from sentinel.ipc import connect, listener


@pytest.mark.parametrize("lab", [False, True])
def test_journal_stream_mode_and_reconnect(monkeypatch, lab):
    calls = []
    seen = []
    marker = "private-demo-name"

    class Stop:
        stopped = False

        def wait(self, seconds):
            if len(calls) == 2 and seconds == 2:
                self.stopped = True
            return self.stopped

        def is_set(self):
            return self.stopped

    @contextmanager
    def fixture(args):
        calls.append(args)
        event = dict(
            _SYSTEMD_UNIT="sshd.service",
            _COMM="sshd",
            __CURSOR="example-cursor",
            MESSAGE=f"Failed password for {marker} from 192.0.2.44 port 31222 ssh2",
        )
        lines = [json.dumps(event).encode()] if len(calls) == 1 else []
        yield SimpleNamespace(stdout=lines, poll=lambda: None)

    monkeypatch.setattr(sensors, "child", fixture)
    sensors.follow(Stop(), seen.append, lab)
    assert len(calls) == 2 and "--lines=0" in calls[0]
    assert calls[1][-3:] == ["--after-cursor", "example-cursor", "--no-tail"]
    assert all(("--namespace=sentinel-course" in call) == lab for call in calls)
    failures = [item for item in seen if item["kind"] == "ssh"]
    assert len(failures) == 1 and failures[0]["src"] == "192.0.2.44"
    assert marker not in repr(seen)


def test_interface_must_own_configured_addresses(monkeypatch):
    cfg = load_config(Path("config/lab.yaml"))
    interfaces = {"lab0": [SimpleNamespace(family=socket.AF_INET, address="10.77.0.1")]}
    monkeypatch.setattr(sensors.psutil, "net_if_addrs", lambda: interfaces)
    assert sensors.addresses(cfg) == {"10.77.0.1"}
    interfaces["lab0"][0].address = "10.77.0.8"
    with pytest.raises(ValueError):
        sensors.addresses(cfg)
    interfaces.clear()
    with pytest.raises(ValueError):
        sensors.addresses(cfg)


def test_ipc_permissions_and_ownership(tmp_path):
    tmp_path.chmod(0o700)
    path = tmp_path / "test.sock"
    with listener(path) as server:
        assert path.stat().st_mode & 0o777 == 0o660
        with connect(path, os.getuid()), server.accept()[0]:
            pass
        with pytest.raises(PermissionError), connect(path, os.getuid() + 1):
            pass
        path.chmod(0o666)
        with pytest.raises(PermissionError), connect(path, os.getuid()):
            pass
    assert not path.exists()
    tmp_path.chmod(0o770)
    with pytest.raises(PermissionError), listener(path):
        pass
