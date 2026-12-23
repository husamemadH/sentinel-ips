"""Boundary evidence for the detection and resource contracts."""

import pytest

from sentinel.config import defaults
from sentinel.engine import Engine
from sentinel.fixtures import IP, packet, scenarios
from sentinel.observations import journal, labels


@pytest.mark.parametrize("rule", ["syn", "icmp", "ssh", "scan"])
def test_interleaved_exact_cooldown(rule):
    e = Engine()
    e.protected.update([IP, "192.0.2.11"])
    rows = scenarios()[rule]
    cooldown = getattr(e.rules, rule).cooldown_ms
    end = rows[-1][0]
    for i, (ms, event) in enumerate(rows):
        for ip in (IP, "192.0.2.11"):
            e.ingest(ms, dict(event, src=ip, cursor=f"{ip}-{i}"))
        if i < len(rows) - 1:
            assert not e.findings
    assert len(e.findings) == 2 and all(f["status"] == "EXEMPT" for f in e.findings)
    e.ingest(end + 1, dict(rows[-1][1], cursor="extra"))
    assert len(e.findings) == 2
    for i, (ms, event) in enumerate(rows):
        e.ingest(ms + cooldown - 1, dict(event, cursor=f"more-{i}"))
    assert len(e.findings) == 2
    e.ingest(end + cooldown, dict(rows[-1][1], cursor="fresh"))
    assert len(e.findings) == 3 and e.findings[-1]["src"] == IP
    assert e.sources[IP].ledger[-1]["reason"] == "REPEAT"
    assert e.sources["192.0.2.11"].last[rule] == end


def test_idle_expiry_and_bad_packets():
    e = Engine()
    for ms, event in scenarios()["correlated"]:
        e.ingest(ms, event)
    e.advance(607000)
    e.ingest(607001, packet(ack=True))
    assert e.drops == 1 and e.packets == 18
    e = Engine()
    for i in range(80):
        e.ingest(i, packet(syn=True))
        e.ingest(i, dict(kind="packet", src=IP, protocol="ICMP", type=0, code=0))
    assert not e.findings


def test_ledger_cap_and_decay():
    cfg = defaults().tune({"rules": {"payload": {"cooldown_ms": 1000}}})
    e = Engine(cfg)
    e.protected.add(IP)
    for i in range(70):
        e.ingest(1000 * i, scenarios()["payload"][0][1])
    source = e.sources[IP]
    assert source.points == 100
    assert len(source.ledger) == 50
    assert source.older_balance + sum(row["delta"] for row in source.ledger) == 100
    e.advance(870000)
    assert source.points == 0


def test_packet_and_source_caps():
    e = Engine()
    o = packet(ack=True)
    for i in range(4097):
        e.ingest(i, dict(o, src=f"10.0.{i // 256}.{i % 256}"))
    assert e.lost == 1 and len(e.sources) == 4096 and len(e.feed) == 100
    e.advance(310000)
    e.ingest(310001, dict(o, src="192.0.2.99"))
    assert e.lost == 1 and len(e.sources) == 4096 and "192.0.2.99" in e.sources
    e.advance(1220000)
    assert not e.sources
    e.ingest(1220000, o)
    assert len(e.series) == 1


def test_trusted_log_parser():
    meta = {
        "_SYSTEMD_UNIT": "sshd.service",
        "_COMM": "sshd-session",
        "__CURSOR": "cursor",
    }
    for msg in (
        "Accepted password for demo from 192.0.2.1 port 33100 ssh2",
        "Failed password for demo from malformed port 8080 ssh2",
        "Failed password for demo from 192.0.2.10 port 99999 ssh2",
        "authentication failure",
        None,
        [],
    ):
        assert journal(dict(meta, MESSAGE=msg)) is None
    good = dict(
        meta,
        MESSAGE="Failed password for invalid user private-user from 192.0.2.10 port 41000 ssh2",
    )
    assert journal(good)["src"] == IP and "private-user" not in repr(journal(good))
    assert not journal(dict(good, _COMM="untrusted"))
    assert not journal(dict(good, _SYSTEMD_UNIT="other.service"))


def test_marker_combinations():
    assert labels(b"-----BEGIN EC PRIVATE KEY-----") == ["KEY_MARKER"]
    assert not labels(b"password=  \r\napi_key= &foo=bar")
    assert not labels(b"\x16\x03\x03\x00password=demo")


def test_approved_listener():
    data = defaults().model_dump()
    data["policy"]["approved_listeners"] = [
        dict(family="ipv4", transport="TCP", bind="0.0.0.0", port=23)
    ]
    e = Engine(type(defaults()).model_validate(data))
    e.ingest(0, scenarios()["services"][0][1])
    assert e.services[0]["approved"] and not e.findings


def test_full_source_table_scans_once_per_second(monkeypatch):
    e = Engine()
    obs = packet(ack=True)
    for i in range(4096):
        e.ingest(0, dict(obs, src=f"10.0.{i // 256}.{i % 256}"))
    calls = 0

    def checked(ip, source):
        nonlocal calls
        calls += 1
        return False

    monkeypatch.setattr(e, "evictable", checked)
    for stamp in range(1000):
        e.ingest(stamp, obs)
    assert calls == 4096 and e.lost == 1000
