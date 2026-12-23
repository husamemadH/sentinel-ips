import pytest

from sentinel.config import Profile, defaults
from sentinel.engine import Engine, severity
from sentinel.fixtures import IP, packet, scenarios


def test_observe_never_suppresses():
    e = Engine(profile=Profile.OBSERVE)
    for t, o in scenarios()["syn"]:
        e.ingest(t, o)
    assert not e.blocked(IP) and e.actions[-1]["status"] == "WOULD_BLOCK"
    e.manual("deny", IP, "review")
    e.ingest(1000, scenarios()["payload"][0][1])
    assert e.drops == 0 and e.sources[IP].points == 85
    assert e.score(IP) == 100 and not e.blocked(IP)
    e.manual("remove", IP, "unlist")
    assert e.score(IP) == 85


def test_incomplete_poll_keeps_stale_ipv6():
    e = Engine()
    rows = [{"bind": "::", "port": 23}, {"bind": "::1", "port": 23}]
    e.ingest(0, dict(kind="listeners", rows=rows))
    e.ingest(100, dict(kind="listeners", rows=[dict(x, pid=1) for x in rows]))
    assert len(e.findings) == 1
    e.ingest(200, dict(kind="listeners", rows=[], complete=False))
    assert all(x["stale"] for x in e.services) and len(e.services) == 2
    e.ingest(300, dict(kind="listeners", rows=[]))
    assert not e.services
    e.ingest(400, dict(kind="listeners", rows=rows))
    assert len(e.findings) == 2


def test_two_origins_and_no_renewal():
    e = Engine()
    e.manual("block", IP, "test", 10)
    e.advance(500)
    with pytest.raises(ValueError):
        e.manual("block", IP, "test", 10)
    assert e.bans[IP] == 10000
    e.manual("deny", IP, "test")
    e.advance(10000)
    assert e.blocked(IP) and IP not in e.bans
    e.manual("remove", IP, "unlist")
    assert not e.blocked(IP)
    e.ingest(10001, packet())
    assert e.drops == 0


def test_same_packet_two_hits():
    cfg = defaults().tune({"rules": {"scan": {"count": 2}, "syn": {"count": 2}}})
    e = Engine(cfg)
    for i in range(2):
        e.ingest(i, packet(80 + i, syn=True))
    assert [f["rule"] for f in e.findings] == ["SYN", "SCAN"]
    assert len(e.actions) == 1 and e.score(IP) == 90
    assert e.actions[-1]["reason"] == "FLOOD_OVERRIDE"


def test_severity():
    assert [severity(x, 75) for x in (24, 25, 49, 50, 74, 75)] == [
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
    ]
    assert severity(75, 80) == "high"


def test_idle_and_samples():
    e = Engine()
    for i in range(100):
        e.ingest(i, packet())
    assert len(e.feed) == 20 and e.packets == 100
    e.advance(901000)
    assert not e.sources


def test_settings_retain_scores_and_cooldown():
    e = Engine()
    o = scenarios()["payload"][0][1]
    e.ingest(0, o)
    e.configure(e.config.tune({"rules": {"payload": {"cooldown_ms": 1000}}}), 2)
    e.ingest(2000, o)
    assert e.score(IP) == 25
    e.ingest(30000, o)
    assert e.score(IP) == 65


def test_a_temporary_ban_cannot_verify_a_pending_blacklist_entry():
    from pathlib import Path

    from sentinel.config import load_config

    ip = "10.77.0.2"
    e = Engine(load_config(Path("config/lab.yaml")), Profile.ENFORCE)
    e.reconcile(dict(temporary={ip: 5000}, deny=[], drops=0))
    deny = e.manual("deny", ip, "Review")
    assert deny["status"] == "PENDING" and e.blocked(ip)
    e.ingest(1000, dict(packet(ack=True), src=ip, dst="10.77.0.1"))
    match = e.findings[-1]
    assert match["rule"] == "DENY" and match["status"] == "UNKNOWN"
    e.reconcile(dict(temporary={ip: 4000}, deny=[ip], drops=1), completed=deny)
    assert e.blocked(ip) and ip in e.confirmed
    assert e.actions[-1]["status"] == "APPLIED"
