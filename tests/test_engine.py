import pytest

from sentinel.engine import Engine
from sentinel.fixtures import IP, scenarios


@pytest.mark.parametrize(
    "name,score,packets,blocked",
    [
        ("normal", 0, 100, False),
        ("syn", 60, 100, True),
        ("icmp", 50, 50, True),
        ("scan", 30, 15, False),
        ("ssh", 35, 0, False),
        ("payload", 25, 1, False),
        ("services", 0, 0, False),
        ("deny", 100, 1, True),
        ("correlated", 90, 17, True),
    ],
)
def test_oracles(name, score, packets, blocked):
    e = Engine()
    for t, event in scenarios()[name]:
        e.ingest(t, event)
    assert e.score(IP) == score
    assert e.packets == packets
    assert e.blocked(IP) == blocked
    if name == "services":
        assert len(e.findings) == 1 and not e.services
    if name == "correlated":
        assert [(f["ms"], f["score"]) for f in e.findings] == [
            (1400, 30),
            (6000, 65),
            (7000, 90),
        ]
        assert e.drops == 1
        e.advance(606999)
        assert e.blocked(IP) and e.score(IP) == 0
        e.advance(607000)
        assert not e.blocked(IP)


def test_repeat_decay_redaction():
    from sentinel.engine import labels

    event = scenarios()["payload"][0][1]
    e = Engine()
    for ms, points in [(0, 25), (29999, 25), (30000, 65)]:
        e.ingest(ms, event)
        assert e.score(IP) == points
    e.advance(90000)
    assert e.score(IP) == 55
    assert labels(b"authorization: DEMO-CANARY\npassword=fake") == [
        "AUTH_HEADER",
        "SENSITIVE_FIELD",
    ]
    assert labels(b"\x00api_key=test") == []
    assert labels(b"x" * 2048 + b" password=test") == []
    assert "invented-fixture" not in repr(e.findings)


@pytest.mark.parametrize(
    "name,window", [("syn", 1000), ("scan", 10000), ("icmp", 1000), ("ssh", 60000)]
)
def test_boundaries(name, window):
    events = scenarios()[name]
    for offset in (0, -1):
        e = Engine()
        for t, o in events[:-1]:
            e.ingest(t, o)
        assert not e.findings
        e.ingest(window + offset, events[-1][1])
        assert len(e.findings) == int(offset < 0)


def test_protected_and_bad_inputs():
    from sentinel.engine import journal
    from sentinel.fixtures import packet

    e = Engine()
    for t, o in scenarios()["syn"]:
        e.ingest(t, dict(o, src="192.0.2.254"))
    assert e.findings[0]["status"] == "EXEMPT" and not e.bans
    for t in range(500, 650):
        e.ingest(t, packet(ack=True, syn=True))
    assert len(e.findings) == 1
    assert journal({"_COMM": "incorrect", "MESSAGE": "Accepted"}) is None


def test_duplicate_cursor_and_sources():
    e = Engine()
    for t, o in scenarios()["ssh"][:4]:
        e.ingest(t, o)
        e.ingest(t, o)
        e.ingest(t, dict(o, src="192.0.2.12", cursor=o["cursor"] + "other"))
    assert not e.findings
