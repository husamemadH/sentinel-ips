from collections import Counter
from decimal import Decimal

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from sentinel.engine import Engine
from sentinel.fixtures import scenarios
from sentinel.observations import packet, replay, validated

LOCAL = "192.0.2.1"
REMOTE = "192.0.2.10"
DEST = {LOCAL}


def frame(transport, src=REMOTE, dst=LOCAL):
    return (
        Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")
        / IP(src=src, dst=dst)
        / transport
    )


def test_replay(tmp_path):
    path = tmp_path / "sample.pcap"
    frames = []
    for i in range(15):
        pkt = frame(TCP(flags="S", dport=8000 + i))
        pkt.time = Decimal("100") + Decimal(i) / 10
        frames.append(pkt)
    wrpcap(str(path), frames)
    a, b = Engine(), Engine()
    for t, o in scenarios()["scan"]:
        a.ingest(t, o)
    for t, o in replay(path, DEST, False, Counter()):
        b.ingest(t, o)
    assert [(f["ms"], f["score"], f["rule"], f["status"]) for f in b.findings] == [
        (f["ms"], f["score"], f["rule"], f["status"]) for f in a.findings
    ]
    assert b.packets == 15
    frames[1].time = Decimal("99.2")
    wrpcap(str(path), frames)
    counters = Counter()
    assert (
        list(replay(path, DEST, False, counters))[1][0] == 0
        and counters["regressions"] == 1
    )
    path.write_bytes(path.read_bytes()[:-1])
    with pytest.raises(ValueError):
        list(replay(path, DEST, False, Counter()))
    path.write_bytes(b"")
    with pytest.raises(ValueError):
        list(replay(path, DEST, False, Counter()))


def test_redaction():
    token = b"Authorization: fabricated-canary\r\napi_key=invented"
    for transport, expected in [
        (TCP(dport=80), True),
        (UDP(dport=514), True),
        (TCP(dport=443), False),
    ]:
        p = frame(transport / token)
        for inspect in (False, True):
            event = packet(p, DEST, inspect, Counter())
            assert bool(event["labels"]) == (inspect and expected)
            assert "fabricated-canary" not in repr(event) and "invented" not in repr(
                event
            )
            assert event["dst"] == LOCAL
    with pytest.raises(ValueError):
        validated(dict(event, raw="unsafe"))


def test_outer_only():
    counts = Counter()
    p = frame(ICMP(type=3) / IP() / TCP(flags="S"))
    o = packet(p, DEST, False, counts)
    assert o["protocol"] == "ICMP" and not o["syn"]
    p[IP].flags = "MF"
    assert packet(p, DEST, False, counts) is None
    for p in (
        frame(TCP(), src=LOCAL),
        frame(UDP(), dst=REMOTE),
        frame(TCP(), src="224.0.0.1"),
    ):
        assert packet(p, DEST, False, counts) is None
    assert counts["fragmented"] == 1
