"""Deterministic defensive policy evaluator. No network or system access."""

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class Rule(Strict):
    cooldown_ms: int = Field(ge=1000, le=300000)
    points: int = Field(ge=0, le=100)


class Count(Rule):
    count: int = Field(ge=2, le=1000)
    window_ms: int = Field(ge=100, le=120000)


class Rules(Strict):
    syn: Count
    icmp: Count
    ssh: Count
    scan: Count
    payload: Rule


class Policy(Strict):
    block_at: int = Field(ge=75, le=100)
    ban_seconds: int = Field(ge=10, le=3600)
    decay_seconds: int = Field(ge=10, le=600)
    decay_points: int = Field(ge=1, le=100)
    repeat_points: int = Field(ge=0, le=100)
    repeat_window_seconds: int = Field(ge=1, le=900)
    inspect_payload: bool
    review_tcp_ports: list[int]
    approved_listeners: list


def defaults():
    data = yaml.safe_load(Path("config/example.yaml").read_text())
    return Rules(**data["rules"]), Policy(**data["policy"])


def labels(data):
    text = data[:2048]
    if any(c not in (9, 10, 13) and not 32 <= c <= 126 for c in text):
        return []
    return [
        name
        for name, pattern in [
            ("AUTH_HEADER", rb"(?im)^authorization:[ \t]*\S"),
            ("SENSITIVE_FIELD", rb"(?i)\b(?:password|api_key)[ \t]*=[ \t]*[^\s&]"),
            ("KEY_MARKER", rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        ]
        if re.search(pattern, text)
    ]


def journal(record):
    if record.get("_SYSTEMD_UNIT") not in ("ssh.service", "sshd.service") or record.get(
        "_COMM"
    ) not in ("sshd", "sshd-session"):
        return
    m = re.fullmatch(
        r"Failed password for .+ from ([0-9.]+) port (\d{1,5}) ssh2",
        record.get("MESSAGE", ""),
    )
    if m and 0 < int(m[2]) < 65536 and record.get("__CURSOR"):
        try:
            return dict(
                kind="ssh", src=str(IPv4Address(m[1])), cursor=record["__CURSOR"]
            )
        except ValueError:
            return


@dataclass
class Source:
    points: int = 0
    decay: int = 0
    windows: dict = field(default_factory=lambda: defaultdict(deque))
    ports: dict = field(default_factory=dict)
    last: dict = field(default_factory=dict)
    ledger: deque = field(default_factory=lambda: deque(maxlen=50))


class Engine:
    def __init__(self):
        self.rules, self.policy = defaults()
        self.sources = defaultdict(Source)
        self.ms = self.packets = self.drops = self.lost = 0
        self.findings = deque(maxlen=500)
        self.actions = deque(maxlen=500)
        self.feed = deque(maxlen=200)
        self.series = defaultdict(int)
        self.cursors = {}
        self.services = []
        self.deny = set()
        self.seen = set()
        self.bans = {}
        self.protected = {"192.0.2.1", "192.0.2.254"}
        self.total = 0

    def score(self, ip):
        return (
            100
            if ip in self.deny
            else self.sources[ip].points
            if ip in self.sources
            else 0
        )

    def blocked(self, ip):
        return ip in self.deny or ip in self.bans

    def change(self, s, reason, amount):
        before = s.points
        s.points = max(0, min(100, before + amount))
        s.ledger.append(
            dict(ms=self.ms, reason=reason, delta=s.points - before, score=s.points)
        )
        if amount > 0:
            s.decay = self.ms + self.policy.decay_seconds * 1000

    def advance(self, t):
        if t < self.ms:
            raise ValueError("clock regression")
        self.ms = t
        for ip, end in list(self.bans.items()):
            if t >= end:
                self.release(ip, "EXPIRED", end)
        for s in self.sources.values():
            if s.points and t >= s.decay:
                step = self.policy.decay_seconds * 1000
                n = 1 + (t - s.decay) // step
                self.change(s, "DECAY", -self.policy.decay_points * n)
                s.decay += n * step

    def release(self, ip, reason="RELEASED", at=None):
        self.bans.pop(ip, None)
        if ip in self.sources:
            self.sources[ip].windows.clear()
            self.sources[ip].ports.clear()
        self.actions.append(dict(ms=at or self.ms, src=ip, status=reason))

    def finding(self, ip, rule, evidence, status):
        self.total += 1
        self.findings.append(
            dict(
                id=self.total,
                ms=self.ms,
                src=ip,
                rule=rule,
                score=self.score(ip),
                evidence=evidence,
                status=status,
            )
        )

    def ingest(self, t, o):
        self.advance(t)
        kind = o["kind"]
        if kind == "listeners":
            for row in o["rows"]:
                if (
                    row not in self.services
                    and row["port"] in self.policy.review_tcp_ports
                    and not IPv4Address(row["bind"]).is_loopback
                ):
                    self.finding(None, "SERVICE", row, "ALERTED")
            self.services = o["rows"]
            return
        ip = str(IPv4Address(o["src"]))
        if kind == "deny":
            if ip in self.protected:
                raise ValueError("protected")
            self.deny.add(ip)
            self.actions.append(dict(ms=t, src=ip, status="DENIED"))
            return
        if kind == "packet":
            self.packets += 1
            self.series[t // 1000] += 1
            self.feed.append(
                dict(ms=t, src=ip, protocol=o["protocol"], port=o.get("port"))
            )
        if self.blocked(ip):
            if ip in self.deny and ip not in self.seen:
                self.finding(ip, "DENY", {}, "SIMULATED")
                self.seen.add(ip)
            self.drops += int(kind == "packet")
            return
        if ip not in self.sources and len(self.sources) >= 4096:
            self.lost += 1
            return
        s = self.sources[ip]
        hits = {}

        def count(name):
            rule = getattr(self.rules, name)
            q = s.windows[name]
            while q and q[0] <= t - rule.window_ms:
                q.popleft()
            q.append(t)
            if len(q) > rule.count:
                q.popleft()
            if len(q) == rule.count:
                hits[name] = dict(at_least=len(q), window_ms=rule.window_ms)

        if kind == "ssh":
            if o["cursor"] in self.cursors:
                return
            self.cursors[o["cursor"]] = True
            if len(self.cursors) > 4096:
                self.cursors.pop(next(iter(self.cursors)))
            count("ssh")
        if kind == "packet":
            if o["protocol"] == "TCP" and o.get("syn") and not o.get("ack"):
                count("syn")
                r = self.rules.scan
                s.ports = {k: v for k, v in s.ports.items() if v > t - r.window_ms}
                s.ports.pop(o["port"], None)
                s.ports[o["port"]] = t
                if len(s.ports) > r.count:
                    s.ports.pop(next(iter(s.ports)))
                if len(s.ports) == r.count:
                    hits["scan"] = dict(
                        ports=list(s.ports)[:15],
                        at_least=r.count,
                        window_ms=r.window_ms,
                    )
            if o["protocol"] == "ICMP" and (o.get("type"), o.get("code")) == (8, 0):
                count("icmp")
            if o.get("labels"):
                hits["payload"] = dict(labels=o["labels"], port=o["port"])
        fired = [
            k
            for k in hits
            if t - s.last.get(k, -1000000) >= getattr(self.rules, k).cooldown_ms
        ]
        if not fired:
            return
        repeat = any(
            k in s.last and t - s.last[k] <= self.policy.repeat_window_seconds * 1000
            for k in fired
        )
        for k in fired:
            s.last[k] = t
            self.change(s, k.upper(), getattr(self.rules, k).points)
        if repeat:
            self.change(s, "REPEAT", self.policy.repeat_points)
        status = "ALERTED"
        if ip in self.protected:
            status = "EXEMPT"
        elif s.points >= self.policy.block_at or set(fired) & {"syn", "icmp"}:
            status = "SIMULATED"
            self.bans[ip] = t + self.policy.ban_seconds * 1000
            self.actions.append(dict(ms=t, src=ip, status=status))
        for k in fired:
            self.finding(ip, k.upper(), hits[k], status)
