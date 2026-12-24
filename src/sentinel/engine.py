"""Deterministic policy evaluator. All time comes from the caller.

State transitions go to an outbox, drained by the coordinator before any I/O.
Only a verified helper snapshot can change live membership.
"""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from ipaddress import IPv4Address, ip_address
from typing import Any

from .config import Config, Profile, defaults, invalid
from .observations import journal as journal
from .observations import labels as labels

type Row = dict[str, Any]


def severity(score: int, threshold: int) -> str:
    if score >= threshold:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


@dataclass
class Source:
    points: int = 0
    decay: int = 0
    last_seen: int = 0
    windows: dict[str, deque[int]] = field(default_factory=lambda: defaultdict(deque))
    ports: dict[int, int] = field(default_factory=dict)
    last: dict[str, int] = field(default_factory=dict)
    cooldown: dict[str, int] = field(default_factory=dict)
    ledger: deque[Row] = field(default_factory=lambda: deque(maxlen=50))
    older_balance: int = 0


class Engine:
    def __init__(
        self,
        config: Config | None = None,
        profile: Profile = Profile.DEMO,
        revision: int = 1,
    ):
        self.profile = profile
        self.config = config or defaults()
        self.policy = self.config.policy
        self.rules = self.config.rules
        self.revision = revision
        self.sources: dict[str, Source] = {}
        self.ms = self.packets = self.drops = self.lost = self.total = (
            self.wire_bytes
        ) = 0
        self.findings: deque[Row] = deque(maxlen=500)
        self.actions: deque[Row] = deque(maxlen=500)
        self.feed: deque[Row] = deque(maxlen=200)
        self.series: dict[int, int] = defaultdict(int)
        self.metrics: dict[int, Counter] = defaultdict(Counter)
        self.distribution: Counter = Counter()
        self.cursors: dict[str, bool] = {}
        self.services: list[Row] = []
        self.visibility = "unavailable"
        self.last_poll: int | None = None
        self.deny: set[str] = set()
        self.confirmed: set[str] = set()
        self.seen: set[str] = set()
        self.bans: dict[str, int] = {}
        self.recommendations: dict[tuple[str, str], int] = {}
        self.origins: dict[tuple[str, str], Row] = {}
        self.pending: dict[tuple[str, str], Row] = {}
        self.verified = profile != Profile.ENFORCE
        self.kernel_drops: int | None = None
        self.protected = (
            {"192.0.2.1", "192.0.2.254"}
            if profile == Profile.DEMO
            else set(self.config.live.local_ipv4)
        )
        self.effects: list[tuple[str, Row]] = []
        self.next_cleanup = 1000
        self.eviction_second = -1
        self.eviction_candidates: deque[str] = deque()
        self.next_decay = 2**63
        self.next_end = 2**63
        self.sequence = 0
        self.original_ms: int | None = None

    def drain(self) -> list[tuple[str, Row]]:
        batch, self.effects = self.effects, []
        return batch

    def configure(self, cfg: Config, revision: int):
        for rule in self.rules.__class__.model_fields:
            if getattr(self.rules, rule) != getattr(cfg.rules, rule):
                for s in self.sources.values():
                    s.windows.pop(rule, None)
                    if rule == "scan":
                        s.ports.clear()
        self.config, self.rules, self.policy, self.revision = (
            cfg,
            cfg.rules,
            cfg.policy,
            revision,
        )

    def score(self, ip: str) -> int:
        if ip in self.deny:
            return 100
        return self.sources[ip].points if ip in self.sources else 0

    def blocked(self, ip: str) -> bool:
        return self.verified and (ip in self.confirmed or ip in self.bans)

    def exempt(self, ip: str) -> bool:
        return ip in self.protected or self.config.live.protected(ip)

    def change(self, ip: str, s: Source, reason: str, amount: int) -> Row:
        before = s.points
        s.points = max(0, min(100, before + amount))
        change = dict(
            ms=self.ms,
            reason=reason,
            delta=s.points - before,
            before=before,
            score=s.points,
            src=ip,
        )
        if len(s.ledger) == s.ledger.maxlen:
            s.older_balance += s.ledger[0]["delta"]
        s.ledger.append(change)
        if amount > 0:
            s.decay = self.ms + self.policy.decay_seconds * 1000
            self.next_decay = min(self.next_decay, s.decay)
        return change

    def advance(self, t: int):
        if t < self.ms:
            raise ValueError("clock regression")
        self.ms = t
        if t >= self.next_end and not self.profile.live:
            for ip, end in list(self.bans.items()):
                if t >= end:
                    self.release(ip, "EXPIRED", end)
            self.next_end = min(self.bans.values(), default=2**63)
        if t >= self.next_decay:
            self.next_decay = 2**63
            for ip, s in self.sources.items():
                if s.points and t >= s.decay:
                    step = self.policy.decay_seconds * 1000
                    n = 1 + (t - s.decay) // step
                    self.effects.append(
                        (
                            "score",
                            self.change(ip, s, "DECAY", -self.policy.decay_points * n),
                        )
                    )
                    s.decay += n * step
                if s.points:
                    self.next_decay = min(self.next_decay, s.decay)
        if t >= self.next_cleanup:
            self.next_cleanup = (t // 1000 + 1) * 1000
            for key, until in list(self.recommendations.items()):
                if until <= t:
                    self.recommendations.pop(key)
            for sec in list(self.series):
                if sec < t // 1000 - 59:
                    self.series.pop(sec)
            for addr, state in list(self.sources.items()):
                if t - state.last_seen >= 900000 and self.evictable(addr, state):
                    self.sources.pop(addr)

    def evictable(self, ip: str, s: Source) -> bool:
        return (
            not s.points
            and ip not in self.deny
            and ip not in self.bans
            and ip not in self.confirmed
            and not any((ip, k) in self.pending for k in ("temporary", "deny"))
            and self.ms - s.last_seen
            >= max(
                [
                    getattr(self.rules, k).window_ms
                    for k in ("syn", "icmp", "scan", "ssh")
                ]
                + [
                    self.policy.repeat_window_seconds * 1000,
                    *[v - s.last_seen for v in s.cooldown.values()],
                ]
            )
        )

    def make_room(self) -> bool:
        """Scan at most once a second when admission is under pressure."""
        if self.ms // 1000 != self.eviction_second:
            self.eviction_second = self.ms // 1000
            self.eviction_candidates = deque(
                key
                for key, source in self.sources.items()
                if self.evictable(key, source)
            )
        while self.eviction_candidates:
            ip = self.eviction_candidates.popleft()
            s = self.sources.get(ip)
            if s is not None and self.evictable(ip, s):
                self.sources.pop(ip)
                return True
        return False

    def release(
        self, ip: str, status: str = "RELEASED", at: int | None = None, log: bool = True
    ):
        self.bans.pop(ip, None)
        origin = self.origins.pop((ip, "temporary"), None)
        if ip in self.sources:
            self.sources[ip].windows.clear()
            self.sources[ip].ports.clear()
        if log:
            self.transition(
                origin, ip, status, "TIMER" if status == "EXPIRED" else "MANUAL", at
            )

    def transition(
        self,
        decision: Row | None,
        ip: str,
        status: str,
        reason: str,
        at: int | None = None,
    ):
        action = dict(
            ms=self.ms if at is None else at,
            src=ip,
            status=status,
            reason=reason,
            decision_id=decision.get("decision_id") if decision else None,
        )
        if action["decision_id"] and status in ("APPLIED", "UNKNOWN", "FAILED"):
            for i, finding in enumerate(self.findings):
                if finding.get("decision_id") == action["decision_id"] and finding[
                    "status"
                ] in ("PENDING", "UNKNOWN"):
                    self.findings[i] = dict(finding, status=status)
        self.actions.append(action)
        self.effects.append(("transition", dict(decision=decision, action=action)))

    def finding(self, ip: str | None, rule: str, evidence: Row, status: str) -> Row:
        self.total += 1
        self.distribution[rule] += 1
        self.metrics[self.ms // 1000]["findings"] += 1
        score = self.score(ip) if ip else 0
        row = dict(
            id=self.total,
            original_ms=self.original_ms,
            ms=self.ms,
            src=ip,
            rule=rule,
            score=score,
            severity=severity(score, self.policy.block_at) if ip else "medium",
            evidence=evidence,
            status=status,
            revision=self.revision,
        )
        self.findings.append(row)
        return row

    def inventory(self, o: Row):
        previous = {(r["bind"], r["port"]): r for r in self.services}
        current: dict[tuple[str, int], Row] = {}
        self.visibility = o.get("visibility", "full")
        self.last_poll = self.ms
        approved = {(a.bind, a.port) for a in self.policy.approved_listeners}
        for row in o["rows"]:
            addr = ip_address(row["bind"])
            key = (str(addr), row["port"])
            if key in current:
                continue
            old = previous.pop(key, None)
            warning = (
                key[1] in self.policy.review_tcp_ports
                and not addr.is_loopback
                and key not in approved
            )
            scope = (
                "loopback"
                if addr.is_loopback
                else "wildcard"
                if addr.is_unspecified
                else "specific"
            )
            current[key] = dict(
                row,
                family=f"ipv{addr.version}",
                transport="TCP",
                scope=scope,
                approved=key in approved,
                warning=warning,
                stale=False,
                first_ms=old["first_ms"] if old else self.ms,
                last_ms=self.ms,
            )
            if warning and old is None:
                item = self.finding(
                    None,
                    "SERVICE",
                    dict(bind=key[0], port=key[1], scope=scope),
                    "ALERTED",
                )
                self.effects.append(("finding", item))
        if not o.get("complete", True):
            for key, row in previous.items():
                if len(current) < 4096:
                    current[key] = dict(row, stale=True)
        self.services = list(current.values())
        self.effects.append(("inventory", dict(rows=self.services, ms=self.ms)))

    def manual(self, op: str, ip: str, reason: str, ttl: int | None = None) -> Row:
        if op not in ("block", "release", "deny", "remove"):
            raise ValueError("Unknown operation")
        addr = IPv4Address(ip)
        if self.exempt(ip) or invalid(addr):
            raise PermissionError("Protected address")
        if self.profile == Profile.ENFORCE and not self.config.live.in_scope(ip):
            raise PermissionError("Outside isolated lab")
        if self.profile == Profile.REPLAY:
            raise PermissionError("Replay is read-only")
        if op == "block" and (type(ttl) is not int or not 10 <= ttl <= 3600):
            raise ValueError("Invalid lifetime")
        origin = "temporary" if op in ("block", "release") else "deny"
        if (ip, origin) in self.pending:
            raise ValueError("Operation pending")
        if self.profile == Profile.ENFORCE and not self.verified:
            raise ValueError("Membership unknown")
        if op == "block" and ip in self.bans:
            raise ValueError("Temporary block already active")
        if op == "release" and ip not in self.bans:
            raise ValueError("No active temporary block")
        if op == "remove" and ip not in self.deny and ip not in self.confirmed:
            raise ValueError("Address not listed")
        if op == "deny" and len(self.deny) >= 1024 and ip not in self.deny:
            raise ValueError("Blacklist full")
        if op == "block" and len(self.bans) >= 1024:
            raise ValueError("Block set full")
        before = self.score(ip)
        if op == "deny":
            self.deny.add(ip)
        if op == "remove":
            self.deny.discard(ip)
        return self.decide(
            ip,
            op,
            "BLACKLIST" if op in ("deny", "remove") else "MANUAL",
            before,
            {},
            [],
            ttl,
            reason,
        )

    def decide(
        self,
        ip: str,
        op: str,
        reason: str,
        before: int,
        hits: Row,
        changes: list[Row],
        ttl: int | None = None,
        note: str = "",
    ) -> Row:
        t = self.ms
        key = (ip, "temporary" if op in ("block", "release") else "deny")
        end = t + ttl * 1000 if ttl else None
        if self.exempt(ip):
            status = "EXEMPT"
        elif op == "alert":
            status = "ALERTED"
        elif self.profile == Profile.OBSERVE or (
            self.profile == Profile.ENFORCE and not self.config.live.in_scope(ip)
        ):
            token = (ip, reason)
            status = "WOULD_BLOCK"
            if not note and token in self.recommendations:
                status = "LOGGED"
            elif op in ("block", "deny"):
                self.recommendations[token] = (
                    t + (ttl or self.policy.ban_seconds) * 1000
                )
            elif op == "remove":
                self.recommendations.pop((ip, "BLACKLIST"), None)
                status = "RELEASED"
        elif key in self.pending:
            status = "LOGGED"
        elif (
            op == "block"
            and len(self.bans) + sum(k[1] == "temporary" for k in self.pending) >= 1024
        ):
            status = "FAILED"
        elif self.profile == Profile.ENFORCE:
            # An offline helper received no request. Reserve UNKNOWN for an
            # actual submission whose result could not be verified.
            status = "PENDING" if self.verified else "FAILED"
        else:
            status = "SIMULATED" if op in ("block", "deny") else "RELEASED"
            if op == "block" and end is not None:
                self.bans[ip] = end
                self.next_end = min(self.next_end, end)
            elif op == "deny":
                self.confirmed.add(ip)
            elif op == "remove":
                self.confirmed.discard(ip)
                self.origins.pop(key, None)
            elif op == "release":
                self.release(ip, log=False)
        d = dict(
            ms=t,
            src=ip,
            status=status,
            reason=reason,
            rules=[r.upper() for r in hits],
            before=before,
            score=self.score(ip),
            threshold=self.policy.block_at,
            revision=self.revision,
            op=op,
            ttl=ttl,
            end=end,
            note=note,
        )
        if status == "PENDING":
            self.pending[key] = d
        if status == "SIMULATED":
            self.origins[key] = d
        if op != "alert" and status != "LOGGED":
            self.actions.append(d)
        findings = [
            self.finding(ip, k.upper(), details, status) for k, details in hits.items()
        ]
        self.effects.append(
            ("decision", dict(decision=d, findings=findings, changes=changes))
        )
        return d

    def uncertain(self, sent: Row | None = None):
        if self.verified and sent:
            self.transition(sent, sent["src"], "UNKNOWN", "READBACK_UNAVAILABLE")
        self.verified = False
        self.kernel_drops = None

    def reconcile(
        self, state: Row, completed: Row | None = None, recovery: bool = False
    ):
        """Adopt verified membership. Never extend kernel timers from local policy."""
        now = self.ms
        actual = set(state["deny"])
        temporary = {ip: now + ttl for ip, ttl in state["temporary"].items()}
        self.verified = True
        self.kernel_drops = state["drops"]
        for key, d in list(self.pending.items()):
            if d is not completed and not recovery:
                continue
            ip, origin = key
            exists = ip in (temporary if origin == "temporary" else actual)
            wanted = d["op"] in ("block", "deny")
            status = (
                ("APPLIED" if wanted else "RELEASED") if exists == wanted else "FAILED"
            )
            self.transition(d, ip, status, "READBACK")
            if exists and wanted:
                self.origins[key] = d
            self.pending.pop(key)
        for ip in self.bans.keys() - temporary.keys():
            explicit = (
                completed is not None
                and completed["src"] == ip
                and completed["op"] == "release"
            )
            self.release(
                ip,
                "EXPIRED" if now >= self.bans[ip] - 250 else "RELEASED",
                log=not explicit,
            )
        for ip in self.confirmed - actual:
            self.origins.pop((ip, "deny"), None)
        self.bans, self.confirmed = temporary, actual

    def ingest(self, t: int, o: Row):
        self.advance(t)
        self.sequence += 1
        self.original_ms = o.get("original_ms")
        kind = o["kind"]
        if kind == "listeners":
            if o.get("simulated"):
                for row in o["rows"]:
                    addr = ip_address(row["bind"])
                    approved = {
                        (a.bind, a.port) for a in self.policy.approved_listeners
                    }
                    if (
                        row["port"] in self.policy.review_tcp_ports
                        and not addr.is_loopback
                        and (str(addr), row["port"]) not in approved
                    ):
                        item = self.finding(
                            None,
                            "SERVICE",
                            {
                                "bind": row["bind"],
                                "port": row["port"],
                                "scope": "wildcard"
                                if addr.is_unspecified
                                else "specific",
                                "input": "simulated",
                            },
                            "ALERTED",
                        )
                        self.effects.append(("finding", item))
                return
            self.inventory(o)
            return
        ip = str(IPv4Address(o["src"]))
        if kind == "deny":
            self.manual("deny", ip, "Demo blacklist")
            return
        if kind == "packet" and not o.get("simulated"):
            self.packets += 1
            sec = t // 1000
            self.series[sec] += 1
            self.metrics[sec]["packets"] += 1
            size = o.get("wire_bytes", 0)
            self.wire_bytes += size
            self.metrics[sec]["wire_bytes"] += size
            if self.series[sec] <= 20:
                self.feed.append(
                    dict(
                        ms=t,
                        src=ip,
                        dst=o.get("dst"),
                        protocol=o["protocol"],
                        port=o.get("port"),
                        wire_bytes=size,
                    )
                )
        if ip in self.deny and ip not in self.seen:
            if self.profile == Profile.OBSERVE:
                status = "WOULD_BLOCK"
            elif self.profile == Profile.ENFORCE:
                # A separate temporary ban does not confirm this deny.
                status = (
                    "APPLIED" if self.verified and ip in self.confirmed else "UNKNOWN"
                )
            else:
                status = "SIMULATED"
            self.effects.append(("finding", self.finding(ip, "DENY", {}, status)))
            self.seen.add(ip)
        if self.blocked(ip):
            if not self.profile.live and kind == "packet":
                self.drops += 1
                self.metrics[t // 1000]["simulated_drops"] += 1
            return
        if ip not in self.sources and len(self.sources) >= 4096:
            if not self.make_room():
                self.lost += 1
                return
        if ip not in self.sources:
            self.sources[ip] = Source()
        s = self.sources[ip]
        s.last_seen = t
        hits: Row = {}

        def count(name: str):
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
            if (self.policy.inspect_payload or o.get("simulated")) and o.get("labels"):
                hits["payload"] = dict(labels=o["labels"], port=o["port"])
        fired = {k: v for k, v in hits.items() if t >= s.cooldown.get(k, 0)}
        if not fired:
            return
        if o.get("simulated"):
            for evidence in fired.values():
                evidence["input"] = "simulated"
        before = self.score(ip)
        repeat = any(
            k in s.last and t - s.last[k] <= self.policy.repeat_window_seconds * 1000
            for k in fired
        )
        changes = []
        for k in fired:
            rule = getattr(self.rules, k)
            s.last[k] = t
            s.cooldown[k] = t + rule.cooldown_ms
            changes.append(self.change(ip, s, k.upper(), rule.points))
        if repeat:
            changes.append(self.change(ip, s, "REPEAT", self.policy.repeat_points))
        override = bool(fired.keys() & {"syn", "icmp"})
        block = override or s.points >= self.policy.block_at
        reason = (
            "FLOOD_OVERRIDE"
            if override
            else "SCORE_THRESHOLD"
            if block
            else "INDICATOR"
        )
        self.decide(
            ip,
            "block" if block else "alert",
            reason,
            before,
            fired,
            changes,
            self.policy.ban_seconds if block else None,
        )
