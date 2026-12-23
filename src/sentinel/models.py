"""Public HTTP DTOs. Generated TypeScript interfaces are derived from these models."""

from ipaddress import IPv4Address
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .config import Config, Profile, Strict


class Login(Strict):
    code: str = Field(max_length=256)


class SessionInfo(BaseModel):
    csrf: str
    run_id: str
    profile: Profile


class DemoCommand(Strict):
    scenario: str | None = None
    speed: Literal[1, 5, 20] | None = None
    ms: int | None = Field(default=None, ge=1, le=3600000)
    ip: str | None = None
    confirm: bool | None = None

    @field_validator("speed", mode="before")
    @classmethod
    def reject_boolean(cls, value):
        if type(value) is not int:
            raise ValueError("Expected playback speed")
        return value

    def for_operation(self, op: str) -> dict:
        required = {
            "start": {"scenario"},
            "pause": set(),
            "resume": set(),
            "reset": {"confirm"},
            "advance": {"ms"},
            "deny": {"ip"},
            "remove": {"ip"},
            "release": {"ip"},
        }
        if op not in required:
            raise ValueError("Unknown demonstration action")
        body = self.model_dump(exclude_none=True)
        if not required[op] <= body.keys() or self.model_fields_set - (
            required[op] | ({"speed"} if op == "start" else set())
        ):
            raise ValueError("Unexpected or missing fields")
        return body


class Deny(Strict):
    ip: str
    reason: str = Field(min_length=1, max_length=120)

    @field_validator("ip")
    @classmethod
    def address(cls, value: str) -> str:
        return str(IPv4Address(value))

    @field_validator("reason")
    @classmethod
    def printable(cls, value: str) -> str:
        if not value.isprintable() or not value.strip():
            raise ValueError("Use a printable reason")
        return value.strip()


class Ban(Deny):
    ttl_seconds: int = Field(ge=10, le=3600)


class Receipt(BaseModel):
    request_id: str
    decision_id: int
    status: str


class Change(Strict):
    revision: int = Field(ge=1)
    changes: dict[str, Any]


class Editable(BaseModel):
    rules: dict[str, dict[str, int]]
    policy: dict[str, int]


class Settings(BaseModel):
    effective: Config
    revision: int
    editable_fields: Editable
    defaults: Editable
    hash: str


class Finding(BaseModel):
    id: int
    ms: int
    rule: str
    src: str | None
    score: int
    evidence: dict[str, Any]
    status: str
    severity: str
    reason: str
    revision: int
    decision_id: int | None
    original_ms: int | None = None


class Ledger(BaseModel):
    ms: int
    reason: str
    delta: int
    before: int
    score: int
    src: str


class Action(BaseModel):
    ms: int
    status: str
    src: str
    reason: str
    decision_id: int | None = None
    op: str | None = None


class SourceInfo(BaseModel):
    ip: str
    src: str
    score: int
    base: int
    effective: int
    severity: str
    older_balance: int
    next_decay_ms: int | None
    last_seen_ms: int | None
    ledger: list[Ledger]
    membership: str
    end: int | None
    deny: bool


class SourceDetail(SourceInfo):
    contributions: list[Ledger]
    recent_findings: list[Finding]
    actions: list[Action]


class Service(BaseModel):
    bind: str
    port: int
    pid: int | None = None
    process: str | None = None
    scope: str
    transport: str
    family: str
    first_ms: int
    last_ms: int
    stale: bool
    approved: bool
    warning: bool


class Block(BaseModel):
    ip: str
    origin: Literal["temporary", "deny"]
    status: str
    reason: str
    started_ms: int | None
    remaining_ms: int | None
    verified_utc_ms: int | None


class Blacklist(BaseModel):
    ip: str
    desired: bool
    reason: str
    sync_status: str
    created_utc_ms: int
    revision: int


class Health(BaseModel):
    component: str
    state: str
    reason_code: str
    lost_count: int = 0
    counters: dict[str, int] = Field(default_factory=dict)


class Totals(BaseModel):
    packets: int
    wire_bytes: int
    findings: int
    blocked: int | None
    recommendations: int
    queue_losses: int
    simulated_drops: int
    kernel_drops: int | None
    degraded: int
    sources: int
    distribution: dict[str, int]


class Playback(BaseModel):
    name: str
    start_ms: int
    stop_ms: int
    paused: bool


class Point(BaseModel):
    second: int
    packets: int | None


class Sample(BaseModel):
    ms: int
    src: str
    dst: str | None
    port: int | None
    protocol: str
    wire_bytes: int


class Pending(BaseModel):
    ip: str
    origin: str
    op: str


class Snapshot(BaseModel):
    run_id: str
    seq: int
    last_seq: int
    profile: Profile
    ms: int
    elapsed_ms: int
    start_utc_ms: int
    config_hash: str
    lab: bool
    revision: int
    block_at: int
    playback: Playback
    scenario: str
    playing: bool
    pending: bool
    speed: int
    packets: int
    drops: int
    total: int
    totals: Totals
    verified: bool
    last_verified: int | None
    series: list[Point]
    findings: list[Finding]
    recent_findings: list[Finding]
    feed: list[Sample]
    actions: list[Action]
    services: list[Service]
    last_poll_ms: int | None
    visibility: str
    sources: list[SourceInfo]
    health: list[Health]
    blocks: list[Block]
    active_blocks: list[Block]
    blacklist: list[Blacklist]
    pending_actions: list[Pending]


class Audit(BaseModel):
    id: int
    run_id: str
    elapsed_ms: int
    actor: str
    operation: str
    target: str | None
    request_id: str | None
    sanitized_result: str


class FindingDetail(BaseModel):
    finding: Finding
    decision: dict[str, Any] | None
    score_changes: list[dict[str, Any]]
    actions: list[dict[str, Any]]


class ListPage[T](BaseModel):
    items: list[T]


class Page[T](ListPage[T]):
    next_before_id: int | None


class Services(ListPage[Service]):
    visibility: str
    last_poll_ms: int | None


class Filters(BaseModel):
    src: str | None = Field(default=None, max_length=15)
    rule: Literal["SYN", "ICMP", "SCAN", "SSH", "PAYLOAD", "DENY", "SERVICE"] | None = (
        None
    )
    severity: Literal["low", "medium", "high", "critical"] | None = None
    from_ms: int | None = Field(default=None, ge=0, le=2**63 - 1)
    to_ms: int | None = Field(default=None, ge=0, le=2**63 - 1)
    before_id: int | None = Field(default=None, ge=1, le=2**63 - 1)
    limit: int = Field(default=50, ge=1, le=200)

    @field_validator("src")
    @classmethod
    def ip(cls, s: str | None) -> str | None:
        return str(IPv4Address(s)) if s else None

    @model_validator(mode="after")
    def times(self):
        if (
            self.from_ms is not None
            and self.to_ms is not None
            and self.to_ms <= self.from_ms
        ):
            raise ValueError("Invalid interval")
        return self
