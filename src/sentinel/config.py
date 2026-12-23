"""Shared, strict policy validation for operator and sensor processes."""

import json
from enum import StrEnum
from functools import lru_cache
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network, ip_address
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

BASE = Path(__file__).resolve().parents[2]
DEFAULT = BASE / "config/example.yaml"
PRIVATE = tuple(
    IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


class Profile(StrEnum):
    DEMO = "demo"
    REPLAY = "replay"
    OBSERVE = "observe"
    ENFORCE = "enforce"

    @property
    def live(self) -> bool:
        return self in (self.OBSERVE, self.ENFORCE)


class ConfigError(ValueError):
    pass


class Strict(BaseModel):
    model_config = ConfigDict(
        strict=True,
        extra="forbid",
        allow_inf_nan=False,
        frozen=True,
        hide_input_in_errors=True,
    )


class Rule(Strict):
    cooldown_ms: int = Field(ge=1000, le=300000)
    points: int = Field(ge=0, le=100)


class Count(Rule):
    count: int = Field(ge=2, le=1000)
    window_ms: int = Field(ge=100, le=120000)


class Rules(Strict):
    syn: Count
    icmp: Count
    scan: Count
    ssh: Count
    payload: Rule


Port = Annotated[int, Field(ge=1, le=65535)]


class Approval(Strict):
    family: Literal["ipv4", "ipv6"]
    transport: Literal["TCP"]
    bind: str
    port: Port

    @model_validator(mode="after")
    def binding(self) -> Self:
        ip = ip_address(self.bind)
        if self.family != f"ipv{ip.version}" or str(ip) != self.bind:
            raise ConfigError("Listener address must match family and be canonical")
        return self


class Policy(Strict):
    block_at: int = Field(ge=75, le=100)
    ban_seconds: int = Field(ge=10, le=3600)
    decay_seconds: int = Field(ge=10, le=600)
    decay_points: int = Field(ge=1, le=100)
    repeat_points: int = Field(ge=0, le=100)
    repeat_window_seconds: int = Field(ge=1, le=900)
    inspect_payload: bool
    review_tcp_ports: list[Port]
    approved_listeners: list[Approval]

    @field_validator("review_tcp_ports")
    @classmethod
    def unique(cls, ports: list[int]) -> list[int]:
        return sorted(set(ports))


class Live(Strict):
    interface: str | None = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")
    local_ipv4: list[str] = Field(max_length=32)
    management_cidrs: list[str] = Field(max_length=64)
    allowed_sources: list[str] = Field(max_length=64)
    enforcement_scope: list[str] = Field(max_length=1)

    @model_validator(mode="after")
    def valid(self) -> Self:
        for value in self.local_ipv4:
            addr = IPv4Address(value)
            if invalid(addr):
                raise ConfigError("Use a unicast host address")
        for value in self.management_cidrs + self.allowed_sources:
            if IPv4Network(value).prefixlen == 0:
                raise ConfigError("Use explicit protection networks")
        for value in self.enforcement_scope:
            net = IPv4Network(value)
            if not 24 <= net.prefixlen <= 30 or not any(
                net.subnet_of(n) for n in PRIVATE
            ):
                raise ConfigError(
                    "Enforcement requires one isolated RFC1918 /24 to /30"
                )
        return self

    def in_scope(self, ip: str) -> bool:
        return any(IPv4Address(ip) in IPv4Network(c) for c in self.enforcement_scope)

    def protected(self, ip: str) -> bool:
        addr = IPv4Address(ip)
        if invalid(addr) or ip in self.local_ipv4:
            return True
        if any(
            addr in IPv4Network(c) for c in self.management_cidrs + self.allowed_sources
        ):
            return True
        return any(
            addr in (net.network_address, net.broadcast_address)
            for net in map(IPv4Network, self.enforcement_scope)
        )


def invalid(addr: IPv4Address) -> bool:
    return (
        addr.is_multicast
        or addr.is_reserved
        or addr.is_loopback
        or addr.is_unspecified
        or addr.is_link_local
        or addr.packed[0] == 0
    )


class Storage(Strict):
    retention_days: int = Field(ge=1, le=30)


class Config(Strict):
    live: Live
    rules: Rules
    policy: Policy
    storage: Storage

    @property
    def digest(self) -> str:
        return sha256(
            json.dumps(self.model_dump(), sort_keys=True).encode()
        ).hexdigest()

    def editable(self) -> dict:
        return {
            "rules": self.rules.model_dump(),
            "policy": self.policy.model_dump(include={"ban_seconds", "block_at"}),
        }

    def tune(self, patch: dict) -> Self:
        data = self.model_dump()

        def merge(target: dict, allowed: dict, values: dict):
            if type(values) is not dict or not values or values.keys() - allowed.keys():
                raise ConfigError("Unknown, empty or read-only policy field")
            for key, value in values.items():
                if isinstance(allowed[key], dict):
                    merge(target[key], allowed[key], value)
                else:
                    target[key] = value

        merge(data, self.editable(), patch)
        return type(self).model_validate(data)


class UniqueSafe(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ConfigError("Aliases are not supported")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(key) for key, _ in node.value]
        if not all(isinstance(k, str) for k in keys) or len(set(keys)) != len(keys):
            raise ConfigError("Expected unique text keys")
        return super().construct_mapping(node, deep=deep)


def read(text: str) -> Config:
    if len(text) > 65536:
        raise ConfigError("Config too large")
    try:
        return Config.model_validate(yaml.load(text, Loader=UniqueSafe))
    except (yaml.YAMLError, RecursionError) as exc:
        raise ConfigError("Invalid YAML") from exc


def load_config(path: Path = DEFAULT) -> Config:
    return read(path.read_text())


@lru_cache(maxsize=1)
def defaults() -> Config:
    return config_for(Profile.DEMO, load_config())


def config_for(profile: Profile, base: Config, inspect: bool = False) -> Config:
    data = base.model_dump()
    live = base.live
    if not profile.live:
        data["live"] = dict(
            interface=None,
            local_ipv4=[],
            management_cidrs=[],
            allowed_sources=[],
            enforcement_scope=[],
        )
        data["policy"]["inspect_payload"] = profile == Profile.DEMO or inspect
    elif not live.interface or live.interface == "lo" or not live.local_ipv4:
        raise ConfigError("Explicit non-loopback interface and local IPv4 required")
    elif profile == Profile.ENFORCE:
        if not live.management_cidrs or not live.enforcement_scope:
            raise ConfigError(
                "An isolated network and management exclusions are required"
            )
        if not all(live.in_scope(x) for x in live.local_ipv4):
            raise ConfigError("Use lab addresses inside the isolated network")
        if not any(
            not live.protected(str(x))
            for x in IPv4Network(live.enforcement_scope[0]).hosts()
        ):
            raise ConfigError("No eligible peer in scope")
    return Config.model_validate(data)
