"""Boundary for untrusted metadata. Byte strings never enter an observation."""

import os
import re
import stat
import struct
from collections import Counter
from collections.abc import Iterator
from decimal import Decimal
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, TypeAdapter, field_validator

from .config import Port, Strict, invalid

PortOrZero = Annotated[int, Field(ge=0, le=65535)]
Byte = Annotated[int, Field(ge=0, le=255)]
Label = Literal["AUTH_HEADER", "SENSITIVE_FIELD", "KEY_MARKER"]
LIMIT = 100 * 1024 * 1024


class Origin(Strict):
    src: str
    original_ms: int | None = Field(default=None, ge=0, le=2**63 - 1)

    @field_validator("src")
    @classmethod
    def source(cls, ip: str) -> str:
        if invalid(IPv4Address(ip)):
            raise ValueError("Invalid source")
        return ip


class Packet(Origin):
    kind: Literal["packet"]
    dst: str
    protocol: Literal["TCP", "UDP", "ICMP", "OTHER"]
    wire_bytes: int = Field(ge=0, le=2**32 - 1)
    sport: PortOrZero | None = None
    port: PortOrZero | None = None
    syn: bool = False
    ack: bool = False
    type: Byte | None = None
    code: Byte | None = None
    labels: list[Label] = Field(default_factory=list, max_length=3)

    @field_validator("dst")
    @classmethod
    def destination(cls, ip: str) -> str:
        return str(IPv4Address(ip))


class Failure(Origin):
    kind: Literal["ssh"]
    cursor: str = Field(min_length=1, max_length=1024)


class Binding(Strict):
    bind: str
    port: Port
    pid: int | None = Field(default=None, gt=0)
    process: str | None = Field(default=None, max_length=64)

    @field_validator("bind")
    @classmethod
    def address(cls, ip: str) -> str:
        return str(ip_address(ip))


class Inventory(Strict):
    kind: Literal["listeners"]
    rows: list[Binding] = Field(max_length=4096)
    complete: bool
    visibility: Literal["full", "limited", "unavailable"]


class SensorHealth(Strict):
    kind: Literal["health"]
    component: Literal["capture", "journal", "listeners"]
    state: Literal["ok", "down", "disabled", "degraded"]
    reason_code: str = Field(pattern=r"^[a-z0-9_]{1,48}$")
    lost_count: int = Field(default=0, ge=0)
    counters: dict[
        Literal["fragmented", "malformed", "unsupported", "filtered"], int
    ] = Field(default_factory=dict)


validator = TypeAdapter(
    Annotated[Packet | Failure | Inventory | SensorHealth, Field(discriminator="kind")]
)


def validated(data: dict) -> dict:
    event = validator.validate_python(data)
    if isinstance(event, Packet):
        if event.protocol in ("TCP", "UDP") and (
            event.port is None or event.sport is None
        ):
            raise ValueError("Incomplete transport header")
        if event.labels and not eligible(event.protocol, event.port):
            raise ValueError("Unexpected payload label")
    return event.model_dump()


def eligible(protocol: str, port: int | None) -> bool:
    return (protocol == "TCP" and port in (80, 8080)) or (
        protocol == "UDP" and port == 514
    )


def labels(data: bytes) -> list[str]:
    text = data[:2048]
    if any(c not in (9, 10, 13) and not 32 <= c <= 126 for c in text):
        return []
    return [
        name
        for name, pattern in (
            ("AUTH_HEADER", rb"(?im)^authorization:[ \t]*\S"),
            ("SENSITIVE_FIELD", rb"(?i)\b(?:password|api_key)[ \t]*=[ \t]*[^\s&]"),
            ("KEY_MARKER", rb"(?i)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        )
        if re.search(pattern, text)
    ]


def journal(record: dict) -> dict | None:
    if record.get("_SYSTEMD_UNIT") not in ("ssh.service", "sshd.service") or record.get(
        "_COMM"
    ) not in ("sshd", "sshd-session"):
        return None
    message = record.get("MESSAGE")
    if not isinstance(message, str) or len(message) > 8192:
        return None
    m = re.fullmatch(
        r"Failed password for .+ from ([0-9.]+) port (\d{1,5}) ssh2", message
    )
    if m and 0 < int(m[2]) <= 65535:
        try:
            return validated(
                dict(
                    kind="ssh",
                    src=m[1],
                    cursor=record.get("__CURSOR"),
                    original_ms=int(record.get("__REALTIME_TIMESTAMP", 0)) // 1000
                    or None,
                )
            )
        except (TypeError, ValueError):
            return None
    return None


def packet(
    frame, destinations: set[str], inspect: bool, counts: Counter
) -> dict | None:
    """Inspect only the outer datagram. Walk known link-layer wrappers explicitly."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import CookedLinux, CookedLinuxV2, Dot1Q, Ether

    try:
        layer = frame
        for _ in range(4):
            if isinstance(layer, (CookedLinux, CookedLinuxV2, Dot1Q, Ether)):
                layer = layer.payload
            else:
                break
        if not isinstance(layer, IP) or layer.version != 4:
            counts["unsupported"] += 1
            return None
        if (
            layer.dst not in destinations
            or layer.src in destinations
            or invalid(IPv4Address(layer.src))
        ):
            counts["filtered"] += 1
            return None
        if layer.frag or layer.flags.MF:
            counts["fragmented"] += 1
            return None
        if layer.ihl is not None and (
            layer.ihl < 5 or (layer.len is not None and layer.len < layer.ihl * 4)
        ):
            raise ValueError
        seg = layer.payload
        info = dict(
            kind="packet",
            src=layer.src,
            dst=layer.dst,
            wire_bytes=frame.wirelen or len(frame),
            original_ms=int(frame.time * 1000),
        )
        if isinstance(seg, (TCP, UDP)):
            protocol = "TCP" if isinstance(seg, TCP) else "UDP"
            info.update(protocol=protocol, sport=seg.sport, port=seg.dport)
            if isinstance(seg, TCP):
                if seg.dataofs is not None and seg.dataofs < 5:
                    raise ValueError
                info.update(syn=bool(seg.flags.S), ack=bool(seg.flags.A))
            if inspect and eligible(protocol, seg.dport):
                # Exclude link-layer padding from the application inspection window.
                size = 2048
                if layer.len and layer.ihl:
                    header = 4 * (seg.dataofs or 5) if isinstance(seg, TCP) else 8
                    size = min(size, max(0, layer.len - layer.ihl * 4 - header))
                if isinstance(seg, UDP) and seg.len is not None:
                    size = min(size, max(0, seg.len - 8))
                info["labels"] = labels(bytes(seg.payload)[:size])
        elif isinstance(seg, ICMP):
            info.update(protocol="ICMP", type=seg.type, code=seg.code)
        elif layer.proto in (1, 6, 17):
            raise ValueError
        else:
            info["protocol"] = "OTHER"
        return validated(info)
    except (
        ValueError,
        TypeError,
        AttributeError,
        OverflowError,
        IndexError,
        struct.error,
    ):
        counts["malformed"] += 1
        return None


def check_headers(stream, size: int) -> None:
    # Scapy tolerates short records, which would silently give incomplete reports.
    head = stream.read(24)
    orders = {
        b"\xd4\xc3\xb2\xa1": "<",
        b"\xa1\xb2\xc3\xd4": ">",
        b"\x4d\x3c\xb2\xa1": "<",
        b"\xa1\xb2\x3c\x4d": ">",
    }
    if len(head) != 24 or head[:4] not in orders:
        raise ValueError("Expected uncompressed classic PCAP")
    order = orders[head[:4]]
    if struct.unpack(order + "I", head[20:])[0] not in (1, 12, 101, 113, 228, 276):
        raise ValueError("Unsupported PCAP link type")
    n = 0
    while stream.tell() < size:
        n += 1
        record = stream.read(16)
        if len(record) < 16 or n > 100000:
            raise ValueError("Truncated or too many PCAP records")
        length, wire = struct.unpack(order + "II", record[8:])
        if length > wire or length > 262144 or stream.tell() + length > size:
            raise ValueError("Invalid PCAP length")
        stream.seek(length, 1)
    if not n:
        raise ValueError("Empty capture")
    stream.seek(0)


def replay(
    path: Path, destinations: set[str], inspect: bool, counts: Counter
) -> Iterator[tuple[int, dict]]:
    from scapy.layers import inet, l2  # noqa: F401 -- register link types
    from scapy.utils import PcapReader

    if not destinations or any(invalid(IPv4Address(x)) for x in destinations):
        raise ValueError("Explicit unicast destination required")
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as file:
        st = os.fstat(file.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= LIMIT:
            raise ValueError("Expected regular PCAP up to 100 MiB")
        check_headers(file, st.st_size)
        first = None
        last = 0
        with PcapReader(file) as reader:  # type: ignore[arg-type]  # Also accepts a binary stream.
            for index, frame in enumerate(reader):
                if index >= 100000:
                    raise ValueError("Too many PCAP records")
                if first is None:
                    first = Decimal(str(frame.time))
                elapsed = int((Decimal(str(frame.time)) - first) * 1000)
                if elapsed > 86400000:
                    raise ValueError("Capture duration exceeds one day")
                if elapsed < last:
                    counts["regressions"] += 1
                last = max(last, elapsed)
                observation = packet(frame, destinations, inspect, counts)
                if observation:
                    yield last, observation
