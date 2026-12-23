"""Restricted nftables service. The web service uses Client only.

The helper refuses ordinary host topologies. It needs a dedicated veth-only
network namespace with no gateway and an independently verified configuration.
"""

import argparse
import json
import os
import stat
import subprocess
import uuid
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator

from .config import Live, Profile, Strict, config_for, load_config
from .ipc import connect, listener, resolve_uid, verify_peer

NFT = "/usr/bin/nft"
IP = "/usr/bin/ip"
TABLE = "sentinel_course"
NAMES = {
    "add_temp": "temporary",
    "remove_temp": "temporary",
    "add_deny": "persistent",
    "remove_deny": "persistent",
}
OPERATIONS = {
    "block": "add_temp",
    "release": "remove_temp",
    "deny": "add_deny",
    "remove": "remove_deny",
}
MAX_REPLY = 256 * 1024


class Request(Strict):
    request_id: str
    op: Literal["snapshot", "add_temp", "remove_temp", "add_deny", "remove_deny"]
    ip: str | None = None
    ttl_seconds: int | None = Field(default=None, ge=10, le=3600)

    @model_validator(mode="after")
    def validate_fields(self) -> Self:
        if str(uuid.UUID(self.request_id)) != self.request_id:
            raise ValueError("Noncanonical UUID")
        expected = {"op", "request_id"}
        if self.op != "snapshot":
            expected.add("ip")
            if not self.ip or str(IPv4Address(self.ip)) != self.ip:
                raise ValueError("Individual IPv4 required")
        if self.op == "add_temp":
            expected.add("ttl_seconds")
            if self.ttl_seconds is None:
                raise ValueError("TTL required")
        if self.model_fields_set != expected:
            raise ValueError("Unexpected request fields")
        return self


class Membership(Strict):
    temporary: dict[str, int] = Field(max_length=1024)
    deny: list[str] = Field(max_length=1024)
    drops: int = Field(ge=0)

    @model_validator(mode="after")
    def valid(self) -> Self:
        for ip in [*self.temporary, *self.deny]:
            IPv4Address(ip)
        if any(not 0 <= v <= 3600000 for v in self.temporary.values()):
            raise ValueError("Invalid TTL")
        return self


class Reply(Strict):
    request_id: str
    status: Literal["APPLIED", "RELEASED", "UNKNOWN", "FAILED", "VERIFIED"]
    reason_code: str
    state: Membership | None


class Client:
    def __init__(self, path: Path, uid: int):
        self.path = path
        self.uid = uid

    @staticmethod
    def decode(request: Request, line: bytes) -> dict:
        if not line.endswith(b"\n") or len(line) > MAX_REPLY:
            raise ValueError("Incomplete reply")
        response = Reply.model_validate_json(line)
        if response.request_id != request.request_id:
            raise ValueError("Mismatched reply")
        if response.state is None or response.status in ("FAILED", "UNKNOWN"):
            raise OSError("Membership verification required")
        return response.state.model_dump()

    def request(self, intent: dict | None = None) -> dict:
        if intent is None:
            request = Request(op="snapshot", request_id=str(uuid.uuid4()))
        else:
            args = dict(
                request_id=intent["request_id"],
                op=OPERATIONS[intent["op"]],
                ip=intent["src"],
            )
            if intent["op"] == "block":
                args["ttl_seconds"] = intent["ttl"]
            request = Request(**args)
        with connect(self.path, self.uid) as sock:
            sock.sendall(request.model_dump_json(exclude_none=True).encode() + b"\n")
            with sock.makefile("rb") as stream:
                return self.decode(request, stream.readline(MAX_REPLY + 1))


def run(*args: str, data: str | None = None) -> str:
    result = subprocess.run(
        args,
        input=data,
        text=True,
        capture_output=True,
        timeout=1.5,
        check=True,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    if len(result.stdout) > 2 * 1024 * 1024:
        raise ValueError("Unexpected tool output")
    return result.stdout


def apply(batch: str):
    for flags in (["-c"], []):
        run(NFT, *flags, "-f", "-", data=batch + "\n")


def trusted_config(path: Path) -> Live:
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise PermissionError("Require a root-owned, non-writable configuration")
    return config_for(Profile.ENFORCE, load_config(path)).live


def topology(live: Live):
    """Fail closed when the isolated namespace changes."""
    if not live.interface or not live.enforcement_scope:
        raise PermissionError("Incomplete policy")
    links = json.loads(run(IP, "-j", "-d", "link", "show"))
    devices = [d for d in links if d["ifname"] != "lo"]
    if (
        len(devices) != 1
        or devices[0]["ifname"] != live.interface
        or devices[0].get("linkinfo", {}).get("info_kind") != "veth"
        or "UP" not in devices[0]["flags"]
    ):
        raise PermissionError("Require a single active lab veth")
    for family in ("-4", "-6"):
        routes = json.loads(run(IP, "-j", family, "route", "show", "table", "all"))
        for route in routes:
            if (
                route.get("dst") == "default"
                or "gateway" in route
                or "nexthops" in route
            ):
                raise PermissionError("Lab must have no external route")
            if (
                family == "-4"
                and route.get("type", "unicast") == "unicast"
                and route.get("dst") not in live.enforcement_scope
            ):
                raise PermissionError("Unexpected IPv4 route")
    addresses = json.loads(run(IP, "-j", "-4", "addr", "show", "dev", live.interface))
    actual = {addr["local"] for item in addresses for addr in item["addr_info"]}
    if actual != set(live.local_ipv4):
        raise PermissionError("Address drift")


def shape(items: list) -> str:
    # Hash the static nft JSON, excluding only mutable membership and counters.
    static = []
    for obj in items:
        if "metainfo" in obj:
            continue
        kind, info = next(iter(obj.items()))
        info = {k: v for k, v in info.items() if k not in ("handle", "elem", "count")}
        if kind == "rule":
            info["expr"] = [
                {"counter": True} if "counter" in x else x for x in info["expr"]
            ]
        static.append({kind: info})
    return sha256(json.dumps(static, sort_keys=True).encode()).hexdigest()


class Firewall:
    def __init__(self, config: Path, seal: Path, create: bool = True):
        self.path = config
        self.live = trusted_config(config)
        self.seal = seal
        topology(self.live)
        self.tag = (
            "sentinel-v1-"
            + sha256(self.live.model_dump_json().encode()).hexdigest()[:16]
        )
        if self.exists():
            if (
                not seal.is_file()
                or seal.is_symlink()
                or seal.stat().st_uid != os.getuid()
                or seal.stat().st_mode & 0o022
            ):
                raise PermissionError("Missing trusted deployment seal")
            self.digest = seal.read_text()
            self.snapshot()
        elif create:
            apply(self.rules())
            self.digest = shape(self.items())
            temp = seal.with_suffix(".new")
            with temp.open("x") as f:
                f.write(self.digest)
            temp.replace(seal)
            self.snapshot()
        else:
            raise FileNotFoundError("Table not installed")

    def rules(self) -> str:
        live = self.live
        network = IPv4Network(live.enforcement_scope[0])
        protected = [str(ip) for ip in network if live.protected(str(ip))]
        match = (
            f'iifname "{live.interface}" ip daddr {{ {", ".join(live.local_ipv4)} }}'
        )
        return "\n".join(
            [
                f'create table inet {TABLE} {{ comment "{self.tag}"; }}',
                f"add set inet {TABLE} temporary {{ type ipv4_addr; flags timeout; size 1024; }}",
                f"add set inet {TABLE} persistent {{ type ipv4_addr; size 1024; }}",
                f"add chain inet {TABLE} inbound {{ type filter hook input priority -5; policy accept; }}",
                f"add rule inet {TABLE} inbound {match} ip saddr {{ {', '.join(protected)} }} return",
                f"add rule inet {TABLE} inbound {match} ip saddr @persistent counter drop",
                f"add rule inet {TABLE} inbound {match} ip saddr @temporary counter drop",
            ]
        )

    def exists(self) -> bool:
        entries = json.loads(run(NFT, "-j", "list", "tables"))["nftables"]
        return any(
            x.get("table", {}).get("name") == TABLE and x["table"]["family"] == "inet"
            for x in entries
        )

    def items(self) -> list:
        return json.loads(run(NFT, "-j", "list", "table", "inet", TABLE))["nftables"]

    @staticmethod
    def allowed(live: Live, ip: str):
        if not live.in_scope(ip) or live.protected(ip):
            raise PermissionError("Ineligible lab address")

    def snapshot(self) -> Membership:
        entries = self.items()
        if shape(entries) != self.digest or not any(
            x.get("table", {}).get("comment") == self.tag for x in entries
        ):
            raise PermissionError("Table identity or structure changed")
        temporary = {}
        deny = []
        drops = 0
        for item in entries:
            if "rule" in item:
                for expr in item["rule"]["expr"]:
                    drops += expr.get("counter", {}).get("packets", 0)
            if "set" in item:
                for elem in item["set"].get("elem", []):
                    detail = elem["elem"] if isinstance(elem, dict) else {"val": elem}
                    ip = detail["val"]
                    self.allowed(self.live, ip)
                    if item["set"]["name"] == "temporary":
                        temporary[ip] = int(detail["expires"]) * 1000
                    else:
                        deny.append(ip)
        return Membership(temporary=temporary, deny=deny, drops=drops)

    def cleanup(self, confirm: bool):
        self.snapshot()
        if confirm:
            apply(f"delete table inet {TABLE}")
            if self.exists():
                raise RuntimeError("Removal failed")
            self.seal.unlink()

    def execute(self, req: Request) -> Reply:
        if trusted_config(self.path) != self.live:
            raise PermissionError("Policy changed")
        topology(self.live)
        state = self.snapshot()
        if req.op == "snapshot":
            return Reply(
                request_id=req.request_id,
                status="VERIFIED",
                reason_code="READBACK",
                state=state,
            )
        if not req.ip:
            raise ValueError("Missing IP")
        self.allowed(self.live, req.ip)
        name = NAMES[req.op]
        present = req.op.startswith("add_")

        def exists(s: Membership) -> bool:
            return req.ip in (s.temporary if name == "temporary" else s.deny)

        if exists(state) != present:
            suffix = f" timeout {req.ttl_seconds}s" if req.ttl_seconds else ""
            verb = "add" if present else "delete"
            apply(f"{verb} element inet {TABLE} {name} {{ {req.ip}{suffix} }}")
            state = self.snapshot()
        if exists(state) != present:
            raise OSError("Membership mismatch")
        return Reply(
            request_id=req.request_id,
            status="APPLIED" if present else "RELEASED",
            reason_code="READBACK",
            state=state,
        )


def serve(firewall: Firewall, path: Path, uid: int):
    cache: dict[str, tuple[Request, Reply]] = {}
    with listener(path) as server:
        while True:
            conn, _ = server.accept()
            with conn:
                try:
                    verify_peer(conn, uid)
                    conn.settimeout(2)
                    with conn.makefile("rb") as stream:
                        line = stream.readline(4097)
                    if len(line) > 4096 or not line.endswith(b"\n"):
                        continue
                    req = Request.model_validate_json(line)
                    if req.request_id in cache:
                        original, reply = cache[req.request_id]
                        if original != req:
                            continue
                    else:
                        try:
                            reply = firewall.execute(req)
                        except (
                            ValueError,
                            OSError,
                            subprocess.SubprocessError,
                            KeyError,
                        ):
                            reply = Reply(
                                request_id=req.request_id,
                                status="UNKNOWN",
                                reason_code="RECHECK_REQUIRED",
                                state=None,
                            )
                        if req.op != "snapshot":
                            cache[req.request_id] = (req, reply)
                            if len(cache) > 2048:
                                cache.pop(next(iter(cache)))
                    conn.sendall(reply.model_dump_json().encode() + b"\n")
                except (ValueError, OSError):
                    continue


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--seal", type=Path, required=True)
    parser.add_argument("--uid", type=resolve_uid, required=True)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--enable-enforcement", action="store_true")
    choice.add_argument("--cleanup", choices=("dry-run", "confirm"))
    args = parser.parse_args()
    os.umask(0o077)
    owner = args.seal.parent.stat()
    if owner.st_uid != os.getuid() or owner.st_mode & 0o022:
        raise SystemExit("Unsafe state directory")
    firewall = Firewall(args.config, args.seal, args.enable_enforcement)
    if args.cleanup:
        firewall.cleanup(args.cleanup == "confirm")
        print(
            "Removed owned table"
            if args.cleanup == "confirm"
            else "Verified owned inet sentinel_course, would remove only that table"
        )
    else:
        serve(firewall, args.socket, args.uid)


if __name__ == "__main__":
    main()
