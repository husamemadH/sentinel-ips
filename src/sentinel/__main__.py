"""Local single-operator launcher. No live profile is selected implicitly."""

import argparse
import os
import pwd
import secrets
import signal
from contextlib import ExitStack
from pathlib import Path

import uvicorn

from .config import BASE, DEFAULT, Profile, config_for, load_config
from .coordinator import Options
from .lab import Lab
from .sensors import ROLES, Endpoint, LocalSensors, addresses
from .web import ORIGIN as ORIGIN
from .web import create_app as create_app


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel")
    p.add_argument("profile", choices=list(Profile), default=Profile.DEMO, nargs="?")
    p.add_argument("--config", type=Path, default=DEFAULT)
    p.add_argument(
        "--state", type=Path, default=Path.home() / ".local/state/sentinel-course"
    )
    p.add_argument(
        "--code-file", type=Path, help="Write a private login code for a local service"
    )
    p.add_argument("--file", type=Path, help="Classic PCAP for offline replay")
    p.add_argument(
        "--dest",
        action="append",
        default=[],
        help="Replay destination IPv4, repeatable",
    )
    p.add_argument(
        "--inspect", action="store_true", help="Opt into replay payload labels"
    )
    p.add_argument(
        "--enable-enforcement",
        action="store_true",
        help="Require the verified lab firewall helper",
    )
    p.add_argument(
        "--lab",
        action="store_true",
        help="Use a disposable veth pair and firewall inside new namespaces",
    )
    p.add_argument(
        "--deployed",
        action="store_true",
        help="Use dedicated systemd sensor accounts and sockets",
    )
    return p


def deployed_sensors() -> tuple[Endpoint, ...]:
    return tuple(
        Endpoint(
            role,
            Path(f"/run/sentinel-{role}/events.sock"),
            pwd.getpwnam(f"sentinel-{role}").pw_uid,
        )
        for role in ROLES
    )


def configure(args, stack: ExitStack) -> tuple[Options, Lab | None]:
    profile = Profile(args.profile)
    if args.enable_enforcement != (profile == Profile.ENFORCE):
        raise ValueError("Enforce requires --enable-enforcement")
    if args.lab and (profile != Profile.ENFORCE or args.deployed):
        raise ValueError("--lab requires the local enforce launcher")
    if args.deployed and not profile.live:
        raise ValueError("Services are only used by live profiles")
    if args.lab and args.config != DEFAULT:
        raise ValueError("Disposable lab uses config/lab.yaml")
    path = BASE / "config/lab.yaml" if args.lab else args.config
    config = config_for(profile, load_config(path), args.inspect)
    sensors: tuple[Endpoint, ...] = ()
    helper = None
    lab = None
    if args.lab:
        lab = Lab()
        stack.callback(lab.close)
        sensors = tuple(lab.paths)
        helper = lab.client
    elif args.deployed:
        sensors = deployed_sensors()
        if profile == Profile.ENFORCE:
            from .firewall import Client

            helper = Client(
                Path("/run/sentinel-firewall/helper.sock"),
                pwd.getpwnam("sentinel-firewall").pw_uid,
            )
    elif profile == Profile.ENFORCE:
        raise ValueError("Select --lab or --deployed for isolated enforcement")
    elif profile == Profile.OBSERVE:
        addresses(config)
        local = LocalSensors(path)
        stack.callback(local.close)
        sensors = tuple(local.paths)
    return Options(
        profile=profile,
        config=config,
        capture=args.file,
        destinations=tuple(args.dest),
        inspect=args.inspect,
        helper=helper,
        sensors=sensors,
        lab=args.lab,
    ), lab


def private_directory(path: Path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if (
        path.is_symlink()
        or path.stat().st_uid != os.getuid()
        or path.stat().st_mode & 0o077
    ):
        raise PermissionError(
            "Use a private state directory owned by this account (0700)"
        )


def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    p = parser()
    args = p.parse_args()
    if os.geteuid() == 0:
        p.error("Start the API as an unprivileged local user")
    if not (BASE / "frontend/dist/index.html").is_file():
        p.error("Run make build first")
    try:
        private_directory(args.state)
        with ExitStack() as stack:
            options, lab = configure(args, stack)
            code = secrets.token_urlsafe(18)
            if args.code_file:
                parent = args.code_file.parent
                if (
                    not parent.is_dir()
                    or parent.stat().st_uid != os.getuid()
                    or parent.stat().st_mode & 0o022
                ):
                    raise PermissionError(
                        "Choose a login directory owned by the service"
                    )
                with args.code_file.open("x") as f:
                    f.write(code + "\n")
                stack.callback(args.code_file.unlink, missing_ok=True)
                print(f"Open {ORIGIN} • private code in {args.code_file}", flush=True)
            else:
                print(f"Open {ORIGIN}   One-time code (5 min): {code}", flush=True)
            app = create_app(
                args.state / (options.profile.value + ".sqlite3"), code, options
            )
            if lab:
                from .lab_control import controls

                stack.enter_context(
                    controls(
                        args.state, lab, lambda: getattr(app.state, "coordinator", None)
                    )
                )
            server = uvicorn.Server(
                uvicorn.Config(
                    app,
                    host="127.0.0.1",
                    port=8765,
                    access_log=False,
                    proxy_headers=False,
                    ws_max_size=4096,
                    ws_max_queue=2,
                    timeout_graceful_shutdown=4,
                )
            )
            server.run()
            if not server.started:
                raise SystemExit(1)
    except KeyboardInterrupt:
        return
    except (ValueError, PermissionError, OSError, RuntimeError, KeyError) as exc:
        p.error(str(exc))


if __name__ == "__main__":
    main()
