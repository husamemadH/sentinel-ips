"""Repeat the complete demo without any network route outside loopback."""

import os
import socket
import subprocess
import sys


def main():
    if os.geteuid() == 0 or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit(
            "Run via make offline-check in a fresh loopback-only namespace"
        )
    subprocess.run([sys.executable, "scripts/smoke.py"], check=True)
    for i in (1, 2):
        subprocess.run([sys.executable, "tests/browser.py"], check=True)
        print(f"Offline rehearsal {i}/2 passed", flush=True)


if __name__ == "__main__":
    main()
