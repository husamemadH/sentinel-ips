"""Filesystem Unix sockets restricted to one expected local identity."""

import os
import socket
import stat
import struct
from contextlib import contextmanager
from pathlib import Path


def verify_peer(sock: socket.socket, expected: int):
    _, uid, _ = struct.unpack(
        "3i",
        sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")),
    )
    if uid != expected:
        raise PermissionError("Unexpected local peer")


@contextmanager
def listener(path: Path):
    info = path.parent.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise PermissionError("Socket directory must be private to its owner")
    if path.is_socket() and path.lstat().st_uid == os.getuid():
        path.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.bind(str(path))
        try:
            path.chmod(0o660)
            sock.listen(8)
            yield sock
        finally:
            path.unlink(missing_ok=True)


@contextmanager
def connect(path: Path, expected: int, timeout: float = 2.0):
    st = path.lstat()
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != expected or st.st_mode & 0o007:
        raise PermissionError("Unexpected socket owner or mode")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        verify_peer(sock, expected)
        yield sock


def resolve_uid(value: str) -> int:
    import pwd

    if value.isdecimal():
        return int(value)
    return pwd.getpwnam(value).pw_uid
