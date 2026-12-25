"""Length-prefixed JSON IPC protocol over Unix domain socket."""

from __future__ import annotations

import json
import os
import socket
import struct
from pathlib import Path
from typing import Any

MAX_FRAME_SIZE = 1024 * 1024  # 1 MiB
_HEADER = struct.Struct("!I")
_PEERCRED = struct.Struct("3i")


class ProtocolError(Exception):
    """Raised on malformed IPC messages or peer authentication failure."""


class AgentUnavailableError(Exception):
    """Raised when the agent socket is missing or unreachable."""


def _recv_exact(conn: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            raise ProtocolError("Unexpected EOF on socket.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(conn: socket.socket, payload: dict[str, Any]) -> None:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_FRAME_SIZE:
        raise ProtocolError("IPC payload exceeds maximum allowed size.")
    conn.sendall(_HEADER.pack(len(encoded)) + encoded)


def recv_frame(conn: socket.socket) -> dict[str, Any]:
    (length,) = _HEADER.unpack(_recv_exact(conn, _HEADER.size))
    if length <= 0 or length > MAX_FRAME_SIZE:
        raise ProtocolError("Invalid IPC frame length.")
    body = _recv_exact(conn, length)
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, dict):
        raise ProtocolError("IPC payload must be a JSON object.")
    return data


def verify_peer_uid(conn: socket.socket) -> None:
    """Verify the connecting peer shares the current process UID via SO_PEERCRED."""
    if not hasattr(socket, "SO_PEERCRED"):
        raise ProtocolError("SO_PEERCRED is not supported on this platform.")
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size)
    _pid, uid, _gid = _PEERCRED.unpack(creds)
    if uid != os.getuid():
        raise PermissionError(f"Rejected peer with UID {uid}.")


def send_request(
    sock_path: Path, payload: dict[str, Any], timeout: float = 5.0
) -> dict[str, Any]:
    if not sock_path.exists():
        raise AgentUnavailableError("Termux keyring agent is not running.")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(sock_path))
            send_frame(sock, payload)
            return recv_frame(sock)
    except TimeoutError as exc:
        raise ProtocolError("Termux keyring agent timed out.") from exc
    except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError, OSError) as exc:
        raise AgentUnavailableError(f"Termux keyring agent unreachable: {exc}") from exc
