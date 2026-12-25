"""Zero-polling ssh-agent-style daemon holding the unlocked vault key in RAM."""

from __future__ import annotations

import os
import select
import signal
import socket
import time
from typing import Any

from .paths import KeyringPaths, ensure_private_dir
from .protocol import (
    AgentUnavailableError,
    ProtocolError,
    recv_frame,
    send_frame,
    send_request,
    verify_peer_uid,
)
from .vault import (
    VaultData,
    create_vault,
    save_vault,
    unlock_vault,
    zeroize,
)


class AgentError(Exception):
    """Raised when the agent fails to start or handle lifecycle actions."""


def cleanup_stale_files(paths: KeyringPaths) -> None:
    paths.socket_path.unlink(missing_ok=True)
    paths.pid_path.unlink(missing_ok=True)


def is_agent_running(paths: KeyringPaths) -> dict[str, Any] | None:
    try:
        resp = send_request(paths.socket_path, {"op": "ping"}, timeout=1.0)
    except AgentUnavailableError:
        return None
    return resp if resp.get("ok") else None


def _handle_request(
    req: dict[str, Any],
    paths: KeyringPaths,
    key: bytearray,
    salt: bytes,
    data: VaultData,
    idle_timeout: float,
    last_activity: float,
) -> tuple[dict[str, Any], bool]:
    op = req.get("op")
    if op == "ping":
        entries = sum(len(users) for users in data.values())
        remaining: float | None = None
        if idle_timeout > 0:
            remaining = max(0.0, idle_timeout - (time.monotonic() - last_activity))
        return {
            "ok": True,
            "pid": os.getpid(),
            "entries": entries,
            "timeout": idle_timeout,
            "remaining": remaining,
        }, False

    if op == "lock":
        return {"ok": True}, True

    if op == "list":
        items = [
            {"service": service, "username": username}
            for service in sorted(data.keys())
            for username in sorted(data[service].keys())
        ]
        return {"ok": True, "items": items}, False

    service = req.get("service")
    username = req.get("username")
    if not isinstance(service, str) or not isinstance(username, str):
        return {"ok": False, "code": "bad_request", "error": "Invalid service or username."}, False

    if op == "get":
        value = data.get(service, {}).get(username)
        return {"ok": True, "found": value is not None, "password": value}, False

    if op == "set":
        password = req.get("password")
        if not isinstance(password, str):
            return {"ok": False, "code": "bad_request", "error": "Password must be a string."}, False
        prev_bucket = dict(data.get(service, {}))
        data.setdefault(service, {})[username] = password
        try:
            save_vault(paths.vault_path, key, salt, data)
        except Exception as exc:
            if prev_bucket:
                data[service] = prev_bucket
            else:
                data.pop(service, None)
            return {"ok": False, "code": "io_error", "error": f"Failed to save vault: {exc}"}, False
        return {"ok": True}, False

    if op == "delete":
        bucket = data.get(service)
        if not bucket or username not in bucket:
            return {"ok": False, "code": "not_found", "error": "Credential not found."}, False
        old_val = bucket.pop(username)
        removed_bucket = False
        if not bucket:
            del data[service]
            removed_bucket = True
        try:
            save_vault(paths.vault_path, key, salt, data)
        except Exception as exc:
            if removed_bucket:
                data[service] = {username: old_val}
            else:
                bucket[username] = old_val
            return {"ok": False, "code": "io_error", "error": f"Failed to save vault: {exc}"}, False
        return {"ok": True}, False

    return {"ok": False, "code": "bad_request", "error": f"Unknown operation: {op}"}, False


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _run_server_loop(
    paths: KeyringPaths,
    key: bytearray,
    salt: bytes,
    data: VaultData,
    idle_timeout: float,
    status_fd: int | None,
) -> None:
    stopping = False
    wakeup_r, wakeup_w = os.pipe()
    os.set_blocking(wakeup_r, False)
    os.set_blocking(wakeup_w, False)
    prev_wakeup = signal.set_wakeup_fd(wakeup_w, warn_on_full_buffer=False)

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    ensure_private_dir(paths.state_dir)
    paths.socket_path.unlink(missing_ok=True)

    old_umask = os.umask(0o077)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(paths.socket_path))
        os.chmod(paths.socket_path, 0o600)
        srv.listen(8)
        srv.setblocking(False)
        paths.pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")
        os.chmod(paths.pid_path, 0o600)
    except Exception as exc:
        if status_fd is not None:
            os.write(status_fd, f"ERR:{exc}\n".encode("utf-8"))
            os.close(status_fd)
        srv.close()
        signal.set_wakeup_fd(prev_wakeup)
        os.close(wakeup_r)
        os.close(wakeup_w)
        os.umask(old_umask)
        zeroize(key)
        raise
    finally:
        os.umask(old_umask)

    if status_fd is not None:
        os.write(status_fd, b"OK\n")
        os.close(status_fd)

    last_activity = time.monotonic()
    try:
        while not stopping:
            wait_timeout: float | None = None
            if idle_timeout > 0:
                wait_timeout = idle_timeout - (time.monotonic() - last_activity)
                if wait_timeout <= 0:
                    break

            try:
                readable, _, _ = select.select([srv, wakeup_r], [], [], wait_timeout)
            except InterruptedError:
                continue
            except OSError:
                break

            if not readable:
                # Idle timeout expired.
                break

            if wakeup_r in readable:
                try:
                    os.read(wakeup_r, 4096)
                except BlockingIOError:
                    pass
                if stopping:
                    break

            if srv not in readable:
                continue

            try:
                conn, _ = srv.accept()
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                break

            with conn:
                conn.setblocking(True)
                conn.settimeout(5.0)
                try:
                    verify_peer_uid(conn)
                    req = recv_frame(conn)
                except (PermissionError, ProtocolError, OSError, ValueError):
                    continue

                resp, should_lock = _handle_request(
                    req, paths, key, salt, data, idle_timeout, last_activity
                )
                if req.get("op") != "ping":
                    last_activity = time.monotonic()
                try:
                    send_frame(conn, resp)
                except OSError:
                    pass
                if should_lock:
                    break
    finally:
        srv.close()
        signal.set_wakeup_fd(prev_wakeup)
        os.close(wakeup_r)
        os.close(wakeup_w)
        cleanup_stale_files(paths)
        for bucket in data.values():
            bucket.clear()
        data.clear()
        zeroize(key)


def _redirect_stdio_to_devnull() -> None:
    devnull_fd = os.open(os.devnull, os.O_RDWR)
    try:
        for fd in (0, 1, 2):
            os.dup2(devnull_fd, fd)
    finally:
        if devnull_fd > 2:
            os.close(devnull_fd)


def start_agent_background(
    paths: KeyringPaths,
    passphrase: str,
    idle_timeout: float = 0.0,
    create_if_missing: bool = False,
) -> int:
    """Fork a detached agent daemon and pass the passphrase over an anonymous pipe."""
    if idle_timeout < 0:
        raise AgentError("Idle timeout cannot be negative.")
    if is_agent_running(paths) is not None:
        raise AgentError("Keyring agent is already unlocked.")

    cleanup_stale_files(paths)
    ensure_private_dir(paths.state_dir)

    pw_r, pw_w = os.pipe()
    st_r, st_w = os.pipe()
    pid = os.fork()

    if pid == 0:
        # Child process: detach, read passphrase from pipe, unlock vault, serve.
        os.close(pw_w)
        os.close(st_r)
        try:
            os.setsid()
            _redirect_stdio_to_devnull()
            chunks: list[bytes] = []
            while True:
                chunk = os.read(pw_r, 4096)
                if not chunk:
                    break
                chunks.append(chunk)
            os.close(pw_r)
            pw = b"".join(chunks).decode("utf-8")
            del chunks

            if create_if_missing and not paths.vault_path.exists():
                key, salt, data = create_vault(paths.vault_path, pw)
            else:
                key, salt, data = unlock_vault(paths.vault_path, pw)
            del pw

            _run_server_loop(paths, key, salt, data, idle_timeout, st_w)
            os._exit(0)
        except BaseException as exc:
            try:
                os.write(st_w, f"ERR:{exc}\n".encode("utf-8"))
                os.close(st_w)
            except OSError:
                pass
            os._exit(1)

    # Parent process: send passphrase over pipe and wait for readiness signal.
    os.close(pw_r)
    os.close(st_w)
    try:
        _write_all(pw_w, passphrase.encode("utf-8"))
    except BrokenPipeError:
        pass
    finally:
        os.close(pw_w)

    status_chunks: list[bytes] = []
    while True:
        chunk = os.read(st_r, 4096)
        if not chunk:
            break
        status_chunks.append(chunk)
    os.close(st_r)

    status = b"".join(status_chunks).decode("utf-8", errors="replace").strip()
    if status == "OK":
        return pid

    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass
    err_msg = status.removeprefix("ERR:") if status.startswith("ERR:") else (status or "Agent failed to start.")
    raise AgentError(err_msg)


def lock_agent(paths: KeyringPaths) -> bool:
    """Ask the running agent to zeroize its key and exit. Returns True if one was running."""
    try:
        resp = send_request(paths.socket_path, {"op": "lock"}, timeout=2.0)
    except AgentUnavailableError:
        cleanup_stale_files(paths)
        return False

    # Wait briefly for the agent to finish unlinking its socket.
    deadline = time.monotonic() + 2.0
    while paths.socket_path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    return bool(resp.get("ok"))
