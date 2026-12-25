"""Secure path resolution for vault and agent socket files."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

APP_DIR_NAME = "termux-keyring"
SUN_PATH_SAFE_LIMIT = 100


@dataclass(frozen=True)
class KeyringPaths:
    data_dir: Path
    vault_path: Path
    state_dir: Path
    socket_path: Path
    pid_path: Path


def ensure_private_dir(path: Path) -> Path:
    """Create directory with 0700 permissions and enforce mode if it exists."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)
    return path


def _fallback_socket_dir() -> Path:
    prefix = os.environ.get("PREFIX")
    base = Path(prefix) / "tmp" if prefix else Path(tempfile.gettempdir())
    return base / f"tkr-{os.getuid()}"


def get_paths() -> KeyringPaths:
    override = os.environ.get("TERMUX_KEYRING_HOME")
    if override:
        root = Path(override)
        data_dir = root / "data"
        state_dir = root / "state"
    else:
        xdg_data = os.environ.get("XDG_DATA_HOME")
        data_base = Path(xdg_data) if xdg_data else Path.home() / ".local" / "share"
        data_dir = data_base / APP_DIR_NAME

        xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
        xdg_state = os.environ.get("XDG_STATE_HOME")
        if xdg_runtime:
            state_dir = Path(xdg_runtime) / APP_DIR_NAME
        elif xdg_state:
            state_dir = Path(xdg_state) / APP_DIR_NAME
        else:
            state_dir = Path.home() / ".local" / "state" / APP_DIR_NAME

    socket_path = state_dir / "agent.sock"
    if len(os.fsencode(socket_path)) >= SUN_PATH_SAFE_LIMIT:
        state_dir = _fallback_socket_dir()
        socket_path = state_dir / "agent.sock"

    return KeyringPaths(
        data_dir=data_dir,
        vault_path=data_dir / "vault.enc",
        state_dir=state_dir,
        socket_path=socket_path,
        pid_path=state_dir / "agent.pid",
    )
