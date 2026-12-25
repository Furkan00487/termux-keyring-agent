"""Python keyring backend backed by the termux-keyring agent."""

from __future__ import annotations

from keyring.backend import KeyringBackend
from keyring.errors import KeyringError, KeyringLocked, PasswordDeleteError, PasswordSetError

from .paths import get_paths
from .protocol import AgentUnavailableError, ProtocolError, send_request

LOCKED_MESSAGE = "Termux keyring is locked. Run: termux-keyring unlock"


class TermuxKeyringBackend(KeyringBackend):
    """Stores credentials in the encrypted termux-keyring vault via Unix socket agent."""

    priority = 5

    def _call(self, payload: dict) -> dict:
        paths = get_paths()
        try:
            return send_request(paths.socket_path, payload, timeout=5.0)
        except AgentUnavailableError as exc:
            raise KeyringLocked(LOCKED_MESSAGE) from exc
        except ProtocolError as exc:
            raise KeyringError(str(exc)) from exc

    def get_password(self, service: str, username: str) -> str | None:
        resp = self._call({"op": "get", "service": service, "username": username})
        if not resp.get("ok"):
            raise KeyringError(resp.get("error", "Failed to read credential."))
        if not resp.get("found"):
            return None
        return resp.get("password")

    def set_password(self, service: str, username: str, password: str) -> None:
        resp = self._call(
            {"op": "set", "service": service, "username": username, "password": password}
        )
        if not resp.get("ok"):
            raise PasswordSetError(resp.get("error", "Failed to store credential."))

    def delete_password(self, service: str, username: str) -> None:
        resp = self._call({"op": "delete", "service": service, "username": username})
        if not resp.get("ok"):
            raise PasswordDeleteError(resp.get("error", "Credential not found."))
