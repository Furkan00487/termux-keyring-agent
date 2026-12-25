"""Unit tests for termux-keyring (stdlib unittest, fully isolated in tempdir)."""

from __future__ import annotations

import io
import os
import signal
import socket
import stat
import struct
import tempfile
import time
import unittest
from unittest import mock

import keyring.errors

from termux_keyring.agent import AgentError, is_agent_running, lock_agent, start_agent_background
from termux_keyring.backend import TermuxKeyringBackend
from termux_keyring.cli import main as cli_main
from termux_keyring.paths import get_paths
from termux_keyring.protocol import send_request, verify_peer_uid
from termux_keyring.vault import (
    WrongPassphraseError,
    create_vault,
    save_vault,
    unlock_vault,
    zeroize,
)


class IsolatedTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tkr-test-")
        self._env = mock.patch.dict(os.environ, {"TERMUX_KEYRING_HOME": self._tmp.name})
        self._env.start()
        self.paths = get_paths()

    def tearDown(self) -> None:
        try:
            lock_agent(self.paths)
        except Exception:
            pass
        self._env.stop()
        self._tmp.cleanup()


class TestVaultCrypto(IsolatedTestCase):
    def test_create_save_unlock_roundtrip_and_mode(self) -> None:
        key, salt, data = create_vault(self.paths.vault_path, "secret-pass")
        self.assertEqual(data, {})
        mode = stat.S_IMODE(self.paths.vault_path.stat().st_mode)
        self.assertEqual(mode, 0o600)

        data["google-colab-cli"] = {"oauth_token": '{"token":"abc"}'}
        first_bytes = self.paths.vault_path.read_bytes()
        save_vault(self.paths.vault_path, key, salt, data)
        second_bytes = self.paths.vault_path.read_bytes()
        self.assertNotEqual(first_bytes, second_bytes)
        # Fresh nonce every save (nonce sits at bytes 20..32)
        self.assertNotEqual(first_bytes[20:32], second_bytes[20:32])

        zeroize(key)
        self.assertEqual(bytes(key), b"\x00" * len(key))

        key2, _salt2, loaded = unlock_vault(self.paths.vault_path, "secret-pass")
        try:
            self.assertEqual(loaded, data)
        finally:
            zeroize(key2)

    def test_wrong_passphrase_and_tampering_rejected(self) -> None:
        key, salt, data = create_vault(self.paths.vault_path, "right-pass")
        data["svc"] = {"user": "tok"}
        save_vault(self.paths.vault_path, key, salt, data)
        zeroize(key)

        with self.assertRaises(WrongPassphraseError):
            unlock_vault(self.paths.vault_path, "wrong-pass")

        raw = bytearray(self.paths.vault_path.read_bytes())
        raw[-1] ^= 0xFF
        self.paths.vault_path.write_bytes(bytes(raw))
        with self.assertRaises(WrongPassphraseError):
            unlock_vault(self.paths.vault_path, "right-pass")


class TestAgentAndBackend(IsolatedTestCase):
    def test_agent_lifecycle_persistence_and_backend(self) -> None:
        backend = TermuxKeyringBackend()
        self.assertEqual(backend.priority, 5)

        with self.assertRaises(keyring.errors.KeyringLocked):
            backend.get_password("google-colab-cli", "oauth_token")

        pid = start_agent_background(
            self.paths, "master-123", idle_timeout=0.0, create_if_missing=True
        )
        self.assertGreater(pid, 0)
        self.assertEqual(stat.S_IMODE(self.paths.state_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.paths.socket_path.stat().st_mode), 0o600)

        info = is_agent_running(self.paths)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info["entries"], 0)
        self.assertIsNone(info["remaining"])

        # Double unlock refused
        with self.assertRaises(AgentError):
            start_agent_background(self.paths, "master-123")

        # Missing get -> None; missing delete -> PasswordDeleteError
        self.assertIsNone(backend.get_password("google-colab-cli", "oauth_token"))
        with self.assertRaises(keyring.errors.PasswordDeleteError):
            backend.delete_password("google-colab-cli", "oauth_token")

        # Set & get & list
        token_json = '{"refresh_token":"xyz"}'
        backend.set_password("google-colab-cli", "oauth_token", token_json)
        self.assertEqual(backend.get_password("google-colab-cli", "oauth_token"), token_json)
        listed = send_request(self.paths.socket_path, {"op": "list"})
        self.assertEqual(
            listed["items"], [{"service": "google-colab-cli", "username": "oauth_token"}]
        )

        # Lock -> socket cleaned -> backend locked
        self.assertTrue(lock_agent(self.paths))
        self.assertFalse(self.paths.socket_path.exists())
        self.assertFalse(self.paths.pid_path.exists())
        with self.assertRaises(keyring.errors.KeyringLocked):
            backend.get_password("google-colab-cli", "oauth_token")

        # Wrong passphrase on reopen does not corrupt vault
        with self.assertRaises(AgentError):
            start_agent_background(self.paths, "bad-pass")

        # Re-unlock restores persisted secret
        start_agent_background(self.paths, "master-123")
        self.assertEqual(backend.get_password("google-colab-cli", "oauth_token"), token_json)
        backend.delete_password("google-colab-cli", "oauth_token")
        self.assertIsNone(backend.get_password("google-colab-cli", "oauth_token"))

    def test_idle_timeout_auto_locks(self) -> None:
        start_agent_background(self.paths, "ttl-pass", idle_timeout=0.6, create_if_missing=True)
        self.assertIsNotNone(is_agent_running(self.paths))

        deadline = time.monotonic() + 3.0
        while self.paths.socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)

        self.assertFalse(self.paths.socket_path.exists())
        self.assertIsNone(is_agent_running(self.paths))

    def test_ping_does_not_reset_idle_timeout(self) -> None:
        start_agent_background(self.paths, "ping-pass", idle_timeout=0.7, create_if_missing=True)
        time.sleep(0.4)
        self.assertIsNotNone(is_agent_running(self.paths))

        deadline = time.monotonic() + 1.0
        while self.paths.socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)

        self.assertFalse(self.paths.socket_path.exists())
        self.assertIsNone(is_agent_running(self.paths))

    def test_sigterm_stops_agent_immediately(self) -> None:
        pid = start_agent_background(self.paths, "sig-pass", idle_timeout=0.0, create_if_missing=True)
        self.assertIsNotNone(is_agent_running(self.paths))

        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 2.0
        while self.paths.socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)

        self.assertFalse(self.paths.socket_path.exists())
        self.assertIsNone(is_agent_running(self.paths))

    def test_negative_timeout_and_bad_backend_response(self) -> None:
        with self.assertRaises(AgentError):
            start_agent_background(self.paths, "neg-pass", idle_timeout=-5.0, create_if_missing=True)
        self.assertEqual(cli_main(["unlock", "--timeout", "-5"]), 1)

        backend = TermuxKeyringBackend()
        with mock.patch("termux_keyring.backend.send_request", return_value={"ok": False, "error": "bad"}):
            with self.assertRaises(keyring.errors.KeyringError) as ctx:
                backend.get_password("svc", "user")
            self.assertNotIsInstance(ctx.exception, keyring.errors.KeyringLocked)

    def test_cli_get_tty_guard(self) -> None:
        start_agent_background(self.paths, "tty-pass", create_if_missing=True)
        send_request(
            self.paths.socket_path,
            {"op": "set", "service": "svc", "username": "user", "password": "topsecret"},
        )

        # TTY without --show is refused and prints nothing to stdout.
        tty_out = io.StringIO()
        tty_out.isatty = lambda: True  # type: ignore[method-assign]
        stderr_buf = io.StringIO()
        with mock.patch("sys.stdout", tty_out), mock.patch("sys.stderr", stderr_buf):
            rc = cli_main(["get", "svc", "user"])
        self.assertEqual(rc, 1)
        self.assertEqual(tty_out.getvalue(), "")
        self.assertIn("--show", stderr_buf.getvalue())

        # TTY with --show prints the secret.
        tty_out2 = io.StringIO()
        tty_out2.isatty = lambda: True  # type: ignore[method-assign]
        with mock.patch("sys.stdout", tty_out2):
            rc = cli_main(["get", "svc", "user", "--show"])
        self.assertEqual(rc, 0)
        self.assertEqual(tty_out2.getvalue(), "topsecret\n")

        # Non-TTY (pipe / command substitution) prints without --show.
        pipe_out = io.StringIO()
        with mock.patch("sys.stdout", pipe_out):
            rc = cli_main(["get", "svc", "user"])
        self.assertEqual(rc, 0)
        self.assertEqual(pipe_out.getvalue(), "topsecret\n")

    def test_peer_uid_verification(self) -> None:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            verify_peer_uid(a)
        finally:
            a.close()
            b.close()

        fake_cred = struct.pack("3i", 1, os.getuid() + 1, 1)
        fake_sock = mock.Mock()
        fake_sock.getsockopt.return_value = fake_cred
        with self.assertRaises(PermissionError):
            verify_peer_uid(fake_sock)


if __name__ == "__main__":
    unittest.main()
