"""CLI interface for termux-keyring."""

from __future__ import annotations

import argparse
import getpass
import sys

from .agent import AgentError, is_agent_running, lock_agent, start_agent_background
from .paths import get_paths
from .protocol import AgentUnavailableError, send_request
from .vault import create_vault, zeroize


def _read_secret(prompt: str) -> str:
    try:
        return getpass.getpass(prompt)
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        raise SystemExit(130)


def _prompt_new_passphrase() -> str:
    pw1 = _read_secret("New master passphrase: ")
    if not pw1:
        raise SystemExit("Error: passphrase cannot be empty.")
    pw2 = _read_secret("Confirm master passphrase: ")
    if pw1 != pw2:
        raise SystemExit("Error: passphrases do not match.")
    return pw1


def _cmd_init(args: argparse.Namespace) -> int:
    paths = get_paths()
    if paths.vault_path.exists() and not args.force:
        print(f"Vault already exists at {paths.vault_path}. Use --force to overwrite.", file=sys.stderr)
        return 1
    pw = _prompt_new_passphrase()
    key, _salt, _data = create_vault(paths.vault_path, pw)
    zeroize(key)
    print(f"Initialized encrypted vault: {paths.vault_path}")
    return 0


def _cmd_unlock(args: argparse.Namespace) -> int:
    if args.timeout < 0:
        print("Error: --timeout cannot be negative.", file=sys.stderr)
        return 1

    paths = get_paths()
    if is_agent_running(paths) is not None:
        print("Keyring is already unlocked.")
        return 0

    create_missing = False
    if not paths.vault_path.exists():
        print(f"No vault found at {paths.vault_path}. Creating a new encrypted vault.")
        pw = _prompt_new_passphrase()
        create_missing = True
    else:
        pw = _read_secret("Master passphrase: ")
        if not pw:
            print("Error: passphrase cannot be empty.", file=sys.stderr)
            return 1

    try:
        pid = start_agent_background(
            paths, pw, idle_timeout=args.timeout, create_if_missing=create_missing
        )
    except AgentError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        del pw

    if args.timeout > 0:
        print(f"Keyring unlocked (PID {pid}, idle timeout {int(args.timeout)}s).")
    else:
        print(f"Keyring unlocked (PID {pid}, stays open until locked or Termux closes).")
    return 0


def _cmd_lock(_args: argparse.Namespace) -> int:
    paths = get_paths()
    if lock_agent(paths):
        print("Keyring locked.")
    else:
        print("Keyring was already locked.")
    return 0


def _cmd_status(_args: argparse.Namespace) -> int:
    paths = get_paths()
    exists = paths.vault_path.exists()
    info = is_agent_running(paths)
    if info is None:
        state = "locked" if exists else "uninitialized"
        print(f"Status: {state}")
        print(f"Vault: {paths.vault_path}")
        return 0

    print(f"Status: unlocked (PID {info['pid']})")
    print(f"Vault: {paths.vault_path}")
    print(f"Entries: {info['entries']}")
    remaining = info.get("remaining")
    if remaining is None:
        print("Timeout: none (manual lock)")
    else:
        print(f"Idle remaining: {int(remaining)}s / {int(info['timeout'])}s")
    return 0


def _require_agent(payload: dict) -> dict:
    paths = get_paths()
    try:
        return send_request(paths.socket_path, payload, timeout=5.0)
    except AgentUnavailableError:
        print("Error: Keyring is locked. Run: termux-keyring unlock", file=sys.stderr)
        raise SystemExit(1)


def _cmd_list(_args: argparse.Namespace) -> int:
    resp = _require_agent({"op": "list"})
    if not resp.get("ok"):
        print(f"Error: {resp.get('error', 'Failed to list entries.')}", file=sys.stderr)
        return 1
    items = resp.get("items", [])
    if not items:
        print("(empty)")
        return 0
    for item in items:
        print(f"{item['service']}\t{item['username']}")
    return 0


def _cmd_get(args: argparse.Namespace) -> int:
    if sys.stdout.isatty() and not args.show:
        print(
            "Error: refusing to print secret to an interactive terminal. "
            "Pass --show or pipe/capture stdout.",
            file=sys.stderr,
        )
        return 1
    resp = _require_agent({"op": "get", "service": args.service, "username": args.username})
    if not resp.get("ok") or not resp.get("found"):
        return 1
    print(resp["password"])
    return 0


def _cmd_set(args: argparse.Namespace) -> int:
    if sys.stdin.isatty():
        secret = _read_secret(f"Secret for {args.service}/{args.username}: ")
    else:
        secret = sys.stdin.read().rstrip("\r\n")
    resp = _require_agent(
        {"op": "set", "service": args.service, "username": args.username, "password": secret}
    )
    if not resp.get("ok"):
        print(f"Error: {resp.get('error', 'Failed to save secret.')}", file=sys.stderr)
        return 1
    print(f"Saved: {args.service}/{args.username}")
    return 0


def _cmd_delete(args: argparse.Namespace) -> int:
    resp = _require_agent({"op": "delete", "service": args.service, "username": args.username})
    if not resp.get("ok"):
        print(f"Error: {resp.get('error', 'Credential not found.')}", file=sys.stderr)
        return 1
    print(f"Deleted: {args.service}/{args.username}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="termux-keyring",
        description="ssh-agent-style encrypted keyring for Termux.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a new encrypted vault.")
    p_init.add_argument("--force", action="store_true", help="Overwrite an existing vault.")
    p_init.set_defaults(func=_cmd_init)

    p_unlock = sub.add_parser("unlock", help="Unlock vault and start background agent.")
    p_unlock.add_argument(
        "--timeout",
        type=float,
        default=0.0,
        help="Idle auto-lock timeout in seconds (0 = stay unlocked until lock/exit).",
    )
    p_unlock.set_defaults(func=_cmd_unlock)

    p_lock = sub.add_parser("lock", help="Lock vault and stop background agent.")
    p_lock.set_defaults(func=_cmd_lock)

    p_status = sub.add_parser("status", help="Show vault and agent status.")
    p_status.set_defaults(func=_cmd_status)

    p_list = sub.add_parser("list", help="List stored service/username entries.")
    p_list.set_defaults(func=_cmd_list)

    p_get = sub.add_parser("get", help="Print a stored secret.")
    p_get.add_argument("service")
    p_get.add_argument("username")
    p_get.add_argument(
        "--show",
        action="store_true",
        help="Allow printing the secret to an interactive terminal.",
    )
    p_get.set_defaults(func=_cmd_get)

    p_set = sub.add_parser("set", help="Store a secret (prompts or reads stdin).")
    p_set.add_argument("service")
    p_set.add_argument("username")
    p_set.set_defaults(func=_cmd_set)

    p_del = sub.add_parser("delete", help="Delete a stored secret.")
    p_del.add_argument("service")
    p_del.add_argument("username")
    p_del.set_defaults(func=_cmd_delete)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
