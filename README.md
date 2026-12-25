# termux-keyring-agent

Encrypted `keyring` backend for Termux using an `ssh-agent`-style background process.

Secrets are stored on disk in `vault.enc` encrypted with Scrypt (`n=2^15, r=8, p=1`) and AES-256-GCM. While unlocked, a Unix socket agent keeps the derived key in RAM and serves Python `keyring` clients without re-prompting for the master passphrase.

## Install

```bash
pip install termux-keyring-agent
```

From source:

```bash
pip install --no-build-isolation --no-deps -e .
```

The package registers the `keyring.backends` entry point automatically (`priority = 5`).

## Usage

```bash
termux-keyring unlock                 # create vault if missing, start agent
termux-keyring unlock --timeout 3600  # auto-lock after 1h idle
termux-keyring status
termux-keyring list
termux-keyring set <service> <username>
termux-keyring get <service> <username> [--show]  # --show required on a TTY
termux-keyring delete <service> <username>
termux-keyring lock                   # zeroize RAM key and stop agent
```

To generate a 32-character master passphrase:

```bash
openssl rand -base64 24
```

### google-colab-cli

Unlock once before running `colab`:

```bash
termux-keyring unlock
colab usage
```

If locked, the backend raises `KeyringLocked` instead of blocking on a prompt.

### GitHub CLI (`gh`)

`gh` uses D-Bus Secret Service rather than Python `keyring`, so pass the token per invocation via `GH_TOKEN`:

```bash
termux-keyring set github gh_token
```

```bash
gh() {
  local tok
  tok="$(termux-keyring get github gh_token)" || {
    echo "Run: termux-keyring unlock" >&2
    return 1
  }
  GH_TOKEN="$tok" command gh "$@"
}
```

## Paths

- Vault: `$XDG_DATA_HOME/termux-keyring/vault.enc` (default `~/.local/share/termux-keyring/vault.enc`, mode `0600`)
- Socket: `$XDG_RUNTIME_DIR/termux-keyring/agent.sock` or `$XDG_STATE_HOME/termux-keyring/agent.sock` (mode `0600` in a `0700` directory)
- Falls back to `$PREFIX/tmp/tkr-<uid>/agent.sock` if the socket path is 100 bytes or longer.
- Override both with `TERMUX_KEYRING_HOME`.

## Security model

- While locked (or after Termux exits), `vault.enc` cannot be read without the master passphrase.
- While unlocked, any process under the same Termux UID can query the socket (`SO_PEERCRED` verifies UID equality).
- The key lives in a mutable `bytearray` and is zeroed on `lock`, timeout, `SIGTERM`, or `SIGINT`. CPython immutable objects do not provide hard C-level `mlock` guarantees.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
