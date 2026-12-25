"""Encrypted vault storage using Scrypt + AES-256-GCM."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .paths import ensure_private_dir

MAGIC = b"TKR1"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1

VaultData = dict[str, dict[str, str]]


class VaultError(Exception):
    """Base error for vault operations."""


class WrongPassphraseError(VaultError):
    """Raised when decryption fails due to wrong passphrase or tampering."""


def zeroize(buf: bytearray) -> None:
    """Overwrite a mutable byte buffer in place with zeros."""
    for i in range(len(buf)):
        buf[i] = 0


def derive_key(passphrase: str, salt: bytes) -> bytearray:
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    raw = kdf.derive(passphrase.encode("utf-8"))
    return bytearray(raw)


def _atomic_write_private(path: Path, payload: bytes) -> None:
    ensure_private_dir(path.parent)
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def save_vault(path: Path, key: bytearray, salt: bytes, data: VaultData) -> None:
    nonce = os.urandom(NONCE_SIZE)
    aad = MAGIC + salt
    plaintext = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(bytes(key)).encrypt(nonce, plaintext, aad)
    _atomic_write_private(path, MAGIC + salt + nonce + ciphertext)


def create_vault(path: Path, passphrase: str) -> tuple[bytearray, bytes, VaultData]:
    salt = os.urandom(SALT_SIZE)
    key = derive_key(passphrase, salt)
    data: VaultData = {}
    save_vault(path, key, salt, data)
    return key, salt, data


def unlock_vault(path: Path, passphrase: str) -> tuple[bytearray, bytes, VaultData]:
    if not path.exists():
        raise FileNotFoundError(f"Vault not found: {path}")

    raw = path.read_bytes()
    header_len = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if len(raw) < header_len or raw[: len(MAGIC)] != MAGIC:
        raise WrongPassphraseError("Invalid or corrupted vault file header.")

    salt_start = len(MAGIC)
    nonce_start = salt_start + SALT_SIZE
    salt = raw[salt_start:nonce_start]
    nonce = raw[nonce_start:header_len]
    ciphertext = raw[header_len:]

    key = derive_key(passphrase, salt)
    try:
        plaintext = AESGCM(bytes(key)).decrypt(nonce, ciphertext, MAGIC + salt)
    except InvalidTag as exc:
        zeroize(key)
        raise WrongPassphraseError("Wrong passphrase or tampered vault file.") from exc

    try:
        loaded = json.loads(plaintext.decode("utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("Vault root must be an object.")
    except (UnicodeDecodeError, ValueError) as exc:
        zeroize(key)
        raise VaultError("Decrypted vault payload is invalid.") from exc

    return key, salt, loaded
