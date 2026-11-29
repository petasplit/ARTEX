"""Encrypted, role-bound Playwright session snapshots.

Opt-in only. Requires cryptography and an operator-provided 32-byte key.
No plaintext fallback, no raw cookies in logs, and no cross-role restore.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import time


class SessionVaultError(Exception):
    """A generic, non-secret error suitable for a private session status."""


def _key_from_env() -> bytes:
    token = os.environ.get("ARTEX_BROWSER_VAULT_KEY", "")
    try:
        raw = base64.b64decode(token, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise SessionVaultError("vault_key_not_configured") from exc
    if len(raw) != 32:
        raise SessionVaultError("vault_key_not_configured")
    return raw


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise SessionVaultError("vault_cryptography_dependency_missing") from exc
    return AESGCM(_key_from_env())


def _aad(base: str, origins: set[str], role: str) -> bytes:
    if not role or not isinstance(role, str) or len(role) > 40:
        raise SessionVaultError("invalid_session_role")
    data = {"version": 1, "base": base, "role": role,
            "origins": sorted(origins)}
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _safe_vault_dir(directory: Path) -> Path:
    # Refuse a symlink directory rather than writing session ciphertext through it.
    if directory.is_symlink():
        raise SessionVaultError("vault_directory_is_symlink")
    if directory.exists() and not directory.is_dir():
        raise SessionVaultError("vault_directory_invalid")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Best effort on Windows: NTFS ACLs control real access.
    if os.name != "nt":
        try:
            directory.chmod(0o700)
        except OSError as exc:
            raise SessionVaultError("vault_directory_permissions") from exc
    return directory


def _snapshot_path(directory: Path, role: str) -> Path:
    name = hashlib.sha256(role.encode("utf-8")).hexdigest()[:24]
    return directory / ("session-" + name + ".vault")


def store(directory: Path, base: str, origins: set[str], role: str,
          state: dict, *, ttl_seconds: int = 3600) -> None:
    if not isinstance(state, dict) or "cookies" not in state or "origins" not in state:
        raise SessionVaultError("invalid_browser_storage_state")
    if not 60 <= ttl_seconds <= 86400:
        raise SessionVaultError("vault_ttl_out_of_bounds")
    crypt = _aesgcm()
    path = _snapshot_path(_safe_vault_dir(directory), role)
    if path.is_symlink():
        raise SessionVaultError("vault_snapshot_is_symlink")
    now = int(time.time())
    data = json.dumps({"saved_at": now, "expires_at": now + ttl_seconds,
                       "state": state}, separators=(",", ":")).encode("utf-8")
    if len(data) > (2 << 20):
        raise SessionVaultError("browser_state_too_large")
    nonce = os.urandom(12)
    ciphertext = crypt.encrypt(nonce, data, _aad(base, origins, role))
    wrapper = json.dumps({
        "version": 1,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }, separators=(",", ":")).encode("ascii")
    # Crash-safe unique temporary files avoid wedging future session saves
    # if a previous process was interrupted before replacing the vault.
    fd, tmp_name = tempfile.mkstemp(
        prefix="." + path.name + ".", suffix=".tmp", dir=str(directory))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(wrapper)
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def restore(directory: Path, base: str, origins: set[str], role: str) -> dict | None:
    _aad(base, origins, role)
    if directory.is_symlink():
        raise SessionVaultError("vault_directory_is_symlink")
    path = _snapshot_path(directory, role)
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > (3 << 20):
        raise SessionVaultError("vault_snapshot_invalid")
    if os.name != "nt" and st.st_mode & 0o077:
        raise SessionVaultError("vault_snapshot_permissions")
    try:
        blob = json.loads(path.read_bytes())
        if blob.get("version") != 1:
            raise SessionVaultError("vault_version_mismatch")
        nonce = base64.b64decode(blob["nonce"], validate=True)
        encrypted = base64.b64decode(blob["ciphertext"], validate=True)
        if len(nonce) != 12:
            raise SessionVaultError("vault_snapshot_invalid")
        plain = _aesgcm().decrypt(nonce, encrypted, _aad(base, origins, role))
        payload = json.loads(plain)
        if int(payload.get("expires_at", 0)) <= int(time.time()):
            return None
        state = payload.get("state")
        if not isinstance(state, dict) or not isinstance(state.get("cookies"), list) or not isinstance(state.get("origins"), list):
            raise SessionVaultError("vault_snapshot_invalid")
        return state
    except SessionVaultError:
        raise
    except Exception as exc:
        # AES-GCM failure, corrupted JSON, etc.: fail closed, no details leaked.
        raise SessionVaultError("vault_decryption_failed") from exc


def discard(directory: Path, role: str) -> None:
    path = _snapshot_path(directory, role)
    if path.is_symlink():
        raise SessionVaultError("vault_snapshot_is_symlink")
    path.unlink(missing_ok=True)
