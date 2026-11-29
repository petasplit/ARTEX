"""Read operator-configured OTP sources with bounded, challenge-aware checks.

No mailbox discovery, network calls, challenge bypasses or secret persistence.
Structured envelopes can bind delivery to a role, challenge and expiry. Legacy
text files remain supported only when freshly written for this login attempt.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time

MAX_OTP_BYTES = 4096
MAX_LIFETIME_SECONDS = 600
CLOCK_SKEW_SECONDS = 5
CODE = re.compile(r"[A-Za-z0-9]{4,24}\Z", re.ASCII)
CHALLENGE = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z", re.ASCII)


def validate_otp_settings(settings: dict) -> None:
    if "otp_challenge_id" in settings:
        value = settings["otp_challenge_id"]
        if not isinstance(value, str) or not CHALLENGE.fullmatch(value):
            raise ValueError("invalid_otp_challenge_id")
        if not settings.get("otp_file_env"):
            raise ValueError("challenge_bound_otp_requires_file_provider")


class OTPInbox:
    def __init__(self, role: str, *, issued_after: float | None = None,
                 consumed: set[str] | None = None):
        self.role = role
        self.issued_after = time.time() if issued_after is None else issued_after
        self.consumed = consumed if consumed is not None else set()
        self.last_status = "not_requested"

    def _accept(self, code: object, challenge: str) -> str:
        if not isinstance(code, str) or not CODE.fullmatch(code):
            self.last_status = "invalid_code"
            return ""
        fingerprint = hashlib.sha256((self.role + "\0" + challenge + "\0" + code).encode()).hexdigest()
        if fingerprint in self.consumed or len(self.consumed) >= 256:
            self.last_status = "already_consumed"
            return ""
        self.consumed.add(fingerprint)
        self.last_status = "delivered"
        return code

    def read(self, settings: dict, secret, *, now: float | None = None) -> str:
        now = time.time() if now is None else now
        self.last_status = "unavailable"
        try:
            validate_otp_settings(settings)
            expected = settings.get("otp_challenge_id", "")
            inline = secret(settings, "otp_env")
            # An environment value is an explicit operator-supplied code, but
            # has no challenge metadata. A challenge-bound flow requires JSON.
            if inline and not expected:
                return self._accept(inline.strip(), "inline")
            filename = secret(settings, "otp_file_env")
            if not filename:
                return ""
            before = os.lstat(filename)
            if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_OTP_BYTES:
                self.last_status = "invalid_provider_file"
                return ""
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(filename, flags)
            with os.fdopen(fd, "rb") as source:
                opened = os.fstat(source.fileno())
                if (not stat.S_ISREG(opened.st_mode) or
                        (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
                    self.last_status = "invalid_provider_file"
                    return ""
                raw = source.read(MAX_OTP_BYTES + 1)
            if len(raw) > MAX_OTP_BYTES:
                self.last_status = "invalid_provider_file"
                return ""
            value = raw.decode("utf-8").strip()
            if value.startswith("{"):
                doc = json.loads(value)
                issued, expires = doc.get("issued_at_unix"), doc.get("expires_at_unix")
                challenge = doc.get("challenge_id", "")
                if (type(doc.get("schema")) is not int or doc["schema"] != 1 or
                        doc.get("role") != self.role or
                        not isinstance(challenge, str) or not CHALLENGE.fullmatch(challenge) or
                        (expected and challenge != expected)):
                    self.last_status = "challenge_mismatch"
                    return ""
                if (type(issued) is not int or type(expires) is not int or
                        issued < self.issued_after - CLOCK_SKEW_SECONDS or
                        issued > now + CLOCK_SKEW_SECONDS or expires <= now or
                        not 0 < expires - issued <= MAX_LIFETIME_SECONDS):
                    self.last_status = "stale_or_expired"
                    return ""
                return self._accept(doc.get("code"), challenge)
            if expected:
                self.last_status = "challenge_metadata_required"
                return ""
            if (opened.st_mtime < max(self.issued_after - CLOCK_SKEW_SECONDS,
                                      now - MAX_LIFETIME_SECONDS) or
                    opened.st_mtime > now + CLOCK_SKEW_SECONDS):
                self.last_status = "stale_or_expired"
                return ""
            return self._accept(value, "legacy-file")
        except (OSError, ValueError, TypeError, UnicodeError):
            # File paths, file contents and exception text can contain secrets.
            self.last_status = "provider_read_failed"
            return ""

    def wait(self, settings: dict, timeout_ms: int, secret) -> str:
        deadline = time.monotonic() + max(0, min(timeout_ms / 1000, 45))
        while True:
            code = self.read(settings, secret)
            if code or not secret(settings, "otp_file_env"):
                return code
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return ""
            time.sleep(min(0.25, remaining))
