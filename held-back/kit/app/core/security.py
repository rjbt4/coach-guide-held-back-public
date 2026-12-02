"""Local accounts: salted PBKDF2 hashes, lockout, bounded server-side sessions and CSRF tokens."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time

ITERATIONS = 600_000
MAX_FAILURES = 5
LOCKOUT_SECONDS = 15 * 60
IDLE_SECONDS = 30 * 60
ABSOLUTE_SECONDS = 8 * 60 * 60


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt, expected = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(iterations))
        return hmac.compare_digest(digest, base64.b64decode(expected))
    except (ValueError, TypeError):
        return False


class Sessions:
    """In-memory sessions (run ONE worker). Only a random id travels in the cookie; the role is looked up server-side."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._items: dict[str, dict] = {}
        self._lock = threading.Lock()

    def create(self, username: str) -> tuple[str, str]:
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._items[sid] = {"username": username, "csrf": csrf, "created": now, "seen": now}
        return sid, csrf

    def get(self, sid):
        if not sid:
            return None
        now = self._clock()
        with self._lock:
            item = self._items.get(sid)
            if not item:
                return None
            if now - item["seen"] > IDLE_SECONDS or now - item["created"] > ABSOLUTE_SECONDS:
                del self._items[sid]
                return None
            item["seen"] = now
            return dict(item)

    def destroy(self, sid) -> None:
        with self._lock:
            self._items.pop(sid or "", None)


def csrf_ok(expected, supplied) -> bool:
    return bool(expected and supplied and hmac.compare_digest(str(expected), str(supplied)))
