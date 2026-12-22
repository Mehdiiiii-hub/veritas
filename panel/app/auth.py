"""Staff authentication: signed session tokens and login rate limiting."""

import base64
import hashlib
import hmac
import json
import threading
import time
from collections import defaultdict, deque

COOKIE_NAME = "veritas_session"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_token(secret: bytes, hours: int) -> str:
    payload = _b64(json.dumps({"sub": "staff", "exp": int(time.time()) + hours * 3600}).encode())
    sig = _b64(hmac.new(secret, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def verify_token(secret: bytes, token: str | None) -> bool:
    if not token or "." not in token:
        return False
    payload, sig = token.rsplit(".", 1)
    expected = _b64(hmac.new(secret, payload.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return False
    try:
        data = json.loads(_unb64(payload))
    except (ValueError, json.JSONDecodeError):
        return False
    return data.get("sub") == "staff" and int(data.get("exp", 0)) > time.time()


def check_password(expected: str, given: str) -> bool:
    # Compare digests so the comparison time does not depend on the password length.
    return hmac.compare_digest(
        hashlib.sha256(expected.encode()).digest(),
        hashlib.sha256(given.encode()).digest(),
    )


class RateLimiter:
    """Sliding-window limiter, keyed by client IP."""

    def __init__(self, max_hits: int, window_s: int):
        self.max_hits = max_hits
        self.window_s = window_s
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        """Record one hit; return False when the key is over the limit."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window_s:
                q.popleft()
            if len(q) >= self.max_hits:
                return False
            q.append(now)
            return True
