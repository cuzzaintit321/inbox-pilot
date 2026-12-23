"""Security helpers: secrets validation, CSRF, rate limiting, TTL stores, and headers."""
from __future__ import annotations

import hmac
import re
import secrets
import threading
import time
from collections import OrderedDict, deque
from typing import Any
from urllib.parse import urlparse

INSECURE_SECRET_PLACEHOLDERS = frozenset(
    {
        "replace-with-a-long-random-secret",
        "changeme",
        "change-me",
        "secret",
        "dev",
        "development",
        "test",
        "insecure",
    }
)

_EMAIL_RE = re.compile(
    r"^[^@\s<>()\[\],;:\\\":]+@[^@\s<>()\[\],;:\\\":]+\.[^@\s<>()\[\],;:\\\":]+$"
)
_THREAD_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def env_bool(name: str, *, default: bool = False) -> bool:
    """Parse an environment boolean safely."""
    import os

    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Parse and clamp an integer environment variable."""
    import os

    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def resolve_secret_key(raw_key: str | None, *, is_production: bool) -> tuple[str, bool]:
    """Validate FLASK_SECRET_KEY and prevent weak placeholder keys.

    Returns (secret_key, used_ephemeral_fallback).
    """
    key = (raw_key or "").strip()
    is_weak = (
        not key
        or len(key) < 32
        or key.lower() in INSECURE_SECRET_PLACEHOLDERS
    )
    if is_weak:
        if is_production:
            raise RuntimeError(
                "FLASK_SECRET_KEY must be set to a random string of at least 32 characters "
                "in production."
            )
        return secrets.token_hex(32), True
    return key, False


def parse_allowed_hosts(raw_hosts: str | None) -> list[str]:
    """Parse ALLOWED_HOSTS without allowing wildcard host matching."""
    if not raw_hosts or not raw_hosts.strip():
        return ["localhost", "127.0.0.1"]
    hosts = [item.strip() for item in raw_hosts.split(",") if item.strip()]
    if any(host == "*" or host.startswith("*.") for host in hosts):
        raise ValueError("Wildcard entries are not allowed in ALLOWED_HOSTS.")
    return hosts or ["localhost", "127.0.0.1"]


def validate_redirect_uri(uri: str) -> str:
    """Validate OAuth redirect URI uses HTTPS or loopback HTTP."""
    parsed = urlparse(uri.strip())
    if not parsed.scheme or not parsed.netloc or parsed.fragment:
        raise ValueError("GOOGLE_REDIRECT_URI must be a valid absolute URL without fragments.")
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if scheme == "https":
        return uri.strip()
    if scheme == "http" and hostname in {"localhost", "127.0.0.1", "::1"}:
        return uri.strip()
    raise ValueError("GOOGLE_REDIRECT_URI must use https:// (or http:// on localhost/127.0.0.1).")


def normalize_newlines(text: str) -> str:
    """Normalize CRLF/CR line endings to LF for deterministic comparison."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def sanitize_header_value(value: str, max_len: int = 512) -> str:
    """Strip CR, LF, and NUL characters to prevent email header injection."""
    cleaned = value.replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return re.sub(r"[ \t]+", " ", cleaned).strip()[:max_len]


def is_valid_email(address: str) -> bool:
    """Return True if address is a syntactically valid single email address."""
    if not isinstance(address, str):
        return False
    if any(ch in address for ch in ("\r", "\n", "\x00")):
        return False
    candidate = address.strip()
    if not candidate or len(candidate) > 254:
        return False
    return bool(_EMAIL_RE.match(candidate))


def is_valid_thread_id(thread_id: str) -> bool:
    """Validate thread identifier characters to prevent path/fragment abuse."""
    return bool(isinstance(thread_id, str) and _THREAD_ID_RE.match(thread_id))


def is_same_origin(origin_or_referer: str | None, host_url: str) -> bool:
    """Validate Origin or Referer matches the request host when supplied."""
    if not origin_or_referer:
        return True
    source = urlparse(origin_or_referer)
    target = urlparse(host_url)
    if not source.scheme or not source.netloc:
        return False
    return (
        source.scheme.lower() == target.scheme.lower()
        and source.netloc.lower() == target.netloc.lower()
    )


def verify_csrf_token(expected: str | None, provided: str | None) -> bool:
    """Constant-time comparison for session CSRF tokens."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


def apply_security_headers(response: Any, *, is_https: bool, is_static: bool) -> Any:
    """Attach defensive HTTP security headers to every response."""
    response.headers.setdefault("Content-Security-Policy", CSP_POLICY)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    if not is_static:
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
    if is_https:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


class BoundedSessionStore:
    """Thread-safe, bounded, TTL-expiring in-memory store for session state."""

    def __init__(self, max_entries: int = 500, ttl_seconds: int = 14400) -> None:
        self._max_entries = max(1, max_entries)
        self._ttl_seconds = max(1, ttl_seconds)
        self._lock = threading.Lock()
        self._data: OrderedDict[str, tuple[float, Any]] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, (expires_at, _) in self._data.items() if expires_at <= now]
        for k in expired:
            del self._data[k]

    def get(self, key: str, default: Any = None) -> Any:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            item = self._data.get(key)
            if item is None:
                return default
            self._data.move_to_end(key)
            return item[1]

    def set(self, key: str, value: Any) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._data[key] = (now + self._ttl_seconds, value)
            self._data.move_to_end(key)
            while len(self._data) > self._max_entries:
                self._data.popitem(last=False)

    def pop(self, key: str, default: Any = None) -> Any:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            item = self._data.pop(key, None)
            return default if item is None else item[1]

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __getitem__(self, key: str) -> Any:
        sentinel = object()
        val = self.get(key, sentinel)
        if val is sentinel:
            raise KeyError(key)
        return val

    def __setitem__(self, key: str, value: Any) -> None:
        self.set(key, value)

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        sentinel = object()
        return self.get(key, sentinel) is not sentinel

    def __len__(self) -> int:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            return len(self._data)


class RateLimiter:
    """Thread-safe bounded sliding-window rate limiter."""

    def __init__(self, max_keys: int = 2000) -> None:
        self._max_keys = max(10, max_keys)
        self._lock = threading.Lock()
        self._buckets: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()

    def allow(
        self, scope: str, identifier: str, limit: int, window_seconds: int = 60
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (scope, identifier)
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            while len(self._buckets) > self._max_keys:
                self._buckets.popitem(last=False)
            return True, 0

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()
