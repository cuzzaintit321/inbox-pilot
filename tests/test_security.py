import pytest

from app.security import (
    BoundedSessionStore,
    RateLimiter,
    is_same_origin,
    is_valid_email,
    is_valid_thread_id,
    normalize_newlines,
    parse_allowed_hosts,
    resolve_secret_key,
    sanitize_header_value,
    validate_redirect_uri,
    verify_csrf_token,
)


def test_resolve_secret_key_rejects_placeholders_and_short_keys():
    ephemeral, used_fallback = resolve_secret_key(
        "replace-with-a-long-random-secret", is_production=False
    )
    assert used_fallback is True
    assert len(ephemeral) >= 32
    assert ephemeral != "replace-with-a-long-random-secret"

    with pytest.raises(RuntimeError):
        resolve_secret_key("replace-with-a-long-random-secret", is_production=True)
    with pytest.raises(RuntimeError):
        resolve_secret_key("too-short", is_production=True)

    strong = "a" * 32
    resolved, used_fallback = resolve_secret_key(strong, is_production=True)
    assert resolved == strong
    assert used_fallback is False


def test_parse_allowed_hosts_rejects_wildcards():
    assert parse_allowed_hosts(None) == ["localhost", "127.0.0.1"]
    assert parse_allowed_hosts("app.example.com, localhost") == [
        "app.example.com",
        "localhost",
    ]
    with pytest.raises(ValueError):
        parse_allowed_hosts("*")
    with pytest.raises(ValueError):
        parse_allowed_hosts("*.example.com")


def test_validate_redirect_uri():
    assert (
        validate_redirect_uri("http://localhost:5000/oauth/callback")
        == "http://localhost:5000/oauth/callback"
    )
    assert (
        validate_redirect_uri("https://mail.example.com/oauth/callback")
        == "https://mail.example.com/oauth/callback"
    )
    with pytest.raises(ValueError):
        validate_redirect_uri("http://evil.example.com/oauth/callback")
    with pytest.raises(ValueError):
        validate_redirect_uri("javascript:alert(1)")
    with pytest.raises(ValueError):
        validate_redirect_uri("https://mail.example.com/cb#frag")


def test_bounded_session_store_eviction_and_ttl(monkeypatch):
    now = [100.0]
    monkeypatch.setattr("app.security.time.monotonic", lambda: now[0])
    store = BoundedSessionStore(max_entries=2, ttl_seconds=10)
    store.set("a", 1)
    store.set("b", 2)
    store.set("c", 3)
    assert store.get("a") is None
    assert store.get("b") == 2
    assert store.get("c") == 3

    now[0] = 115.0
    assert store.get("b") is None
    assert len(store) == 0


def test_rate_limiter_enforces_limit_and_recovers(monkeypatch):
    now = [100.0]
    monkeypatch.setattr("app.security.time.monotonic", lambda: now[0])
    limiter = RateLimiter()
    assert limiter.allow("send", "user1", limit=2, window_seconds=60)[0] is True
    assert limiter.allow("send", "user1", limit=2, window_seconds=60)[0] is True
    allowed, retry_after = limiter.allow("send", "user1", limit=2, window_seconds=60)
    assert allowed is False
    assert retry_after >= 1

    now[0] = 161.0
    assert limiter.allow("send", "user1", limit=2, window_seconds=60)[0] is True


def test_sanitizers_and_validators():
    assert normalize_newlines("a\r\nb\rc") == "a\nb\nc"
    assert sanitize_header_value("Hello\r\nBcc: evil\x00") == "Hello Bcc: evil"
    assert is_valid_email("user@example.com") is True
    assert is_valid_email("bad\r\n@example.com") is False
    assert is_valid_email("not-an-email") is False
    assert is_valid_thread_id("demo-1") is True
    assert is_valid_thread_id("../etc/passwd") is False
    assert is_same_origin("http://localhost:5000", "http://localhost:5000/") is True
    assert is_same_origin("https://evil.example", "http://localhost:5000/") is False
    assert verify_csrf_token("abc", "abc") is True
    assert verify_csrf_token("abc", "def") is False
