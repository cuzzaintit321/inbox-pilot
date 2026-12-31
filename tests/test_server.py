import json
import re
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import server


def _extract_csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "Expected CSRF token hidden input in HTML"
    return match.group(1)


@pytest.fixture()
def client():
    server.auth_store.clear()
    server.review_store.clear()
    server.rate_limiter.clear()
    server.app.config["TESTING"] = True
    with server.app.test_client() as test_client:
        yield test_client
    server.auth_store.clear()
    server.review_store.clear()
    server.rate_limiter.clear()


def test_health_and_readiness_endpoints(client):
    health = client.get("/health")
    assert health.status_code == 200
    payload = health.get_json()
    assert payload["status"] == "ok"
    assert payload["service"] == "inbox-pilot"
    assert "secret" not in json.dumps(payload).lower()

    assert client.get("/healthz").status_code == 200
    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.get_json()["status"] == "ready"


def test_security_headers_and_csp_on_index(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "onsubmit=" not in html
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
    assert "'unsafe-inline'" not in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["Cache-Control"] == "no-store, max-age=0"

    js_resp = client.get("/static/app.js")
    assert js_resp.status_code == 200
    cache_hdr = js_resp.headers.get("Cache-Control", "")
    assert "no-store" not in cache_hdr


def test_untrusted_host_rejected(client):
    resp = client.get("/health", headers={"Host": "evil.example"})
    assert resp.status_code == 400


def test_csrf_and_origin_enforcement(client):
    assert client.post("/demo").status_code == 403

    index_resp = client.get("/")
    csrf = _extract_csrf_token(index_resp.get_data(as_text=True))

    cross_origin = client.post(
        "/demo",
        data={"csrf_token": csrf},
        headers={"Origin": "https://evil.example"},
    )
    assert cross_origin.status_code == 403

    bad_token = client.post("/demo", data={"csrf_token": "wrong-token"})
    assert bad_token.status_code == 403


def test_demo_flow_edit_and_blocked_send(client):
    csrf = _extract_csrf_token(client.get("/").get_data(as_text=True))

    demo_resp = client.post("/demo", data={"csrf_token": csrf}, follow_redirects=True)
    assert demo_resp.status_code == 200
    html = demo_resp.get_data(as_text=True)
    assert "Interview scheduling" in html

    edit_resp = client.post(
        "/draft/demo-1",
        data={"csrf_token": csrf, "body": "Hi Taylor,\r\n\r\nTuesday works.\r\n\r\nBest"},
        follow_redirects=True,
    )
    assert edit_resp.status_code == 200
    assert "Tuesday works." in edit_resp.get_data(as_text=True)

    with patch("server.send_reply") as mock_send:
        send_resp = client.post(
            "/send/demo-1",
            data={
                "csrf_token": csrf,
                "confirm": "SEND THIS REPLY",
                "body": "Hi Taylor,\n\nTuesday works.\n\nBest",
            },
            follow_redirects=True,
        )
    assert send_resp.status_code == 200
    assert "Demo mode never sends email" in send_resp.get_data(as_text=True)
    mock_send.assert_not_called()


def test_demo_scan_stays_isolated_when_gmail_is_connected(client):
    csrf = _extract_csrf_token(client.get("/").get_data(as_text=True))
    with client.session_transaction() as sess:
        sid = sess["sid"]
        sess["demo"] = True
    server.auth_store.set(sid, {"token": "fake-token"})

    with (
        patch("server._build_gmail_service_for_session") as build_service,
        patch("server.load_candidates") as load_candidates,
    ):
        response = client.post(
            "/scan",
            data={"csrf_token": csrf, "days": "14", "threshold": "3"},
            follow_redirects=True,
        )

    assert response.status_code == 200
    assert "Interview scheduling" in response.get_data(as_text=True)
    build_service.assert_not_called()
    load_candidates.assert_not_called()
    assert [item["id"] for item in server.review_store.get(sid)] == ["demo-1", "demo-2"]


def test_xss_payload_is_escaped_and_not_inline_script(client):
    csrf = _extract_csrf_token(client.get("/").get_data(as_text=True))
    client.post("/demo", data={"csrf_token": csrf})

    with client.session_transaction() as sess:
        sid = sess["sid"]
    threads = server.review_store.get(sid)
    threads[0]["from_email"] = "x');alert(1);//@example.com"
    threads[0]["subject"] = "<script>alert(1)</script>"

    html = client.get("/").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "onsubmit=" not in html
    assert 'data-recipient="x&#39;);alert(1);//@example.com"' in html


def test_scan_validation_and_draft_path_validation(client):
    csrf = _extract_csrf_token(client.get("/").get_data(as_text=True))
    bad_scan = client.post("/scan", data={"csrf_token": csrf, "days": "invalid"})
    assert bad_scan.status_code == 400

    bad_thread = client.post(
        "/draft/..%2Fetc%2Fpasswd",
        data={"csrf_token": csrf, "body": "Hello"},
    )
    assert bad_thread.status_code == 404


def test_authenticated_scan_and_send_lifecycle(client):
    csrf = _extract_csrf_token(client.get("/").get_data(as_text=True))
    with client.session_transaction() as sess:
        sid = sess["sid"]
        sess["demo"] = False
    server.auth_store.set(sid, {"token": "fake-token"})

    sample_thread = [
        {
            "id": "thread-123",
            "subject": "Project update",
            "from_name": "Jordan",
            "from_email": "jordan@example.com",
            "reason": "Awaiting response for 4 days",
            "last_received": "Dec 19, 2026",
            "messages": [
                {
                    "id": "m1",
                    "from_email": "jordan@example.com",
                    "from_name": "Jordan",
                    "reply_to": "jordan@example.com",
                    "subject": "Project update",
                    "body": "Could you confirm the timeline?",
                    "message_id": "<m1@example.com>",
                    "references": "",
                    "timestamp": datetime.now(timezone.utc),
                }
            ],
        }
    ]

    with (
        patch("server._build_gmail_service_for_session", return_value=MagicMock()),
        patch("server.load_candidates", return_value=sample_thread),
    ):
        scan_resp = client.post(
            "/scan",
            data={"csrf_token": csrf, "days": "14", "threshold": "3"},
            follow_redirects=True,
        )
    assert scan_resp.status_code == 200
    assert "Project update" in scan_resp.get_data(as_text=True)

    # Wrong confirmation phrase must NOT send
    with patch("server.send_reply") as mock_send:
        resp_bad_phrase = client.post(
            "/send/thread-123",
            data={
                "csrf_token": csrf,
                "confirm": "SEND",
                "body": server.review_store.get(sid)[0]["approved_body"],
            },
            follow_redirects=True,
        )
    assert "Send not authorized" in resp_bad_phrase.get_data(as_text=True)
    mock_send.assert_not_called()

    # Body mismatch must NOT send
    with patch("server.send_reply") as mock_send:
        resp_stale = client.post(
            "/send/thread-123",
            data={
                "csrf_token": csrf,
                "confirm": "SEND THIS REPLY",
                "body": "Modified without saving",
            },
            follow_redirects=True,
        )
    assert "The draft changed" in resp_stale.get_data(as_text=True)
    mock_send.assert_not_called()

    # Save edited reply with CRLF, then send with LF normalized equality
    client.post(
        "/draft/thread-123",
        data={"csrf_token": csrf, "body": "Hi Jordan,\r\n\r\nConfirmed for Friday.\r\n\r\nBest"},
    )
    with (
        patch("server._build_gmail_service_for_session", return_value=MagicMock()),
        patch("server.send_reply", return_value={"id": "sent-1"}) as mock_send,
    ):
        send_ok = client.post(
            "/send/thread-123",
            data={
                "csrf_token": csrf,
                "confirm": "SEND THIS REPLY",
                "body": "Hi Jordan,\n\nConfirmed for Friday.\n\nBest",
            },
            follow_redirects=True,
        )
    assert send_ok.status_code == 200
    assert "Reply sent for this thread only." in send_ok.get_data(as_text=True)
    mock_send.assert_called_once()

    # Double send prevented
    with patch("server.send_reply") as mock_send_again:
        double_send = client.post(
            "/send/thread-123",
            data={
                "csrf_token": csrf,
                "confirm": "SEND THIS REPLY",
                "body": "Hi Jordan,\n\nConfirmed for Friday.\n\nBest",
            },
            follow_redirects=True,
        )
    assert "already sent" in double_send.get_data(as_text=True)
    mock_send_again.assert_not_called()

    # Disconnect clears session & stores
    disc = client.post("/disconnect", data={"csrf_token": csrf}, follow_redirects=True)
    assert disc.status_code == 200
    assert server.auth_store.get(sid) is None
    assert server.review_store.get(sid) is None


def test_oauth_start_and_callback_pkce_and_session_rotation(client, monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-client-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "http://localhost:5000/oauth/callback")

    start_resp = client.get("/oauth/start")
    assert start_resp.status_code == 302
    location = start_resp.headers["Location"]
    assert "code_challenge=" in location
    assert "code_challenge_method=S256" in location

    with client.session_transaction() as sess:
        old_sid = sess["sid"]
        state = sess["oauth_state"]
        code_verifier = sess["oauth_code_verifier"]
        assert code_verifier

    # State mismatch rejected
    mismatch = client.get("/oauth/callback?state=wrong&code=123", follow_redirects=True)
    assert "OAuth state mismatch" in mismatch.get_data(as_text=True)

    # Restore valid state/verifier and test successful exchange + rotation
    with client.session_transaction() as sess:
        sess["oauth_state"] = state
        sess["oauth_code_verifier"] = code_verifier

    fake_creds = SimpleNamespace(
        to_json=lambda: json.dumps({"token": "ya29.new", "refresh_token": "r1"})
    )
    with patch("server.Flow.from_client_config") as mock_flow_cls:
        mock_flow = mock_flow_cls.return_value
        mock_flow.credentials = fake_creds
        cb_resp = client.get(
            f"/oauth/callback?state={state}&code=auth-code-123",
            follow_redirects=True,
        )

    assert cb_resp.status_code == 200
    assert "Gmail connected." in cb_resp.get_data(as_text=True)
    assert mock_flow_cls.call_args.kwargs["code_verifier"] == code_verifier
    with client.session_transaction() as sess:
        new_sid = sess["sid"]
    assert new_sid != old_sid
    assert server.auth_store.get(old_sid) is None
    assert server.auth_store.get(new_sid) == {"token": "ya29.new", "refresh_token": "r1"}


def test_rate_limiting_returns_429(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "1")
    monkeypatch.setenv("RATE_LIMIT_DEMO_PER_MIN", "2")
    csrf = _extract_csrf_token(client.get("/").get_data(as_text=True))

    assert client.post("/demo", data={"csrf_token": csrf}).status_code == 302
    assert client.post("/demo", data={"csrf_token": csrf}).status_code == 302
    limited = client.post("/demo", data={"csrf_token": csrf})
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) >= 1
