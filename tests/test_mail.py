import base64
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.mail import (
    build_credentials,
    is_automated,
    load_candidates,
    plain_body,
    score_thread,
    send_reply,
    unpack_message,
)


def msg(
    sender="recruiter@example.org",
    days=5,
    body="Could you please reply?",
    labels=None,
):
    return {
        "from_email": sender,
        "timestamp": datetime.now(timezone.utc) - timedelta(days=days),
        "body": body,
        "labels": labels or [],
    }


def test_candidate_requires_answer():
    assert score_thread([msg()], ["me@example.org"])[0]


def test_skip_recent():
    assert not score_thread([msg(days=1)], ["me@example.org"])[0]


def test_skip_my_last_reply():
    assert not score_thread([msg(sender="me@example.org")], ["me@example.org"])[0]


def test_skip_promotions():
    assert not score_thread([msg(labels=["CATEGORY_PROMOTIONS"])], ["me@example.org"])[0]


def test_skip_noreply():
    assert not score_thread([msg(sender="no-reply@example.org")], ["me@example.org"])[0]


def test_skip_automated_headers():
    assert is_automated(
        {
            "from_email": "updates@example.org",
            "body": "Notification",
            "labels": [],
            "auto_submitted": "auto-generated",
        }
    )
    assert is_automated(
        {
            "from_email": "list@example.org",
            "body": "Digest",
            "labels": [],
            "precedence": "bulk",
        }
    )
    assert is_automated(
        {
            "from_email": "news@example.org",
            "body": "Hello",
            "labels": [],
            "list_unsubscribe": "<mailto:unsub@example.org>",
        }
    )


def test_plain_body_strips_script_and_style_from_html():
    html = (
        "<html><head><style>body{color:red}</style>"
        "<script>alert('xss')</script></head>"
        "<body><p>Can you confirm Tuesday?</p></body></html>"
    )
    encoded = base64.urlsafe_b64encode(html.encode("utf-8")).decode("ascii").rstrip("=")
    payload = {"mimeType": "text/html", "body": {"data": encoded}}
    extracted = plain_body(payload)
    assert "alert" not in extracted
    assert "color:red" not in extracted
    assert "Can you confirm Tuesday?" in extracted


def test_plain_body_handles_corrupt_base64():
    payload = {"mimeType": "text/plain", "body": {"data": "%%%invalid%%%"}}
    assert plain_body(payload) == ""


def test_unpack_message_sanitizes_headers_and_invalid_date():
    raw_msg = {
        "id": "m1",
        "threadId": "t1",
        "internalDate": "not-a-number",
        "labelIds": ["INBOX"],
        "payload": {
            "headers": [
                {"name": "From", "value": "Taylor\r\n<taylor@example.com>"},
                {"name": "Reply-To", "value": "reply@example.com"},
                {"name": "Subject", "value": "Follow up\r\nBcc: evil@attacker.com"},
                {"name": "Message-ID", "value": "<abc@example.com>"},
            ],
            "mimeType": "text/plain",
            "body": {
                "data": base64.urlsafe_b64encode(b"Please confirm?").decode("ascii")
            },
        },
    }
    unpacked = unpack_message(raw_msg)
    assert "\r" not in unpacked["subject"]
    assert "\n" not in unpacked["subject"]
    assert unpacked["reply_to"] == "reply@example.com"
    assert unpacked["body"] == "Please confirm?"
    assert unpacked["timestamp"].tzinfo == timezone.utc


def test_build_credentials_accepts_json_string_and_dict():
    future_expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    info = {
        "token": "ya29.test",
        "refresh_token": "1//test",
        "token_uri": "https://oauth2.googleapis.com/token",
        "client_id": "cid",
        "client_secret": "csecret",
        "expiry": future_expiry,
        "scopes": [
            "https://www.googleapis.com/auth/gmail.modify",
            "https://www.googleapis.com/auth/gmail.send",
        ],
    }
    creds_from_dict, refreshed_dict = build_credentials(info)
    creds_from_str, refreshed_str = build_credentials(json.dumps(info))
    assert creds_from_dict.token == "ya29.test"
    assert creds_from_str.token == "ya29.test"
    assert refreshed_dict is None
    assert refreshed_str is None


def test_build_credentials_refreshes_expired_token(monkeypatch):
    past_expiry = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    info = {
        "token": "ya29.old",
        "refresh_token": "1//refresh",
        "token_uri": "https://oauth2.googleapis.com/token",
        "client_id": "cid",
        "client_secret": "csecret",
        "expiry": past_expiry,
        "scopes": [
            "https://www.googleapis.com/auth/gmail.modify",
            "https://www.googleapis.com/auth/gmail.send",
        ],
    }

    def fake_refresh(self, _request):
        self.token = "ya29.refreshed"
        self.expiry = datetime.now(timezone.utc) + timedelta(hours=1)

    monkeypatch.setattr("google.oauth2.credentials.Credentials.refresh", fake_refresh)
    creds, refreshed = build_credentials(info)
    assert creds.token == "ya29.refreshed"
    assert refreshed is not None
    assert refreshed["token"] == "ya29.refreshed"


def test_send_reply_validates_recipient_and_prevents_header_injection():
    svc = MagicMock()
    bad_thread = {
        "id": "t1",
        "approved_body": "Thanks!",
        "messages": [
            {
                "reply_to": "bad\r\nBcc:evil@example.com",
                "from_email": "bad",
                "subject": "Hello",
                "message_id": "",
                "references": "",
            }
        ],
    }
    with pytest.raises(ValueError, match="Invalid recipient"):
        send_reply(svc, bad_thread)

    good_thread = {
        "id": "t2",
        "approved_body": "Thanks for reaching out!\r\nBest",
        "messages": [
            {
                "reply_to": "sender@example.com",
                "from_email": "sender@example.com",
                "subject": "Interview\r\nBcc: attacker@evil.com",
                "message_id": "<id1@example.com>",
                "references": "<id0@example.com>",
            }
        ],
    }
    send_reply(svc, good_thread)
    call_kwargs = svc.users.return_value.messages.return_value.send.call_args.kwargs
    raw_bytes = base64.urlsafe_b64decode(call_kwargs["body"]["raw"])
    decoded_email = raw_bytes.decode("utf-8")
    assert "To: sender@example.com" in decoded_email
    assert "Subject: Re: Interview Bcc: attacker@evil.com" in decoded_email
    assert "\nBcc:" not in decoded_email


def test_load_candidates_ranks_and_deduplicates():
    old_ts = str(int((datetime.now(timezone.utc) - timedelta(days=5)).timestamp() * 1000))
    svc = MagicMock()
    svc.users.return_value.messages.return_value.list.return_value.execute.return_value = {
        "messages": [{"threadId": "t1"}, {"threadId": "t1"}],
    }
    svc.users.return_value.getProfile.return_value.execute.return_value = {
        "emailAddress": "me@example.com"
    }
    svc.users.return_value.threads.return_value.get.return_value.execute.return_value = {
        "messages": [
            {
                "id": "m1",
                "threadId": "t1",
                "internalDate": old_ts,
                "labelIds": ["INBOX"],
                "payload": {
                    "headers": [
                        {"name": "From", "value": "Alice <alice@example.com>"},
                        {"name": "Subject", "value": "Schedule check"},
                    ],
                    "mimeType": "text/plain",
                    "body": {
                        "data": base64.urlsafe_b64encode(
                            b"Could you please confirm?"
                        ).decode("ascii")
                    },
                },
            }
        ]
    }
    results = load_candidates(svc, days=7, min_days=3)
    assert len(results) == 1
    assert results[0]["id"] == "t1"
    assert results[0]["from_email"] == "alice@example.com"
