"""Gmail access and candidate ranking. No automatic sending."""
from __future__ import annotations

import base64
import binascii
import email.utils
import json
import re
from datetime import datetime, timezone
from email.message import EmailMessage
from html import unescape
from typing import Any

from app.security import env_int, is_valid_email, normalize_newlines, sanitize_header_value

SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.send",
]

_SCRIPT_STYLE_RE = re.compile(r"(?is)<(script|style)\b[^>]*>.*?</\1>")
_HTML_TAG_RE = re.compile(r"<[^>]*>")
_WHITESPACE_RE = re.compile(r"[ \t]{2,}")


def _decode_base64_url(data: str) -> str:
    """Decode base64url payload safely without crashing on malformed input."""
    if not data:
        return ""
    compact = "".join(data.split())
    padded = compact + "=" * (-len(compact) % 4)
    try:
        raw_bytes = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        return raw_bytes.decode("utf-8", "replace")
    except (ValueError, binascii.Error, UnicodeEncodeError):
        return ""


def parse_credentials_info(credentials_info: dict[str, Any] | str) -> dict[str, Any]:
    """Normalize serialized JSON or mapping credentials into a dict."""
    if isinstance(credentials_info, str):
        parsed = json.loads(credentials_info)
    elif isinstance(credentials_info, dict):
        parsed = credentials_info
    else:
        raise ValueError("Credentials payload must be a JSON string or mapping.")
    if not isinstance(parsed, dict):
        raise ValueError("Credentials payload must decode to a JSON object.")
    return parsed


def build_credentials(credentials_info: dict[str, Any] | str) -> tuple[Any, dict[str, Any] | None]:
    """Build Google Credentials and refresh expired tokens if a refresh token exists."""
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials

    info = parse_credentials_info(credentials_info)
    credentials = Credentials.from_authorized_user_info(info, scopes=SCOPES)
    refreshed_info: dict[str, Any] | None = None
    if credentials.expired and credentials.refresh_token:
        credentials.refresh(Request())
        refreshed_info = json.loads(credentials.to_json())
    return credentials, refreshed_info


def service(credentials_dict: dict[str, Any] | str, *, timeout: int | None = None) -> Any:
    """Build an authenticated Gmail API v1 client with an explicit HTTP timeout."""
    import google_auth_httplib2
    import httplib2
    from googleapiclient.discovery import build

    credentials, _ = build_credentials(credentials_dict)
    request_timeout = timeout or env_int("GMAIL_TIMEOUT_SECONDS", 15, 1, 60)
    authed_http = google_auth_httplib2.AuthorizedHttp(
        credentials, http=httplib2.Http(timeout=request_timeout)
    )
    return build("gmail", "v1", http=authed_http, cache_discovery=False)


def header(msg: dict[str, Any], name: str) -> str:
    """Return a single email header value case-insensitively."""
    target = name.lower()
    return next(
        (
            str(h.get("value", ""))
            for h in msg.get("payload", {}).get("headers", [])
            if str(h.get("name", "")).lower() == target
        ),
        "",
    )


def plain_body(payload: dict[str, Any]) -> str:
    """Extract plain text body, safely stripping scripts/styles/tags from HTML fallbacks."""
    if payload.get("mimeType") == "text/plain" and payload.get("body", {}).get("data"):
        return _decode_base64_url(payload["body"]["data"])
    for part in payload.get("parts", []):
        result = plain_body(part)
        if result:
            return result
    if payload.get("body", {}).get("data"):
        raw = _decode_base64_url(payload["body"]["data"])
        without_blocks = _SCRIPT_STYLE_RE.sub(" ", raw)
        stripped = _HTML_TAG_RE.sub(" ", unescape(without_blocks))
        return _WHITESPACE_RE.sub(" ", stripped).strip()
    return ""


def _parse_timestamp(raw_internal_date: Any) -> datetime:
    try:
        millis = int(raw_internal_date)
    except (TypeError, ValueError):
        return datetime.now(timezone.utc)
    return datetime.fromtimestamp(millis / 1000, timezone.utc)


def unpack_message(msg: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw Gmail API message into sanitized application fields."""
    raw_from = header(msg, "From")
    from_name, from_email = email.utils.parseaddr(raw_from)
    to_email = email.utils.parseaddr(header(msg, "To"))[1]
    reply_to = email.utils.parseaddr(header(msg, "Reply-To"))[1] or from_email
    clean_from_email = sanitize_header_value(from_email, 254)
    clean_from_name = sanitize_header_value(from_name or clean_from_email, 256)
    return {
        "id": msg["id"],
        "thread_id": msg["threadId"],
        "from_name": clean_from_name,
        "from_email": clean_from_email,
        "to_email": sanitize_header_value(to_email, 254),
        "reply_to": sanitize_header_value(reply_to, 254),
        "subject": sanitize_header_value(header(msg, "Subject"), 512),
        "message_id": sanitize_header_value(header(msg, "Message-ID"), 512),
        "references": sanitize_header_value(header(msg, "References"), 1024),
        "auto_submitted": sanitize_header_value(header(msg, "Auto-Submitted"), 64),
        "precedence": sanitize_header_value(header(msg, "Precedence"), 64),
        "list_unsubscribe": sanitize_header_value(header(msg, "List-Unsubscribe"), 256),
        "body": plain_body(msg.get("payload", {})),
        "timestamp": _parse_timestamp(msg.get("internalDate")),
        "labels": msg.get("labelIds", []),
    }


def is_automated(message: dict[str, Any]) -> bool:
    """Detect automated notifications, mailing lists, and promotions."""
    sender = str(message.get("from_email", "")).lower()
    body = str(message.get("body", ""))[:2000].lower()
    labels = message.get("labels") or []
    auto_submitted = str(message.get("auto_submitted", "")).strip().lower()
    precedence = str(message.get("precedence", "")).strip().lower()
    has_list_unsub = bool(str(message.get("list_unsubscribe", "")).strip())
    return (
        any(s in sender for s in ("noreply", "no-reply", "donotreply", "mailer-daemon"))
        or any(
            s in body
            for s in (
                "unsubscribe from these emails",
                "manage email preferences",
                "email preferences | unsubscribe",
            )
        )
        or "CATEGORY_PROMOTIONS" in labels
        or (auto_submitted not in {"", "no"})
        or precedence in {"bulk", "list", "junk"}
        or has_list_unsub
    )


def score_thread(
    messages: list[dict[str, Any]], me: list[str], min_days: int = 3
) -> tuple[bool, str]:
    """Return whether a conversation needs review; never assume obligation from unread alone."""
    if not messages:
        return False, "Empty thread"
    last = messages[-1]
    if str(last.get("from_email", "")).lower() in {x.lower() for x in me}:
        return False, "You replied last"
    if is_automated(last):
        return False, "Automated or promotional"
    timestamp = last["timestamp"]
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    days = (datetime.now(timezone.utc) - timestamp).total_seconds() / 86400
    if days < min_days:
        return False, f"Waiting {days:.1f} days (threshold {min_days})"
    body_lower = str(last.get("body", "")).lower()
    if not any(
        x in body_lower
        for x in (
            "?",
            "please",
            "let me know",
            "can you",
            "could you",
            "reply",
            "response",
            "confirm",
            "available",
            "following up",
            "deadline",
        )
    ):
        return False, "No clear request for response"
    return True, f"Awaiting response for {int(days)} days"


def load_candidates(
    svc: Any, days: int = 7, min_days: int = 3, limit: int = 100
) -> list[dict[str, Any]]:
    """Fetch recent threads and return ranked candidates needing a reply."""
    days = max(1, min(90, int(days)))
    min_days = max(0, min(30, int(min_days)))
    limit = max(1, min(500, int(limit)))
    # Gmail search uses latest activity: load full threads to check who wrote last.
    query = f"newer_than:{days}d -in:trash -in:spam"
    ids: list[str] = []
    token = None
    while len(ids) < limit:
        data = (
            svc.users()
            .messages()
            .list(
                userId="me",
                q=query,
                maxResults=min(100, limit - len(ids)),
                pageToken=token,
            )
            .execute()
        )
        ids.extend(x["threadId"] for x in data.get("messages", []))
        token = data.get("nextPageToken")
        if not token:
            break
    profile = svc.users().getProfile(userId="me").execute()
    me = [profile["emailAddress"]]
    threads: list[dict[str, Any]] = []
    for thread_id in dict.fromkeys(ids):
        thread = svc.users().threads().get(userId="me", id=thread_id, format="full").execute()
        messages = sorted(
            (unpack_message(m) for m in thread.get("messages", [])),
            key=lambda m: m["timestamp"],
        )
        ok, reason = score_thread(messages, me, min_days)
        if ok:
            last = messages[-1]
            threads.append(
                {
                    "id": thread_id,
                    "subject": last["subject"],
                    "from_name": last["from_name"],
                    "from_email": last["reply_to"],
                    "reason": reason,
                    "last_received": last["timestamp"].strftime("%b %d, %Y"),
                    "messages": messages,
                }
            )
    threads.sort(key=lambda x: x["messages"][-1]["timestamp"])
    return threads


def send_reply(svc: Any, thread: dict[str, Any]) -> Any:
    """Explicitly invoked only by the approved send endpoint."""
    messages = thread.get("messages") or []
    if not messages:
        raise ValueError("Cannot send reply to an empty thread.")
    last = messages[-1]
    raw_recipient = str(last.get("reply_to") or last.get("from_email") or "").strip()
    if not is_valid_email(raw_recipient):
        raise ValueError("Invalid recipient email address.")
    recipient = sanitize_header_value(raw_recipient, max_len=254)
    body = normalize_newlines(str(thread.get("approved_body", ""))).strip()
    if not body or len(body) > 15000 or "\x00" in body:
        raise ValueError("Reply body must be 1 to 15,000 characters without null bytes.")

    msg = EmailMessage()
    msg["To"] = recipient
    subject = sanitize_header_value(str(last.get("subject", "")), max_len=500)
    msg["Subject"] = subject if subject.lower().startswith("re:") else f"Re: {subject}"
    message_id = sanitize_header_value(str(last.get("message_id", "")), max_len=512)
    references = sanitize_header_value(str(last.get("references", "")), max_len=1024)
    if message_id:
        msg["In-Reply-To"] = message_id
        msg["References"] = f"{references} {message_id}".strip()
    msg.set_content(body)
    encoded = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
    return (
        svc.users()
        .messages()
        .send(userId="me", body={"raw": encoded, "threadId": thread["id"]})
        .execute()
    )
