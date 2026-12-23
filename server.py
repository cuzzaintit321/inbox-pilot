"""Run with: python server.py. Local-first Gmail inbox review application."""
from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import signal
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

import requests
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from google.auth.exceptions import GoogleAuthError
from google_auth_oauthlib.flow import Flow
from googleapiclient.errors import HttpError
from oauthlib.oauth2 import OAuth2Error
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from app import __version__
from app.drafts import draft_reply
from app.mail import (
    SCOPES,
    build_credentials,
    load_candidates,
    send_reply,
    service,
)
from app.security import (
    BoundedSessionStore,
    RateLimiter,
    apply_security_headers,
    env_bool,
    env_int,
    is_same_origin,
    is_valid_thread_id,
    normalize_newlines,
    parse_allowed_hosts,
    resolve_secret_key,
    validate_redirect_uri,
    verify_csrf_token,
)

load_dotenv()

if not logging.getLogger().handlers:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

_APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
_IS_PRODUCTION = _APP_ENV == "production"
_GOOGLE_AUTH_BASE = os.getenv("GOOGLE_AUTH_BASE", "https://accounts.google.com/o/oauth2")
_GOOGLE_OAUTH_BASE = os.getenv("GOOGLE_OAUTH_BASE", "https://oauth2.googleapis.com")


def _oauth_redirect_uri() -> str:
    raw = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:5000/oauth/callback")
    return validate_redirect_uri(raw)


def _create_app() -> Flask:
    application = Flask(__name__)
    secret_key, used_ephemeral = resolve_secret_key(
        os.getenv("FLASK_SECRET_KEY"), is_production=_IS_PRODUCTION
    )
    if used_ephemeral:
        application.logger.warning(
            "FLASK_SECRET_KEY is missing, weak, or using a placeholder; "
            "using an ephemeral key for this process."
        )

    redirect_uri = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:5000/oauth/callback")
    session_ttl_hours = env_int("SESSION_TTL_HOURS", 4, 1, 24)
    cookie_secure = env_bool(
        "SESSION_COOKIE_SECURE",
        default=_IS_PRODUCTION or redirect_uri.strip().lower().startswith("https://"),
    )

    application.secret_key = secret_key
    application.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=cookie_secure,
        SESSION_COOKIE_NAME="inbox_pilot_session",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=session_ttl_hours),
        MAX_CONTENT_LENGTH=128 * 1024,
        TRUSTED_HOSTS=parse_allowed_hosts(os.getenv("ALLOWED_HOSTS")),
    )

    proxy_count = env_int("TRUST_PROXY_COUNT", 0, 0, 5)
    if proxy_count > 0:
        application.wsgi_app = ProxyFix(  # type: ignore[method-assign]
            application.wsgi_app,
            x_for=proxy_count,
            x_proto=proxy_count,
            x_host=proxy_count,
        )
    return application


app = _create_app()

_SESSION_TTL_SECONDS = env_int("SESSION_TTL_HOURS", 4, 1, 24) * 3600
_MAX_ACTIVE_SESSIONS = env_int("MAX_ACTIVE_SESSIONS", 500, 10, 10000)
# Local only in-memory state; restarting clears authorization and reviewed drafts.
auth_store = BoundedSessionStore(
    max_entries=_MAX_ACTIVE_SESSIONS, ttl_seconds=_SESSION_TTL_SECONDS
)
review_store = BoundedSessionStore(
    max_entries=_MAX_ACTIVE_SESSIONS, ttl_seconds=_SESSION_TTL_SECONDS
)
rate_limiter = RateLimiter()


def client_config() -> dict[str, Any]:
    """Return Google OAuth Web client configuration."""
    auth_endpoint = f"{_GOOGLE_AUTH_BASE.rstrip('/')}/auth"
    oauth_exchange_endpoint = f"{_GOOGLE_OAUTH_BASE.rstrip('/')}/token"
    return {
        "web": {
            "client_id": os.environ["GOOGLE_CLIENT_ID"],
            "client_secret": os.environ["GOOGLE_CLIENT_SECRET"],
            "auth_uri": auth_endpoint,
            "token_uri": oauth_exchange_endpoint,
            "redirect_uris": [_oauth_redirect_uri()],
        }
    }


def _oauth_configured() -> bool:
    return bool(
        os.getenv("GOOGLE_CLIENT_ID", "").strip()
        and os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
    )


def current_id() -> str:
    """Return or initialize the current browser session identifier."""
    if "sid" not in session:
        session["sid"] = secrets.token_urlsafe(24)
    return str(session["sid"])


def get_csrf_token() -> str:
    """Return or initialize the per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return str(token)


def credentials() -> Any:
    """Retrieve stored OAuth credentials for the current session."""
    return auth_store.get(current_id())


def _build_gmail_service_for_session(sid: str) -> Any:
    creds_info = auth_store.get(sid)
    if not creds_info:
        raise ValueError("Missing OAuth credentials.")
    _, refreshed = build_credentials(creds_info)
    if refreshed is not None:
        auth_store.set(sid, refreshed)
        creds_info = refreshed
    return service(creds_info)


def _enforce_rate_limit(scope: str, env_name: str, default_limit: int) -> None:
    if not env_bool("RATE_LIMIT_ENABLED", default=True):
        return
    limit = env_int(env_name, default_limit, 0, 1000)
    identifier = f"{request.remote_addr or 'local'}:{session.get('sid', 'anon')}"
    allowed, retry_after = rate_limiter.allow(scope, identifier, limit=limit, window_seconds=60)
    if not allowed:
        response = make_response(
            "Too many requests. Please wait a moment before trying again.", 429
        )
        response.headers["Retry-After"] = str(retry_after)
        abort(response)


@app.before_request
def _csrf_and_origin_guard() -> None:
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin_or_referer = request.headers.get("Origin") or request.headers.get("Referer")
        if not is_same_origin(origin_or_referer, request.host_url):
            abort(403, description="Cross-origin state-changing request rejected.")
        provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not verify_csrf_token(session.get("_csrf_token"), provided):
            abort(403, description="Missing or invalid CSRF token.")


@app.context_processor
def _inject_template_security() -> dict[str, Any]:
    return {"csrf_token": get_csrf_token()}


@app.after_request
def _add_security_headers(response: Any) -> Any:
    is_https = request.is_secure or bool(app.config.get("SESSION_COOKIE_SECURE"))
    is_static = request.endpoint == "static"
    return apply_security_headers(response, is_https=is_https, is_static=is_static)


def demo_items() -> list[dict[str, Any]]:
    """Return fictitious sample threads for demo mode (sending always disabled)."""
    now = datetime.now(timezone.utc)
    return [
        {
            "id": "demo-1",
            "subject": "Interview scheduling",
            "from_name": "Taylor from Recruiting",
            "from_email": "recruiter@example.com",
            "reason": "Awaiting response for 4 days",
            "last_received": (now - timedelta(days=4)).strftime("%b %d, %Y"),
            "messages": [
                {
                    "id": "sample1",
                    "from_email": "recruiter@example.com",
                    "from_name": "Taylor from Recruiting",
                    "reply_to": "recruiter@example.com",
                    "subject": "Interview scheduling",
                    "body": (
                        "Hi, we would like to schedule an interview. "
                        "Could you share some times that work for you next week?"
                    ),
                    "message_id": "<demo@example.com>",
                    "references": "",
                    "timestamp": now - timedelta(days=4),
                }
            ],
        },
        {
            "id": "demo-2",
            "subject": "Request for additional information",
            "from_name": "Alex from HR",
            "from_email": "hr@example.com",
            "reason": "Awaiting response for 5 days",
            "last_received": (now - timedelta(days=5)).strftime("%b %d, %Y"),
            "messages": [
                {
                    "id": "sample2",
                    "from_email": "hr@example.com",
                    "from_name": "Alex from HR",
                    "reply_to": "hr@example.com",
                    "subject": "Request for additional information",
                    "body": (
                        "Hello, could you confirm which certifications you hold "
                        "so we can move your application forward?"
                    ),
                    "message_id": "<demo2@example.com>",
                    "references": "",
                    "timestamp": now - timedelta(days=5),
                }
            ],
        },
    ]


def prepare(threads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Populate initial draft suggestions and review status for each thread."""
    for thread in threads:
        thread["approved_body"], thread["ai_generated"] = draft_reply(thread)
        thread["status"] = "review"
    return threads


@app.get("/health")
@app.get("/healthz")
def health() -> Any:
    """Liveness check endpoint (no external calls, no secret exposure)."""
    return jsonify(
        {
            "status": "ok",
            "service": "inbox-pilot",
            "version": __version__,
            "oauth_configured": _oauth_configured(),
            "ai_configured": bool(os.getenv("OPENAI_API_KEY", "").strip()),
        }
    )


@app.get("/ready")
def ready() -> Any:
    """Readiness check endpoint validating runtime configuration."""
    try:
        _oauth_redirect_uri()
    except ValueError:
        return jsonify({"status": "not_ready", "reason": "invalid_redirect_uri"}), 503
    return jsonify({"status": "ready", "service": "inbox-pilot", "version": __version__})


@app.get("/")
def index() -> str:
    sid = current_id()
    return render_template(
        "index.html",
        connected=bool(credentials()),
        configured=_oauth_configured(),
        items=review_store.get(sid, []),
        demo=session.get("demo", False),
        days=session.get("days", 7),
        threshold=session.get("threshold", 3),
    )


@app.get("/oauth/start")
def oauth_start() -> Any:
    _enforce_rate_limit("auth", "RATE_LIMIT_AUTH_PER_MIN", 20)
    if not _oauth_configured():
        flash("Configure Google OAuth credentials in .env first.", "error")
        return redirect(url_for("index"))
    try:
        redirect_uri = _oauth_redirect_uri()
    except ValueError:
        flash("Invalid GOOGLE_REDIRECT_URI configuration.", "error")
        return redirect(url_for("index"))

    flow = Flow.from_client_config(
        client_config(),
        scopes=SCOPES,
        redirect_uri=redirect_uri,
        autogenerate_code_verifier=True,
    )
    url, state = flow.authorization_url(
        access_type="offline",
        include_granted_scopes="true",
        prompt="consent",
    )
    session["oauth_state"] = state
    session["oauth_code_verifier"] = flow.code_verifier
    current_id()
    return redirect(url)


@app.get("/oauth/callback")
def oauth_callback() -> Any:
    _enforce_rate_limit("auth", "RATE_LIMIT_AUTH_PER_MIN", 20)
    if request.args.get("error"):
        session.pop("oauth_state", None)
        session.pop("oauth_code_verifier", None)
        flash("Google OAuth authorization was cancelled or denied.", "error")
        return redirect(url_for("index"))

    expected_state = session.pop("oauth_state", None)
    code_verifier = session.pop("oauth_code_verifier", None)
    provided_state = request.args.get("state", "")
    if (
        not expected_state
        or not provided_state
        or not hmac.compare_digest(str(expected_state), str(provided_state))
    ):
        flash("OAuth state mismatch. Please reconnect.", "error")
        return redirect(url_for("index"))
    if not request.args.get("code"):
        flash("Missing OAuth authorization code. Please reconnect.", "error")
        return redirect(url_for("index"))

    try:
        redirect_uri = _oauth_redirect_uri()
        flow = Flow.from_client_config(
            client_config(),
            scopes=SCOPES,
            state=expected_state,
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
        )
        flow.fetch_token(authorization_response=request.url)
        creds_dict = json.loads(flow.credentials.to_json())
    except (OAuth2Error, ValueError, OSError, requests.RequestException) as exc:
        app.logger.warning("OAuth callback error: %s", type(exc).__name__)
        flash("Google OAuth token exchange failed. Please reconnect.", "error")
        return redirect(url_for("index"))

    # Rotate session identifier and CSRF token on privilege elevation.
    old_sid = session.get("sid")
    if old_sid:
        auth_store.pop(old_sid, None)
        review_store.pop(old_sid, None)
    new_sid = secrets.token_urlsafe(24)
    session["sid"] = new_sid
    session["_csrf_token"] = secrets.token_urlsafe(32)
    session["demo"] = False
    auth_store.set(new_sid, creds_dict)
    flash("Gmail connected. Your inbox remains private to this local app.", "success")
    return redirect(url_for("index"))


@app.post("/demo")
def demo() -> Any:
    _enforce_rate_limit("demo", "RATE_LIMIT_DEMO_PER_MIN", 30)
    session["demo"] = True
    review_store.set(current_id(), prepare(demo_items()))
    return redirect(url_for("index"))


@app.post("/scan")
def scan() -> Any:
    _enforce_rate_limit("scan", "RATE_LIMIT_SCAN_PER_MIN", 20)
    try:
        days = max(1, min(90, int(request.form.get("days", 7))))
        threshold = max(0, min(30, int(request.form.get("threshold", 3))))
    except (TypeError, ValueError):
        return "Invalid scan settings", 400
    session["days"], session["threshold"] = days, threshold
    sid = current_id()
    if session.get("demo") and not credentials():
        review_store.set(sid, prepare(demo_items()))
    elif credentials():
        try:
            svc = _build_gmail_service_for_session(sid)
            results = load_candidates(svc, days=days, min_days=threshold)
            review_store.set(sid, prepare(results))
        except (HttpError, GoogleAuthError, ValueError, OSError, TimeoutError) as exc:
            flash("Scan failed. Check your Gmail authorization and try reconnecting.", "error")
            app.logger.warning("Gmail scan error: %s", type(exc).__name__)
    else:
        flash("Connect Gmail or open demo mode first.", "error")
    return redirect(url_for("index"))


def _find_thread(sid: str, thread_id: str) -> dict[str, Any] | None:
    if not is_valid_thread_id(thread_id):
        return None
    return next((t for t in review_store.get(sid, []) if t.get("id") == thread_id), None)


@app.post("/draft/<thread_id>")
def edit(thread_id: str) -> Any:
    _enforce_rate_limit("draft", "RATE_LIMIT_DRAFT_PER_MIN", 60)
    sid = current_id()
    thread = _find_thread(sid, thread_id)
    if not thread:
        return "Thread not found", 404
    if thread.get("status") == "sent":
        flash("This reply was already sent and cannot be edited.", "error")
        return redirect(url_for("index") + "#" + thread_id)

    body = normalize_newlines(request.form.get("body", "")).strip()
    if not body or len(body) > 15000 or "\x00" in body:
        flash("Please enter a reply of 1–15,000 characters.", "error")
        return redirect(url_for("index") + "#" + thread_id)
    thread["approved_body"] = body
    thread["status"] = "review"
    flash("Your edited reply is saved locally for review. Nothing was sent.", "success")
    return redirect(url_for("index") + "#" + thread_id)


@app.post("/send/<thread_id>")
def send(thread_id: str) -> Any:
    _enforce_rate_limit("send", "RATE_LIMIT_SEND_PER_MIN", 10)
    sid = current_id()
    thread = _find_thread(sid, thread_id)
    if not thread:
        return "Thread not found", 404
    if session.get("demo") or thread_id.startswith("demo-"):
        flash("Demo mode never sends email. Connect Gmail to send real replies.", "error")
        return redirect(url_for("index") + "#" + thread_id)
    if not credentials():
        return "Not connected", 403
    if request.form.get("confirm") != "SEND THIS REPLY":
        flash("Send not authorized. Type the exact confirmation phrase.", "error")
        return redirect(url_for("index") + "#" + thread_id)
    submitted_body = normalize_newlines(request.form.get("body", ""))
    approved_body = normalize_newlines(str(thread.get("approved_body", "")))
    if submitted_body.strip() != approved_body.strip():
        flash("The draft changed. Save your edits before approving.", "error")
        return redirect(url_for("index") + "#" + thread_id)
    if thread.get("status") == "sent":
        flash("This reply was already sent.", "error")
        return redirect(url_for("index") + "#" + thread_id)
    try:
        svc = _build_gmail_service_for_session(sid)
        send_reply(svc, thread)
        thread["status"] = "sent"
        flash("Reply sent for this thread only.", "success")
    except (HttpError, GoogleAuthError, ValueError, OSError, TimeoutError) as exc:
        app.logger.warning("Send error: %s", type(exc).__name__)
        flash("Gmail could not send this reply. Nothing has been marked sent.", "error")
    return redirect(url_for("index") + "#" + thread_id)


@app.post("/disconnect")
def disconnect() -> Any:
    sid = current_id()
    auth_store.pop(sid, None)
    review_store.pop(sid, None)
    session.clear()
    session["_csrf_token"] = secrets.token_urlsafe(32)
    flash("Disconnected and cleared local session data.", "success")
    return redirect(url_for("index"))


@app.errorhandler(400)
def _bad_request(_exc: HTTPException) -> Any:
    return "Bad request", 400


@app.errorhandler(403)
def _forbidden(_exc: HTTPException) -> Any:
    return "Forbidden", 403


@app.errorhandler(404)
def _not_found(_exc: HTTPException) -> Any:
    return "Not found", 404


@app.errorhandler(413)
def _payload_too_large(_exc: HTTPException) -> Any:
    return "Request payload too large", 413


@app.errorhandler(429)
def _too_many_requests(exc: HTTPException) -> Any:
    if isinstance(exc, HTTPException) and exc.response is not None:
        return exc.response
    return "Too many requests", 429


@app.errorhandler(500)
def _internal_error(_exc: Exception) -> Any:
    return "Internal server error", 500


def _register_shutdown_handlers() -> None:
    def _handle_signal(signum: int, _frame: Any) -> None:
        app.logger.info("Received signal %s; shutting down Inbox Pilot.", signum)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)


if __name__ == "__main__":
    _register_shutdown_handlers()
    app.run(
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=False,
    )
