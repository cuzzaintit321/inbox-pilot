# Architecture Overview

## Design Principles

Inbox Pilot is a local-first Gmail follow-up review application built with Python and Flask. Its primary architectural invariant is **human-approved sending only**:

1. Automated routines may scan, filter, and suggest replies, **never** send email.
2. Sending an email requires explicit user interaction on a single thread: saving edits (`POST /draft/<thread_id>`), typing `SEND THIS REPLY`, and confirming via browser dialog (`static/app.js`) before `POST /send/<thread_id>` executes.
3. Demo mode threads (`demo-*` or `session['demo']`) are strictly barred from `send_reply()`.

## Request & Security Flow

```mermaid
flowchart TD
    Browser["Browser Client"] -->|"HTTPS / Localhost HTTP"| WSGI["Gunicorn (1 worker, 4 threads) / Flask"]
    WSGI --> HostGuard["TRUSTED_HOSTS & Optional ProxyFix"]
    HostGuard --> CsrfGuard["before_request: Origin/Referer + CSRF Token"]
    CsrfGuard --> RateLimit["RateLimiter (Sliding Window)"]
    RateLimit --> Router{"Route Handler"}

    Router -->|"GET /health, /ready"| Health["Liveness / Readiness JSON"]
    Router -->|"GET /oauth/start, /oauth/callback"| OAuth["Google OAuth 2.0 + S256 PKCE"]
    Router -->|"POST /demo, /scan"| Scanner["app/mail.py: load_candidates & score_thread"]
    Scanner --> Drafter["app/drafts.py: OpenAI API or safe_fallback"]
    Router -->|"POST /draft/<id>"| DraftEdit["Normalize & Save Local Draft"]
    Router -->|"POST /send/<id>"| SendGate{"Phrase + Body Match + Not Demo + Not Sent"}
    SendGate -->|"Verified"| SendMail["app/mail.py: send_reply (Header Validated)"]

    OAuth --> AuthStore["BoundedSessionStore: auth_store"]
    Scanner --> ReviewStore["BoundedSessionStore: review_store"]
    DraftEdit --> ReviewStore
    SendGate --> ReviewStore
```

## Module Breakdown

| Path | Responsibility |
| ---- | -------------- |
| `server.py` | Flask application factory, configuration, CSRF/origin hooks, rate limiting, OAuth & workspace routes, error handlers, signal handling |
| `app/security.py` | `FLASK_SECRET_KEY` validation, `ALLOWED_HOSTS` parsing, redirect URI checks, header/email/thread-ID validators, CSP/security headers, `BoundedSessionStore`, `RateLimiter` |
| `app/mail.py` | OAuth credential parsing/refresh, timeout-bounded Gmail API v1 client, HTML-safe body extraction, thread scoring heuristics (`score_thread`), candidate fetching, header-safe `send_reply` |
| `app/drafts.py` | Optional OpenAI Responses API draft generation with bounded timeout and resilient template fallback (`safe_fallback`) |
| `templates/index.html` | Semantic, accessible HTML template with CSRF tokens and zero inline scripts/handlers |
| `static/app.js` | External confirmation handler attached to `.send-form` using `data-recipient` |
| `static/style.css` | Responsive dark dashboard styling with `:focus-visible` and `prefers-reduced-motion` support |

## State & Concurrency Model

- `auth_store` and `review_store` use thread-safe `BoundedSessionStore` instances in process memory (`OrderedDict` guarded by `threading.Lock`, bounded by `MAX_ACTIVE_SESSIONS` and `SESSION_TTL_HOURS`).
- **Important deployment constraint**: Because OAuth credentials and draft review queues reside in local process memory rather than an external encrypted database/Redis store, production WSGI servers **must** run with a single worker process and multiple threads (`gunicorn --workers 1 --threads 4`). Running multiple worker processes without an external shared store causes session state mismatches across requests.

## Trust Boundaries & External Integrations

- **Google OAuth & Gmail API**: `app/mail.py` enforces `GMAIL_TIMEOUT_SECONDS` (default 15s) via `google_auth_httplib2.AuthorizedHttp` and `httplib2.Http(timeout=...)`. OAuth flows enforce S256 PKCE (`code_verifier`) and constant-time `state` validation, followed by `sid` and CSRF token rotation.
- **OpenAI API (optional)**: Only invoked when `OPENAI_API_KEY` is configured. Sends up to the last 6 thread messages (truncated to 3,500 chars each) with prompt-injection-resistant instructions and `OPENAI_TIMEOUT_SECONDS` (default 20s). Failures fall back silently to `safe_fallback()`.
- **Untrusted Email Content**: Incoming email subjects, sender names, addresses, and HTML bodies are treated as untrusted input—stripped of CR/LF/NUL characters in headers, stripped of `<script>`/`<style>` blocks before HTML tag removal, and HTML-escaped by Jinja2.
