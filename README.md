# ✉ Inbox Pilot — AI-Powered Inbox Assistant

[![Tests](https://github.com/cuzzaintit321/inbox-pilot/actions/workflows/tests.yml/badge.svg)](https://github.com/cuzzaintit321/inbox-pilot/actions/workflows/tests.yml)

A runnable, local-first Gmail follow-up assistant with a responsive web UI. Find messages that *might* need a reply, read the full conversation alongside an editable suggestion, and **send each reply only after explicit approval**.

![Inbox Pilot cover](assets/cover.png)

## Features

- Google OAuth 2.0 Gmail connection with S256 PKCE, state verification, and automatic token refresh
- Configurable 7–90-day search window and 0–7-day minimum wait threshold
- Conversation-aware ranking: skips threads where you replied last, automated/promotional emails, and messages without an apparent request
- Original email thread and editable reply displayed side by side
- Optional OpenAI drafting with bounded timeouts (falls back safely to a generic template without an API key)
- Deliberate per-thread send gate: save edits, type `SEND THIS REPLY`, and accept the browser confirmation
- **Demo mode** with fictitious email examples and sending strictly disabled
- Production hardening: per-session CSRF & origin checks, strict CSP without inline scripts, rate limiting, header-injection protection, `/health` & `/ready` probes, and non-root read-only Docker support

## Quick start (local Python)

Python 3.10+ recommended.

```bash
git clone https://github.com/cuzzaintit321/inbox-pilot.git
cd inbox-pilot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python server.py
```

Open `http://127.0.0.1:5000` and select **Explore sample inbox** to test instantly.

### Gmail connection

1. In [Google Cloud Console](https://console.cloud.google.com/), create or select a project.
2. Configure the OAuth consent screen and add your Gmail address as a test user while in testing mode.
3. Create a **Web application** OAuth 2.0 client.
4. Add `http://localhost:5000/oauth/callback` (or your HTTPS callback URL) to **Authorized redirect URIs**.
5. Copy `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` into `.env`, and generate a strong `FLASK_SECRET_KEY`:
   ```bash
   python -c 'import secrets; print(secrets.token_hex(32))'
   ```
6. Restart the server and select **Connect Gmail**.

> [!NOTE]
> Some Gmail scopes are restricted/sensitive and public deployments may require Google verification. Do not commit `.env` or OAuth tokens.

### Optional AI-generated replies

Set `OPENAI_API_KEY` in `.env` and optionally configure `OPENAI_MODEL` (default `gpt-4.1-mini`) and `OPENAI_TIMEOUT_SECONDS` (default `20`). Excerpts of up to the last 6 messages in candidate threads are sent to OpenAI for drafting. **Do not enable this for confidential messages unless permitted.** Without `OPENAI_API_KEY`, the app uses a local template fallback.

## Docker & production deployment

Run with Docker Compose (configured with a non-root user, `read_only: true`, `cap_drop: ALL`, `no-new-privileges`, memory/PID limits, and `/health` healthcheck):

```bash
cp .env.example .env
# Edit .env with strong FLASK_SECRET_KEY and OAuth values
docker compose up --build
```

For production deployments behind an HTTPS reverse proxy:
- Set `APP_ENV=production` and a random `FLASK_SECRET_KEY` (>= 32 characters; startup fails closed if weak or placeholder).
- Set `SESSION_COOKIE_SECURE=1` and remove/disable `OAUTHLIB_INSECURE_TRANSPORT`.
- Set `ALLOWED_HOSTS` to your exact hostnames (wildcards are rejected).
- Set `TRUST_PROXY_COUNT` (e.g., `1`) only when behind a trusted reverse proxy.
- Run Gunicorn with a **single worker and multiple threads** (`gunicorn --workers 1 --threads 4 --bind 0.0.0.0:5000 server:app`) because session credentials and reviewed drafts are stored in process memory.

## Configuration reference

| Variable | Default | Purpose |
| -------- | ------- | ------- |
| `APP_ENV` | `development` | `development` or `production` (enforces non-placeholder secret key) |
| `FLASK_SECRET_KEY` | Ephemeral in dev | Session signing key (>= 32 chars required in production) |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated trusted `Host` headers |
| `SESSION_COOKIE_SECURE` | `0` (`1` in prod/HTTPS) | Marks session cookie `Secure` |
| `SESSION_TTL_HOURS` | `4` | In-memory store and session lifetime (1–24 hours) |
| `MAX_ACTIVE_SESSIONS` | `500` | Bounded capacity for in-memory session stores |
| `TRUST_PROXY_COUNT` | `0` | Number of trusted reverse-proxy hops for `ProxyFix` |
| `GOOGLE_CLIENT_ID` / `SECRET` | *(empty)* | Google OAuth 2.0 Web Client credentials |
| `GOOGLE_REDIRECT_URI` | `http://localhost:5000/oauth/callback` | Authorized OAuth callback URL (`https://` or localhost HTTP) |
| `GMAIL_TIMEOUT_SECONDS` | `15` | HTTP timeout for Gmail API calls (1–60s) |
| `OPENAI_API_KEY` | *(empty)* | Enables optional AI draft generation |
| `OPENAI_MODEL` | `gpt-4.1-mini` | OpenAI model for reply drafts |
| `OPENAI_TIMEOUT_SECONDS` | `20` | OpenAI API timeout (1–120s) |
| `RATE_LIMIT_ENABLED` | `1` | Enables sliding-window rate limits (`1` or `0`) |
| `OAUTHLIB_INSECURE_TRANSPORT` | `1` | Local HTTP OAuth exemption (disable in HTTPS production) |

## HTTP endpoints

| Endpoint | Method | Description |
| -------- | ------ | ----------- |
| `/` | `GET` | Main review dashboard |
| `/health`, `/healthz` | `GET` | Liveness status JSON (`status`, `version`, configuration flags) |
| `/ready` | `GET` | Readiness status JSON (`200` when valid, `503` if invalid config) |
| `/oauth/start` | `GET` | Initiates Google OAuth 2.0 + S256 PKCE authorization |
| `/oauth/callback` | `GET` | Completes OAuth exchange and rotates session/CSRF tokens |
| `/demo` | `POST` | Loads sample inbox threads in read-only demo mode (CSRF protected) |
| `/scan` | `POST` | Scans demo or Gmail threads within `days`/`threshold` bounds (CSRF protected) |
| `/draft/<thread_id>` | `POST` | Saves local reply edits for a single thread (CSRF protected) |
| `/send/<thread_id>` | `POST` | Sends a single approved reply after phrase & body verification (CSRF protected) |
| `/disconnect` | `POST` | Clears local session, auth tokens, and reviewed threads (CSRF protected) |

## Safeguards and limitations

- Demo mode **never sends** email.
- Scanning and drafting **never send** email.
- Gmail tokens and reviewed drafts reside in bounded, TTL-expiring server memory (`BoundedSessionStore`), not persisted to disk; restarting the server clears them.
- Filtering is heuristic (capped at 100 recent search messages by default) and is not guaranteed to surface every thread requiring action.
- Multi-user hosted production deployments would additionally require persistent encrypted session/token storage and user accounts (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)).

## Run checks and tests

```bash
pip install -r requirements-dev.txt
ruff check .
bandit -r server.py app/
pip-audit -r requirements.txt
pytest -v
```

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Tech stack

Python · Flask · Gunicorn · Gmail API · Google OAuth 2.0 (PKCE) · OpenAI API (optional) · Docker · HTML/CSS/JS

## License

MIT — see [LICENSE](LICENSE).

## Commercial Licensing

Existing MIT-licensed material remains available under the MIT license, including commercial use. Separately designated original proprietary material requires prior written authorization and agreed licensing fees for commercial use, redistribution, resale or white-label licensing, except as permitted by law or GitHub terms.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.

## Automated validation

[CI workflow](https://github.com/cuzzaintit321/inbox-pilot/actions/workflows/tests.yml): Runs Ruff lint, Bandit static security scan, `pip-audit` dependency vulnerability scan, full `pytest` suite, and Docker image/Compose validation on every push and pull request.
