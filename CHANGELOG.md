# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-23

### Security
- Eliminated stored/DOM XSS vector by removing the inline `onsubmit` confirmation attribute in `templates/index.html` and moving confirmation logic to `static/app.js`.
- Added per-session CSRF token validation (`hmac.compare_digest`) and same-origin `Origin`/`Referer` enforcement across all state-changing routes.
- Added strict HTTP security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`, and conditional `Strict-Transport-Security`).
- Fixed Google OAuth PKCE (`code_verifier` persisted through the authorization flow) and rotated `sid` and CSRF tokens on OAuth callback.
- Hardened email sending (`send_reply`) with strict recipient email validation and header sanitization against CR/LF/NUL injection, and stripped `<script>`/`<style>` blocks in HTML email fallbacks.
- Enforced `FLASK_SECRET_KEY` validation (rejecting weak/placeholder secrets in `APP_ENV=production`) and added wildcard rejection in `ALLOWED_HOSTS`.
- Added sliding-window rate limiting on auth, demo, scan, draft, and send endpoints.

### Fixed & Changed
- Fixed credential deserialization bug where `flow.credentials.to_json()` string was passed directly to `Credentials.from_authorized_user_info()`; added expired OAuth token refresh handling in `app/mail.py`.
- Added explicit HTTP timeouts for Gmail (`GMAIL_TIMEOUT_SECONDS`) and OpenAI (`OPENAI_TIMEOUT_SECONDS`) requests.
- Replaced unbounded session dictionaries with thread-safe, TTL-expiring, capacity-bounded `BoundedSessionStore`.
- Normalized CRLF/LF line endings between draft editing and approval verification.
- Added `/health`, `/healthz`, and `/ready` endpoints, clean error handlers (`400`/`403`/`404`/`413`/`429`/`500`), and `SIGTERM`/`SIGINT` handlers.
- Improved template accessibility (`<main>` landmark, skip link, ARIA live alerts, explicit confirmation input label, `:focus-visible` outlines, `prefers-reduced-motion`).

### Added
- `app/security.py`, `static/app.js`, `pyproject.toml`, `requirements-dev.txt`.
- `Dockerfile`, `.dockerignore`, and hardened `docker-compose.yml` (non-root user, `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, healthchecks).
- Comprehensive unit, integration, and security regression tests in `tests/test_mail.py`, `tests/test_drafts.py`, `tests/test_security.py`, and `tests/test_server.py`.
- Expanded `.github/workflows/tests.yml` with `ruff`, `bandit`, `pip-audit`, `pytest`, and Docker build/Compose validation.
- Documentation: `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`.

## [0.1.0] - 2026-12-14

### Added
- Initial release of Inbox Pilot local-first Flask dashboard (`server.py`, `app/mail.py`, `app/drafts.py`, `templates/index.html`, `static/style.css`).
- Google OAuth 2.0 Gmail integration, conversation-aware ranking (`score_thread`), optional OpenAI drafting with template fallback, and demo mode.
- Host restriction (`TRUSTED_HOSTS`), request size limit (`MAX_CONTENT_LENGTH`), scan bounds validation, and error log redaction.
- Initial `pytest` suite (`tests/test_mail.py`) and GitHub Actions workflow (`.github/workflows/tests.yml`).
