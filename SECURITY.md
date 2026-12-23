# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| < 0.2.0 | No        |

## Security Architecture & Controls

Inbox Pilot is designed around a **human-approved sending only** model:

- **No background or automated sending**: Scanning and drafting never send email. Outbound messages require saving edits locally, typing the exact confirmation phrase (`SEND THIS REPLY`), and confirming the browser prompt.
- **CSRF & Same-Origin enforcement**: Every state-changing `POST`/`PUT`/`PATCH`/`DELETE` request requires a valid per-session cryptographic CSRF token (`hmac.compare_digest`) and matching `Origin`/`Referer` headers when present.
- **Strict Content Security Policy (CSP) & XSS defenses**: Inline scripts and inline event handlers are prohibited (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`). HTML email fallbacks strip `<script>` and `<style>` blocks before tag removal and Jinja2 autoescaping.
- **OAuth 2.0 with S256 PKCE & state verification**: Google OAuth uses `state` comparison (`hmac.compare_digest`), PKCE `code_verifier`/`code_challenge`, redirect URI validation, and session/CSRF token rotation on callback.
- **Email header injection prevention**: Recipient addresses are validated strictly before `EmailMessage` construction, and header fields strip `\r`, `\n`, and `\x00`.
- **Secret hygiene & fail-closed production mode**: Placeholder or weak `FLASK_SECRET_KEY` values (`< 32` chars) are rejected with a startup error when `APP_ENV=production`.
- **Bounded memory & rate limiting**: In-memory session stores enforce capacity limits (`MAX_ACTIVE_SESSIONS`) and TTL expiration (`SESSION_TTL_HOURS`), and sensitive routes are rate-limited.
- **Container hardening**: The `Dockerfile` runs as non-root user `appuser` (`10001`), and `docker-compose.yml` configures `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, and localhost port binding (`127.0.0.1:5000`).

## Reporting a Vulnerability

If you discover a security vulnerability in Inbox Pilot:

1. **Do not** open a public GitHub issue with exploit details, OAuth client secrets, session cookies, or private email excerpts.
2. Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/cuzzaintit321/inbox-pilot/security/advisories/new) for this repository (or contact the maintainer listed in `README.md` / `LICENSE`).
3. Include a clear description of the affected component, reproduction steps, and potential impact.

We aim to acknowledge reports promptly and release fixes with regression tests.
