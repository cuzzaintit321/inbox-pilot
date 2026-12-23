# Contributing to Inbox Pilot

Thank you for helping improve Inbox Pilot! Please follow these guidelines to keep the project reliable, readable, and safe.

## Development Setup

```bash
git clone https://github.com/cuzzaintit321/inbox-pilot.git
cd inbox-pilot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
```

## Verification Checks

Run all checks locally before opening a pull request:

```bash
ruff check .
bandit -r server.py app/
pip-audit -r requirements.txt
pytest -v
```

If Docker is installed, also validate container builds:

```bash
docker compose config -q
docker build -t inbox-pilot:local .
```

## Engineering & Safety Standards

1. **Preserve human-in-the-loop guarantees**: Never add background sending, automatic sending, or bypasses to the explicit per-thread approval flow.
2. **Maintain security controls**:
   - Do not add inline scripts (`<script>...</script>`) or inline event handlers (`onsubmit=`, `onclick=`) to templates.
   - Keep CSRF tokens on every state-changing form and validate inputs cleanly.
   - Never suppress security findings with `#nosec` or disable failing tests; fix the underlying code pattern.
3. **Logging & privacy**: Never log OAuth tokens, API keys, session identifiers, or raw email bodies.
4. **Tests required**: Add unit, integration, or security regression tests in `tests/` for every bug fix or new feature.
5. **Preserve licensing**: Do not alter `LICENSE` terms or existing attribution notices.

## Pull Request Process

1. Branch from `main` using a descriptive branch name (e.g., `fix/oauth-refresh` or `feat/filter-labels`).
2. Keep commits focused and descriptive.
3. Ensure all GitHub Actions CI checks pass cleanly before requesting review.
