# PhishOps v3
Local phishing investigation platform. Python/FastAPI, React/Vite, PostgreSQL (Docker) or SQLite (local fallback). Opaque expiring bearer sessions, scrypt passwords and admin/analyst/viewer authorization.

## Docker setup
Copy `.env.example` to `.env`, set a random alphanumeric DB_PASSWORD, and optionally add provider keys. Run `docker compose up --build -d`, then `docker compose exec phishops python -m backend.create_user admin --role admin`. Open http://localhost:8000. API docs: /docs. Docker binds to loopback only.

## Local setup
Create and activate a Python virtual environment; `pip install -r requirements.txt`. For React: `cd frontend && npm install && npm run build && cd ..`. Without Node dependencies the backend serves the legacy interface. `python -m backend.create_user admin --role admin`; then `uvicorn backend.main:app --host 127.0.0.1 --port 8000`. Local SQLite uses a fresh database; do not reuse v2 database without migration (audit schema changed). PostgreSQL uses DATABASE_URL.

## Workflow
Sign in, load the sample or upload a sanitized .eml, run investigation, inspect headers, findings, indicators and attachments, optionally enrich, save disposition and export JSON. Admins can inspect audit events. Response actions are recommendations, not executed.

## Security and limitations
No submitted URL is visited; reputation requests go to fixed provider endpoints. URL lookups use origin only, so path-specific threats may be missed. Providers receive domains, public IPs and hashes. No full email body is persisted, but subjects, addresses and notes may contain sensitive data. Authentication headers are reported claims, not cryptographically verified. Risk scores are heuristic and not updated by enrichment. MIME parser is basic; no sandbox execution. Four requests per provider per enrichment; no distributed rate limiter, durable caching, background queue, login throttling or tamper-resistant audit. Use locally, not as an internet-facing production service. PostgreSQL and Docker execution, React build/browser tests, and live provider requests are unverified in the build environment.

## Tests
`pip install pytest` then `python -m pytest -q`. Tests cover SQLite API workflow, role restrictions, logout, mock provider responses, URL privacy and attachment hashing. PostgreSQL integration and live provider tests require external infrastructure. No original scripts reused.
