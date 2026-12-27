# AI Security Operations & SOC Analyst

> Open-source, self-hosted AI security operations platform for alert and log correlation, false-positive filtering, threat and IOC enrichment, incident timeline reconstruction, and human-approved containment playbooks.

**Roadmap Stage:** Phase 3 — Engineering, Security, Customer & Operational Specialists · **Status:** v1.2.0 Released

## Implemented Core Capabilities

- **Alert & Log Correlation & Sigma Detection (`/api/v1/alerts/*` & `/api/v1/correlation/*`):** Multi-source SIEM, EDR, and cloud log entity-graph clustering into structured incidents with deterministic Sigma rule evaluation (`SIGMA-001`..`SIGMA-004`).
- **False-Positive Filtering (`/api/v1/correlation/suppression-rules`):** Deterministic suppression rules paired with local-first LLM triage rationale and confidence scoring.
- **Threat & IOC Enrichment & STIX/TAXII Sync (`/api/v1/enrichment/*`):** STIX 2.1 bundle ingestion (`POST /api/v1/enrichment/stix-sync`) into the threat-intel cache plus IP, domain, hash, and CVE extraction with MITRE ATT&CK technique mapping.
- **Timeline & Containment Playbooks (`/api/v1/incidents/{id}/timeline`, `/api/v1/playbooks/*`, `/api/v1/audit/*`):** Chronological cited attack reconstruction and dry-run containment actions gated behind `409`-enforced SOC analyst approval and SHA-256 audit logs.
- **Celery Beat Scheduled Sweeps (`/api/v1/workers/schedules`, `POST /api/v1/workers/tasks/{task_key}/run`):** Periodic background workers (`celery-worker` & `celery-beat`) for STIX/TAXII 2.1 threat feed sync, continuous Sigma (`SIGMA-001`..`SIGMA-004`) alert evaluation, stale unacknowledged P1/P2 incident SLA escalation, and SHA-256 audit-chain integrity verification, with RBAC-protected manual dispatch (`X-SOC-Role`) and offline `task_always_eager` support.
- **Prometheus Telemetry (`/metrics`):** Rate-limit-exempt root `GET /metrics` endpoint in Prometheus 0.0.4 exposition format exposing HTTP request counts/latency, Sigma match & IOC enrichment gauges, HITL containment playbook counters (including `409` gate blocks), worker run counters, and live SHA-256 audit-chain health gauge (`soc_audit_chain_valid`).

## Architecture & Engineering Standards

- **Backend (`backend/`):** Python 3.12+, FastAPI, Pydantic v2, Celery + Celery Beat, Prometheus client telemetry, typed settings with production fail-fast validation, pure ASGI security-header and rate-limit middleware, and versioned `/api/v1/health` probes.
- **Frontend (`frontend/`):** React 18, TypeScript, Vite, Tailwind CSS, Vitest + Testing Library unit tests, and deterministic Chromium Playwright E2E tests (`npm run test:e2e`) served behind unprivileged Nginx in production.
- **Privacy & AI Guardrails:** Offline deterministic `mock` mode for CI/dev, local-first open-weights Ollama support, and cloud PII-redaction switches enabled by default.
- **Containers & CI (`.github/workflows/ci.yml`):** Multi-stage Dockerfiles, PostgreSQL (`pgvector`) + Redis + `celery-worker` + `celery-beat` Compose topology, Ruff + Mypy + Pytest checks, TypeScript + Vitest + Vite build, Playwright E2E (`frontend-e2e-playwright`), `npm audit`, and Trivy filesystem scanning.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the domain module plan.

## Quickstart

### Backend (Local Dev & Tests)

```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
uvicorn app.main:app --reload --port 8000
```

Verify lint, types, and tests:

```bash
ruff check app tests
mypy app
pytest -v
```

### Frontend (Local Dev, Unit & Playwright E2E Tests)

```bash
cd frontend
npm ci
npm run dev
```

Verify typecheck, unit tests, production bundle, and Playwright E2E tests:

```bash
npx tsc --noEmit
npm run test
npm run build
npx playwright install --with-deps chromium
npm run test:e2e
```

### Docker Compose

```bash
docker compose up --build
```

- Frontend UI: `http://localhost:3000`
- Backend API & OpenAPI Docs: `http://localhost:8000/docs`
- Prometheus Metrics: `http://localhost:8000/metrics`

---

## License

Licensed under the [MIT License](LICENSE).
