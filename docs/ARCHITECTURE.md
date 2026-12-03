# AI Security Operations & SOC Analyst — Architecture Blueprint

## Overview

Open-source, self-hosted AI security operations platform for alert and log correlation, false-positive filtering, threat and IOC enrichment, incident timeline reconstruction, and human-approved containment playbooks.

This starter repository establishes the production baseline (typed configuration, security headers, health endpoints, CI checks, and Docker Compose topology) so domain features can be implemented cleanly without re-scaffolding infrastructure.

## Planned Domain Modules (`backend/app/`)

- `correlation/` — Alert normalization, entity-graph clustering, and false-positive suppression engine
- `enrichment/` — IOC extractor, threat-intel cache, and MITRE ATT&CK mapper
- `timeline/` — Chronological incident event stitcher with cited raw-log evidence
- `playbooks/` — Advisory containment workflows with dry-run diffs and analyst approval gates

## Security & Operational Invariants

1. **Fail-Fast Production Validation:** `validate_production_security()` refuses startup in `APP_ENV=production` if default dev secrets or wildcard CORS origins remain active.
2. **Cloud PII Redaction:** Outbound cloud LLM adapters run PII scrubbing when `LLM_REDACT_PII_FOR_CLOUD=true`.
3. **Human-in-the-Loop Approvals:** High-impact external writes (emails, accounting entries, identity changes, record merges) require explicit review states and immutable audit trails.
4. **Non-Root Containers:** Both the FastAPI API image and Nginx frontend image run as non-root users with `/api/v1/health/live` and `/api/v1/health/ready` probes.
