# Session Notes

This file records decisions and implementation outcomes for the active cross-platform plan. Historical notes are preserved at `docs/archive/windows-mvp/SESSION_NOTES-through-2026-04-22.md`.

## 2026-07-14 — Cross-platform plan promoted

### Decision

- Made `docs/CROSS_PLATFORM_BUILD_PLAN.md` the canonical source of truth.
- Approved a private Coolify manager with agents on Windows, Linux, and macOS.
- Retained local/offline resilience but replaced the old prohibition on a backend with a self-hosted personal manager boundary.
- Preserved the prohibition on automatic destructive remediation for the MVP.

### Repository changes

- Archived the Windows-only specification, sprint plan, invariants, project memory, session history, and repository structure.
- Archived the previous agent-memory workflow documents.
- Recreated active compatibility pointers and working-memory documents for the new direction.
- Kept the existing source and tests unchanged pending P0 threat-model and event-contract work.

### Next action

- Complete P0-T2 by writing the threat and privacy model.

## 2026-07-14 — P0 completed and manager foundation added

### Threat and contract decisions

- Added `docs/THREAT_MODEL.md` with assets, attacker capabilities, trust boundaries, prohibited collection, detector limitations, abuse cases, and residual risks.
- Added strict JSON Schema Draft 2020-12 contracts at version 1.0.0 for the seven P0 entities.
- Added representative Windows, Linux, and macOS fixtures plus negative validation tests.
- Kept behavioral risk, signature trust, malware verdict, and sensor coverage as independent incident dimensions.

### P1-T1 implementation

- Added a new `scanner_manager` package instead of extending the legacy hub.
- Added FastAPI liveness/readiness endpoints using the current lifespan pattern.
- Added a worker process shell with bounded dependency checks; it does not claim to perform correlation yet.
- Added the Coolify Compose topology for API, worker, PostgreSQL, and a minimal nginx frontend.
- Kept worker/PostgreSQL private, used Coolify magic FQDN/password variables, and added a named PostgreSQL volume and service health checks.
- Updated the nginx image to the current 1.30 stable line after checking upstream security/release information. PostgreSQL 17 remains supported through November 2029.

### Validation

- Contract and manager tests: 22 passed.
- `docker compose ... config`: passed with only API/frontend FQDN variables and no host port mappings.
- API, worker, and frontend images built successfully on local ARM Docker.
- All four services started healthy; API and worker ran as non-root UID/GID 10001.
- Host-facing frontend, proxied liveness, and direct readiness endpoints returned the expected content through loopback-only ports.
- Stopping PostgreSQL caused API readiness to return HTTP 503 and the worker probe to fail; both recovered after PostgreSQL restarted.
- A temporary PostgreSQL row survived complete container removal and recreation through the named volume, then the probe table was removed.
- Added `manager/docker-compose.local.yml` so local ports stay isolated from the Coolify deployment source.
- Automated visual browser inspection was unavailable in the session, but the rendered HTML and all HTTP routes were checked directly.
- Coolify HTTPS, domain isolation, health visibility, persistence, and backup acceptance remain pending on the actual server.

### Next action

- Deploy `manager/docker-compose.coolify.yml` in Coolify and complete the P1-T1 server-side acceptance checks before treating the ticket as fully accepted.
