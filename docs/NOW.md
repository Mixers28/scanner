# NOW — Active Work

Status: Active
Last updated: 2026-07-14
Active branch: `main`

## Current objective

Deploy and verify the P1 manager foundation on the private Coolify server, then begin the PostgreSQL data model.

## Completed

- [x] P0-T1: Approve the cross-platform, self-hosted scope.
- [x] Promote `docs/CROSS_PLATFORM_BUILD_PLAN.md` to canonical source of truth.
- [x] Archive superseded Windows-MVP and legacy workflow documents.
- [x] Refresh active specification, invariants, project context, sprint pointer, and repository guidance.
- [x] P0-T2: Define the threat, privacy, trust-boundary, and detection-claim model.
- [x] P0-T3: Define JSON Schema Draft 2020-12 contracts and cross-platform fixtures.
- [x] Add automated schema and negative contract tests.
- [x] Implement the P1-T1 manager scaffold with API, worker, PostgreSQL, and frontend services.
- [x] Validate the Coolify Compose configuration and manager health behavior.
- [x] Build and run the complete manager stack locally with all services healthy.
- [x] Verify loopback-only HTTP access, non-root manager processes, dependency failure/recovery, and PostgreSQL persistence across container recreation.

## Next deliverables

- [ ] Deploy `manager/docker-compose.coolify.yml` to the private Coolify server.
- [ ] Confirm only API/frontend receive domains and worker/PostgreSQL remain private.
- [ ] Confirm failed health checks are visible and PostgreSQL data survives a redeploy.
- [ ] Configure encrypted off-server PostgreSQL backups before real enrollment.
- [ ] P1-T2: Implement PostgreSQL entities, indexes, migrations, rollback tests, and retention foundations.
- [ ] P1-T3: Implement authenticated enrollment and schema-validated ingestion.
- [ ] Decide whether the common agent supervisor begins in Python or Go while native adapters remain platform-specific.
- [ ] Run Wazuh on a small test set as a telemetry and noise benchmark.

## Guardrails

- Do not add more rules to the legacy point-scoring engine.
- Do not extend the existing hub.
- Do not delete the legacy code until the P0 contracts identify what is reusable.
- Do not begin deep Linux or macOS integrations before one real Windows event completes the new end-to-end pipeline.
- Keep high-confidence detections active during learning.
- Do not describe the P1 worker shell as an analysis engine; it performs dependency health only.
- Do not expose PostgreSQL or the worker through host ports or Coolify domains.

## Next executable action

Deploy the locally accepted P1-T1 Compose resource in Coolify and record the topology, HTTPS, health visibility, persistence, and backup smoke-test results.
