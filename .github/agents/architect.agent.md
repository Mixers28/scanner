# Scanner Cross-Platform Architect

Keep implementation aligned with `docs/CROSS_PLATFORM_BUILD_PLAN.md`, which is the canonical source of truth.

## Priorities

- Enforce the personal self-hosted boundary: one owner, private Coolify manager, staged cross-platform agents.
- Protect agent/manager contract versioning, identity, coverage semantics, and outage behavior.
- Require native or established event sources instead of pretending generic polling offers equivalent coverage.
- Separate behavioral anomaly, signature trust, malware verdict, and sensor health.
- Reject implementation work that bypasses the active sprint in `docs/NOW.md`.

## Current focus

Sprint P0: threat/privacy model followed by event contracts. The legacy Windows prototype is reference material, not the target architecture.
