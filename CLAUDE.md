# CLAUDE.md

Guidance for coding agents working in this repository.

## Source of truth

Read these files in order before making architectural or implementation changes:

1. `docs/CROSS_PLATFORM_BUILD_PLAN.md` — canonical product, architecture, contracts, delivery plan, and acceptance gates.
2. `docs/INVARIANTS.md` — concise active guardrails.
3. `docs/PROJECT_CONTEXT.md` — current decisions and repository reality.
4. `docs/NOW.md` — current objective and next executable action.
5. Recent entries in `docs/SESSION_NOTES.md`.

If any active document conflicts with the cross-platform build plan, the cross-platform build plan wins. Files below `docs/archive/` are historical and not active requirements.

## What the project is

Scanner is becoming a private, self-hosted security flight recorder and anomaly monitor for personally managed Windows, Linux, and macOS systems.

- A manager runs on a private Coolify server.
- Agents use native or established platform sensors.
- Agents retain local resilience, bounded spooling, high-confidence rules, and feature calculation.
- The manager correlates events across time and devices and presents evidence-led incidents.
- Scanner complements native antivirus; it does not replace it.
- Behavioral anomaly, signature trust, malware verdict, and sensor coverage remain separate.

## Repository transition

`src/scanner/` implements the superseded Windows-only prototype. It remains useful as regression evidence and for selective reuse. New manager work lives in `src/scanner_manager/`; neither package alone defines the complete target architecture.

Before moving or deleting legacy code:

1. Map legacy modules against Section 16 of the canonical plan.
2. Add replacement tests before removing useful behavior.
3. Preserve any legacy capability until its replacement passes the relevant acceptance gate.

Do not extend the existing hub, Tkinter GUI, volatile baseline lifecycle, or point-score-only detection model.

## Current commands

The project requires Python 3.11 or newer.

```bash
python -m pip install -e .
python -m pytest -q
docker compose --project-directory . --env-file manager/.env.example -f manager/docker-compose.coolify.yml config
```

These commands validate code and deployment structure only; passing them is not evidence that cross-platform detection efficacy gates are satisfied.

## Work rules

- Follow the active sprint and ticket in `docs/NOW.md`.
- Do not introduce deep platform integrations before their delivery phase.
- Prefer established native sensors over custom kernel instrumentation.
- Every event source must expose coverage and permission failures.
- Do not use synthetic production-missing fields as end-to-end acceptance evidence.
- Keep queues, samples, retention, and retries bounded.
- Treat manager and agent schemas as versioned public contracts.
- Add tests for changed behavior and real-host validation where the plan requires it.
- Update `docs/NOW.md` and append `docs/SESSION_NOTES.md` after a completed ticket.
- Update `docs/PROJECT_CONTEXT.md` only when a stable product or architecture decision changes.

## Immediate focus

Sprint P1 is active. The next action is deploying the manager Compose resource to Coolify and verifying domains, health visibility, PostgreSQL persistence, and backups. After that, implement P1-T2 migrations and the manager data model. Do not begin agent rewrites or claim analysis capability from the placeholder worker.
