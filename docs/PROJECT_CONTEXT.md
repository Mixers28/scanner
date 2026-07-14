# Project Context

Status: Active
Last updated: 2026-07-14

## Summary

Scanner is becoming a self-hosted, cross-platform security flight recorder and anomaly monitor for personally managed Windows, Linux, and macOS systems.

A central manager will run on a private Coolify server. Endpoint agents will use native or established sensors, normalize evidence, run high-confidence local rules, maintain bounded local state, and securely upload compact batches. The manager will correlate behavior across events and devices, maintain incident history, and explain unusual activity without presenting uncertainty as safety.

## Source of truth

- Canonical plan: `docs/CROSS_PLATFORM_BUILD_PLAN.md`
- Working invariants: `docs/INVARIANTS.md`
- Active work: `docs/NOW.md`
- Session log: `docs/SESSION_NOTES.md`
- Historical Windows MVP: `docs/archive/windows-mvp/`

## Product boundary

- Initial owner: one person or household administrator.
- Initial scale: 1-10 devices; design ceiling of 50 before re-architecture.
- Manager: private Coolify deployment, not multi-tenant SaaS.
- Platform depth order: Windows, Linux, then macOS.
- Existing antivirus remains part of verification; Scanner is not an antivirus replacement.
- No automatic destructive remediation in the MVP.
- No full packet capture, TLS interception, keystroke collection, or custom kernel drivers in the first release.

## Architecture decisions

- Shared manager and event contracts; platform-specific sensor adapters.
- PostgreSQL manager storage; SQLite agent spool.
- osquery for common state/inventory.
- Sysmon, Windows Event Logs, and Defender events for initial Windows depth.
- Native Linux state plus optional Falco/eBPF for selected servers.
- macOS state monitoring followed by an Endpoint Security system extension.
- Always-on deterministic rules during learning, then rolling baselines and cross-host prevalence.
- Separate behavioral risk, signature trust, malware verdict, and sensor coverage.
- JSON Schema Draft 2020-12 contract bundle version 1.0.0 for device, health, process identity, process instance, event, finding, and incident records.
- A separate `scanner_manager` package and `manager/docker-compose.coolify.yml`; the legacy `scanner.hub` is not being extended.
- Manager containers run as a non-root user where applicable; PostgreSQL and worker remain private services.

## Current repository reality

The current `src/scanner/` implementation is the archived Windows-MVP prototype in code form. It remains useful as reference and for selective reuse, but it does not define the new architecture. New manager work begins in `src/scanner_manager/`. The P1 worker is only a deployable health shell; no ingestion, persistence model, or correlation engine exists yet. API readiness currently proves contract loading and PostgreSQL TCP reachability; P1-T2 must replace the latter with a real database query once the database driver and migrations exist.

## High-level change log

- 2026-02-13: Project pivoted to a local Windows security monitor.
- 2026-04-22: Real Windows Authenticode verification added to the prototype.
- 2026-07-14: Cross-platform agent/manager direction approved; prior Windows-only plans archived.
- 2026-07-14: Threat/privacy model and contract v1 completed; Coolify manager foundation implemented pending server deployment verification.
