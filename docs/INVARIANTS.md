# Scanner Invariants

Status: Active
Canonical source: `docs/CROSS_PLATFORM_BUILD_PLAN.md` Section 4
Last reviewed: 2026-07-14

- No third-party cloud dependency is required for core monitoring or analysis.
- Agents continue collecting, evaluating high-confidence rules, and spooling events when the manager is unavailable.
- Raw high-volume telemetry stays local by default; the manager receives normalized events, feature windows, health, and incidents.
- Every security conclusion identifies its evidence, uncertainty, and telemetry coverage.
- High-confidence security rules remain active during baseline learning.
- Signature trust, malware verdict, behavioral anomaly, and sensor health are separate concepts.
- Missing, degraded, denied, or dropped telemetry is never represented as safe.
- Broad allowlisting requires explicit approval; default exceptions are narrow, reversible, and expiring.
- No destructive remediation occurs automatically in the MVP.
- Native operating-system event sources are preferred over high-frequency polling.
- Collection budgets are enforced locally with bounded memory, disk, CPU, and upload queues.
- Agent enrollment, configuration, and updates are authenticated and auditable.
- Personally sensitive event content is minimized and command-line secrets are redacted where practical.
- Security and build decisions remain documented in plain Markdown and tracked by Git.

If wording here diverges from Section 4 of the canonical plan, the canonical plan wins.
