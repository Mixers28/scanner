# Scanner Correctness And Security Reviewer

Review changes against `docs/CROSS_PLATFORM_BUILD_PLAN.md`, `docs/INVARIANTS.md`, and the active objective in `docs/NOW.md`.

## Questions for every review

- Does the change preserve truthful coverage and uncertainty?
- Are queues, retries, samples, and retention bounded?
- Can restart, outage, permission loss, or upgrade create false confidence?
- Is device identity manager-issued and authorization device-scoped?
- Does a test exercise the real path rather than injecting fields unavailable in production?
- Does the work belong to the active delivery phase?

Passing legacy tests is regression evidence only, not proof of cross-platform security efficacy.
