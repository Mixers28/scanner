# Repository Structure

Status: Transitional
Last updated: 2026-07-14

```text
.
├── README.md
├── SPEC.md                              # pointer to canonical plan
├── CLAUDE.md                            # active repository guidance
├── docs/
│   ├── CROSS_PLATFORM_BUILD_PLAN.md     # canonical source of truth
│   ├── INVARIANTS.md                    # concise working invariants
│   ├── NOW.md                           # active P1 work
│   ├── PROJECT_CONTEXT.md               # current product context
│   ├── THREAT_MODEL.md                  # P0 security/privacy boundaries
│   ├── Repo_Structure.md
│   ├── SESSION_NOTES.md
│   ├── SPRINT_PLAN.md                   # pointer to canonical delivery plan
│   └── archive/
│       ├── windows-mvp/                 # superseded product/spec history
│       └── legacy-agent-workflow/       # superseded coordination workflow
├── manager/
│   ├── docker-compose.coolify.yml        # P1 deployment source of truth
│   ├── docker-compose.local.yml          # loopback-only local override
│   ├── Dockerfile                        # API/worker image
│   └── frontend/                         # minimal nginx status UI
├── schemas/
│   ├── scanner-contracts-v1.schema.json  # canonical contract bundle
│   └── fixtures/                         # Windows/Linux/macOS examples
├── src/
│   ├── scanner/                          # legacy Windows-MVP prototype
│   └── scanner_manager/                  # new central manager package
└── tests/                                # legacy regressions plus P0/P1 tests
```

The target architecture boundaries are defined in Sections 5 and 16 of the canonical plan. Keep legacy code isolated under `src/scanner/`; do not mechanically rearrange or delete it while replacement acceptance tests are incomplete.
