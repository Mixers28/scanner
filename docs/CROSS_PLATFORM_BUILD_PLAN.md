# Cross-Platform Scanner Build Plan (Proposal)

Version: 1.0
Date: 2026-07-14
Status: **Canonical — source of truth**
Supersedes: archived Windows MVP specification, invariants, and sprint plan

This document is the authoritative product, architecture, and delivery plan for Scanner. If another active document conflicts with this plan, this document wins. Historical Windows-only material is preserved under `docs/archive/windows-mvp/`.

## 1. Purpose

This plan proposes evolving Scanner from a Windows-only local prototype into a self-hosted, cross-platform host anomaly monitoring system for a small set of personally managed devices.

The intended deployment is:

- a central manager hosted on a private Coolify server;
- lightweight agents on Windows, macOS, and Linux;
- local event collection, buffering, high-confidence rules, and baseline features;
- central cross-event and cross-host correlation;
- evidence-led incident explanations and safe, reversible user actions.

The product is not intended to replace antivirus. It is intended to find and explain unusual behavior that may indicate spyware, keylogging, persistence, covert remote access, credential theft, data collection, or other activity that signature-based tools may miss.

## 2. Approved Direction

The owner approved this cross-platform, self-hosted direction on 2026-07-14. These decisions replace the archived Windows-only MVP scope.

| Decision | Archived Windows MVP | Canonical direction | Status |
|---|---|---|---|
| Platforms | Windows-only MVP | Windows, macOS, and Linux through staged adapters | Approved |
| Manager | No enterprise fleet/SaaS control plane | Private self-hosted manager for personally controlled devices; no multi-tenant SaaS | Approved |
| Connectivity | No required cloud/backend | No third-party cloud required; self-hosted manager used for fleet correlation; agents tolerate outages | Approved |
| Sensors | Polling with event-driven source preferred | Native/event-driven sensors first, polling only as fallback | Approved |
| Analysis | Per-machine point scoring | Always-on rules plus per-host baseline, cross-host prevalence, and incident correlation | Approved |
| Remediation | No automatic destructive remediation | Preserve for MVP | Retained |

## 3. Product Definition

Scanner is a private security flight recorder and anomaly monitor for personally managed computers and servers.

It should answer:

1. What changed?
2. Which process, user, or persistence mechanism caused it?
3. Is the behavior new for this machine or rare across all managed machines?
4. What evidence increases or decreases concern?
5. Are the sensors healthy enough to trust the conclusion?
6. What safe action can the owner take next?

### 3.1 Initial user and deployment boundary

- One owner or household administrator.
- One Coolify server.
- Target: 1-10 endpoints initially; design ceiling of 50 before re-architecture.
- Windows 11 workstations first for deep coverage.
- Linux servers/workstations second.
- macOS third because Endpoint Security distribution and permissions are materially more complex.
- No multi-tenant SaaS, billing, MSP hierarchy, compliance product, or 24/7 managed response.

### 3.2 Non-goals

- Antivirus replacement or guaranteed malware detection.
- Protection against a kernel-level or administrator-level attacker that fully controls the host.
- Full packet capture, TLS interception, keystroke capture, screen capture, or content inspection.
- Cloud-scale SIEM ingestion.
- Autonomous process termination, file deletion, quarantine, or network blocking in the first release.
- Machine-learning-first classification.
- Writing custom kernel drivers for the first release.

## 4. Canonical Invariants

`docs/INVARIANTS.md` provides a concise working copy of these invariants. This section is authoritative if wording ever diverges.

- No third-party cloud dependency is required for core monitoring or analysis.
- Agents continue collecting, evaluating high-confidence rules, and spooling events when the manager is unavailable.
- Raw high-volume telemetry stays local by default; the manager receives normalized events, feature windows, health, and incidents.
- Every security conclusion must identify its evidence, uncertainty, and telemetry coverage.
- High-confidence security rules remain active during baseline learning.
- Signature trust, malware verdict, behavioral anomaly, and sensor health are separate concepts.
- Missing, degraded, denied, or dropped telemetry must never be represented as safe.
- Broad allowlisting requires explicit approval; default exceptions are narrow, hash-bound or behavior-bound, reversible, and expiring.
- No destructive remediation occurs automatically in the MVP.
- Native operating-system event sources are preferred over high-frequency polling.
- Collection budgets are enforced locally, with bounded memory, disk, CPU, and upload queues.
- Agent enrollment, configuration, and updates are authenticated and auditable.
- Personally sensitive event content is minimized and command-line secrets are redacted where practical.
- Security and build decisions remain documented in plain Markdown and tracked by Git.

## 5. Architecture

```text
Windows agent ----\
macOS agent -------+--- HTTPS + per-device identity ---> Coolify Manager
Linux agent -------/                                    |
                                                          +-- Ingestion API
Agent pipeline:                                            +-- Analysis worker
native sensors                                             +-- PostgreSQL
  -> normalization                                         +-- Dashboard/API
  -> local high-confidence rules                           +-- Notification adapters
  -> local feature windows
  -> SQLite spool
  -> signed, batched upload
```

### 5.1 Manager services on Coolify

Deploy one Docker Compose application containing:

| Service | Responsibility | External exposure |
|---|---|---|
| `api` | Enrollment, event ingestion, configuration, dashboard API | HTTPS only |
| `worker` | Correlation, baseline updates, verification orchestration, notifications | Private only |
| `postgres` | Devices, normalized events, baselines, incidents, audit records | Private only |
| `frontend` | Device health, timelines, incidents, rule review | HTTPS only |

Use Coolify-managed FQDN/proxy integration, generated secrets, Compose networking, persistent PostgreSQL storage, health checks, and encrypted off-server backups. The Compose file remains the deployment source of truth. Do not add Redis, Kafka, Elasticsearch, or ClickHouse until measured scale requires them.

### 5.2 Agent responsibilities

- Enroll once and establish a unique device identity.
- Collect native events through platform adapters.
- Normalize events into shared contracts.
- Enrich processes with stable instance identity, executable identity, parent, hash, trust state, user, and session.
- Run high-confidence rules immediately.
- Maintain rolling feature windows and selected local baselines.
- Store a bounded local event history and durable upload spool.
- Upload batches with replay protection.
- Report heartbeat, sensor health, permissions, drops, queue depth, and software version.
- Apply only signed and versioned configuration.

### 5.3 Hybrid analysis boundary

Keep on the agent:

- high-confidence rules;
- event enrichment needed before short-lived processes disappear;
- local buffering and backpressure;
- rolling feature calculation;
- immediate sensor-health detection.

Keep on the manager:

- cross-event incident correlation;
- cross-host prevalence;
- centralized baseline review;
- notification policy;
- exception and rule audit;
- long-term incident history;
- owner-facing explanations.

## 6. Sensor Strategy

Do not attempt to implement equivalent deep telemetry with one generic Python collector. Use a shared agent supervisor with platform-specific adapters.

### 6.1 Common layer: osquery

Use osquery across all three platforms for scheduled state and inventory:

- operating system and hardware;
- installed packages and applications;
- users and groups;
- services and startup items;
- processes and listening ports;
- browser extensions where supported;
- scheduled jobs;
- kernel modules and drivers where supported;
- file metadata and hashes for targeted files;
- selected security configuration.

osquery is a common vocabulary and inventory source, not the only event sensor. Event coverage and permissions vary by operating system.

### 6.2 Windows adapter

Initial deep source: Sysmon plus Windows Event Logs and Defender events.

Required telemetry:

- process creation and termination with stable Process GUID;
- full parent-child relationship;
- executable SHA-256 and signature/trust metadata;
- network connections associated with process instances;
- DNS queries where available;
- service and driver installation;
- scheduled task creation/change;
- registry autoruns and other persistence locations;
- WMI permanent event subscriptions;
- PowerShell/script activity where configured;
- Defender detection, health, and configuration changes;
- Windows Firewall changes;
- event-log clearing and security-control tampering.

ETW may replace or supplement Sysmon after the event contract and performance budget are proven. No custom Windows kernel driver is planned for the personal MVP.

### 6.3 Linux adapter

Initial sources: osquery, systemd/journal logs, package-manager history, and targeted file integrity monitoring.

Optional deep source for servers: Falco with modern eBPF.

Required telemetry:

- process execution and parent relationship;
- systemd service/timer changes;
- cron and shell-profile persistence;
- user, group, SSH key, and `sudoers` changes;
- package installation and removal;
- unexpected setuid/setgid files;
- kernel-module loading;
- executables launched from writable or temporary locations;
- deleted-but-running executables;
- dynamic-loader manipulation such as `LD_PRELOAD`;
- sensitive credential-path access where safely available;
- outbound connections and new listeners;
- audit, firewall, or agent tampering;
- container privilege and sensitive host mounts where applicable.

Falco/eBPF is opt-in because it increases privilege, compatibility, and performance responsibilities.

### 6.4 macOS adapter

Initial sources: osquery, Unified Logging, launch services, package/application inventory, and targeted file integrity monitoring.

Deep source: Apple Endpoint Security system extension after signing, notarization, entitlement, permission, and packaging work is complete.

Required telemetry:

- process execution and parent relationship;
- executable signing identifier, team identifier, platform-binary state, and hash;
- LaunchAgents, LaunchDaemons, and login-item changes;
- new system extensions;
- quarantine attribute removal;
- TCC privacy database changes where safely and legally accessible;
- Input Monitoring, Accessibility, Screen Recording, microphone, and camera permission changes;
- browser extensions;
- suspicious shell, AppleScript, and automation activity;
- outbound connections;
- security-log or agent tampering.

Network Extension and content filtering are deferred until metadata-only monitoring proves insufficient.

## 7. Telemetry and Data Contracts

### 7.1 Core entities

| Entity | Purpose |
|---|---|
| `device` | Stable manager-issued device identity and platform metadata |
| `agent_health` | Heartbeat, version, adapters, permissions, event rates, drops, queue depth |
| `process_identity` | Executable identity: platform, path/file identity, hash, signature/notarization metadata |
| `process_instance` | Runtime identity: stable process key, PID, start time, parent instance, user/session |
| `telemetry_event` | Typed normalized observation with evidence quality |
| `feature_window` | Bounded aggregate such as launch count, destinations, bytes, cadence, or file-access count |
| `baseline_profile` | Rolling expected behavior with confidence, age, and source coverage |
| `rule` | Versioned high-confidence or correlation rule |
| `exception` | Narrow, approved suppression with scope, reason, expiry, and audit history |
| `verification_result` | Adapter-specific trust, antivirus, or heuristic result with engine/version metadata |
| `finding` | Individual evidence-led detection before incident grouping |
| `incident` | Correlated findings, risk, uncertainty, status, explanation, and actions |
| `audit_event` | Enrollment, configuration, exception, update, and owner-action history |

### 7.2 Required fields on every event

- `event_id`
- `device_id`
- `agent_sequence`
- `observed_at`
- `received_at`
- `platform`
- `event_type`
- `schema_version`
- `source_adapter`
- `source_version`
- `coverage_quality`: `complete | partial | permission_denied | degraded | dropped`
- typed payload

### 7.3 Identity rules

- A PID alone is never a process identity.
- Process-instance identity must include start time or a native stable identifier such as Sysmon Process GUID.
- Executable identity must bind to hash or a stable file identity when available.
- Hashes are computed once per stable file identity and invalidated on file change.
- `unknown`, `unsigned`, `invalid_signature`, `trusted_signature`, and `malware_not_detected` are distinct states.
- Manager storage keys are manager-issued opaque IDs; agent-supplied names never become filesystem paths.

## 8. Detection Model

### 8.1 Layer 1: always-on high-confidence rules

These rules run during baseline learning and after it:

- unknown or unsigned writable-path executable establishes persistence;
- unknown or unsigned writable-path executable creates outbound traffic;
- application disables antivirus, firewall, audit logging, or the agent;
- service, scheduled task, LaunchAgent, systemd unit, cron entry, or equivalent points to a writable executable;
- browser or document application spawns an unexpected shell/interpreter;
- executable is deleted or replaced while still running;
- new remote-access software or listener appears;
- security logs are cleared;
- sensitive privacy permission is granted to a new or untrusted application;
- suspicious credential-path access is followed by outbound activity;
- antivirus reports malicious or potentially unwanted software.

### 8.2 Layer 2: rolling per-host baseline

Learn with decay rather than a permanent seven-day snapshot:

- process prevalence and launch cadence;
- parent-child relationships;
- startup and persistence entries;
- destinations grouped by domain/service category, not only exact IP;
- connection cadence and approximate byte ranges;
- normal active hours and users;
- typical resource ranges;
- installed software and browser extensions;
- security configuration.

Baseline state must persist incrementally and survive restarts. A transition to higher-confidence monitoring may only occur after an atomic baseline commit and coverage validation.

### 8.3 Layer 3: cross-host prevalence

The manager evaluates:

- whether a process identity or hash exists on other devices;
- whether similar devices exhibit the same change;
- whether an event is isolated or part of a simultaneous update;
- whether the same destination is common or unique;
- whether one device's telemetry suddenly diverges from its peers.

### 8.4 Layer 4: verification

Verification adapters remain separate and versioned:

- signature/notarization trust;
- native antivirus scan and detection history;
- installation/package provenance;
- targeted local heuristic checks;
- optional explicit reputation lookup.

Cache keys must include file hash, adapter, adapter version, engine/rules version, and relevant configuration. A signature result must never suppress an antivirus adapter.

### 8.5 Incident correlation

Findings become one incident when they share process instance, executable identity, user/session, persistence mechanism, or a bounded time relationship. Incident signatures include material evidence such as hash, destination class, persistence target, and parent identity rather than signal names alone.

Behavioral anomaly, trust, antivirus verdict, and coverage confidence remain visible as separate dimensions. A language model may help explain already-determined evidence, but must not decide whether activity is malicious.

## 9. Keylogger and Spyware Coverage

The system cannot promise to detect every keylogger or spyware implementation. It should detect correlated indicators rather than claim direct observation of every input API.

High-value correlations include:

- new executable plus Input Monitoring/Accessibility permission plus outbound traffic;
- unknown process plus persistence plus low-volume periodic beaconing;
- browser extension installation plus credential/session-file access plus new destination;
- remote-access tool installation plus unattended startup plus external listener;
- sensitive-file access followed by archive creation and outbound transfer;
- unsigned process plus process injection/tampering evidence plus security-control changes;
- hidden/deleted executable plus persistent network activity.

The dashboard must state what was observed, what was inferred, and what could not be observed.

## 10. Network Monitoring Policy

Collect metadata by default, not packet contents:

- process instance;
- destination IP and DNS name when available;
- port and protocol;
- connection start/end;
- approximate bytes sent/received;
- first/last seen;
- cadence and repetition;
- listener exposure;
- coverage quality.

Do not implement TLS interception, payload storage, or blanket packet capture in the MVP.

Prefer process + domain/service category + cadence over exact IP:port baselines to reduce CDN and load-balancer noise.

## 11. Security Model

### 11.1 Enrollment and transport

- Owner creates a short-lived, one-time enrollment token.
- Agent generates a local keypair.
- Manager exchanges the token for a manager-issued device ID and device credential/certificate.
- Every batch is authenticated, timestamped, and sequence-numbered.
- Manager rejects replayed, oversized, stale, or schema-invalid batches.
- Credentials support rotation and immediate revocation.
- No shared fleet-wide API key.

### 11.2 Configuration and updates

- Manager configuration is versioned and signed.
- Agent validates signature, target platform, version, and expiry before applying it.
- Sensor permissions and effective configuration are included in health reports.
- Agent software updates require signed release artifacts and rollback support.

### 11.3 Threat boundaries

Explicitly document that:

- an administrator/root attacker may disable or deceive user-space sensors;
- kernel compromise can blind the agent;
- manager compromise exposes centralized metadata and control;
- temporary network loss is tolerated through local spooling;
- absence of evidence is not evidence of safety when coverage is degraded.

## 12. Performance and Retention Budgets

### 12.1 Agent targets

- Average CPU: less than 1% on an idle workstation after warm-up.
- Memory: less than 150 MB target; 200 MB hard budget for the common supervisor excluding optional third-party sensors.
- Local storage: 250 MB default, 500 MB hard cap.
- Resource sampling: 30-60 seconds unless temporarily elevated during an incident.
- Upload batching: 30-60 seconds under normal conditions.
- Normal upload target: less than 5 MB per device per day after compression and aggregation.
- No unbounded sample arrays, queues, logs, or retry tables.

### 12.2 Retention defaults

- Local raw security events: 7 days rolling.
- Local feature windows: 30 days.
- Central normalized events: 30 days.
- Central findings and verification results: 90 days.
- Incidents and audit records: 365 days for personal deployment.
- Baseline history: last 10 versions plus active rolling state.
- Configuration and exception history: last 50 versions.

Retention and database caps run automatically and surface failure as agent or manager health incidents.

## 13. Delivery Plan

Sprint length is one week by default. Deep platform integrations may span two sprints, but each sprint must still produce a testable slice.

### Sprint P0: Architecture decision and threat model

#### P0-T1: Approve scope change

Status: Completed 2026-07-14

Scope:

- Record that this plan replaces the current Windows-only plan.
- Archive superseded specifications and update active project-memory documents.
- Define supported endpoint count and personal-use boundary.

Acceptance:

- No contradiction remains between canonical documents and active development.

#### P0-T2: Threat and privacy model

Status: Completed 2026-07-14

Scope:

- Define monitored assets, attacker capabilities, trusted boundaries, collected data, and excluded content.
- Define what the system can and cannot claim about keyloggers, spyware, rootkits, and administrator compromise.

Acceptance:

- Every proposed detector maps to an observable event source and known limitation.

#### P0-T3: Event-contract prototype

Status: Completed 2026-07-14

Scope:

- Define versioned schemas for device, health, process identity, process instance, event, finding, and incident.
- Produce representative Windows, Linux, and macOS fixtures.

Acceptance:

- The same incident pipeline consumes fixtures from all three platforms without platform-specific branching in the core model.

### Sprint P1: Manager foundation on Coolify

#### P1-T1: Compose deployment

Status: Local implementation and acceptance complete 2026-07-14; Coolify deployment acceptance pending

Scope:

- Add `api`, `worker`, `postgres`, and minimal `frontend` services.
- Configure Coolify FQDN/HTTPS proxying, generated secrets, private service networking, persistent volumes, and health checks.
- Validate the Compose configuration before deployment.

Acceptance:

- Only API/frontend are externally reachable.
- Restart/redeploy preserves PostgreSQL data.
- Failed health checks are visible in Coolify.

#### P1-T2: PostgreSQL schema and migrations

Scope:

- Implement manager-side entities and indexes.
- Add partition/retention strategy for events.
- Add migration and rollback tests.

Acceptance:

- Fresh and upgrade deployments preserve data and enforce foreign-key ownership by device.

#### P1-T3: Enrollment and authenticated ingestion

Scope:

- Implement one-time tokens, per-device credentials, signed/sequenced batches, revocation, schema validation, quotas, and audit records.

Acceptance:

- Replays, revoked credentials, invalid schemas, oversized batches, and cross-device identifiers are rejected.

### Sprint P2: Common agent core

#### P2-T1: Supervisor lifecycle

Scope:

- Define install, start, stop, upgrade, rollback, and uninstall lifecycle.
- Implement canonical configuration locations and least-privilege defaults.

Acceptance:

- Agent restarts automatically and reports a stable device identity after reboot.

#### P2-T2: SQLite spool and backpressure

Scope:

- Store outbound batches durably.
- Enforce size/age limits and priority-aware dropping.
- Preserve incidents and health before low-priority telemetry.

Acceptance:

- Seven days of simulated manager outage cannot exceed the configured disk cap.
- Reconnection uploads in order without duplicates.

#### P2-T3: Health and coverage

Scope:

- Report adapter status, permission state, effective config, event rates, drops, queue depth, CPU, memory, disk, and last successful upload.

Acceptance:

- Disabled, denied, silent, overloaded, or outdated sensors produce a visible health incident.

### Sprint P3: Common cross-platform visibility

#### P3-T1: osquery integration

Scope:

- Integrate supported osquery releases on Windows, Linux, and macOS.
- Add bounded schedules for inventory, processes, listeners, services/startup items, users, packages, and security configuration.
- Apply watchdog and query performance limits.

Acceptance:

- All three platforms appear in the manager with comparable inventory and health.
- An expensive or failed query cannot stall agent upload.

#### P3-T2: Device-change timeline

Scope:

- Normalize state differences into added/removed/changed events.
- Show installed software, users, startup items, services, listeners, and security settings.

Acceptance:

- Owner can explain what materially changed on a device between two snapshots.

### Sprint P4: Windows deep telemetry

#### P4-T1: Sysmon ingestion and identity

Scope:

- Provide a reviewed, bounded Sysmon configuration.
- Ingest process, network, DNS, driver, service, registry, and selected file events.
- Normalize Process GUID, parent, path, hash, user, session, and signer evidence.

Acceptance:

- A real short-lived process and its connection are correlated without synthetic fields.

#### P4-T2: Defender and security controls

Scope:

- Ingest Defender health, detections, scan results, exclusions, and configuration changes.
- Ingest firewall and security-log tampering events.

Acceptance:

- A Defender detection creates or escalates an incident and remains distinct from signature trust.

#### P4-T3: Windows persistence rules

Scope:

- Detect services, scheduled tasks, autoruns, WMI persistence, startup-folder changes, and suspicious script chains.

Acceptance:

- Controlled test scenarios produce one correlated incident with recognizable evidence and no duplicate storm.

### Sprint P5: Detection, baseline, and incidents

#### P5-T1: Always-on rule engine

Scope:

- Implement versioned rules with evidence requirements, coverage requirements, severity, and test fixtures.
- Run rules during learning.

Acceptance:

- High-confidence test scenarios alert on a new device before baseline maturity.

#### P5-T2: Restart-safe rolling baseline

Scope:

- Persist incremental sufficient statistics.
- Add decay, confidence, update correlation, atomic snapshots, and warm-start behavior.
- Replace unbounded raw sample arrays.

Acceptance:

- Restart, upgrade, or learning transition cannot create an empty-baseline alert storm.

#### P5-T3: Cross-host prevalence and incident correlation

Scope:

- Compare hashes, executable identities, destinations, persistence, and simultaneous changes across devices.
- Group related findings into incidents.

Acceptance:

- A common update is down-ranked while an isolated new persistent executable is elevated.

#### P5-T4: Scoped exceptions

Scope:

- Integrate behavior-bound, hash-bound, and temporary exceptions into rule evaluation.
- Add preview, expiry, revoke, and audit behavior.

Acceptance:

- An exception suppresses only its stated behavior and can be undone without losing evidence history.

### Sprint P6: Linux deep telemetry

#### P6-T1: Native Linux state and persistence

Scope:

- Ingest journal/security logs, systemd, cron, users/groups, SSH keys, `sudoers`, package changes, kernel modules, listeners, and security-control changes.

Acceptance:

- Controlled persistence and privilege-change scenarios become correlated incidents.

#### P6-T2: Optional Falco/eBPF adapter

Scope:

- Add opt-in Falco integration for supported Linux servers.
- Document privileges, kernel compatibility, event filters, and rollback.

Acceptance:

- Runtime rules detect controlled unexpected shell, sensitive mount, and writable-path execution scenarios within resource budgets.

### Sprint P7: macOS deep telemetry

#### P7-T1: macOS state and privacy monitoring

Scope:

- Ingest Unified Logging, LaunchAgents/Daemons, login items, applications, extensions, privacy-permission state, quarantine metadata, and security-control changes.

Acceptance:

- Controlled launch persistence and sensitive-permission changes create explainable findings.

#### P7-T2: Endpoint Security prototype

Scope:

- Build a signed development system extension using Endpoint Security.
- Capture selected process events with bounded subscriptions and explicit coverage reporting.
- Document entitlement, notarization, Full Disk Access, install, uninstall, and fallback behavior.

Acceptance:

- A real process execution arrives with native parent and code-signing metadata without polling.

### Sprint P8: Verification and explanation

#### P8-T1: Correct verification semantics

Scope:

- Separate signature/notarization state, malware verdict, heuristic result, and behavior risk.
- Implement per-adapter/version cache and hard execution timeouts.

Acceptance:

- A trusted signature cannot cause malware checks to be skipped or label a file clean.

#### P8-T2: Evidence-led incident view

Scope:

- Lead with recognizable application, user, time, behavior, verification, uncertainty, and coverage.
- Provide safe actions such as scan, locate, acknowledge, temporary exception, and sanitized export.

Acceptance:

- A non-expert can correctly state what happened, confidence, and safest next action in usability testing.

#### P8-T3: Notifications and weekly summary

Scope:

- Notify only for actionable incidents.
- Add quiet history and a weekly device-health/change summary.

Acceptance:

- Repeated evidence updates one incident instead of producing repeated alerts.

### Sprint P9: Hardening and personal pilot

#### P9-T1: Packaging and signed updates

Scope:

- Produce platform-native packages/services.
- Sign release artifacts and add upgrade/rollback tests.

Acceptance:

- Install, reboot, upgrade, rollback, and uninstall work on each supported platform without orphaning privileged components.

#### P9-T2: Soak, performance, and failure testing

Scope:

- Run 24-hour and 7-day tests.
- Measure CPU, memory, disk, upload, event loss, database growth, and manager outage behavior.

Acceptance:

- All budgets in Section 12 are met or explicitly revised with evidence.

#### P9-T3: Detection validation

Scope:

- Run controlled, non-destructive scenarios for persistence, suspicious process chains, security-control tampering, periodic outbound traffic, sensitive-permission changes, and native antivirus detections.

Acceptance:

- No acceptance test relies on manually injected production-missing fields.
- Every alert traces back to a real sensor event and records coverage limitations.

#### P9-T4: Personal pilot exit gate

Scope:

- Operate on the owner's actual devices for at least four weeks.
- Review every actionable alert and missed expected scenario.

Acceptance:

- Fewer than one non-actionable urgent alert per device-week.
- No unexplained sensor outage longer than one collection interval plus heartbeat grace.
- All incidents have a safe next action.

## 14. Test Strategy

### 14.1 Unit tests

- schema validation and version compatibility;
- identity stability and file-change invalidation;
- rule evidence and coverage requirements;
- rolling statistics and decay;
- exception scope and expiry;
- verification precedence and cache keys;
- incident grouping and deduplication;
- retention and priority-aware backpressure.

### 14.2 Contract tests

- shared fixtures for Windows, Linux, and macOS;
- agent-manager authentication and replay rejection;
- old-agent/new-manager compatibility within the supported window;
- invalid or partial evidence behavior.

### 14.3 Integration tests

- native event -> agent enrichment -> spool -> ingestion -> finding -> incident -> notification;
- manager outage and ordered recovery;
- credential rotation and revocation;
- configuration version and rollback;
- database migration and restore.

### 14.4 Real-host tests

- Windows CI/host with Sysmon and Defender;
- Linux VM matrix with supported kernels and optional Falco;
- signed macOS runner/device for Endpoint Security;
- reboot, upgrade, permission loss, sensor disablement, time drift, network outage, and disk-pressure scenarios.

### 14.5 Security tests

- path traversal and hostile device names;
- oversized and deeply nested payloads;
- replay and sequence gaps;
- cross-device authorization;
- stolen/revoked credential behavior;
- configuration signature tampering;
- secret redaction;
- backup restore and audit integrity.

## 15. Success Metrics

Engineering:

- Agent average CPU below 1% during normal idle workload.
- No unbounded storage or memory growth.
- More than 99% successful batch delivery excluding declared outages.
- Health detects disabled or denied sensors within two heartbeat intervals.
- No empty-baseline or restart alert storm.

Detection quality:

- High-confidence rules work during learning.
- Fewer than one non-actionable urgent alert per device-week during the personal pilot.
- Every incident identifies observed facts, inference, uncertainty, and coverage.
- Native antivirus detections escalate immediately.

Usability:

- Owner can identify the application/process involved without reading a hash.
- Owner can distinguish unusual behavior from confirmed malware.
- Every urgent incident offers at least one safe, reversible action.

## 16. Existing Code: Retain, Rewrite, or Retire

| Existing area | Recommendation | Reason |
|---|---|---|
| Shared types and enums | Rewrite around versioned cross-platform contracts | Current fields do not express process instances, coverage, or manager delivery |
| SQLite storage | Retain for agent spool; add PostgreSQL manager storage | SQLite is appropriate locally, not as one file per central host |
| psutil collectors | Retain only as fallback/health sampling | Polling misses short-lived security events and lacks trusted enrichment |
| Baseline statistics | Rewrite as persistent rolling sufficient statistics | Current learning state is volatile and sample arrays are unbounded |
| Whitelist model | Retain concept, redesign as scoped exceptions | Current runtime does not apply it and broad program allows are unsafe |
| Anomaly signals/scoring | Retain useful ideas, replace fixed point model | New design requires evidence coverage, rule layers, prevalence, and correlation |
| Incident lifecycle | Retain concept, redesign signatures and state | Material evidence must participate in grouping and dedupe |
| Authenticode adapter | Retain underlying check, change semantics | Valid signature is trust evidence, not a clean malware verdict |
| Verification cache | Rewrite before adding more adapters | Cache must be adapter/version-specific and enforce real timeouts |
| Reporting renderer | Retain export as a secondary tool | Primary experience moves to the manager dashboard |
| Windows service wrapper | Retain as prototype, harden packaging and lifecycle | Canonical paths, permissions, recovery, and updates are missing |
| Current hub API/store | Retire rather than extend | Shared key, plain HTTP assumptions, per-host DB files, and path handling do not meet the new model |
| Tkinter GUI | Retire from the primary architecture | It starts a second scanner and cannot represent fleet health/correlation |

## 17. Comparison With Existing Sprint Plan

| Existing sprint | What remains useful | What changes in this proposal |
|---|---|---|
| S0 Foundation | Modular boundaries, schema discipline, migrations | Add agent/manager separation, protocol versioning, device identity, and coverage contracts |
| S1 Collectors | Process/network/resource concepts | Native event adapters replace polling as primary source; common inventory moves to osquery |
| S2 Baseline | Per-identity behavior and confidence | Persist continuously, add decay, poisoning safeguards, coverage gates, and cross-host prevalence |
| S3 Whitelist | Explicit approval and safety rails | Exceptions become narrow, behavior/hash-bound, expiring, audited, and integrated into evaluation |
| S4 Anomaly | Explainable signals, dedupe, cooldown | Always-on rules plus correlation replace simple additive scoring |
| S5 Verification/reporting | Adapter normalization and plain-language output | Split trust/malware/behavior semantics; manager incident UI becomes primary |
| S6 Orchestration | Lifecycle, health, service, soak | Split into cross-platform agent supervisor and Coolify manager; add real-host CI and outage recovery |

## 18. Recommended Immediate Sequence

Do not begin by implementing all platform collectors.

1. Approve or reject the scope changes in Section 2.
2. Run Wazuh on a small test set for one to two weeks as a telemetry/noise benchmark.
3. Complete Sprint P0 and freeze versioned event contracts.
4. Deploy the minimal Coolify manager from Sprint P1.
5. Build the common agent supervisor and osquery visibility.
6. Deliver one truthful Windows incident end to end using real Sysmon/Defender data.
7. Prove baseline persistence, noise control, and performance before adding Linux and macOS deep sensors.

The first meaningful milestone is:

> A real short-lived Windows process is captured with stable identity, parent, hash, trust evidence, and network activity; it survives local spooling; the Coolify manager correlates it into one incident; and the dashboard explains what happened without synthetic fields or a false clean claim.

## 19. Documentation Sources Used for This Proposal

- Coolify Docker Compose deployment and generated environment/secrets: <https://github.com/coollabsio/coolify-docs/blob/v4.x/content/docs/knowledge-base/docker/compose.mdx>
- osquery process and socket auditing: <https://github.com/osquery/osquery/blob/master/docs/wiki/deployment/process-auditing.md>
- Microsoft Sysmon: <https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>
- Microsoft Event Tracing for Windows: <https://learn.microsoft.com/en-us/windows-hardware/test/weg/instrumenting-your-code-with-etw>
- Apple Endpoint Security: <https://developer.apple.com/documentation/endpointsecurity>
- Falco runtime security: <https://falco.org/docs/>
- Wazuh agent capabilities: <https://documentation.wazuh.com/current/getting-started/components/wazuh-agent.html>

## 20. Canonical Status

This plan became active on 2026-07-14 after:

1. The owner approved the scope changes.
2. `SPEC.md` was replaced with a compatibility pointer to this document.
3. `docs/INVARIANTS.md` was refreshed for the cross-platform manager/agent design.
4. `docs/NOW.md` was reset to Sprint P0.
5. Superseded Windows-MVP and workflow documents were moved under `docs/archive/`.
