# Scanner Threat and Privacy Model

Version: 1.0
Date: 2026-07-14
Status: Completed — active security boundary
Canonical parent: `docs/CROSS_PLATFORM_BUILD_PLAN.md`

## 1. Purpose

This document defines what Scanner protects, which attackers it is designed to observe, which data it may collect, where trust boundaries exist, and what conclusions the system is allowed to make.

Scanner is a detection and explanation system. It is not a security boundary and cannot guarantee that a monitored host is uncompromised.

## 2. System boundary

The initial system consists of:

- one owner administering personally controlled devices;
- one private manager deployed on a Coolify server;
- 1-10 Windows, Linux, and macOS endpoints initially;
- an agent supervisor on each endpoint;
- platform-specific sensors and native security products;
- local SQLite event/spool storage;
- manager-side API, analysis worker, PostgreSQL, dashboard, and notification adapters.

The manager is reachable over HTTPS. Agents must continue local high-confidence detection and bounded spooling when it is unavailable.

## 3. Security objectives

Scanner should:

1. Detect meaningful changes to execution, persistence, identity, permissions, security controls, and network behavior.
2. Correlate related activity into one incident rather than isolated alerts.
3. Distinguish observed evidence from inference.
4. Expose missing or degraded visibility.
5. Preserve evidence needed to investigate an incident.
6. Prevent one enrolled endpoint from impersonating or writing data for another.
7. Minimize collection of personal content.
8. Remain within explicit resource and retention budgets.
9. Survive temporary manager or network outages without silently losing priority evidence.
10. Provide safe, reversible next actions without making unsupported clean/malicious claims.

## 4. Protected assets

### 4.1 Endpoint assets

- Operating-system integrity and security configuration.
- User accounts, authentication material, and authorization configuration.
- Executables, scripts, services, tasks, startup entries, and other persistence mechanisms.
- Native antivirus, firewall, logging, audit, and endpoint sensor state.
- Credentials and sensitive paths such as browser profiles, SSH keys, password stores, and configuration secrets.
- Privacy permissions including input monitoring, accessibility, screen recording, microphone, and camera access.
- Network identity, listeners, and outbound communication history.
- Scanner agent identity, configuration, local spool, logs, and update state.

### 4.2 Manager assets

- Device registry and per-device credentials.
- Normalized telemetry, features, baselines, findings, incidents, and audit history.
- Rule and exception configuration.
- Owner account and session state.
- Database credentials, signing keys, enrollment tokens, backup credentials, and notification secrets.
- Software-release metadata and update-signing trust.

### 4.3 Privacy assets

- Device names and user account names.
- Executable paths that may contain personal names or project names.
- Command lines that may contain secrets, document paths, URLs, or tokens.
- DNS names and destination metadata.
- Application and browser-extension inventory.
- Login times, active hours, and device-use patterns.
- Security incidents that may reveal sensitive files or services.

## 5. Threat actors

### 5.1 Commodity malware or spyware

Capabilities:

- Runs with ordinary user permissions.
- Establishes user-level persistence.
- Collects files, browser data, clipboard data, screens, audio, or input through accessible APIs.
- Communicates with external infrastructure.
- Uses packing, obfuscation, process names resembling legitimate software, or unsigned binaries in writable locations.

Expected coverage: strong when the activity creates observable execution, persistence, permission, file, or network evidence.

### 5.2 Signed or living-off-the-land software

Capabilities:

- Uses trusted interpreters, signed system binaries, automation tools, remote-management software, or legitimate accessibility features.
- Avoids introducing a clearly malicious executable.

Expected coverage: correlation-dependent. Signature trust must not reduce behavioral evidence to safe.

### 5.3 Malicious browser extension or application add-on

Capabilities:

- Runs inside a trusted host process.
- Reads browsing or session data through granted extension permissions.
- Communicates using the browser's normal network stack.

Expected coverage: partial. Inventory, install-time, permission, policy, and destination changes may be visible; individual data reads may not be attributable.

### 5.4 Remote attacker with stolen user credentials

Capabilities:

- Logs in through SSH, remote desktop, VPN, remote shell, or an exposed service.
- Uses legitimate administrative tools.

Expected coverage: authentication, new user/session, process, persistence, listener, and network evidence where the operating system exposes it.

### 5.5 Local administrator or root attacker

Capabilities:

- Stops or modifies user-space agents.
- Changes logging configuration and permissions.
- Deletes local evidence.
- Installs privileged software or kernel components.

Expected coverage: best-effort tamper and health detection. Scanner is not trusted after full administrator/root compromise.

### 5.6 Kernel-level attacker or rootkit

Capabilities:

- Hides processes, files, connections, or system calls from user-space observers.
- Alters kernel behavior or sensor output.

Expected coverage: limited. Cross-source inconsistencies, missing heartbeats, native security alerts, boot/integrity signals, and external network evidence may indicate a problem, but absence of findings cannot establish safety.

### 5.7 Compromised endpoint agent credential

Capabilities:

- Uploads fabricated events for one enrolled device.
- Attempts replay, flooding, or schema abuse.

Expected controls: device-scoped authorization, sequence numbers, quotas, revocation, audit, schema validation, and server-generated identifiers.

### 5.8 Compromised manager or Coolify host

Capabilities:

- Reads centralized metadata.
- Changes rules or exceptions.
- Issues malicious configuration or software updates if signing trust is also compromised.

Expected controls: least privilege, private database networking, independent update-signing keys, audit logs, encrypted off-server backups, restricted administrative access, and explicit recovery procedures.

## 6. Trust boundaries

```text
[Native OS / sensors]
        |
        | privileged local event boundary
        v
[Agent supervisor + local SQLite]
        |
        | hostile network / HTTPS / device authentication
        v
[Coolify reverse proxy + ingestion API]
        |
        | validated internal service boundary
        v
[Worker + PostgreSQL + dashboard]
        |
        | owner authentication / administrative action
        v
[Owner]
```

### Boundary TB-1: Operating system to sensor

Risks:

- Permission denial.
- Event loss or unsupported platform behavior.
- Sensor tampering.
- Kernel or native API deception.
- Excessive event volume.

Required controls:

- Explicit adapter health and effective permissions.
- Coverage quality on every normalized event.
- Event-rate and drop counters.
- Native stable process identifiers where available.
- Bounded filters and fallback behavior.

### Boundary TB-2: Sensor to agent supervisor

Risks:

- Malformed or hostile event content.
- Extremely large command lines, paths, or nested payloads.
- Sensor process crash or hang.

Required controls:

- Typed normalization and length limits.
- Subprocess timeouts and restart policy.
- Per-adapter queues and budgets.
- Redaction before persistence or upload.

### Boundary TB-3: Agent to local spool

Risks:

- Disk exhaustion.
- Local evidence deletion or modification.
- Sensitive content at rest.

Required controls:

- Hard disk cap and retention.
- Priority-aware eviction.
- Restrictive filesystem permissions.
- Encryption-at-rest decision documented per platform.
- Integrity metadata for uploaded batches.

### Boundary TB-4: Agent to manager

Risks:

- Credential theft.
- Device impersonation.
- Replay or reordering.
- Flooding and decompression bombs.
- Cross-device writes.
- Interception or downgrade.

Required controls:

- TLS with certificate validation.
- One-time enrollment followed by per-device credentials.
- Signed or mutually authenticated batches.
- Monotonic sequence number, timestamp, and idempotency key.
- Compressed and decompressed size limits.
- Strict schema validation and rate limits.
- Device identity derived from authenticated server state, never payload paths or filenames.

### Boundary TB-5: API to worker/database

Risks:

- Injection.
- Unauthorized record access.
- Poisoned baselines.
- Unbounded queries and retention failures.

Required controls:

- Parameterized database access.
- Device ownership constraints and foreign keys.
- Versioned schemas and migrations.
- Bounded jobs and idempotent processing.
- Automatic retention with visible failure.
- Baseline provenance and health gates.

### Boundary TB-6: Dashboard to owner action

Risks:

- False confidence.
- Unsafe remediation.
- Over-broad exceptions.
- Cross-site scripting through event content.

Required controls:

- Escape all event-controlled content.
- Separate observed fact, inference, and missing coverage.
- No signature-valid equals clean language.
- Narrow, previewed, expiring, and reversible exceptions.
- Confirmation for state-changing actions.
- Complete audit trail.

### Boundary TB-7: Manager to agent configuration/update

Risks:

- Malicious or corrupted configuration.
- Downgrade.
- Supply-chain compromise.
- Fleet-wide impact from one bad release.

Required controls:

- Signed, versioned, expiring configuration.
- Independently signed release artifacts.
- Minimum supported version and anti-downgrade policy.
- Staged rollout, health gate, rollback, and revocation.

## 7. Privacy and data-minimization policy

### 7.1 Never collect by default

- Keystrokes or typed text.
- Screenshots or screen contents.
- Microphone or camera contents.
- Network packet payloads.
- Decrypted TLS contents.
- Full document contents.
- Browser history contents.
- Passwords, cookies, authentication tokens, or private keys.
- Clipboard contents.

### 7.2 Local by default

- Full raw native events.
- Full command lines before redaction.
- Exact sensitive file-access paths.
- High-frequency process/resource/network samples.
- Diagnostic bundles.

Local data is bounded by the retention policy and uploaded only through an explicit incident investigation or owner action.

### 7.3 Allowed centrally by default

- Manager-issued device ID and owner-chosen display name.
- Platform, agent version, adapter status, and health metrics.
- Normalized process identity and instance metadata.
- Executable path after redaction policy, hash, publisher/team identifier, and trust state.
- Parent-child relationships.
- Persistence changes.
- Privacy-permission state changes without captured content.
- Destination metadata, port, protocol, cadence, and approximate byte ranges.
- Findings, verification results, coverage limitations, incidents, and audit history.

### 7.4 Redaction rules

- Cap every string and collection length at the contract boundary.
- Redact known token/password/secret argument patterns.
- Allow platform adapters to mark fields as `local_only`, `redacted`, or `sensitive`.
- Prefer hashes or categorical summaries for sensitive paths when exact paths are unnecessary.
- Never log enrollment tokens, device private keys, database credentials, or notification secrets.
- Diagnostic export must preview included fields before upload or sharing.

### 7.5 Owner controls

The owner must be able to:

- see which sensors and fields are enabled per device;
- disable optional high-sensitivity collection;
- inspect central retention;
- delete a device and its central data;
- revoke an agent credential;
- export incident evidence;
- review all exceptions and configuration changes.

## 8. Observable detector coverage

Each detector requires real evidence from at least one named source. `Planned` means the detector must not be enabled until its source exists and its coverage is reported.

| Detector | Required evidence | Initial source | Platforms | State |
|---|---|---|---|---|
| Writable-path executable with outbound connection | process identity, path trust, hash/signature, process-bound connection | Sysmon; Linux native/Falco; macOS ES plus network metadata | W/L/M | Windows first |
| New persistence mechanism | persistence target, writer/process, executable identity | Registry/tasks/services; systemd/cron; LaunchAgents/Daemons | W/L/M | Planned |
| Security-control tampering | old/new setting, actor/process, sensor health | Defender/Event Logs; journal/audit; Unified Logging | W/L/M | Planned |
| Antivirus detection | engine, threat ID/name, affected resource, action | Defender; ClamAV/native integration; XProtect/native logs | W/L/M | Windows first |
| Suspicious parent-child chain | stable process instance and parent instance | Sysmon Process GUID; Linux exec source; macOS Endpoint Security | W/L/M | Windows first |
| Deleted or replaced running executable | process instance, original file identity, file-change evidence | Sysmon/file events; Linux proc/file state; macOS ES | W/L/M | Planned |
| New privacy permission | subject executable, permission, old/new state | TCC/privacy state; Windows privacy/config events where exposed | W/M | macOS depth |
| New remote-access/listener capability | installed software, persistence, listener, process identity | osquery plus native network/service events | W/L/M | Common then native |
| Credential-path access followed by outbound activity | file-access category, process, bounded time correlation, connection | Falco/audit; Windows/macOS native source where available | W/L/M | Partial/planned |
| Low-volume periodic beaconing | repeated process-bound destinations, cadence, time window | Native connection metadata and feature windows | W/L/M | Planned |
| Browser-extension change | extension identity, permissions, install/change time | osquery/browser inventory | W/L/M | Planned |
| Agent or sensor outage | heartbeat, adapter status, expected event rate, permission state | Agent health contract | W/L/M | P0/P2 |
| Cross-host rare executable | executable identity/hash and prevalence | Manager correlation | W/L/M | P5 |

## 9. Detection claims and prohibited language

Allowed claims:

- “Scanner observed…”
- “This behavior is new for this device…”
- “This executable is rare across your managed devices…”
- “The publisher signature is valid/invalid/unknown…”
- “The configured antivirus reported no known threat/detected a threat/was unavailable…”
- “Visibility was incomplete because…”

Prohibited claims without direct evidence:

- “This computer is clean.”
- “This file is safe” based on signature validity or no antivirus detection.
- “Scanner detects all keyloggers/spyware/rootkits.”
- “No activity occurred” when a sensor was unavailable or data was dropped.
- “This destination is malicious” based only on novelty.

## 10. Abuse cases and required tests

### TM-01: Endpoint sends another device ID

Expected result: authenticated device scope overrides or rejects payload identity; cross-device write is impossible.

### TM-02: Endpoint replays a valid batch

Expected result: duplicate idempotency key/sequence is rejected without duplicate findings.

### TM-03: Endpoint floods oversized or compressed payloads

Expected result: request, decompressed size, nesting, collection length, and event-count limits reject it before durable ingestion.

### TM-04: Manager is offline for seven days

Expected result: agent remains healthy locally, prioritizes incidents/health, respects disk cap, reports drops, and resumes in order.

### TM-05: Sensor loses permission

Expected result: coverage becomes `permission_denied`; a health incident appears; absence of events cannot down-rank risk.

### TM-06: Security log or agent is disabled

Expected result: native tamper evidence and/or heartbeat/event-rate anomaly creates a health/security incident.

### TM-07: Validly signed executable behaves suspiciously

Expected result: signature trust is recorded but does not suppress behavior findings or antivirus checks.

### TM-08: Malicious event content contains HTML/script

Expected result: stored evidence remains data and is escaped in dashboard/report output.

### TM-09: Broad exception request

Expected result: UI previews coverage, defaults to narrow/temporary scope, records approval, supports revocation, and preserves historical evidence.

### TM-10: Compromised manager sends downgraded agent package

Expected result: agent rejects unsigned, expired, wrong-platform, or below-minimum-version artifacts.

### TM-11: Baseline learns a compromised starting state

Expected result: high-confidence rules remain active; baseline records provenance and does not convert suspicious evidence into trusted behavior automatically.

### TM-12: Event volume exceeds budget

Expected result: low-priority telemetry is summarized/dropped first; drops are counted; health and incidents remain deliverable.

## 11. Keylogger and spyware limitations

Scanner does not inspect typed content. It may infer elevated concern from combinations such as:

- new executable plus input/accessibility permission plus persistence plus outbound traffic;
- unknown process plus browser/credential-path access plus archive creation plus outbound transfer;
- remote-access application plus unattended startup plus external listener;
- security-control changes plus hidden/deleted executable behavior plus periodic communication.

These are indicators, not proof of keylogging. Some API-level input capture will not be observable without invasive instrumentation. The system must say when it observed supporting behavior rather than claiming direct capture.

## 12. Residual risks accepted for the personal MVP

- Administrator/root and kernel compromise may blind the agent.
- Cross-platform evidence depth will not be equal during staged delivery.
- Browser-contained behavior may not be attributable to an individual extension.
- Encrypted traffic contents remain unknown.
- Signed, legitimate, or living-off-the-land software can perform harmful actions.
- New devices begin with limited behavioral history.
- The Coolify host is a high-value central trust point.
- Native sensor updates or operating-system changes may temporarily degrade coverage.

Residual risks must be visible in documentation and health/status surfaces.

## 13. Recovery expectations

- Device credentials can be revoked without deleting incident history.
- A re-enrolled device receives a new identity and does not silently inherit trust.
- PostgreSQL backups are encrypted, stored off-server, and restore-tested.
- Manager configuration and audit history survive redeploy.
- Agent configuration has a last-known-good fallback.
- Failed agent updates roll back automatically when health gates fail.
- Recovery from manager compromise requires credential rotation and re-establishing update-signing trust.

## 14. P0-T2 acceptance record

P0-T2 is complete when:

- assets, actors, boundaries, privacy classes, residual risks, and prohibited claims are documented;
- every initial detector maps to a real or explicitly planned event source;
- manager, endpoint, and credential-compromise cases have required controls;
- the owner accepts that Scanner improves detection probability but cannot prove a host is clean.

Status: Completed for architecture use on 2026-07-14. Re-review is required before enabling destructive remediation, packet contents, multi-tenancy, or third-party cloud enrichment.
