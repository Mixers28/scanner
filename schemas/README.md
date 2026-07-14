# Scanner Contract Schemas

`scanner-contracts-v1.schema.json` is the P0 contract bundle for communication between agents and the manager. It uses JSON Schema Draft 2020-12.

## Included contracts

- `device`
- `agent_health`
- `process_identity`
- `process_instance`
- `telemetry_event`
- `finding`
- `incident`

Every record carries `contract_type` and `schema_version`. Version `1.0.0` is strict at the entity boundary; unknown top-level fields are rejected. Platform-specific evidence belongs inside the bounded `telemetry_event.payload` object until it is promoted into a future shared schema version.

## Compatibility policy

- Patch versions clarify descriptions or constraints without changing valid data.
- Minor versions may add optional fields or event types.
- Major versions may remove, rename, or reinterpret fields.
- Manager ingestion must explicitly declare supported versions.
- Agents must retain a last-known compatible contract during rollback.
- Unknown schema versions are quarantined, not silently accepted.

## Semantic rules

- PIDs are not stable identities; `process_instance.native_instance_key` must include a native stable key or start-time binding.
- `coverage_quality` is required wherever evidence may be incomplete.
- `trust_state` is not a malware verdict.
- Incident `dimensions` keep behavior, signature trust, malware results, and coverage separate.
- Event payloads must still obey ingestion size, depth, string, and collection limits even though platform-specific properties are allowed.
- Secrets and prohibited content from `docs/THREAT_MODEL.md` must be removed before validation and persistence.

## Validation

The test suite validates the schema against the Draft 2020-12 meta-schema and validates every fixture with `Draft202012Validator` and `FormatChecker`.

```bash
python -m pip install -e ".[test]"
python -m pytest tests/test_contract_schemas.py -q
```

Specification reference: <https://json-schema.org/draft/2020-12>
