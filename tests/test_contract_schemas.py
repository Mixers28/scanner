"""Contract validation for the canonical cross-platform architecture."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import ValidationError


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "scanner-contracts-v1.schema.json"
FIXTURE_ROOT = ROOT / "schemas" / "fixtures"


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def schema() -> dict:
    return _load_json(SCHEMA_PATH)


@pytest.fixture(scope="module")
def validator(schema: dict) -> Draft202012Validator:
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def test_contract_schema_is_valid_draft_2020_12(schema: dict) -> None:
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["version"] == "1.0.0"
    Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize(
    "fixture_path",
    sorted(FIXTURE_ROOT.rglob("*.json")),
    ids=lambda path: str(path.relative_to(FIXTURE_ROOT)),
)
def test_contract_fixture_validates(
    validator: Draft202012Validator,
    fixture_path: Path,
) -> None:
    validator.validate(_load_json(fixture_path))


def test_fixture_set_covers_each_platform_and_contract_type() -> None:
    fixtures = [_load_json(path) for path in FIXTURE_ROOT.rglob("*.json")]
    platforms = {item.get("platform") for item in fixtures if "platform" in item}
    platforms.update(
        item["platform"]
        for item in fixtures
        if item.get("contract_type") == "telemetry_event"
    )
    contract_types = {item["contract_type"] for item in fixtures}

    assert platforms == {"windows", "linux", "macos"}
    assert contract_types == {
        "device",
        "agent_health",
        "process_identity",
        "process_instance",
        "telemetry_event",
        "finding",
        "incident",
    }


def test_telemetry_requires_explicit_coverage(
    validator: Draft202012Validator,
) -> None:
    event = _load_json(FIXTURE_ROOT / "windows" / "telemetry-process-start.json")
    event_without_coverage = copy.deepcopy(event)
    del event_without_coverage["coverage_quality"]

    with pytest.raises(ValidationError):
        validator.validate(event_without_coverage)


def test_unknown_top_level_fields_are_rejected(
    validator: Draft202012Validator,
) -> None:
    device = _load_json(FIXTURE_ROOT / "windows" / "device.json")
    device["unreviewed_field"] = "must not pass silently"

    with pytest.raises(ValidationError):
        validator.validate(device)


def test_identifier_formats_are_checked(
    validator: Draft202012Validator,
) -> None:
    finding = _load_json(FIXTURE_ROOT / "common" / "finding.json")
    finding["finding_id"] = "not-a-uuid"

    with pytest.raises(ValidationError):
        validator.validate(finding)
