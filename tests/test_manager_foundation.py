"""Tests for the P1 manager deployment foundation."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path

import pytest

from scanner_manager.app import app, health_live, health_ready, lifespan
from scanner_manager.config import ManagerSettings
from scanner_manager.health import tcp_service_ready


def test_manager_settings_read_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCANNER_DATABASE_HOST", "database.internal")
    monkeypatch.setenv("SCANNER_DATABASE_PORT", "6432")
    monkeypatch.setenv("SCANNER_CONTRACT_PATH", "/tmp/contracts.json")

    settings = ManagerSettings.from_environment()

    assert settings.database_host == "database.internal"
    assert settings.database_port == 6432
    assert settings.contract_path == Path("/tmp/contracts.json")


@pytest.mark.parametrize("value", ["not-a-port", "0", "65536"])
def test_manager_settings_reject_invalid_port(
    monkeypatch: pytest.MonkeyPatch,
    value: str,
) -> None:
    monkeypatch.setenv("SCANNER_DATABASE_PORT", value)
    with pytest.raises(ValueError):
        ManagerSettings.from_environment()


def test_tcp_service_ready_reports_connection_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeConnection:
        def __enter__(self) -> "FakeConnection":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    def connect(address: tuple[str, int], timeout: float) -> FakeConnection:
        assert address == ("postgres", 5432)
        assert timeout == 0.25
        return FakeConnection()

    monkeypatch.setattr(socket, "create_connection", connect)
    assert tcp_service_ready("postgres", 5432, timeout_seconds=0.25)


def test_tcp_service_ready_reports_connection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(_address: tuple[str, int], timeout: float) -> None:
        raise OSError(f"unavailable after {timeout}")

    monkeypatch.setattr(socket, "create_connection", fail)
    assert not tcp_service_ready("postgres", 5432)


def test_liveness_endpoint_loads_contract_bundle() -> None:
    async def exercise_lifespan() -> dict[str, str]:
        async with lifespan(app):
            return health_live()

    response = asyncio.run(exercise_lifespan())

    assert response == {
        "status": "ok",
        "service": "scanner-manager-api",
        "version": "0.1.0",
    }
    assert {route.path for route in app.routes} >= {"/health/live", "/health/ready"}


def test_readiness_exposes_database_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scanner_manager.app.tcp_service_ready", lambda *_args: False)

    async def exercise_lifespan() -> tuple[int, dict]:
        async with lifespan(app):
            response = health_ready()
            return response.status_code, json.loads(response.body)

    status_code, payload = asyncio.run(exercise_lifespan())

    assert status_code == 503
    assert payload["status"] == "not_ready"
    assert payload["checks"]["database"] == "unavailable"
    assert payload["checks"]["contracts"] == "1.0.0"
