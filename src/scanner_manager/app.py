"""FastAPI entry point for the central Scanner manager."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from scanner_manager import __version__
from scanner_manager.config import ManagerSettings
from scanner_manager.health import tcp_service_ready


def _load_contract_version(settings: ManagerSettings) -> str:
    contract = json.loads(settings.contract_path.read_text(encoding="utf-8"))
    if contract.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise RuntimeError("manager contract bundle is not JSON Schema Draft 2020-12")
    version = contract.get("version")
    if not isinstance(version, str) or not version:
        raise RuntimeError("manager contract bundle has no version")
    return version


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = ManagerSettings.from_environment()
    app.state.settings = settings
    app.state.contract_version = _load_contract_version(settings)
    yield


app = FastAPI(
    title="Scanner Manager API",
    version=__version__,
    lifespan=lifespan,
)


@app.get("/health/live", tags=["health"])
def health_live() -> dict[str, str]:
    """Confirm that the API process can serve requests."""

    return {"status": "ok", "service": "scanner-manager-api", "version": __version__}


@app.get("/health/ready", tags=["health"])
def health_ready() -> JSONResponse:
    """Confirm that required contracts and the database socket are available."""

    settings: ManagerSettings = app.state.settings
    database_ready = tcp_service_ready(settings.database_host, settings.database_port)
    payload = {
        "status": "ready" if database_ready else "not_ready",
        "checks": {
            "contracts": app.state.contract_version,
            "database": "available" if database_ready else "unavailable",
        },
    }
    return JSONResponse(payload, status_code=200 if database_ready else 503)
