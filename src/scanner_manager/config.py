"""Environment-backed configuration for manager processes."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONTRACT_PATH = REPOSITORY_ROOT / "schemas" / "scanner-contracts-v1.schema.json"


def _read_port(name: str, default: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        port = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535")
    return port


@dataclass(frozen=True, slots=True)
class ManagerSettings:
    database_host: str
    database_port: int
    contract_path: Path

    @classmethod
    def from_environment(cls) -> "ManagerSettings":
        return cls(
            database_host=os.getenv("SCANNER_DATABASE_HOST", "postgres"),
            database_port=_read_port("SCANNER_DATABASE_PORT", 5432),
            contract_path=Path(
                os.getenv("SCANNER_CONTRACT_PATH", str(DEFAULT_CONTRACT_PATH))
            ),
        )
