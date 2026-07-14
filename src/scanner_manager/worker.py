"""P1 deployment worker shell; correlation jobs arrive in later sprints."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import threading

from scanner_manager.config import ManagerSettings
from scanner_manager.health import tcp_service_ready


logger = logging.getLogger(__name__)


def database_ready() -> bool:
    settings = ManagerSettings.from_environment()
    return tcp_service_ready(settings.database_host, settings.database_port)


def run() -> int:
    """Keep the worker container alive and report dependency loss without busy-waiting."""

    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    stop = threading.Event()

    def request_stop(_signum: int, _frame: object) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    logger.info("Scanner manager worker started; P1 correlation queue is not enabled yet")
    while not stop.wait(timeout=30):
        if not database_ready():
            logger.warning("PostgreSQL dependency is unavailable")
    logger.info("Scanner manager worker stopped")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="return success only when PostgreSQL accepts a TCP connection",
    )
    args = parser.parse_args()
    if args.check:
        return 0 if database_ready() else 1
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
