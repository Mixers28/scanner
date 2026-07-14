"""Small, dependency-free health probes shared by API and worker."""

from __future__ import annotations

import socket


def tcp_service_ready(host: str, port: int, timeout_seconds: float = 0.5) -> bool:
    """Return whether a TCP service accepts a connection within a tight budget."""

    try:
        with socket.create_connection((host, port), timeout=timeout_seconds):
            return True
    except OSError:
        return False
