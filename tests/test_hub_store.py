"""Tests for the hub store, focused on host_id path-traversal safety."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import tempfile

from scanner.hub.store import HubStore, sanitize_host_id


class SanitizeHostIdTests(unittest.TestCase):
    def test_accepts_plain_hostnames(self) -> None:
        for host_id in ("desktop-01", "WIN_PC", "host.example.com", "a"):
            self.assertEqual(sanitize_host_id(host_id), host_id)

    def test_rejects_path_separators(self) -> None:
        for bad in (
            "../../etc/passwd",
            "..\\..\\windows",
            "a/b",
            "a\\b",
            "/abs",
            "..",
            ".",
            "",
            "with space",
            "name;rm",
            "a" * 129,
        ):
            with self.assertRaises(ValueError):
                sanitize_host_id(bad)


class HubStorePathTraversalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name) / "hub_data"
        self.store = HubStore(self.data_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_put_incident_rejects_traversal_host_id(self) -> None:
        with self.assertRaises(ValueError):
            self.store.put_incident(
                "../../escape",
                {"incident_id": "x", "severity": "info", "score": 1},
            )
        # Nothing was written outside the data directory.
        escaped = self.data_dir.parent / "escape.db"
        self.assertFalse(escaped.exists())

    def test_list_incidents_rejects_traversal_host_id(self) -> None:
        with self.assertRaises(ValueError):
            self.store.list_incidents("../../escape")

    def test_roundtrip_valid_host(self) -> None:
        self.store.put_incident(
            "host-1",
            {"incident_id": "inc1", "severity": "warning", "score": 3},
        )
        incidents = self.store.list_incidents("host-1")
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["incident_id"], "inc1")
        self.assertTrue((self.data_dir / "host-1.db").exists())


if __name__ == "__main__":
    unittest.main()
