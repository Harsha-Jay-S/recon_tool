"""Unit coverage for the stage contracts and local failure reporting."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dev1.pipeline import service_records
from dev2.dev2 import normalize
from dev3.artifacts import invalid_service_field
from dev4.analysis import analyze
from dev5.merge import merge


class ModuleContractTest(unittest.TestCase):
    def test_dns_normalizes_duplicate_and_unresolved_hosts(self):
        rows = [
            {"host": "APP.example.test.", "ips": ["192.0.2.1", "192.0.2.1"]},
            {"host": "app.example.test", "ips": ["192.0.2.2"]},
            {"host": "missing.example.test", "ips": []},
        ]
        output, notes = normalize(rows, {"app.example.test", "missing.example.test"})
        self.assertEqual(output[0]["ips"], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(len(output), 1)
        self.assertEqual(notes, ["missing.example.test: unresolved"])

    def test_dns_rejects_invalid_address_with_record_index(self):
        rows = [{"host": "app.example.test", "ips": [True]}]
        with self.assertRaisesRegex(ValueError, "Passive recon row 0.*IP"):
            normalize(rows, {"app.example.test"})

    def test_service_rejects_invalid_field_types(self):
        record = {"host": "app.example.test", "ip": "", "port": 443,
                  "service": "https", "http": None, "dirs": []}
        self.assertIsNone(invalid_service_field(record, mode="audit"))
        for field, value in (("port", True), ("port", 65536), ("ip", "2001:db8::broken"),
                             ("http", []), ("dirs", ["/fixture"])):
            with self.subTest(field=field, value=value):
                self.assertEqual(invalid_service_field({**record, field: value}), field)

    def test_loopback_connection_failure_is_actionable(self):
        with patch("dev1.pipeline.HTTPConnection") as connection_type:
            connection = connection_type.return_value
            connection.request.side_effect = ConnectionRefusedError
            with self.assertRaisesRegex(ValueError, "loopback health check failed.*ConnectionRefusedError"):
                service_records([], {"127.0.0.1"}, 8080, mode="audit")
            connection.close.assert_called_once()

    def test_endpoint_unique_paths_and_parameter_names(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.js").write_text('fetch("/api?request_id=sensitive");', encoding="utf-8")
            rows = [{"host": "app.example.test", "urls": [
                "https://app.example.test/api?filter=value", "/api?filter=other",
                "https://other.example.test/unrelated",
            ], "scripts": ["app.js"]}]
            [record] = analyze(rows, root, {"app.example.test"})
        self.assertEqual(record["urls"], ["/api"])
        self.assertEqual(record["js_endpoints"], ["/api"])
        self.assertEqual(record["params"], ["filter", "request_id"])
        self.assertNotIn("sensitive", repr(record))

    def test_ambiguous_ip_join_preserves_separate_service_host(self):
        inputs = {
            "passive_recon": [
                {"host": "one.example.test", "ips": ["192.0.2.1"]},
                {"host": "two.example.test", "ips": ["192.0.2.1"]},
            ],
            "active_recon": [{"host": "192.0.2.1", "ip": "192.0.2.1", "port": 443,
                           "service": "https", "http": None, "dirs": []}],
            "api_analysis": [],
        }
        diagnostics = []
        records = {record["host"]: record for record in merge(inputs, diagnostics)}
        self.assertEqual(diagnostics, ["active-results.json: ambiguous IP for 192.0.2.1"])
        self.assertEqual(records["192.0.2.1"]["ports"], [{"port": 443, "service": "https"}])
        self.assertEqual(records["one.example.test"]["ports"], [])
