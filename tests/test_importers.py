"""Adversarial and end-to-end tests for the saved artifact workflow."""
from datetime import datetime, timezone
import json
import unittest

from dev1.importers import nmap_xml
from dev5.merge import csv_row
from dev5.render import markdown_cell, terminal_text
from dev5.snapshot import classify, compare
from test_pipeline import PipelineTest as Fixture


class ImporterTest(unittest.TestCase):
    setUp = Fixture.setUp
    save = Fixture.save
    invoke = Fixture.invoke
    run_directory = Fixture.run_directory

    def test_dual_stack_cross_tool_correlation(self):
        for name in ("targets.txt", "scope.txt"):
            (self.root / name).write_text("app.example.test\n2001:db8::/126\n192.0.2.8\n")
        for name in ("dev2.json", "dev3.json"):
            (self.artifacts / name).unlink()
        (self.artifacts / "subfinder.txt").write_text("APP.example.test.\n")
        (self.artifacts / "amass.jsonl").write_text('{"name":"app.example.test"}\n')
        (self.artifacts / "dns.json").write_text(json.dumps([
            {"name": "app.example.test", "type": "A", "value": "192.0.2.8"},
            {"name": "app.example.test", "type": "AAAA", "value": "2001:0db8:0:0:0:0:0:1"},
        ]))
        (self.artifacts / "nmap.xml").write_text(
            '<!DOCTYPE nmaprun><nmaprun><host><address addrtype="ipv6" addr="2001:db8::1"/>'
            '<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/>'
            '</port></ports></host></nmaprun>'
        )
        (self.artifacts / "httpx.jsonl").write_text(json.dumps({
            "url": "https://app.example.test/httpx-path?q=do-not-copy", "host_ip": "2001:0db8::1", "status_code": 200,
            "title": "\x1b[31mReport\x1b[0m", "header": {"Set-Cookie": "session=secret", "Server": "example"},
            "tls": {"not_after": "2027-01-01T00:00:00Z"},
        }) + "\n")
        run = self.run_directory(self.invoke())
        bundle = run / "report"
        [record] = json.loads((bundle / "report.json").read_bytes())
        self.assertEqual(record["host"], "app.example.test")
        self.assertEqual(record["ips"], ["192.0.2.8", "2001:db8::1"])
        self.assertEqual(record["ports"], [{"port": 443, "service": "https"}])
        self.assertEqual(record["source_records"]["active_recon"][1]["http"]["title"], "Report")
        report_text = (bundle / "report.json").read_text()
        self.assertNotIn("session=secret", report_text)
        self.assertNotIn("do-not-copy", report_text)
        self.assertIn("/httpx-path", record["urls"])
        entities = json.loads((bundle / "snapshot.json").read_bytes())["entities"]
        self.assertIn('["dns","app.example.test","AAAA","2001:db8::1"]', entities)
        self.assertEqual(entities['["service","app.example.test","2001:db8::1",443]']["http_status"], [200])

    def test_ipv6_exclusion(self):
        (self.root / "targets.txt").write_text("2001:0db8::1\n")
        (self.root / "scope.txt").write_text("2001:db8::/64\n")
        exclusions = self.root / "exclusions"
        exclusions.write_text("2001:db8::/120\n")
        result = self.invoke("--exclude", str(exclusions))
        self.assertEqual(result.returncode, 2)
        self.assertIn("scope exclusion", result.stderr)

    def test_adversarial_xml(self):
        for raw in (
            b'<!DOCTYPE nmaprun SYSTEM "file:///etc/passwd"><nmaprun/>',
            b'<!DOCTYPE nmaprun [<!ENTITY x "xx"><!ENTITY y "&x;&x;">]><nmaprun>&y;</nmaprun>',
            "<!DOCTYPE nmaprun SYSTEM 'remote'><nmaprun/>".encode("utf-16"),
            b"<nmaprun><host></nmaprun>",
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                list(nmap_xml(raw))

    def test_ordinary_run_with_10000_host_observations(self):
        hosts = [f"host-{index}.example.test" for index in range(10000)]
        (self.root / "targets.txt").write_text("\n".join(hosts) + "\n")
        (self.root / "scope.txt").write_text("example.test\n")
        (self.artifacts / "dev2.json").unlink()
        (self.artifacts / "subfinder.txt").write_text("\n".join(hosts) + "\n")
        self.save("dev3.json", [])
        self.save("dev4.json", [])
        run = self.run_directory(self.invoke())
        meta = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["counts"]["hosts"], 10000)

    def test_sanitization_and_classification(self):
        self.assertEqual(terminal_text("\x1b[31mname\x1b[0m\r\n"), "name  ")
        self.assertEqual(markdown_cell("a|b\n<em>"), "a&#124;b &lt;em&gt;")
        self.assertEqual(csv_row("\x1b[31m  =1"), ("'  =1",))
        before = {'["host","gone.example.test"]': {}}
        after = {
            '["service","app.example.test","2001:db8::1",443]':
                {"tls_expiry": ["2027-01-01T00:00:00+00:00"]},
            '["ip","app.example.test","2001:db8::1"]': {},
        }
        result = classify(compare(before, after), after, now=datetime(2026, 12, 20, tzinfo=timezone.utc))
        self.assertEqual(result["summary"], {
            "certificate_expiry": 1, "dns_or_address_drift": 1, "new_service_observation": 1, "removed_asset": 1,
        })


del Fixture
