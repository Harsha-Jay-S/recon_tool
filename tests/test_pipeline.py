"""End-to-end checks for the local artifact pipeline."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from dev3.parsers import parse_nmap_records

ROOT = Path(__file__).resolve().parents[1]


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if self.path == "/" else 404)
        self.end_headers()

    def log_message(self, *args):
        pass


class PipelineTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        scope = "app.example.test\nunresolved.example.test\n192.0.2.8\n127.0.0.1\n"
        for name in ("scope.txt", "targets.txt"):
            (self.root / name).write_text(scope)
        self.config = self.root / "recon.toml"
        self.config.write_text(
            'default_profile = "fixture"\n[profiles.fixture]\nartifacts = "artifacts"\n'
        )
        self.save("dev2.json", {"results": [
            {"host": "APP.EXAMPLE.TEST.", "ips": ["192.0.2.8", "192.0.2.8"]},
            {"host": "unresolved.example.test", "ips": []},
        ]})
        [service] = parse_nmap_records("443/tcp open https fixture-web", "192.0.2.8")
        self.save("dev3.json", [{
            **service, "ip": "192.0.2.8", "http": {"tech": ["fixture-web"]}, "dirs": [],
            "source_tool": "saved service fixture",
        }])
        self.save("dev4.json", [{
            "host": "app.example.test", "urls": ["/search?q=fixture-query-value"],
            "scripts": ["app.js"],
        }])
        (self.artifacts / "app.js").write_text(
            'fetch("/api/items?page=1"); const apiKey = "fixture-secret-value";\n'
        )

    def save(self, name, data):
        (self.artifacts / name).write_text(json.dumps(data))

    def invoke(self, *flags, command="run"):
        commands = [command] if command is not None else []
        return subprocess.run(
            [sys.executable, "-B", "-m", "dev1.runner", *commands, *flags],
            cwd=self.root, capture_output=True, text=True,
            env={**os.environ, "PYTHONPATH": str(ROOT)}, timeout=10,
        )

    def run_directory(self, result, code=0):
        self.assertEqual(result.returncode, code, result.stderr)
        first_line = result.stdout.splitlines()[0]
        self.assertTrue(first_line.startswith("run directory: "))
        return Path(first_line.removeprefix("run directory: "))

    def test_mode_shortcuts_start_a_run_with_the_given_scope(self):
        (self.root / "scope.txt").rename(self.root / "alternate-scope.txt")
        original_config = self.config.read_bytes()
        too_small = self.invoke("--ctf", "alternate-scope.txt", "--max-targets", "3", command=None)
        self.assertEqual(too_small.returncode, 2)
        self.assertIn("exceeds 3 distinct targets", too_small.stderr)
        self.assertEqual(self.config.read_bytes(), original_config)
        for mode in ("ctf", "audit"):
            with self.subTest(mode=mode):
                result = self.invoke(f"--{mode}", "alternate-scope.txt", command=None)
                run = self.run_directory(result)
                meta = json.loads((run / "report" / "run-meta.json").read_bytes())
                self.assertEqual(meta["mode"], mode)
        conflict = self.invoke("--ctf", "alternate-scope.txt", "--mode", "audit", command=None)
        self.assertEqual(conflict.returncode, 2)
        self.assertIn("already sets --mode and --scope", conflict.stderr)

    def test_fixture_and_health_check(self):
        with HTTPServer(("127.0.0.1", 0), HealthHandler) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                run = self.run_directory(self.invoke("--health-port", str(server.server_port)))
            finally:
                server.shutdown()
                thread.join()
        for name in ("passive-results.json", "active-results.json", "api-findings.json"):
            self.assertTrue((run / name).is_file())
        bundle = run / "report"
        meta = json.loads((bundle / "run-meta.json").read_text())
        self.assertEqual(meta["stages"], dict.fromkeys(("passive_recon", "active_recon", "api_analysis", "report"), "ok"))
        self.assertEqual(meta["counts"], {"hosts": 2, "ports": 2, "urls": 1})
        self.assertEqual(set(meta["stage_seconds"]), {"passive_recon", "active_recon", "api_analysis"})
        self.assertTrue(all(duration >= 0 for duration in meta["stage_seconds"].values()))
        self.assertEqual(meta["stage_notes"], ["unresolved.example.test: unresolved"])
        for name, digest in meta["reports"].items():
            self.assertEqual(hashlib.sha256((bundle / name).read_bytes()).hexdigest(), digest)
        self.assertIn("script:app.js", meta["artifact_inputs"])
        report = (bundle / "report.json").read_text()
        records = {row["host"]: row for row in json.loads(report)}
        app = records["app.example.test"]
        self.assertEqual(app["notes"], ["joined on ip"])
        self.assertEqual(app["tech"], ["fixture-web"])
        self.assertEqual(app["urls"], ["/search"])
        endpoints = app["source_records"]["api_analysis"][0]
        self.assertEqual(endpoints["js_endpoints"], ["/api/items"])
        self.assertEqual(endpoints["params"], ["page", "q"])
        self.assertTrue(endpoints["secrets_hint"])
        self.assertNotIn("fixture-secret-value", report)
        self.assertNotIn("fixture-query-value", report)
        self.assertNotIn("secret assignment", (bundle / "report.md").read_text())
        health = records["127.0.0.1"]["source_records"]["active_recon"][0]
        self.assertEqual(health["http"]["status"], 204)
        self.assertEqual(health["source_tool"], "loopback HTTP health check")

    def test_report_text_shows_deduplicated_ipv6_service_and_cleans_untrusted_text(self):
        source = self.root / "processed"
        source.mkdir()
        host = "app.example.test"
        service = {"host": host, "ip": "2001:db8::8", "port": 443,
                   "service": "\x1b[31mhttps\x1b[0m", "http": {}, "dirs": []}
        for filename, records in (
            ("passive-results.json", [{"host": host, "ips": ["192.0.2.8", "2001:db8::8"]}]),
            ("active-results.json", [service, service]),
            ("api-findings.json", [{"host": host, "urls": ["/a\r\n\x1b[2Jb"]}]),
        ):
            (source / filename).write_text(json.dumps(records))
        result = self.invoke("--out-dir", str(source), command="report")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = source / "report"
        report = (bundle / "report.txt").read_text()
        self.assertIn(report, result.stdout)
        self.assertIn("app.example.test (192.0.2.8, 2001:db8::8)", report)
        self.assertIn("ADDRESS", report)
        self.assertRegex(report, r"443/tcp +https +— +2001:db8::8")
        self.assertEqual(report.count("443/tcp"), 1)
        self.assertIn("  /a  b", report)
        self.assertNotIn("\x1b", report)
        self.assertNotIn("\r", report)
        meta = json.loads((bundle / "run-meta.json").read_bytes())
        self.assertEqual(meta["reports"]["report.txt"],
                         hashlib.sha256((bundle / "report.txt").read_bytes()).hexdigest())

    def test_report_preview_limit_empty_and_quiet(self):
        for name in ("dev2.json", "dev3.json", "dev4.json"):
            self.save(name, [])
        empty = self.invoke("--quiet")
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertEqual(empty.stdout, "")
        [empty_dir] = list((self.root / "out").iterdir())
        self.assertIn("No saved host observations.", (empty_dir / "report/report.txt").read_text())
        hosts = [f"host-{index:02d}.example.test" for index in range(21)]
        (self.root / "targets.txt").write_text("\n".join(hosts) + "\n")
        (self.root / "scope.txt").write_text("example.test\n")
        self.save("dev2.json", [{"host": host, "ips": [], "discovered": True} for host in hosts])
        result = self.invoke()
        path = self.run_directory(result) / "report/report.txt"
        self.assertIn(hosts[19], result.stdout)
        self.assertNotIn(hosts[20], result.stdout)
        self.assertIn("Showing 20 of 21 hosts.", result.stdout)
        self.assertIn(hosts[20], path.read_text())

    def test_preflight_rejects_invalid_input(self):
        path = self.root / "targets.txt"
        for value, message in (
            ("192.0.0.0/12\n", "exceeds"),
            ("outside.example.test\n", "out of scope"),
        ):
            with self.subTest(value=value):
                path.write_text(value)
                result = self.invoke()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(message, result.stderr)
        self.config.write_text("[profiles\n")
        self.assertEqual(self.invoke().returncode, 2)
        self.assertFalse((self.root / "out").exists())

    def test_config_precedence_and_flag_only_run(self):
        self.config.write_text(
            'default_profile = "audit"\n[defaults]\nout_dir = "default-out"\n'
            'artifacts = "artifacts"\n[profiles.audit]\nout_dir = "audit-out"\n'
            '[profiles.lab]\nmode = "ctf"\nout_dir = "lab-out"\n'
        )
        variants = [
            ([], "audit", "audit-out"),
            (["--profile", "lab"], "ctf", "lab-out"),
            (["--profile", "lab", "--mode", "audit", "--out-dir", "cli-out"],
             "audit", "cli-out"),
        ]
        for options, mode, output in variants:
            with self.subTest(options=options):
                config = self.invoke(*options, command="check")
                self.assertEqual(config.returncode, 0, config.stderr)
                self.assertEqual(json.loads(config.stdout)["mode"], mode)
                run = self.run_directory(self.invoke(*options))
                self.assertEqual(run.parent, self.root / output)
                self.assertEqual(
                    json.loads((run / "report" / "run-meta.json").read_text())["mode"], mode
                )
        self.config.unlink()
        flags = ("--in", "targets.txt", "--scope", "scope.txt", "--artifacts", "artifacts",
                 "--out-dir", "flag-out", "--mode", "audit")
        self.assertEqual(self.run_directory(self.invoke(*flags)).parent, self.root / "flag-out")

    def test_target_limit_and_concurrent_runs(self):
        hosts = [f"asset-{index}.example.test" for index in range(1024)]
        input_file = self.root / "targets.txt"
        input_file.write_text("\n".join(hosts) + "\n")
        (self.root / "scope.txt").write_text("example.test\n")
        self.save("dev2.json", [{"host": host, "ips": ["192.0.2.1"]} for host in hosts])
        self.save("dev3.json", [])
        self.save("dev4.json", [])
        modes = ["audit", "ctf"] * 4
        with ThreadPoolExecutor(max_workers=4) as pool:
            runs = list(pool.map(lambda mode: self.run_directory(self.invoke("--mode", mode)), modes))
        self.assertEqual(len(set(runs)), len(modes))
        for run, mode in zip(runs, modes):
            bundle = run / "report"
            meta = json.loads((bundle / "run-meta.json").read_text())
            self.assertEqual(meta["mode"], mode)
            self.assertEqual(meta["counts"]["hosts"], 1024)
            self.assertEqual(meta["reports"]["report.json"],
                             hashlib.sha256((bundle / "report.json").read_bytes()).hexdigest())
        with input_file.open("a") as stream:
            stream.write("extra.example.test\n")
        self.assertEqual(self.invoke("--max-targets", "1024").returncode, 2)

    def test_check_and_run_agree_on_prerequisites(self):
        for command in ("check", "run"):
            with self.subTest(command=command):
                result = self.invoke("--artifacts", "missing", command=command)
                self.assertEqual(result.returncode, 2)
                self.assertIn("artifact directory", result.stderr)
                (self.root / "targets.txt").write_text("outside.invalid\n")
                result = self.invoke("--mode", "ctf", command=command)
                self.assertEqual(result.returncode, 2)
                self.assertIn("out of scope", result.stderr)
                (self.root / "targets.txt").write_text("app.example.test\n")
                result = self.invoke("--health-port", "8080", command=command)
                self.assertEqual(result.returncode, 2)
                self.assertIn("127.0.0.1", result.stderr)
        (self.artifacts / "dev3.json").unlink()
        for command in ("check", "run"):
            result = self.invoke(command=command)
            self.assertEqual(result.returncode, 2)
            self.assertIn("required artifact", result.stderr)
        self.assertFalse((self.root / "out").exists())

    def test_directory_findings_follow_profile(self):
        rows = json.loads((self.artifacts / "dev3.json").read_text())
        rows[0]["dirs"] = ["/fixture"]
        self.save("dev3.json", rows)
        failed = self.run_directory(self.invoke("--mode", "audit"), code=1)
        self.assertIn("dirs must be empty in audit mode", (failed / "failure.json").read_text())
        passed = self.run_directory(self.invoke("--mode", "ctf"))
        self.assertTrue((passed / "report" / "run-meta.json").is_file())

    def test_failed_stage_and_retry(self):
        (self.artifacts / "dev3.json").write_text("{")
        failed = self.run_directory(self.invoke(), code=1)
        failure = json.loads((failed / "failure.json").read_text())
        self.assertEqual(failure["stages"]["active_recon"], "failed")
        self.assertIn("dev3.json", failure["error"])
        self.assertFalse((failed / "report" / "run-meta.json").exists())
        self.save("dev3.json", [{"host": "app.example.test", "port": "bad"}])
        failed_record = self.run_directory(self.invoke(), code=1)
        self.assertIn("active-results.json[0]", (failed_record / "failure.json").read_text())
        for name in ("dev2.json", "dev3.json", "dev4.json"):
            self.save(name, [])
        with ThreadPoolExecutor(2) as pool:
            runs = list(pool.map(lambda _: self.run_directory(self.invoke()), range(2)))
        self.assertEqual(len(set(runs + [failed, failed_record])), 4)
        for run in runs:
            meta = json.loads((run / "report" / "run-meta.json").read_text())
            self.assertEqual(meta["counts"], {"hosts": 0, "ports": 0, "urls": 0})

    def test_explicit_degraded_record_blocks_publication(self):
        rows = json.loads((self.artifacts / "dev3.json").read_text())
        rows[0]["status"] = "degraded"
        self.save("dev3.json", rows)
        result = self.invoke()
        run = self.run_directory(result, code=1)
        self.assertIn("degraded execution", (run / "failure.json").read_text())
        self.assertFalse((run / "report").exists())

    def test_script_must_be_inside_artifacts(self):
        (self.root / "outside.js").write_text("outside")
        self.save("dev4.json", [{"host": "app.example.test", "scripts": ["../outside.js"]}])
        result = self.invoke()
        run = self.run_directory(result, code=1)
        self.assertIn("API analysis row 0", result.stderr)
        self.assertIn("API analysis row 0", (run / "failure.json").read_text())
        self.assertFalse((run / "report").exists())


if __name__ == "__main__":
    unittest.main()
