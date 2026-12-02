"""Exercise optional API coverage and per-export read retry rules."""
from contextlib import redirect_stderr, redirect_stdout
import errno
from io import StringIO
import json
from pathlib import Path
from unittest.mock import patch
import unittest

from dev1.collectors import ArtifactCollector, import_sources
from dev1.runner import main
from test_pipeline import PipelineTest as Fixture


class ApiPolicyTest(unittest.TestCase):
    setUp = Fixture.setUp
    save = Fixture.save
    invoke = Fixture.invoke
    run_directory = Fixture.run_directory

    def test_missing_api_input_reports_observed_coverage(self):
        (self.artifacts / "dev4.json").unlink()
        check = self.invoke(command="check")
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertFalse(json.loads(check.stdout)["saved_artifacts"]["api_analysis"])
        service_file = self.artifacts / "dev3.json"
        service = json.loads(service_file.read_bytes())[0]
        for observed, expected in ((service["http"], "unavailable"), (None, "not_applicable")):
            with self.subTest(expected=expected):
                self.save("dev3.json", [{**service, "http": observed}])
                result = self.invoke()
                run = self.run_directory(result)
                meta = json.loads((run / "report/run-meta.json").read_bytes())
                self.assertEqual(meta["stages"]["api_analysis"], expected)
                self.assertEqual(meta["api_coverage"]["status"], expected)
                self.assertEqual(meta["modules"]["api_analysis"]["execution"], expected)
                self.assertIn(meta["api_coverage"]["reason"], result.stderr)
                self.assertEqual(meta["counts"]["ports"], 1)
                self.assertEqual(json.loads((run / "api-findings.json").read_bytes()), [])
                self.assertFalse((run / "tools/api-findings.txt").exists())

    def test_loopback_observation_counts_when_api_input_is_missing(self):
        (self.artifacts / "dev4.json").unlink()
        self.save("dev3.json", [])
        output, errors = StringIO(), StringIO()
        with redirect_stdout(output), redirect_stderr(errors), patch(
            "dev1.pipeline.health_status", return_value=204
        ):
            status = main(["run", "--config", str(self.config), "--health-port", "8080"])
        self.assertEqual(status, 0, errors.getvalue())
        [run] = (self.root / "out").iterdir()
        meta = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["api_coverage"]["status"], "unavailable")
        self.assertIn("warning: API coverage unavailable", errors.getvalue())

    def test_script_is_analyzed_without_http_and_bad_api_input_still_fails(self):
        self.save("dev3.json", [])
        self.save("dev4.json", [{"host": "app.example.test", "scripts": ["app.js"]}])
        run = self.run_directory(self.invoke())
        [api] = json.loads((run / "api-findings.json").read_bytes())
        self.assertIn("/api/items", api["js_endpoints"])
        meta = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["stages"]["api_analysis"], "ok")
        (self.artifacts / "dev4.json").write_text("{")
        self.assertEqual(self.invoke().returncode, 1)
        self.save("dev4.json", [{"host": "outside.invalid", "urls": ["/x"]}])
        result = self.invoke()
        self.assertEqual(result.returncode, 1)
        self.assertIn("outside the approved inputs", result.stderr)

    def test_sample_ctf_profile_keeps_text_defaults_and_config_bytes(self):
        self.config.write_bytes((Path(__file__).resolve().parents[1] / "recon.example.toml").read_bytes())
        with self.config.open("a") as stream:
            stream.write('\n[stages.active_recon.tools.active-results]\noutput_format = "csv"\n')
        original = self.config.read_bytes()
        result = self.invoke("--ctf", "scope.txt", "--profile", "ctf", command=None)
        run = self.run_directory(result)
        self.assertIn("Recon report — saved observations", result.stdout)
        self.assertTrue((run / "tools/passive-results.txt").is_file())
        self.assertTrue((run / "tools/active-results.csv").is_file())
        blocked = self.invoke("--ctf", "scope.txt", "--overwrite", command=None)
        self.assertEqual(blocked.returncode, 2)
        self.assertIn("--overwrite requires report", blocked.stderr)
        result = self.invoke("--out-dir", str(run), "--overwrite", command="report")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config.read_bytes(), original)

    def test_configured_import_retry_is_counted_in_manifest(self):
        (self.artifacts / "nmap.xml").write_text("<nmaprun/>")
        with self.config.open("a") as stream:
            stream.write("\n[stages.active_recon.tools.nmap]\nread_retries = 1\n")
        original = ArtifactCollector.collect
        calls = 0
        def flaky(collector, path, *, dev2):
            nonlocal calls
            if path.name == "nmap.xml":
                calls += 1
                if calls == 1:
                    raise OSError(errno.EAGAIN, "try again", str(path))
            return original(collector, path, dev2=dev2)
        output, errors = StringIO(), StringIO()
        with patch.object(ArtifactCollector, "collect", flaky), patch("dev1.collectors.sleep"), \
             redirect_stdout(output), redirect_stderr(errors):
            status = main(["run", "--config", str(self.config)])
        self.assertEqual(status, 0, errors.getvalue())
        [run] = (self.root / "out").iterdir()
        meta = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["import_attempts"]["nmap.xml"], 2)
        self.assertEqual(meta["import_attempts"]["dev3.json"], 1)

    def test_missing_and_invalid_reads_are_not_retried(self):
        path = Path("httpx.jsonl")
        for error, budget, count in (
            (FileNotFoundError(), 2, 1), (PermissionError(), 2, 1),
            (ValueError("invalid input"), 2, 1), (TimeoutError(), 0, 1), (TimeoutError(), 2, 3),
        ):
            with self.subTest(error=type(error), budget=budget):
                attempts = {}
                collector = ArtifactCollector()
                with patch.object(collector, "collect", side_effect=error), patch("dev1.collectors.sleep"):
                    with self.assertRaises(type(error)):
                        import_sources(collector, (path,), workers=1, wrapped=False,
                                       retries={path: budget}, attempts=attempts)
                self.assertEqual(attempts, {path.name: count})


del Fixture
