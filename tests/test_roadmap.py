"""Regression checks for scope, checkpoint integrity, and snapshot exports."""
from hashlib import sha256
import json
import unittest
from unittest.mock import MagicMock, patch

from dev1.stages import LEGACY_FILES, STAGE_FILES
from dev1.pipeline import LoopbackError, service_records
from dev5.snapshot import compare
from test_pipeline import PipelineTest as Fixture

# Use the real configuration and artifacts without re-registering the old tests.
class RoadmapTest(unittest.TestCase):
    setUp = Fixture.setUp
    save = Fixture.save
    invoke = Fixture.invoke
    run_directory = Fixture.run_directory

    def test_exclusions_and_explicit_collection(self):
        exclusions = self.root / "excluded"
        for value in ("example.test", "127.0.0.0/8"):
            exclusions.write_text(value + "\n")
            result = self.invoke("--exclude", str(exclusions), "--collection", "loopback",
                                 "--health-port", "8080")
            self.assertEqual(result.returncode, 2)
            self.assertIn("scope exclusion", result.stderr)
            self.assertFalse((self.root / "out").exists())
        result = self.invoke("--collection", "artifact", "--health-port", "8080")
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot use health_port", result.stderr)

    def test_resume_skips_valid_stage_and_reprocesses_tampered_output(self):
        (self.artifacts / "dev4.json").write_text("{")
        run = self.run_directory(self.invoke(), code=1)
        (run / "active-results.json").write_text("[]")
        self.save("dev4.json", [])
        resumed = self.invoke("--resume", run.name, "--verbose")
        self.assertEqual(self.run_directory(resumed), run)
        self.assertIn("Passive recon: reused", resumed.stderr)
        self.assertIn("Active recon results: processed", resumed.stderr)
        self.assertFalse((run / "failure.json").exists())
        meta = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["reused_stages"], ["passive_recon"])
        self.assertEqual(meta["counts"]["ports"], 1)
        self.assertIn("immutable", self.invoke("--resume", run.name).stderr)

    def test_resume_version_two_checkpoint_with_verified_legacy_outputs(self):
        (self.artifacts / "dev4.json").write_text("{")
        run = self.run_directory(self.invoke(), code=1)
        path = run / "checkpoint.json"
        checkpoint = json.loads(path.read_bytes())
        checkpoint["version"] = 2
        checkpoint["stages"] = {
            LEGACY_FILES[stage].removesuffix(".json"): details
            for stage, details in checkpoint["stages"].items()
        }
        path.write_text(json.dumps(checkpoint))
        for stage in ("passive_recon", "active_recon"):
            (run / STAGE_FILES[stage]).rename(run / LEGACY_FILES[stage])
        expected = (run / LEGACY_FILES["passive_recon"]).read_bytes()
        (run / LEGACY_FILES["active_recon"]).write_text("[]")
        self.save("dev4.json", [])
        self.assertEqual(self.run_directory(self.invoke("--resume", run.name)), run)
        self.assertEqual((run / STAGE_FILES["passive_recon"]).read_bytes(), expected)
        self.assertNotEqual((run / STAGE_FILES["active_recon"]).read_bytes(), b"[]")
        self.assertEqual(json.loads(path.read_bytes())["version"], 3)
        meta = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["reused_stages"], ["passive_recon"])

    def test_rebuild_legacy_report_keeps_snapshot_ids(self):
        run = self.run_directory(self.invoke())
        expected = (run / "report/snapshot.json").read_bytes()
        legacy = self.root / "legacy"
        legacy.mkdir()
        for stage, filename in STAGE_FILES.items():
            (legacy / LEGACY_FILES[stage]).write_bytes((run / filename).read_bytes())
        result = self.invoke("--out-dir", str(legacy), command="report")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((legacy / "report/snapshot.json").read_bytes(), expected)
        meta = json.loads((legacy / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["report_format_version"], 2)
        self.assertEqual(set(meta["modules"]), set(STAGE_FILES))
        self.assertEqual(set(meta["inputs"]), set(LEGACY_FILES.values()))
        # The current name takes precedence if an older stage file is also present.
        (legacy / STAGE_FILES["api_analysis"]).write_text("[]")
        result = self.invoke("--out-dir", str(legacy), "--overwrite", command="report")
        self.assertEqual(result.returncode, 0, result.stderr)
        meta = json.loads((legacy / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["counts"]["urls"], 0)
        self.assertIn(STAGE_FILES["api_analysis"], meta["inputs"])

    def test_resume_first_stage_and_reject_changed_scope(self):
        (self.artifacts / "dev2.json").write_text("{")
        run = self.run_directory(self.invoke(), code=1)
        self.save("dev2.json", [])
        scope = self.root / "scope.txt"
        original = scope.read_text()
        scope.write_text(original + "another.example.test\n")
        rejected = self.invoke("--resume", run.name)
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("settings differ", rejected.stderr)
        scope.write_text(original)
        self.assertEqual(self.run_directory(self.invoke("--resume", run.name)), run)

    def test_exports_diff_and_quiet(self):
        before = self.run_directory(self.invoke()) / "report"
        for name in ("report.csv", "snapshot.json"):
            manifest = json.loads((before / "run-meta.json").read_bytes())
            self.assertEqual(manifest["reports"][name], sha256((before / name).read_bytes()).hexdigest())
        result = self.invoke("--quiet")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.save("dev4.json", [{"host": "app.example.test", "urls": ["/new"]}])
        after = self.run_directory(self.invoke()) / "report"
        result = self.invoke("--baseline", str(before / "snapshot.json"),
                             "--candidate", str(after / "snapshot.json"), command="diff")
        self.assertEqual(result.returncode, 0, result.stderr)
        diff = json.loads(result.stdout)
        self.assertIn('["url","app.example.test","/new"]', diff["added"])
        self.assertIn('["url","app.example.test","/search"]', diff["removed"])
        self.assertEqual(compare({"service": {"status": 200}}, {"service": {"status": 204}})["changed"],
                         {"service": {"before": {"status": 200}, "after": {"status": 204}}})

    def test_explicit_alias_links_records_and_deduplicates_service(self):
        canonical = "app.example.test"
        alias = "alias.example.test"
        for name in ("targets.txt", "scope.txt"):
            with (self.root / name).open("a") as stream:
                stream.write(alias + "\n")
        self.save("dev2.json", [{"host": canonical, "ips": ["192.0.2.8"], "aliases": [alias]}])
        service = {"host": alias, "ip": "192.0.2.8", "port": 443, "service": "https",
                   "http": None, "dirs": []}
        self.save("dev3.json", [service, {**service, "host": canonical}])
        self.save("dev4.json", [{"host": alias, "urls": ["/alias-route"]}])
        bundle = self.run_directory(self.invoke()) / "report"
        [record] = json.loads((bundle / "report.json").read_bytes())
        self.assertEqual(record["host"], canonical)
        self.assertEqual(record["urls"], ["/alias-route"])
        self.assertEqual(record["ports"], [{"port": 443, "service": "https"}])
        entities = json.loads((bundle / "snapshot.json").read_bytes())["entities"]
        self.assertIn('["alias","app.example.test","alias.example.test"]', entities)
        self.assertEqual(sum(key.startswith('["service"') for key in entities), 1)

    def test_loopback_throttling_and_timeouts(self):
        with patch("dev1.pipeline.HTTPConnection") as factory:
            connection = factory.return_value
            response = MagicMock()
            connection.getresponse.return_value.__enter__.return_value = response
            for status in (429, 503):
                with self.subTest(status=status):
                    response.status = status
                    with self.assertRaises(LoopbackError) as captured:
                        service_records([], {"127.0.0.1"}, 8080, mode="audit")
                    self.assertEqual(captured.exception.code, "HTTP_THROTTLED")
            connection.request.side_effect = TimeoutError
            with self.assertRaises(LoopbackError) as captured:
                service_records([], {"127.0.0.1"}, 8080, mode="audit")
            self.assertEqual(captured.exception.code, "NETWORK_TIMEOUT")

# unittest discovery examines class globals.
del Fixture
