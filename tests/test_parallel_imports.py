"""Test source overlap, report streams, and recovery from bad exports."""
from hashlib import sha256
import json
from pathlib import Path
from threading import Event
import unittest

from dev1.collectors import import_sources
from test_pipeline import PipelineTest as Fixture


class ParallelImportsTest(unittest.TestCase):
    setUp = Fixture.setUp
    save = Fixture.save
    invoke = Fixture.invoke
    run_directory = Fixture.run_directory

    def test_workers_overlap_without_reordering_results(self):
        second_finished = Event()

        class Collector:
            def collect(self, path, *, dev2):
                if path.name == "first":
                    if not second_finished.wait(2):
                        raise AssertionError("second import never started")
                else:
                    second_finished.set()
                return [path.name], path.name

        sources = (Path("first"), Path("second"))
        self.assertEqual(import_sources(Collector(), sources, workers=2, wrapped=False),
                         [(["first"], "first"), (["second"], "second")])

    def test_defaults_overrides_and_matching_snapshots(self):
        self.assertEqual(json.loads(self.invoke(command="check").stdout)["import_workers"], "2")
        default = self.run_directory(self.invoke("--ctf", "scope.txt"))
        manifest = json.loads((default / "report/run-meta.json").read_bytes())
        self.assertEqual(manifest["import_workers"], 4)
        with self.config.open("a") as stream:
            stream.write("import_workers = 3\n")
        one = self.run_directory(self.invoke("--ctf", "scope.txt", "--import-workers", "1"))
        manifest = json.loads((one / "report/run-meta.json").read_bytes())
        self.assertEqual(manifest["import_workers"], 1)
        self.assertIn("import_workers = 3", self.config.read_text())
        self.assertEqual((one / "report/snapshot.json").read_bytes(),
                         (default / "report/snapshot.json").read_bytes())
        self.assertEqual(self.invoke("--import-workers", "9").returncode, 2)

    def test_named_tool_summaries_and_collision(self):
        row = {"name": "app.example.test", "type": "A", "value": "192.0.2.8"}
        self.save("dns.json", [row])
        (self.artifacts / "dns.jsonl").write_text(json.dumps(row) + "\n")
        (self.artifacts / "httpx.jsonl").write_text(json.dumps({
            "url": "https://app.example.test/search?q=private",
            "status_code": 200,
        }) + "\n")
        run = self.run_directory(self.invoke())
        manifest = json.loads((run / "report/run-meta.json").read_bytes())
        outputs = manifest["tool_outputs"]
        for name in ("tools/dns.json.txt", "tools/dns.jsonl.txt", "tools/httpx.txt"):
            self.assertIn(name, outputs)
            self.assertEqual(outputs[name]["sha256"], sha256((run / name).read_bytes()).hexdigest())
            source = outputs[name]["source"]
            self.assertEqual(outputs[name]["source_sha256"], manifest["artifact_inputs"][source])
        self.assertIn("HTTP 200", (run / "tools/httpx.txt").read_text())
        api = (run / "tools/api-findings.txt").read_text()
        self.assertIn("/api/items", api)
        self.assertNotIn("fixture-query-value", api)
        result = self.invoke("--out-dir", str(run), "--overwrite", command="report")
        self.assertEqual(result.returncode, 0, result.stderr)
        rebuilt = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(rebuilt["tool_outputs"], outputs)

    def test_malformed_parallel_export_can_be_fixed_and_resumed(self):
        (self.artifacts / "httpx.jsonl").write_text("{")
        result = self.invoke("--import-workers", "2")
        run = self.run_directory(result, code=1)
        self.assertIn("httpx.jsonl", result.stderr)
        self.assertFalse((run / "tools").exists())
        state = json.loads((run / "checkpoint.json").read_bytes())
        self.assertEqual(set(state["stages"]), {"passive_recon"})
        (self.artifacts / "httpx.jsonl").write_text("")
        result = self.invoke("--resume", run.name, "--import-workers", "4")
        self.assertEqual(self.run_directory(result), run)
        meta = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(meta["reused_stages"], ["passive_recon"])
        self.assertTrue((run / "tools/httpx.txt").is_file())

    def test_stdout_formats_use_saved_report_bytes(self):
        for style, file in (("json", "report.json"), ("csv", "report.csv"),
                            ("markdown", "report.md"), ("text", "report.txt")):
            with self.subTest(style=style):
                result = self.invoke("--output-format", style)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = result.stdout if style == "text" else result.stderr
                path = next(line for line in lines.splitlines() if line.startswith("run directory: "))
                run = Path(path.removeprefix("run directory: "))
                expected = (run / "report" / file).read_text()
                if style == "text":
                    self.assertIn(expected, result.stdout)
                else:
                    self.assertEqual(result.stdout, expected)
                    again = self.invoke("--out-dir", str(run), "--output-format", style, "--overwrite", command="report")
                    self.assertEqual(again.returncode, 0, again.stderr)
                    self.assertEqual(again.stdout, (run / "report" / file).read_text())
        quiet = self.invoke("--output-format", "json", "--quiet")
        self.assertEqual(quiet.returncode, 0, quiet.stderr)
        self.assertEqual(quiet.stdout, "")


del Fixture
