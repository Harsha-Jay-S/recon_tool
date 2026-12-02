"""Project settings, format fallback, and safe rebuilds."""
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from test_pipeline import PipelineTest as Fixture


class ProjectOutputTest(unittest.TestCase):
    setUp = Fixture.setUp
    save = Fixture.save
    invoke = Fixture.invoke
    run_directory = Fixture.run_directory

    def configure(self):
        self.config.write_text('''
default_profile = "local"

[defaults]
artifacts = "artifacts"
out_dir = "workspace-runs"
output_format = "csv"
tool_output_format = "json"

[profiles.local]
mode = "audit"
output_format = "xml"

[stages.active_recon]
import_workers = 5
output_format = "csv"

[stages.active_recon.tools.nmap]
output_format = "xml"

[stages.active_recon.tools.httpx]
output_format = "text"
''')
        (self.artifacts / "nmap.xml").write_text("<nmaprun/>")
        (self.artifacts / "httpx.jsonl").write_text(json.dumps({
            "url": "https://app.example.test/status", "status_code": 200,
        }) + "\n")

    def run_path(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stderr + "\n" + result.stdout
        path = next(line.removeprefix("run directory: ") for line in lines.splitlines()
                    if line.startswith("run directory: "))
        return Path(path)

    def test_project_formats_fall_back_and_flags_override_one_run(self):
        self.configure()
        first_result = self.invoke()
        first = self.run_path(first_result)
        self.assertEqual(first.parent, self.root / "workspace-runs")
        self.assertTrue(first_result.stdout.startswith("kind,host,"))
        self.assertIn("profiles.local.output_format: unsupported output format 'xml'; using csv", first_result.stderr)
        manifest = json.loads((first / "report/run-meta.json").read_bytes())
        self.assertEqual(manifest["stage_import_workers"], {
            "passive_recon": 2, "active_recon": 5, "api_analysis": 2,
        })
        self.assertEqual(len(manifest["format_warnings"]), 2)
        self.assertIn("stages.active_recon.tools.nmap.output_format", manifest["format_warnings"][1])
        self.assertTrue((first / "tools/nmap.csv").is_file())
        self.assertFalse((first / "tools/nmap.xml").exists())
        self.assertIn("HTTP 200", (first / "tools/httpx.txt").read_text())
        self.assertEqual(json.loads((first / "tools/passive-results.json").read_text())["stage"],
                         "passive_recon")
        with (first / "tools/nmap.csv").open() as stream:
            self.assertEqual(next(csv.reader(stream)), ["source", "stage", "host", "observations"])
        config = self.config.read_bytes()
        second_result = self.invoke("--import-workers", "1", "--output-format", "json")
        second = self.run_path(second_result)
        self.assertEqual(second.parent, first.parent)
        self.assertNotEqual(first, second)
        self.assertIsInstance(json.loads(second_result.stdout), list)
        self.assertEqual(self.config.read_bytes(), config)
        manifest = json.loads((second / "report/run-meta.json").read_bytes())
        self.assertEqual(set(manifest["stage_import_workers"].values()), {1})
        self.assertEqual(len(manifest["format_warnings"]), 1)
        self.assertTrue((first / "report/report.txt").is_file())

    def test_unsupported_at_every_level_uses_text_even_when_quiet(self):
        self.config.write_text("""
[defaults]
artifacts = "artifacts"
tool_output_format = "xml"

[stages.api_analysis]
output_format = "yaml"

[stages.api_analysis.tools.api-findings]
output_format = "pdf"
""")
        result = self.invoke("--quiet")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("unsupported output format 'pdf'; using text", result.stderr)
        [run] = (self.root / "out").iterdir()
        self.assertTrue((run / "tools/api-findings.txt").is_file())
        manifest = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertEqual(manifest["tool_outputs"]["tools/api-findings.txt"]["format"], "text")

    def test_overwrite_preserves_everything_outside_report_files(self):
        run = self.run_directory(self.invoke())
        bundle = run / "report"
        report = bundle / "report.txt"
        report.write_text("old report\n")
        (bundle / "notes.txt").write_text("my notes\n")
        preserved = {path: path.read_bytes() for path in run.rglob("*")
                     if path.is_file() and bundle not in path.parents}
        blocked = self.invoke("--out-dir", str(run), command="report")
        self.assertEqual(blocked.returncode, 2)
        self.assertIn("--overwrite", blocked.stderr)
        self.assertEqual(report.read_text(), "old report\n")
        replaced = self.invoke("--out-dir", str(run), "--overwrite", command="report")
        self.assertEqual(replaced.returncode, 0, replaced.stderr)
        self.assertIn("saved observations", report.read_text())
        self.assertEqual((bundle / "notes.txt").read_text(), "my notes\n")
        self.assertEqual({path: path.read_bytes() for path in preserved}, preserved)
        self.assertEqual(self.invoke("--overwrite").returncode, 2)

    def test_merge_checks_for_overwrite_before_replacing_a_bundle(self):
        run = self.run_directory(self.invoke())
        destination = self.root / "combined"
        destination.mkdir()
        (destination / "report.json").write_text("previous content")
        root = Path(__file__).resolve().parents[1]
        command = [
            sys.executable, "-B", "-c", "from dev1.cli import main; raise SystemExit(main())",
            "merge", "--in", str(run), "--out", str(destination),
        ]
        env = {**os.environ, "PYTHONPATH": str(root)}
        result = subprocess.run(command, cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual((destination / "report.json").read_text(), "previous content")
        result = subprocess.run([*command, "--overwrite"], cwd=self.root, env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsInstance(json.loads((destination / "report.json").read_text()), list)


del Fixture
