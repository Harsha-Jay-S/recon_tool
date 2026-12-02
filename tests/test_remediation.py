"""Local-only failure tests for the collector and restart boundary."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import signal
import tracemalloc
import unittest
from unittest.mock import MagicMock, patch

from dev1.collectors import read_bounded
from dev1.pipeline import service_records
from dev1.loopback import LoopbackError, health_status
from dev1.runner import main
from dev2.dev2 import normalize
from dev3.artifacts import normalize_banner
from dev5.merge import csv_row
from test_pipeline import PipelineTest as Fixture


class RemediationTest(unittest.TestCase):
    setUp = Fixture.setUp
    save = Fixture.save
    invoke = Fixture.invoke
    run_directory = Fixture.run_directory

    def test_jsonl_import_reports_line_and_recovers(self):
        (self.artifacts / "dev3.json").unlink()
        path = self.artifacts / "dev3.jsonl"
        path.write_text("\n{\n")
        result = self.invoke()
        self.run_directory(result, code=1)
        self.assertIn("invalid JSONL on line 2", result.stderr)
        path.write_text('{"host":"app.example.test","ip":"","port":443,"service":"https","http":null,"dirs":[]}\n')
        run = self.run_directory(self.invoke())
        meta = json.loads((run / "report/run-meta.json").read_bytes())
        self.assertIn("dev3.jsonl", meta["artifact_inputs"])

    def test_scope_excludes_before_a_socket_and_redirect_is_rejected(self):
        with patch("dev1.pipeline.HTTPConnection") as network:
            excluded = self.root / "exclude"
            excluded.write_text("127.0.0.0/8\n")
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
                main(["run", "--config", str(self.config), "--health-port", "8080",
                      "--exclude", str(excluded)])
            self.assertEqual(caught.exception.code, 2)
            network.assert_not_called()
            with self.assertRaisesRegex(ValueError, "not approved"):
                service_records([], set(), 8080, mode="audit")
            network.assert_not_called()
            response = network.return_value.getresponse.return_value.__enter__.return_value
            response.status = 302
            with self.assertRaisesRegex(LoopbackError, "HTTP 302"):
                health_status(8080, network, retries=2)
            network.assert_called_once_with("127.0.0.1", 8080, timeout=3)
            response.getheader.assert_not_called()

    def test_retries_honor_delay_and_release_connections(self):
        network = MagicMock()
        response = network.return_value.getresponse.return_value.__enter__.return_value
        response.status = 503
        response.getheader.return_value = "2"

        def sleep_then_respond(delay):
            self.assertEqual(delay, 2)
            response.status = 204

        with patch("dev1.loopback.sleep", side_effect=sleep_then_respond) as sleep:
            self.assertEqual(health_status(8080, network, retries=2), 204)
            sleep.assert_called_once()
        self.assertEqual(network.return_value.close.call_count, 2)
        with patch("dev1.loopback.sleep") as sleep:
            response.status = 429
            response.getheader.return_value = "100"
            with self.assertRaisesRegex(LoopbackError, "Retry-After exceeds"):
                health_status(8080, network, retries=2)
            sleep.assert_not_called()

    def test_timeout_recovers_on_the_next_attempt(self):
        factory = MagicMock()
        connection = factory.return_value
        connection.request.side_effect = [TimeoutError, None]
        connection.getresponse.return_value.__enter__.return_value.status = 204
        with patch("dev1.loopback.sleep"):
            self.assertEqual(health_status(8080, factory, retries=2), 204)
        self.assertEqual(connection.close.call_count, 2)

    def test_signal_flushes_checkpoint_and_resume_reuses_it(self):
        for number in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(number=number):
                def interrupt(rows, targets):
                    result = normalize(rows, targets)
                    signal.raise_signal(number)
                    return result

                output = StringIO()
                with patch("dev1.pipeline.normalize", side_effect=interrupt), redirect_stdout(output), redirect_stderr(StringIO()):
                    result = main(["run", "--config", str(self.config)])
                self.assertEqual(result, 128 + number)
                run = Path(output.getvalue().splitlines()[0].removeprefix("run directory: "))
                state = json.loads((run / "checkpoint.json").read_bytes())
                self.assertEqual(set(state["stages"]), {"passive_recon"})
                failure = json.loads((run / "failure.json").read_bytes())
                self.assertEqual(failure["code"], "INTERRUPTED")
                resumed = self.invoke("--resume", run.name, "--verbose")
                self.assertEqual(self.run_directory(resumed), run)
                self.assertIn("Passive recon: reused", resumed.stderr)

    def test_truncated_checkpoint_is_rejected(self):
        (self.artifacts / "dev4.json").write_text("{")
        run = self.run_directory(self.invoke(), code=1)
        (run / "checkpoint.json").write_text('{"version":')
        result = self.invoke("--resume", run.name)
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot resume", result.stderr)

    def test_streaming_scope_checks_ten_thousand_entries(self):
        (self.root / "scope.txt").write_text("*.example.test\n")
        targets = self.root / "targets.txt"
        with targets.open("w") as stream:
            for index in range(10000):
                stream.write(f"asset-{index}.example.test\n")
        output = StringIO()
        tracemalloc.start()
        try:
            with redirect_stdout(output):
                status = main(["check", "--config", str(self.config), "--stream-targets"])
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(status, 0)
        self.assertLess(peak, 4 * 1024 * 1024)
        self.assertEqual(json.loads(output.getvalue()), {"targets_checked": 10000, "network_requests": 0})

    def test_idna_banner_and_input_limit(self):
        name = "bücher.example.test"
        (self.root / "scope.txt").write_text(name + "\n")
        (self.root / "targets.txt").write_text(name + "\n")
        self.save("dev2.json", [{"host": name, "ips": ["192.0.2.8"]}])
        self.save("dev3.json", [])
        self.save("dev4.json", [{"host": name, "urls": [f"https://{name}/status"]}])
        run = self.run_directory(self.invoke())
        entities = json.loads((run / "report/snapshot.json").read_bytes())["entities"]
        self.assertIn('["url","xn--bcher-kva.example.test","/status"]', entities)
        self.assertEqual(normalize_banner({"banner_base64": "/wph"})["banner"], "\ufffd a")
        with self.assertRaisesRegex(ValueError, "4096"):
            normalize_banner({"banner": "X" * 4097})
        with self.assertRaisesRegex(ValueError, "byte input limit"):
            read_bounded(self.root / "scope.txt", 2)
        self.assertEqual(csv_row("=1+2", "@cmd", "\t=3"), ("'=1+2", "'@cmd", "'\t=3"))


del Fixture
