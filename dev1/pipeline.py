"""Run the supplied-artifact workflow in an isolated output directory."""
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import sys
from tempfile import mkdtemp
from time import perf_counter

from dev2.dev2 import run as dns_run
from dev4.dev4 import run as endpoint_run
from dev5.merge import invalid_field, report


def load_rows(path, *, dev2=False):
    raw = path.read_bytes()
    try:
        rows = json.loads(raw)
    except ValueError:
        raise ValueError(f"{path}: invalid JSON") from None
    if dev2 and isinstance(rows, dict):
        rows = rows.get("results")
    if not isinstance(rows, list):
        raise ValueError(f"{path}: expected a JSON array")
    return rows, sha256(raw).hexdigest()


def service_records(rows, targets, health_port, *, mode):
    for index, row in enumerate(rows):
        invalid = invalid_field("dev3.json", row, mode=mode)
        if invalid:
            raise ValueError(f"dev3.json[{index}]: invalid {invalid}")
        if row["host"].lower().rstrip(".") not in targets:
            raise ValueError(f"dev3.json[{index}]: host is outside the approved inputs")
        if row.get("status") in ("placeholder", "degraded") or row.get("source_tool") == "none":
            raise ValueError(f"dev3.json[{index}]: supplied record indicates degraded execution")
    records = list(rows)
    if health_port is not None:
        connection = HTTPConnection("127.0.0.1", health_port, timeout=3)
        try:
            connection.request("GET", "/")
            with connection.getresponse() as response:
                status = response.status
        except (OSError, HTTPException) as exc:
            raise ValueError(f"loopback health check failed ({type(exc).__name__})") from exc
        finally:
            connection.close()
        if not 200 <= status < 300:
            raise ValueError(f"loopback health check returned HTTP {status}")
        records.append({
            "host": "127.0.0.1", "ip": "127.0.0.1", "port": health_port,
            "service": "http", "http": {"status": status}, "dirs": [],
            "source_tool": "loopback HTTP health check",
        })
    return records


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def execute(values, targets, scope_hash):
    directory = values["artifacts"]
    port = values.get("health_port")
    values["out_dir"].mkdir(parents=True, exist_ok=True)
    run_dir = Path(mkdtemp(prefix="run-", dir=values["out_dir"]))
    print(f"run directory: {run_dir}", flush=True)
    started = datetime.now(timezone.utc).isoformat()
    stage_seconds = {}
    status = dict.fromkeys(("dev2", "dev3", "dev4", "dev5"), "pending")
    hashes = {}
    notes = []
    errors = []
    stage = "dev2"
    stage_start = perf_counter()
    try:
        rows, hashes["dev2.json"] = load_rows(directory / "dev2.json", dev2=True)
        if dns_run(targets, values["mode"], values["scope"], run_dir / "dev2.json",
                   rows=rows, notes=notes, errors=errors):
            raise ValueError(errors[0])
        status[stage] = "ok"
        stage_seconds[stage] = round(perf_counter() - stage_start, 6)

        stage = "dev3"
        stage_start = perf_counter()
        rows, hashes["dev3.json"] = load_rows(directory / "dev3.json")
        records = service_records(rows, set(targets), port, mode=values["mode"])
        write_json(run_dir / "dev3.json", records)
        status[stage] = "ok"
        stage_seconds[stage] = round(perf_counter() - stage_start, 6)

        stage = "dev4"
        stage_start = perf_counter()
        rows, hashes["dev4.json"] = load_rows(directory / "dev4.json")
        if endpoint_run(targets, values["mode"], values["scope"], run_dir / "dev4.json",
                        rows=rows, directory=directory, hashes=hashes, errors=errors):
            raise ValueError(errors[0])
        status[stage] = "ok"
        stage_seconds[stage] = round(perf_counter() - stage_start, 6)

        stage = "dev5"
        report(run_dir, run_dir / "report", run_info={
            "started": started,
            "mode": values["mode"],
            "scope_sha256": scope_hash,
            "artifact_inputs": hashes,
            "stages": {**status, "dev5": "ok"},
            "stage_notes": notes,
            "stage_seconds": stage_seconds,
        })
    except (OSError, ValueError) as exc:
        status[stage] = "failed"
        print(f"{stage}: {exc}", file=sys.stderr)
        try:
            write_json(run_dir / "failure.json", {"stages": status, "error": str(exc)})
        except OSError as log_error:
            print(f"could not save failure diagnostics: {log_error}", file=sys.stderr)
        return 1
    return 0
