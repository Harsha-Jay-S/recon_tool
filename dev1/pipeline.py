"""Run the supplied-artifact workflow in an isolated output directory."""
import fcntl
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import sys
from tempfile import mkdtemp
from time import perf_counter

from dev1.checkpoint import digest, reusable, run_state, write_json
from dev2.dev2 import normalize
from dev4.analysis import analyze
from dev5.merge import invalid_field, report


class LoopbackError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def load_rows(path, *, dev2=False):
    raw = path.read_bytes()
    try:
        rows = json.loads(raw)
    except (ValueError, RecursionError):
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
            raise LoopbackError(
                "NETWORK_TIMEOUT" if isinstance(exc, TimeoutError) else "LOOPBACK_UNREACHABLE",
                f"loopback health check failed ({type(exc).__name__}); check the local port and service"
            ) from exc
        finally:
            connection.close()
        if status in (429, 503):
            raise LoopbackError("HTTP_THROTTLED", f"loopback health check throttled (HTTP {status}); retry when ready")
        if not 200 <= status < 300:
            raise LoopbackError("HTTP_STATUS", f"loopback health check returned HTTP {status}")
        records.append({
            "host": "127.0.0.1", "ip": "127.0.0.1", "port": health_port,
            "service": "http", "http": {"status": status}, "dirs": [],
            "source_tool": "loopback HTTP health check",
        })
    return records


def processors(targets, directory, port, mode):
    """Register local sources and give each parser only the inputs it needs."""
    def dns(rows, dependencies):
        return normalize(rows, targets)

    def services(rows, dependencies):
        return service_records(rows, targets, port, mode=mode), []

    def endpoints(rows, dependencies):
        hashes = {}
        output = analyze(rows, directory, targets, hashes)
        dependencies.update((key.removeprefix("script:"), digest) for key, digest in hashes.items())
        return output, []

    return {
        "dev2": (dns, True),
        "dev3": (services, False),
        "dev4": (endpoints, False),
    }


def execute(values, targets, scope_hash, *, resume=None, quiet=False, verbose=False):
    out_dir = values["out_dir"]
    if resume is None:
        out_dir.mkdir(parents=True, exist_ok=True)
        run_dir = Path(mkdtemp(prefix="run-", dir=out_dir))
    else:
        if not resume.startswith("run-") or Path(resume).name != resume or resume == "run-":
            raise ValueError("--resume requires a run directory name under out_dir")
        run_dir = out_dir / resume
        if run_dir.is_symlink() or not run_dir.is_dir():
            raise ValueError(f"resume directory does not exist: {run_dir}")
        if values.get("health_port") is not None:
            raise ValueError("resume supports saved artifacts only")
    with (run_dir / ".run.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(f"run directory is already in use: {run_dir}") from None
        if resume is not None and (run_dir / "report" / "run-meta.json").exists():
            raise ValueError("completed runs are immutable; start a new run to compare snapshots")
        return process_run(values, targets, scope_hash, run_dir, resume=resume is not None,
                           quiet=quiet, verbose=verbose)


def process_run(values, targets, scope_hash, run_dir, *, resume, quiet, verbose):
    directory = values["artifacts"]
    mode = values["mode"]
    identity = {"scope_sha256": scope_hash, "targets": sorted(targets), "mode": mode,
                "artifacts": str(directory), "health_port": values.get("health_port")}
    path = run_dir / "checkpoint.json"
    state = run_state(path, identity, resume=resume)
    if not quiet:
        print(f"run directory: {run_dir}", flush=True)
    started = datetime.now(timezone.utc).isoformat()
    stage_seconds = {}
    status = dict.fromkeys(("dev2", "dev3", "dev4", "dev5"), "pending")
    hashes = {}
    notes = []
    reused = []
    stage = "dev2"
    try:
        if not resume:
            write_json(path, state)
        for stage, (parse, wrapped) in processors(set(targets), directory, values.get("health_port"), mode).items():
            start = perf_counter()
            name = f"{stage}.json"
            output = run_dir / name
            rows, source_hash = load_rows(directory / name, dev2=wrapped)
            hashes[name] = source_hash
            saved = state["stages"].get(stage)
            if resume and reusable(saved, source_hash, output, directory):
                reused.append(stage)
            else:
                dependencies = {}
                records, stage_notes = parse(rows, dependencies)
                write_json(output, records)
                saved = {"source_hash": source_hash, "output_hash": digest(output),
                         "dependencies": dependencies, "notes": stage_notes}
                state["stages"][stage] = saved
                write_json(path, state)
            for script, file_hash in saved["dependencies"].items():
                hashes[f"script:{script}"] = file_hash
            notes.extend(saved["notes"])
            if not quiet:
                for note in saved["notes"]:
                    print(f"note: {note}", file=sys.stderr)
            status[stage] = "ok"
            stage_seconds[stage] = round(perf_counter() - start, 6)
            if verbose:
                print(f"{stage}: {'reused' if stage in reused else 'processed'}", file=sys.stderr)

        stage = "dev5"
        report(run_dir, run_dir / "report", quiet=quiet, run_info={
            "started": started, "mode": mode, "scope_sha256": scope_hash,
            "artifact_inputs": hashes, "stages": {**status, "dev5": "ok"},
            "stage_notes": notes, "stage_seconds": stage_seconds, "reused_stages": reused,
        })
        (run_dir / "failure.json").unlink(missing_ok=True)
    except (OSError, ValueError, RuntimeError) as exc:
        status[stage] = "failed"
        if isinstance(exc, LoopbackError):
            code = exc.code
        elif isinstance(exc, PermissionError):
            code = "PERMISSION_DENIED"
        elif isinstance(exc, OSError):
            code = "FILE_IO"
        else:
            code = "INVALID_ARTIFACT" if stage != "dev5" else "REPORT_FAILED"
        print(f"{stage} [{code}]: {exc}", file=sys.stderr)
        try:
            write_json(run_dir / "failure.json", {"stages": status, "code": code, "error": str(exc)})
        except OSError as log_error:
            print(f"could not save failure diagnostics: {log_error}", file=sys.stderr)
        return 1
    return 0
