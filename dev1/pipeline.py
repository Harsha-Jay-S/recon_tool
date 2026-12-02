"""Run the supplied-artifact workflow in an isolated output directory."""
from collections import Counter
import fcntl
from hashlib import sha256
import json
from datetime import datetime, timezone
from http.client import HTTPConnection
from pathlib import Path
import sys
from tempfile import TemporaryDirectory, mkdtemp
from time import perf_counter

from dev1.collectors import collector_for, import_sources, load_rows
from dev1.checkpoint import copy_verified_output, digest, policy_hash, reusable, run_state, write_json
from dev1.stages import LEGACY_FILES, STAGE_FILES, STAGE_LABELS, tool_name
from dev1.output_settings import TOOL_EXTENSIONS, choose_format
from dev1.loopback import LoopbackError, health_status
from dev2.dev2 import normalize
from dev3.artifacts import import_service_records
from dev4.analysis import analyze
from dev5.merge import report
from dev5.render import terminal_text
from dev5.tool_summary import write_tool_summary

STAGE_CONTRACTS = {
    "passive_recon": (2, "dev2/dev2.py"),
    "active_recon": (2, "dev3/artifacts.py"),
    "api_analysis": (1, "dev4/analysis.py"),
}
ROOT = Path(__file__).resolve().parents[1]


class RunInterrupted(RuntimeError):
    def __init__(self, number):
        super().__init__(f"signal {number}; resume the saved artifact run")
        self.number = number


def service_records(rows, targets, health_port, *, mode, retries=0):
    records = import_service_records(rows, targets, mode=mode)
    if health_port is not None:
        if "127.0.0.1" not in targets:
            raise ValueError("loopback target was not approved by scope preflight")
        status = health_status(health_port, HTTPConnection, retries=retries)
        records.append({
            "host": "127.0.0.1", "ip": "127.0.0.1", "port": health_port,
            "service": "http", "http": {"status": status}, "dirs": [],
            "source_tool": "loopback HTTP health check",
        })
    return records


def processors(targets, directory, port, mode, retries):
    """Register local sources and give each parser only the inputs it needs."""
    def dns(rows, dependencies):
        return normalize(rows, targets)

    def services(rows, dependencies):
        return service_records(rows, targets, port, mode=mode, retries=retries), []

    def endpoints(rows, dependencies):
        hashes = {}
        output = analyze(rows, directory, targets, hashes)
        dependencies.update((key.removeprefix("script:"), digest) for key, digest in hashes.items())
        return output, []

    return {
        "passive_recon": (dns, True),
        "active_recon": (services, False),
        "api_analysis": (endpoints, False),
    }


def execute(values, targets, scope_hash, *, resume=None, quiet=False, verbose=False,
            strict_hash=False, output_format="text", format_warnings=(), interrupted=lambda: None):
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
                           quiet=quiet, verbose=verbose, strict_hash=strict_hash,
                           output_format=output_format, format_warnings=format_warnings, interrupted=interrupted)


def process_run(values, targets, scope_hash, run_dir, *, resume, quiet, verbose,
                strict_hash, output_format, format_warnings, interrupted):
    directory = values["artifacts"]
    mode = values["mode"]
    collector = collector_for(values)
    identity = {"scope_sha256": policy_hash(values["scope"]), "targets": sorted(targets), "mode": mode,
                "artifacts": str(directory), "health_port": values.get("health_port"),
                "exclude_sha256": policy_hash(values["exclude"]) if "exclude" in values else None}
    path = run_dir / "checkpoint.json"
    state = run_state(path, identity, resume=resume)
    if not quiet:
        print(terminal_text(f"run directory: {run_dir}"),
              file=sys.stdout if output_format == "text" else sys.stderr, flush=True)
    started = datetime.now(timezone.utc).isoformat()
    stage_seconds = {}
    status = dict.fromkeys((*STAGE_FILES, "report"), "pending")
    hashes = {}
    import_attempts = {}
    api_coverage = None
    tool_outputs = {}
    workers = values.get("import_workers", 4 if mode == "ctf" else 2)
    workers_by_stage = values.get("stage_import_workers", dict.fromkeys(STAGE_FILES, workers))
    stages = values.get("stages", {})
    default_tool_formats = values.get("format_candidates", {}).get(
        "tool_output_format", [("tool_output_format", values.get("tool_output_format"))]
    )
    format_warnings = list(format_warnings)
    staging = TemporaryDirectory(prefix=".tool-summaries-", dir=run_dir)
    notes = []
    reused = []
    stage = "passive_recon"
    try:
        write_json(path, state)
        for stage, (parse, wrapped) in processors(set(targets), directory, collector.health_port(values), mode, values.get("health_retries", 2)).items():
            if number := interrupted():
                raise RunInterrupted(number)
            contract_version, filename = STAGE_CONTRACTS[stage]
            signature = {"version": contract_version}
            if strict_hash:
                signature["implementation_sha256"] = digest(ROOT / filename)
            start = perf_counter()
            name = STAGE_FILES[stage]
            output = run_dir / name
            sources = collector.sources(directory, stage)
            if not sources and stage == "api_analysis":
                active_records = json.loads((run_dir / STAGE_FILES["active_recon"]).read_bytes())
                if any(record["http"] is not None for record in active_records):
                    reason = "Saved HTTP observations exist, but no API export was supplied."
                    coverage_status = "unavailable"
                    print(f"warning: API coverage unavailable. {reason}", file=sys.stderr)
                else:
                    reason = "No HTTP observations or API export were supplied."
                    coverage_status = "not_applicable"
                    if not quiet:
                        print(f"note: API analysis is not applicable to the supplied data. {reason}", file=sys.stderr)
                api_coverage = {"status": coverage_status, "reason": reason}
                status[stage] = coverage_status
                notes.append(reason)
                write_json(output, [])
                state["stages"].pop(stage, None)
                write_json(path, state)
                stage_seconds[stage] = round(perf_counter() - start, 6)
                continue
            stage_config = stages.get(stage, {})
            tool_options = stage_config.get("tools", {})
            retries = {source: tool_options.get(tool_name(stage, source), {}).get("read_retries", 0)
                       for source in sources}
            imports = import_sources(collector, sources, workers=workers_by_stage[stage], wrapped=wrapped,
                                     retries=retries, attempts=import_attempts)
            rows = []
            source_fingerprints = []
            for source, (observed, fingerprint) in zip(sources, imports):
                hashes[source.name] = fingerprint
                source_fingerprints.append(f"{source.name}:{fingerprint}")
                rows.extend(observed)
            source_hash = sha256("\n".join(source_fingerprints).encode()).hexdigest()
            saved = state["stages"].get(stage)
            saved_output = output
            if resume and not output.exists() and not output.is_symlink():
                saved_output = run_dir / LEGACY_FILES[stage]
            can_reuse = resume and reusable(saved, source_hash, saved_output, directory, signature)
            if can_reuse and saved_output != output:
                can_reuse = copy_verified_output(saved_output, output, saved["output_hash"])
            if can_reuse:
                reused.append(stage)
            else:
                dependencies = {}
                records, stage_notes = parse(rows, dependencies)
                write_json(output, records)
                saved = {"source_hash": source_hash, "output_hash": digest(output),
                         "dependencies": dependencies, "notes": stage_notes, "contract": signature}
                state["stages"][stage] = saved
                write_json(path, state)
            stems = Counter(source.stem for source in sources)
            for source, (observed, fingerprint) in zip(sources, imports):
                stem = tool_name(stage, source)
                context = f"stages.{stage}"
                tool_format = choose_format(
                    [(f"{context}.tools.{stem}.output_format",
                      tool_options.get(stem, {}).get("output_format")),
                     (f"{context}.output_format", stage_config.get("output_format")),
                     *default_tool_formats],
                    TOOL_EXTENSIONS, warnings=format_warnings,
                )
                filename = (source.name if stems[source.stem] > 1 else stem) + "." + TOOL_EXTENSIONS[tool_format]
                summary = Path(staging.name) / filename
                if stage == "api_analysis":
                    # This stage has a single input. Show the analyzed paths, not raw script or URL text.
                    observed = json.loads(output.read_bytes()) if can_reuse else records
                write_tool_summary(summary, stage, source, observed, output_format=tool_format)
                tool_outputs[f"tools/{filename}"] = {
                    "source": source.name, "source_sha256": fingerprint, "format": tool_format,
                    "sha256": digest(summary),
                }
            for script, file_hash in saved["dependencies"].items():
                hashes[f"script:{script}"] = file_hash
            notes.extend(saved["notes"])
            if not quiet:
                for note in saved["notes"]:
                    print(terminal_text(f"note: {note}"), file=sys.stderr)
            status[stage] = "ok"
            stage_seconds[stage] = round(perf_counter() - start, 6)
            if verbose:
                print(f"{STAGE_LABELS[stage]}: {'reused' if stage in reused else 'processed'}", file=sys.stderr)

        stage = "report"
        if number := interrupted():
            raise RunInterrupted(number)
        tools = run_dir / "tools"
        if tools.is_symlink():
            raise ValueError("tools output directory cannot be a symbolic link")
        tools.mkdir(exist_ok=True)
        files = {Path(name).name for name in tool_outputs}
        previous = state.get("tool_files", [])
        for filename in previous:
            if (isinstance(filename, str) and Path(filename).name == filename
                    and Path(filename).suffix in {".txt", ".json", ".csv"} and filename not in files):
                (tools / filename).unlink(missing_ok=True)
        state["tool_files"] = sorted(files)
        write_json(path, state)
        for filename in files:
            (Path(staging.name) / filename).replace(tools / filename)
        report(run_dir, run_dir / "report", quiet=quiet, output_format=output_format,
               format_warnings=format_warnings, run_info={
            "started": started, "mode": mode, "scope_sha256": scope_hash,
            "artifact_inputs": hashes, "tool_outputs": tool_outputs, "import_workers": workers,
            "import_attempts": import_attempts,
            **({"api_coverage": api_coverage} if api_coverage else {}),
            "stage_import_workers": workers_by_stage, "stages": {**status, "report": "ok"},
            "stage_notes": notes, "stage_seconds": stage_seconds, "reused_stages": reused,
        })
        (run_dir / "failure.json").unlink(missing_ok=True)
    except (OSError, ValueError, RuntimeError) as exc:
        status[stage] = "failed"
        if isinstance(exc, RunInterrupted):
            code = "INTERRUPTED"
        elif isinstance(exc, LoopbackError):
            code = exc.code
        elif isinstance(exc, PermissionError):
            code = "PERMISSION_DENIED"
        elif isinstance(exc, OSError):
            code = "FILE_IO"
        else:
            code = "INVALID_ARTIFACT" if stage != "report" else "REPORT_FAILED"
        print(terminal_text(f"{STAGE_LABELS[stage]} [{code}]: {exc}"), file=sys.stderr)
        try:
            write_json(run_dir / "failure.json", {"stages": status, "code": code, "error": str(exc),
                                                   "import_attempts": import_attempts})
        except OSError as log_error:
            print(f"could not save failure diagnostics: {log_error}", file=sys.stderr)
        return 128 + exc.number if isinstance(exc, RunInterrupted) else 1
    finally:
        staging.cleanup()
    return 0
