"""Combine processed stage files into reports. Runs offline."""
import argparse
import csv
from collections import defaultdict
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import shutil
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

if __name__ == "__main__" and not __package__:
    sys.path[0] = str(Path(__file__).resolve().parents[1])

from dev1.output_settings import REPORT_FILES
from dev1.stages import LEGACY_FILES, STAGE_FILES, STAGE_LABELS
from dev3.artifacts import invalid_record_host, invalid_service_field, ip_literal, strings
from dev3.scope import normalized_name

from dev5.snapshot import snapshot
from dev5.render import csv_row, TERMINAL_HOST_LIMIT, host_report_blocks, terminal_text

REPORT_FORMAT_VERSION = 2


def invalid_field(stage, record, *, mode=None):
    if field := invalid_record_host(record):
        return field
    if stage == "passive_recon":
        ips = record.get("ips")
        if not isinstance(ips, list) or not all(map(ip_literal, ips)) or (
            not ips and record.get("discovered") is not True and not record.get("dns")
        ):
            return "ips"
        observations = record.get("dns", [])
        if not isinstance(observations, list) or not all(
            isinstance(item, dict) and all(isinstance(item.get(key), str) for key in ("type", "value"))
            for item in observations
        ):
            return "dns"
        if "aliases" in record:
            if not strings(record["aliases"]):
                return "aliases"
            try:
                for alias in record["aliases"]:
                    if not normalized_name(alias):
                        return "aliases"
            except ValueError:
                return "aliases"
    elif stage == "active_recon":
        field = invalid_service_field(record, mode=mode)
        if field:
            return field
    else:
        for key in ("urls", "js_endpoints", "params", "secrets_hint", "secrets"):
            if (key in record or key == "urls") and not strings(record.get(key)):
                return key
    for key in ("source_tool", "banner"):
        if key in record and not isinstance(record[key], str):
            return key
    return None


def read_inputs(directory):
    inputs = {}
    hashes = {}
    diagnostics = []
    status = {}
    for stage, name in STAGE_FILES.items():
        path = directory / name
        legacy = directory / LEGACY_FILES[stage]
        if not path.exists() and not path.is_symlink() and legacy.is_file():
            path = legacy
        try:
            raw = path.read_bytes()
            rows = json.loads(raw)
        except (ValueError, OSError) as exc:
            raise ValueError(f"cannot read {path}: {exc}") from exc
        if not isinstance(rows, list):
            raise ValueError(f"{path} must contain a JSON array")
        hashes[path.name] = hashlib.sha256(raw).hexdigest()
        records = []
        for index, row in enumerate(rows):
            field = invalid_field(stage, row)
            if field is not None:
                diagnostics.append(f"{name}[{index}]: invalid {field}")
            else:
                records.append(row)
        inputs[stage] = records
        status[stage] = {
            "records": len(records),
            "rejected": len(rows) - len(records),
            "empty": not rows,
            "execution": "degraded" if any(
                r.get("source_tool") == "none" or r.get("status") in ("degraded", "placeholder")
                for r in records
            ) else "unknown",
        }
    return inputs, hashes, diagnostics, status


def merge(inputs, diagnostics):
    hosts = {}
    by_ip = defaultdict(set)
    candidates = defaultdict(set)
    for row in inputs["passive_recon"]:
        for alias in row.get("aliases", []):
            candidates[normalized_name(alias)].add(normalized_name(row["host"]))
    aliases = {
        alias: next(iter(owners)) for alias, owners in candidates.items()
        if len(owners) == 1 and not owners.intersection(candidates)
    }
    for row in inputs["active_recon"]:
        host = normalized_name(row["host"])
        if row["ip"] and not ip_literal(host):
            by_ip[normalized_name(row["ip"])].add(aliases.get(host, host))
    for stage, name in STAGE_FILES.items():
        for row in inputs[stage]:
            host = normalized_name(row["host"])
            host = aliases.get(host, host)
            notes = []
            if stage == "active_recon" and host not in hosts and ip_literal(host):
                ip_owners = by_ip[normalized_name(row["ip"] or host)]
                if len(ip_owners) == 1:
                    host = next(iter(ip_owners))
                    notes.append("joined on ip")
                elif len(ip_owners) > 1:
                    diagnostics.append(f"{name}: ambiguous IP for {host}")
            item = hosts.setdefault(host, {
                "host": host, "ips": [], "ports": [], "tech": [], "urls": [],
                "notes": [], "source_records": {},
            })
            item["source_records"].setdefault(stage, []).append(row)
            item["notes"].extend(notes)
            if stage == "passive_recon":
                for ip in row["ips"]:
                    address = normalized_name(ip)
                    by_ip[address].add(host)
                    item["ips"].append(address)
            elif stage == "active_recon":
                if row["ip"]:
                    item["ips"].append(normalized_name(row["ip"]))
                item["ports"].append({"port": row["port"], "service": row["service"],
                                      **({"protocol": row["protocol"]} if row.get("protocol", "tcp") != "tcp" else {})})
                http = row["http"] or {}
                item["tech"].extend(http.get("tech", []))
                path = http.get("path")
                if isinstance(path, str) and path.startswith("/") and not path.startswith("//"):
                    item["urls"].append(path)
            else:
                item["urls"].extend(row["urls"])
    for item in hosts.values():
        for key in ("ips", "tech", "urls", "notes"):
            item[key] = sorted(set(item[key]))
        item["ports"] = [
            {"port": port, "service": service, **({"protocol": protocol} if protocol != "tcp" else {})}
            for port, service, protocol in sorted({
                (row["port"], row["service"], row.get("protocol", "tcp")) for row in item["ports"]
            })
        ]
    return [hosts[key] for key in sorted(hosts)]


def saved_tool_provenance(destination, input_hashes):
    """Keep source links when rebuilding a report from the same processed files."""
    try:
        previous = json.loads((destination / "run-meta.json").read_bytes())
    except (OSError, ValueError, RecursionError):
        return {}
    if (not isinstance(previous, dict) or previous.get("inputs") != input_hashes
            or not isinstance(previous.get("tool_outputs"), dict)
            or not isinstance(previous.get("artifact_inputs"), dict)):
        return {}
    return {key: previous[key] for key in ("artifact_inputs", "tool_outputs", "format_warnings", "api_coverage", "import_attempts")
            if key in previous}


def report(source, destination, *, run_info=None, quiet=False, output_format="text",
           overwrite=False, format_warnings=()):
    started = datetime.now(timezone.utc).isoformat()
    try:
        inputs, hashes, diagnostics, status = read_inputs(source)
    except ValueError as exc:
        raise ValueError(f"report was not regenerated: {exc}") from exc
    records = merge(inputs, diagnostics)
    counts = {
        "hosts": len(records),
        "ports": sum(len(r["ports"]) for r in records),
        "urls": sum(len(r["urls"]) for r in records),
    }
    meta = {
        "report_format_version": REPORT_FORMAT_VERSION,
        "started": started,
        "finished": datetime.now(timezone.utc).isoformat(),
        "mode": None,
        "scope_sha256": None,
        "effective_rate": None,
        "effective_threads": None,
        "override": {"used": None, "reason": None},
        "inputs": hashes,
        "modules": status,
        "counts": counts,
        "diagnostics": diagnostics,
    }
    if run_info is not None:
        for name, result in status.items():
            if result["rejected"] or result["execution"] == "degraded":
                raise ValueError(f"{STAGE_LABELS[name]}: invalid or degraded stage output")
            result["execution"] = run_info.get("stages", {}).get(name, "ok")
        meta.update(run_info)
    # Only aggregate fields are rendered into the shareable Markdown.
    markdown = (
        "# Recon report\n\n"
        f"- Hosts: {counts['hosts']}\n- Ports: {counts['ports']}\n"
        f"- URLs: {counts['urls']}\n\n"
        "| Source | Accepted records | Rejected records | Execution |\n"
        "| --- | ---: | ---: | --- |\n"
    )
    for name, result in status.items():
        execution = result["execution"].replace("_", " ")
        markdown += f"| {STAGE_LABELS[name]} | {result['records']} | {result['rejected']} | {execution} |\n"

    canonical = snapshot(records)
    if destination.is_symlink():
        raise ValueError("report output directory cannot be a symbolic link")
    destination.mkdir(parents=True, exist_ok=True)
    exports = (*REPORT_FILES.values(), "snapshot.json")
    bundle_names = (*exports, "run-meta.json")
    preview = []
    selected = None
    with (destination / ".report.lock").open("a") as lock, TemporaryDirectory(
        dir=destination
    ) as temporary:
        stage = Path(temporary)
        for name, value in (("report.json", records), ("report.md", markdown)):
            body = value if isinstance(value, str) else json.dumps(value, indent=2) + "\n"
            (stage / name).write_text(body, encoding="utf-8")
        (stage / "snapshot.json").write_text(
            json.dumps(canonical, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        with (stage / "report.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(("kind", "host", "address", "port", "detail"))
            for identity, details in canonical["entities"].items():
                kind, host, *parts = json.loads(identity)
                if kind == "service":
                    address, port, *protocol = parts
                    detail = " ".join([*protocol, *details["services"]])
                    writer.writerow(csv_row(kind, host, address, port, detail))
                elif kind == "ip":
                    writer.writerow(csv_row(kind, host, parts[0], "", ""))
                else:
                    writer.writerow(csv_row(kind, host, "", "", " ".join(parts)))
        with (stage / "report.txt").open("w", encoding="utf-8") as stream:
            blocks = host_report_blocks(records, canonical["entities"], url_count=counts["urls"])
            for index, block in enumerate(blocks):
                stream.write(block)
                if not quiet and output_format == "text" and index <= TERMINAL_HOST_LIMIT:
                    preview.append(block)
        meta["reports"] = {}
        for name in exports:
            with (stage / name).open("rb") as stream:
                meta["reports"][name] = hashlib.file_digest(stream, "sha256").hexdigest()
        fcntl.flock(lock, fcntl.LOCK_EX)
        manifest = destination / "run-meta.json"
        incomplete_run = run_info is not None and not (manifest.exists() or manifest.is_symlink())
        for name in bundle_names:
            path = destination / name
            if not path.is_symlink() and path.is_dir():
                raise ValueError(f"expected a report file, found a directory at {path}")
        if not overwrite and not incomplete_run and any(
            (destination / name).exists() or (destination / name).is_symlink() for name in bundle_names
        ):
            raise ValueError(f"report files already exist in {destination}; use --overwrite to replace them")
        if run_info is None:
            meta.update(saved_tool_provenance(destination, hashes))
        previous_warnings = meta.get("format_warnings", [])
        if not isinstance(previous_warnings, list):
            previous_warnings = []
        meta["format_warnings"] = list(dict.fromkeys(
            [message for message in previous_warnings if isinstance(message, str)] + list(format_warnings)
        ))
        (stage / "run-meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        (destination / "run-meta.json").unlink(missing_ok=True)
        for name in bundle_names:
            (stage / name).replace(destination / name)
        if not quiet and output_format != "text":
            filename = REPORT_FILES[output_format]
            selected = (destination / filename).open(encoding="utf-8", newline="")
    for warning in format_warnings:
        print(terminal_text(f"warning: {warning}"), file=sys.stderr)
    for diagnostic in diagnostics:
        print(terminal_text(f"note: {diagnostic}"), file=sys.stderr)
    if selected is not None:
        with selected:
            shutil.copyfileobj(selected, sys.stdout)
    if not quiet:
        message = terminal_text(f"wrote report bundle to {destination}")
        if output_format == "text":
            print(message)
            print()
            print("".join(preview), end="")
            if counts["hosts"] > TERMINAL_HOST_LIMIT:
                print(f"\nShowing {TERMINAL_HOST_LIMIT} of {counts['hosts']} hosts. Full report at "
                      f"{terminal_text(str(destination / 'report.txt'))}")
        else:
            print(message, file=sys.stderr)


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    parser.add_argument("--in", dest="source", type=Path, required=True, help="read the three processed JSON files here")
    parser.add_argument("--out", dest="destination", type=Path, required=True, help="write the report files here")
    parser.add_argument("--overwrite", action="store_true", help="replace existing report files")
    args = parser.parse_args(argv)
    try:
        report(args.source, args.destination, overwrite=args.overwrite)
    except (ValueError, OSError) as exc:
        parser.error(terminal_text(str(exc)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
