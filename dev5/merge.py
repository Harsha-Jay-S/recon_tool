"""Validate and merge saved recon artifacts without network access."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

if __name__ == "__main__" and not __package__:
    sys.path[0] = str(Path(__file__).resolve().parents[1])

from dev3.artifacts import invalid_service_field, ipv4, strings

MODULES = ("dev2.json", "dev3.json", "dev4.json")


def invalid_field(name, record, *, mode=None):
    if not isinstance(record, dict):
        return "record must be an object"
    host = record.get("host")
    if not isinstance(host, str) or not host.rstrip(".").strip() or (
        any(char.isspace() or not char.isprintable() for char in host)
    ):
        return "host"
    if name == "dev2.json":
        ips = record.get("ips")
        if not isinstance(ips, list) or not ips or not all(map(ipv4, ips)):
            return "ips"
    elif name == "dev3.json":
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
    for name in MODULES:
        path = directory / name
        try:
            raw = path.read_bytes()
            rows = json.loads(raw)
        except (ValueError, OSError) as exc:
            raise ValueError(f"cannot read {path}: {exc}") from exc
        if not isinstance(rows, list):
            raise ValueError(f"{path} must contain a JSON array")
        hashes[name] = hashlib.sha256(raw).hexdigest()
        records = []
        for index, row in enumerate(rows):
            field = invalid_field(name, row)
            if field is not None:
                diagnostics.append(f"{name}[{index}]: invalid {field}")
            else:
                records.append(row)
        inputs[name] = records
        status[name] = {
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
    for name in MODULES:
        for row in inputs[name]:
            host = row["host"].lower().rstrip(".")
            notes = []
            if name == "dev3.json" and host not in hosts and ipv4(host):
                candidates = by_ip[row["ip"] or host]
                if len(candidates) == 1:
                    host = next(iter(candidates))
                    notes.append("joined on ip")
                elif len(candidates) > 1:
                    diagnostics.append(f"{name}: ambiguous IP for {host}")
            item = hosts.setdefault(host, {
                "host": host, "ips": [], "ports": [], "tech": [], "urls": [],
                "notes": [], "source_records": {},
            })
            item["source_records"].setdefault(name, []).append(row)
            item["notes"].extend(notes)
            if name == "dev2.json":
                for ip in row["ips"]:
                    by_ip[ip].add(host)
                item["ips"].extend(row["ips"])
            elif name == "dev3.json":
                if row["ip"]:
                    item["ips"].append(row["ip"])
                item["ports"].append({"port": row["port"], "service": row["service"]})
                item["tech"].extend((row["http"] or {}).get("tech", []))
            else:
                item["urls"].extend(row["urls"])
    for item in hosts.values():
        for key in ("ips", "tech", "urls", "notes"):
            item[key] = sorted(set(item[key]))
    return [hosts[key] for key in sorted(hosts)]


def report(source, destination, *, run_info=None):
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
                raise ValueError(f"{name}: invalid or degraded stage output")
            result["execution"] = "ok"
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
        markdown += f"| {name} | {result['records']} | {result['rejected']} | {result['execution']} |\n"

    destination.mkdir(parents=True, exist_ok=True)
    with (destination / ".report.lock").open("a") as lock, TemporaryDirectory(
        dir=destination
    ) as temporary:
        stage = Path(temporary)
        for name, value in (("report.json", records), ("report.md", markdown)):
            body = value if isinstance(value, str) else json.dumps(value, indent=2) + "\n"
            (stage / name).write_text(body, encoding="utf-8")
        meta["reports"] = {
            name: hashlib.sha256((stage / name).read_bytes()).hexdigest()
            for name in ("report.json", "report.md")
        }
        (stage / "run-meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        fcntl.flock(lock, fcntl.LOCK_EX)
        (destination / "run-meta.json").unlink(missing_ok=True)
        for name in ("report.json", "report.md", "run-meta.json"):
            (stage / name).replace(destination / name)
    for diagnostic in diagnostics:
        print(f"note: {diagnostic}", file=sys.stderr)
    print(f"wrote report bundle to {destination}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--in", dest="source", type=Path, required=True)
    parser.add_argument("--out", dest="destination", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report(args.source, args.destination)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
