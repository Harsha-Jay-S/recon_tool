"""Versioned identities and deterministic comparison for local findings."""
import json
from pathlib import Path

VERSION = 1


def snapshot(records):
    entities = {}

    def add(kind, identity, data=None):
        key = json.dumps([kind, *identity], separators=(",", ":"))
        entities[key] = data if data is not None else {}

    for host in records:
        name = host["host"]
        add("host", (name,))
        for address in host["ips"]:
            add("ip", (name, address))
        observations = {}
        source = host["source_records"]
        for item in source.get("dev3.json", []):
            key = (name, item["ip"] or name, item["port"])
            observed = observations.setdefault(key, {"services": set(), "http_status": set(), "tech": set()})
            observed["services"].add(item["service"])
            http = item["http"] or {}
            if type(http.get("status")) is int:
                observed["http_status"].add(http["status"])
            observed["tech"].update(http.get("tech", []))
        for identity, observed in observations.items():
            add("service", identity, {field: sorted(values) for field, values in observed.items()})
        for url in host["urls"]:
            add("url", (name, url))
        for item in source.get("dev2.json", []):
            for alias in item.get("aliases", []):
                add("alias", (name, alias.lower().rstrip(".")))
        for item in source.get("dev4.json", []):
            for field, kind in (("js_endpoints", "js_endpoint"), ("params", "parameter")):
                for value in item.get(field, []):
                    add(kind, (name, value))
    return {"version": VERSION, "entities": dict(sorted(entities.items()))}


def read_snapshot(path: Path):
    try:
        document = json.loads(path.read_bytes())
        if (not isinstance(document, dict) or type(document.get("version")) is not int
                or document["version"] != VERSION):
            raise ValueError("unsupported snapshot version")
        entities = document.get("entities")
        if not isinstance(entities, dict) or not all(isinstance(value, dict) for value in entities.values()):
            raise ValueError("invalid snapshot entities")
        return entities
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{path}: {exc}") from None


def compare(before, after):
    return {
        "added": {key: after[key] for key in sorted(after.keys() - before.keys())},
        "removed": {key: before[key] for key in sorted(before.keys() - after.keys())},
        "changed": {
            key: {"before": before[key], "after": after[key]}
            for key in sorted(before.keys() & after.keys()) if before[key] != after[key]
        },
    }
