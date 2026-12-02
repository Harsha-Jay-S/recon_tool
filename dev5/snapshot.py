"""Versioned identities and deterministic comparison for local findings."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from dev1.stages import LEGACY_FILES
from dev3.scope import normalized_name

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
        for item in source.get("active_recon", source.get(LEGACY_FILES["active_recon"], [])):
            key = (name, normalized_name(item["ip"] or name), item["port"])
            if item.get("protocol", "tcp") != "tcp":
                key += (item["protocol"],)
            observed = observations.setdefault(key, {"services": set(), "http_status": set(), "tech": set()})
            observed["services"].add(item["service"])
            http = item["http"] or {}
            if type(http.get("status")) is int:
                observed["http_status"].add(http["status"])
            observed["tech"].update(http.get("tech", []))
            tls = http.get("tls")
            if isinstance(tls, dict):
                expiry = tls.get("not_after", tls.get("notAfter"))
                if isinstance(expiry, str):
                    try:
                        moment = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
                        if moment.utcoffset() is not None:
                            observed.setdefault("tls_expiry", set()).add(moment.astimezone(timezone.utc).isoformat())
                    except ValueError:
                        pass
        for identity, observed in observations.items():
            add("service", identity, {field: sorted(values) for field, values in observed.items()})
        for url in host["urls"]:
            add("url", (name, url))
        for item in source.get("passive_recon", source.get(LEGACY_FILES["passive_recon"], [])):
            for observation in item.get("dns", []):
                add("dns", (name, observation["type"], observation["value"]))
            for alias in item.get("aliases", []):
                add("alias", (name, normalized_name(alias)))
        for item in source.get("api_analysis", source.get(LEGACY_FILES["api_analysis"], [])):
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


def classify(diff, after, *, expiry_days=30, now=None):
    now = now or datetime.now(timezone.utc)
    events = []
    for action in ("added", "removed", "changed"):
        for key in diff[action]:
            try:
                kind = json.loads(key)[0]
            except (ValueError, IndexError, KeyError, TypeError):
                kind = "other"
            if action == "added" and kind == "service":
                category, attention = "new_service_observation", "review"
            elif kind in ("ip", "dns", "alias"):
                category, attention = "dns_or_address_drift", "review"
            elif action == "removed" and kind == "host":
                category, attention = "removed_asset", "info"
            else:
                category, attention = "finding_" + action, "info"
            events.append({"id": key, "category": category, "attention": attention})
    for key, item in sorted(after.items()):
        dates = item.get("tls_expiry", [])
        if not isinstance(dates, list):
            continue
        for value in dates:
            try:
                expires = datetime.fromisoformat(value)
                if expires.utcoffset() is None or expires - now > timedelta(days=expiry_days):
                    continue
            except (TypeError, ValueError, OverflowError):
                continue
            events.append({"id": key, "category": "certificate_expiry", "attention":
                           "high" if expires <= now else "review", "expires": expires.isoformat()})
    return {**diff, "summary": dict(sorted(Counter(item["category"] for item in events).items())),
            "events": events}
