"""Shared validation for imported Dev3 service fields."""
import base64
import binascii
import ipaddress

from dev3.scope import normalized_name
from dev5.render import terminal_text


def strings(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def ip_literal(value):
    try:
        return isinstance(value, str) and "%" not in value and ipaddress.ip_address(value) is not None
    except ValueError:
        return False


BANNER_LIMIT = 4096


def normalize_banner(record):
    """Decode explicitly encoded bytes without leaking control characters."""
    if "banner_base64" not in record:
        banner = record.get("banner")
        if isinstance(banner, str) and len(banner.encode("utf-8")) > BANNER_LIMIT:
            raise ValueError("banner exceeds 4096 bytes")
        return {**record, "banner": terminal_text(banner)} if isinstance(banner, str) else record
    encoded = record["banner_base64"]
    if not isinstance(encoded, str) or len(encoded) > 4 * ((BANNER_LIMIT + 2) // 3):
        raise ValueError("invalid or oversized banner_base64")
    try:
        data = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid banner_base64") from exc
    if len(data) > BANNER_LIMIT:
        raise ValueError("banner exceeds 4096 bytes")
    normalized = dict(record)
    normalized.pop("banner_base64")
    normalized["banner"] = terminal_text(data.decode("utf-8", errors="replace"))
    return normalized


def invalid_record_host(record):
    if not isinstance(record, dict):
        return "record must be an object"
    host = record.get("host")
    if not isinstance(host, str) or not host.rstrip(".").strip() or (
        any(char.isspace() or not char.isprintable() for char in host)
    ):
        return "host"
    try:
        normalized_name(host)
    except ValueError:
        return "host"
    return None


def invalid_service_field(record, *, mode=None):
    """Return the first invalid service field after structural host validation."""
    host = normalized_name(record["host"])
    ip = record.get("ip")
    if ip != "" and (not ip_literal(ip) or (ip_literal(host) and normalized_name(ip) != host)):
        return "ip"
    if record.get("protocol", "tcp") not in ("tcp", "udp", "sctp"):
        return "protocol"
    port = record.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        return "port"
    if not isinstance(record.get("service"), str):
        return "service"
    http = record.get("http")
    if "http" not in record or (http is not None and not isinstance(http, dict)):
        return "http"
    if http and "tech" in http and not strings(http["tech"]):
        return "http.tech"
    if not strings(record.get("dirs")) or (http is None and record["dirs"]):
        return "dirs"
    if mode == "audit" and record["dirs"]:
        return "dirs must be empty in audit mode"
    return None


def import_service_records(rows, targets, *, mode):
    records = []
    for index, row in enumerate(rows):
        where = f"active-results.json[{index}]"
        invalid = invalid_record_host(row) or invalid_service_field(row, mode=mode)
        if invalid:
            raise ValueError(f"{where}: invalid {invalid}")
        for key in ("source_tool", "banner"):
            if key in row and not isinstance(row[key], str):
                raise ValueError(f"{where}: invalid {key}")
        host = normalized_name(row["host"])
        if host not in targets:
            raise ValueError(f"{where}: host is outside the approved inputs")
        if row.get("status") in ("placeholder", "degraded") or row.get("source_tool") == "none":
            raise ValueError(f"{where}: supplied record indicates degraded execution")
        try:
            records.append(normalize_banner({**row, "host": host}))
        except ValueError as exc:
            raise ValueError(f"{where}: {exc}") from exc
    return records
