"""Shared validation for imported Dev3 service fields."""
import base64
import binascii
import ipaddress


def strings(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def ipv4(value):
    try:
        return isinstance(value, str) and isinstance(
            ipaddress.ip_address(value), ipaddress.IPv4Address
        )
    except ValueError:
        return False


BANNER_LIMIT = 4096


def normalize_banner(record):
    """Decode explicitly encoded bytes without leaking control characters."""
    if "banner_base64" not in record:
        banner = record.get("banner")
        if isinstance(banner, str) and len(banner.encode("utf-8")) > BANNER_LIMIT:
            raise ValueError("banner exceeds 4096 bytes")
        return record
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
    normalized["banner"] = "".join(char if char.isprintable() else " "
                                   for char in data.decode("utf-8", errors="replace"))
    return normalized


def invalid_service_field(record, *, mode=None):
    """Return the first invalid service field after structural host validation."""
    host = record["host"].lower().rstrip(".")
    ip = record.get("ip")
    if ip != "" and (not ipv4(ip) or (ipv4(host) and ip != host)):
        return "ip"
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
