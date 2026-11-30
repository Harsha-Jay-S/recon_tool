"""Shared validation for imported Dev3 service fields."""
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
