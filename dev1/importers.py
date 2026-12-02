"""Offline adapters for exported asset observations."""
from io import BytesIO
import ipaddress
import json
import re
from urllib.parse import urlsplit
from xml.etree import ElementTree

from dev5.render import terminal_text


def json_lines(raw):
    for number, line in enumerate(BytesIO(raw), 1):
        if line.strip():
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("expected a JSON object")
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"invalid JSONL on line {number}: {exc}") from None
            yield record


def nmap_xml(raw):
    text = raw.decode("utf-8-sig")
    if "\x00" in text or re.search(r'encoding\s*=\s*["\'](?!utf-8["\'])', text[:200], re.I):
        raise ValueError("Nmap XML must use UTF-8")
    text = re.sub(r"<!DOCTYPE\s+nmaprun\s*>", "", text, count=1)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.I):
        raise ValueError("XML DTD and entity declarations are forbidden")
    try:
        root = None
        for event, element in ElementTree.iterparse(BytesIO(text.encode()), ("start", "end")):
            if root is None:
                root = element
                if root.tag != "nmaprun":
                    raise ValueError("expected an nmaprun document")
            if event != "end" or element.tag != "host":
                continue
            addresses = [str(ipaddress.ip_address(node.attrib["addr"]))
                         for node in element.findall("address")
                         if node.get("addrtype") in ("ipv4", "ipv6") and node.get("addr")]
            for port in element.findall("ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                service = port.find("service")
                name = service.get("name", "") if service is not None else ""
                banner = " ".join(service.get(key, "") for key in ("product", "version", "extrainfo")).strip() if service is not None else ""
                for address in addresses:
                    yield {"host": address, "ip": address, "port": int(port.get("portid", "")),
                           "protocol": port.get("protocol", "tcp"), "service": name, "banner": banner,
                           "http": None, "dirs": [], "source_tool": "nmap XML"}
            root.remove(element)
    except ElementTree.ParseError as exc:
        raise ValueError(f"malformed Nmap XML: {exc}") from None


def httpx_jsonl(raw):
    for row in json_lines(raw):
        value = row.get("url")
        if not isinstance(value, str):
            raise ValueError("httpx record requires a URL")
        url = urlsplit(value)
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ValueError("httpx URL must be an absolute HTTP(S) URL")
        observations = {"path": terminal_text(url.path or "/")}
        for key in ("title", "tech", "tls"):
            if key in row:
                observations[key] = terminal_text(row[key]) if isinstance(row[key], str) else row[key]
        headers = row.get("header") or row.get("headers") or row.get("response_headers")
        if isinstance(headers, dict):
            observations["headers"] = {
                key.lower(): val for key, val in headers.items()
                if key.lower() in {"content-type", "server", "strict-transport-security"}
            }
        if "status_code" in row:
            observations["status"] = row["status_code"]
        address = row.get("host_ip") or row.get("ip") or row.get("host") or ""
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            address = ""
        yield {"host": url.hostname, "ip": address,
               "port": url.port or (443 if url.scheme == "https" else 80),
               "service": url.scheme, "http": observations, "dirs": [],
               "source_tool": "httpx JSONL"}


def discovered_hosts(raw, *, jsonl=False):
    if jsonl:
        hosts = (row.get("host") or row.get("name") for row in json_lines(raw))
    else:
        hosts = (line.strip() for line in raw.decode("utf-8-sig").splitlines())
    for host in hosts:
        if not isinstance(host, str):
            raise ValueError("discovery record requires host or name")
        if host and not host.startswith("#"):
            yield {"host": host, "ips": [], "discovered": True}


def dns_records(raw, *, jsonl=False):
    rows = json_lines(raw) if jsonl else json.loads(raw)
    if not jsonl and not isinstance(rows, list):
        raise ValueError("DNS export must contain an array")
    for row in rows:
        if not isinstance(row, dict) or not all(isinstance(row.get(key), str) for key in ("name", "type", "value")):
            raise ValueError("DNS record requires string name, type and value")
        name, kind, value = row["name"], row["type"].upper(), row["value"]
        if kind not in {"A", "AAAA", "CNAME", "MX", "TXT", "NS"}:
            continue
        ips = []
        if kind in ("A", "AAAA"):
            address = ipaddress.ip_address(value)
            if address.version != (4 if kind == "A" else 6):
                raise ValueError("DNS address does not match record type")
            value = str(address)
            ips.append(value)
        yield {"host": name, "ips": ips, "dns": [{"type": kind, "value": value}]}
