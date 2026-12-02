"""Summarize URL lists and JavaScript supplied as local artifacts."""
from hashlib import sha256
from pathlib import Path
import re
from urllib.parse import unquote_plus, urlsplit

from dev1.collectors import read_bounded
from dev3.scope import normalized_name

PATH_LITERAL = re.compile(r"""['"`](?P<url>/(?!/)[^\s'"`<>]+)['"`]""")
SECRET_ASSIGNMENT = re.compile(
    r"""(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)['"]?\s*[:=]\s*['"][^'"]+"""
)
PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}\Z")


def summarize_url(raw, host):
    if "${" in raw or any(not char.isprintable() for char in raw):
        return None, set()
    try:
        url = urlsplit(raw)
        same_host = url.hostname and normalized_name(url.hostname) == host
    except ValueError:
        raise ValueError("invalid URL in endpoint artifact") from None
    if url.netloc or url.scheme:
        if url.scheme not in {"http", "https"} or not same_host:
            return None, set()
    if not url.path.startswith("/") or url.path.startswith("//"):
        return None, set()
    params = {
        key for item in url.query.split("&")
        if PARAMETER.fullmatch(key := unquote_plus(item.partition("=")[0]))
    }
    return url.path, params


def analyze(rows, directory, targets, hashes=None):
    records = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or not isinstance(row.get("host"), str):
            raise ValueError(f"API analysis row {index} requires a host")
        host = normalized_name(row["host"])
        if host not in targets:
            raise ValueError(f"API analysis row {index} host is outside the approved inputs")
        record = records.setdefault(host, {
            "urls": set(), "js_endpoints": set(), "params": set(), "secrets_hint": set(),
        })
        for field in ("urls", "scripts"):
            values = row.get(field, [])
            if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                raise ValueError(f"API analysis row {index} {field} must be an array of strings")
            for value in values:
                if field == "urls":
                    route, params = summarize_url(value, host)
                    if route:
                        record["urls"].add(route)
                    record["params"].update(params)
                    continue
                path = (directory / value).resolve()
                if Path(value).is_absolute() or not path.is_relative_to(directory) or not path.is_file():
                    raise ValueError(f"API analysis row {index} references an invalid script file")
                try:
                    raw_script = read_bounded(path, 2 * 1024 * 1024)
                    script = raw_script.decode("utf-8")
                    if hashes is not None:
                        key = f"script:{path.relative_to(directory).as_posix()}"
                        digest = sha256(raw_script).hexdigest()
                        if hashes.setdefault(key, digest) != digest:
                            raise ValueError(f"API analysis row {index} script changed during analysis")
                except (OSError, UnicodeError) as exc:
                    raise ValueError(f"API analysis row {index} could not read a script file") from exc
                for match in PATH_LITERAL.finditer(script):
                    route, params = summarize_url(match["url"], host)
                    if route:
                        record["js_endpoints"].add(route)
                    record["params"].update(params)
                if SECRET_ASSIGNMENT.search(script):
                    record["secrets_hint"].add("Possible secret assignment in supplied JavaScript")
    return [
        {"host": host, "source_tool": "saved endpoint artifacts",
         **{key: sorted(values) for key, values in record.items()}}
        for host, record in sorted(records.items())
    ]
