"""Local collector contracts and bounded JSON/JSONL imports."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from typing import Protocol
from functools import partial

from dev1 import importers
from dev1.stages import INPUT_ALIASES, LEGACY_FILES, STAGE_FILES, STAGE_LABELS

ARTIFACT_LIMIT = 16 * 1024 * 1024


def read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{path}: exceeds the {limit}-byte input limit")
    return raw


def load_rows(path, *, dev2=False):
    raw = read_bounded(path, ARTIFACT_LIMIT)
    try:
        if path.suffix == ".jsonl":
            rows = list(importers.json_lines(raw))
        else:
            rows = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        message = str(exc) if path.suffix == ".jsonl" else "invalid JSON"
        raise ValueError(f"{path}: {message}") from None
    if dev2 and isinstance(rows, dict):
        rows = rows.get("results")
    if not isinstance(rows, list):
        raise ValueError(f"{path}: expected a JSON array")
    return rows, sha256(raw).hexdigest()


FORMATS = {
    "passive_recon": {
        "subfinder.txt": importers.discovered_hosts,
        "subfinder.jsonl": partial(importers.discovered_hosts, jsonl=True),
        "amass.txt": importers.discovered_hosts,
        "amass.jsonl": partial(importers.discovered_hosts, jsonl=True),
        "dns.json": importers.dns_records,
        "dns.jsonl": partial(importers.dns_records, jsonl=True),
    },
    "active_recon": {"nmap.xml": importers.nmap_xml, "httpx.jsonl": importers.httpx_jsonl},
}
IMPORTERS = {name: parser for formats in FORMATS.values() for name, parser in formats.items()}


class Collector(Protocol):
    def sources(self, directory: Path, stage: str) -> tuple[Path, ...]: ...
    def collect(self, path: Path, *, dev2: bool) -> tuple[list, str]: ...
    def health_port(self, values: dict) -> int | None: ...


class ArtifactCollector:
    def sources(self, directory, stage):
        filenames = (Path(STAGE_FILES[stage]).stem, INPUT_ALIASES[stage],
                     Path(LEGACY_FILES[stage]).stem)
        canonical = [directory / f"{name}.{extension}" for name in filenames
                     for extension in ("json", "jsonl")]
        paths = [path for path in canonical if path.is_file()]
        if len(paths) > 1:
            raise ValueError(f"{directory}: provide one JSON or JSONL file for {filenames[0]}")
        paths.extend(directory / name for name in FORMATS.get(stage, ()) if (directory / name).is_file())
        if not paths:
            raise ValueError(f"required artifact is missing or is not a regular file: {canonical[0]}")
        for path in paths:
            if not path.resolve().is_relative_to(directory.resolve()):
                raise ValueError(f"{path}: artifact is outside the configured directory")
        if sum(path.stat().st_size for path in paths) > ARTIFACT_LIMIT:
            raise ValueError(f"{STAGE_LABELS[stage]} artifacts exceed the {ARTIFACT_LIMIT}-byte stage limit")
        return tuple(paths)

    def collect(self, path, *, dev2):
        if path.name not in IMPORTERS:
            return load_rows(path, dev2=dev2)
        raw = read_bounded(path, ARTIFACT_LIMIT)
        try:
            return list(IMPORTERS[path.name](raw)), sha256(raw).hexdigest()
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"{path}: {exc}") from None

    def health_port(self, values):
        if values.get("health_port") is not None:
            raise ValueError("artifact collection cannot use health_port")
        return None


class LoopbackCollector(ArtifactCollector):
    def health_port(self, values):
        port = values.get("health_port")
        if port is None:
            raise ValueError("loopback collection requires health_port")
        return port


COLLECTORS: dict[str, Collector] = {"artifact": ArtifactCollector(), "loopback": LoopbackCollector()}


def import_sources(collector, sources, *, workers, wrapped):
    """Read independent saved exports and deliver results in source order."""
    collect = partial(collector.collect, dev2=wrapped)
    if workers == 1 or len(sources) < 2:
        return list(map(collect, sources))
    with ThreadPoolExecutor(max_workers=min(workers, len(sources))) as pool:
        return list(pool.map(collect, sources))


def collector_for(values):
    mode = values.get("collection") or ("loopback" if values.get("health_port") is not None else "artifact")
    return COLLECTORS[mode]
