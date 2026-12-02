"""Local collector contracts and bounded JSON/JSONL imports."""
from concurrent.futures import ThreadPoolExecutor
import errno
from hashlib import sha256
import json
from pathlib import Path
from typing import Protocol
from time import sleep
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
        sources = [path for path in canonical if path.exists() or path.is_symlink()]
        if len(sources) > 1:
            raise ValueError(f"{directory}: provide one JSON or JSONL file for {filenames[0]}")
        sources.extend(path for name in FORMATS.get(stage, ())
                       if (path := directory / name).exists() or path.is_symlink())
        if not sources and stage != "api_analysis":
            raise ValueError(f"required artifact is missing or is not a regular file: {canonical[0]}")
        paths = []
        for path in sources:
            if not path.resolve().is_relative_to(directory.resolve()):
                raise ValueError(f"{path}: artifact is outside the configured directory")
            if not path.is_file():
                raise ValueError(f"{path}: artifact is not a regular file")
            paths.append(path)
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


TEMPORARY_READ_ERRORS = {errno.EAGAIN, errno.EINTR, errno.ETIMEDOUT, errno.ESTALE}


def import_sources(collector, sources, *, workers, wrapped, retries=None, attempts=None):
    """Read independent saved exports and return results in source order."""
    limits = retries or {}

    def collect(path):
        budget = limits.get(path, 0)
        for attempt in range(1, budget + 2):
            try:
                return collector.collect(path, dev2=wrapped), None, attempt
            except OSError as exc:
                temporary = isinstance(exc, TimeoutError) or exc.errno in TEMPORARY_READ_ERRORS
                if not temporary or attempt > budget:
                    return None, exc, attempt
                sleep(0.05 * attempt)
            except (ValueError, RuntimeError) as exc:
                return None, exc, attempt

    if workers == 1 or len(sources) < 2:
        results = list(map(collect, sources))
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(sources))) as pool:
            results = list(pool.map(collect, sources))
    if attempts is not None:
        attempts.update((path.name, count) for path, (_, _, count) in zip(sources, results))
    for _, error, _ in results:
        if error is not None:
            raise error
    return [result for result, _, _ in results]


def collector_for(values):
    mode = values.get("collection") or ("loopback" if values.get("health_port") is not None else "artifact")
    return COLLECTORS[mode]
