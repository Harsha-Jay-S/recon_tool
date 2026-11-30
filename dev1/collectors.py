"""Local collector contracts and bounded JSON/JSONL imports."""
from hashlib import sha256
import json
from pathlib import Path
from typing import Protocol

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
            rows = []
            for index, line in enumerate(raw.splitlines(), 1):
                if line.strip():
                    try:
                        rows.append(json.loads(line))
                    except (ValueError, RecursionError):
                        raise ValueError(f"invalid JSONL on line {index}") from None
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


class Collector(Protocol):
    def source(self, directory: Path, stage: str) -> Path: ...
    def collect(self, path: Path, *, dev2: bool) -> tuple[list, str]: ...
    def health_port(self, values: dict) -> int | None: ...


class ArtifactCollector:
    def source(self, directory, stage):
        candidates = [directory / f"{stage}.{extension}" for extension in ("json", "jsonl")]
        paths = [path for path in candidates if path.is_file()]
        if not paths:
            raise ValueError(f"required artifact is missing or is not a regular file: {candidates[0]}")
        if len(paths) > 1:
            raise ValueError(f"{directory}: provide only one of {stage}.json or {stage}.jsonl")
        source = paths[0]
        if not source.resolve().is_relative_to(directory.resolve()):
            raise ValueError(f"{source}: artifact is outside the configured directory")
        return source

    def collect(self, path, *, dev2):
        return load_rows(path, dev2=dev2)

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


def collector_for(values):
    mode = values.get("collection") or ("loopback" if values.get("health_port") is not None else "artifact")
    return COLLECTORS[mode]
