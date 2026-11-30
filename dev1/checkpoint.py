"""Run-local checkpoints for the supplied-artifact pipeline."""
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
from hashlib import file_digest, sha256

from dev1.collectors import read_bounded


VERSION = 2


def write_json(path, value):
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def run_state(path, identity, *, resume):
    if not resume:
        return {"version": VERSION, "identity": identity, "stages": {}}
    try:
        value = json.loads(path.read_bytes())
        if (not isinstance(value, dict) or value.get("version") != VERSION
                or value.get("identity") != identity or not isinstance(value.get("stages"), dict)):
            raise ValueError("checkpoint version or run settings differ")
        return value
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"cannot resume {path.parent.name}: {exc}") from None


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def reusable(saved, source_hash, output, directory, signature):
    if (not isinstance(saved, dict) or saved.get("source_hash") != source_hash
            or saved.get("contract") != signature):
        return False
    dependencies = saved.get("dependencies")
    notes = saved.get("notes")
    if not isinstance(dependencies, dict) or not isinstance(notes, list) or not all(
        isinstance(note, str) for note in notes
    ):
        return False
    try:
        if digest(output) != saved.get("output_hash"):
            return False
        for name, expected in dependencies.items():
            script = (directory / name).resolve()
            if (not script.is_relative_to(directory) or not script.is_file()
                    or digest(script) != expected):
                return False
    except (OSError, ValueError, RuntimeError):
        return False
    return True


def policy_hash(path):
    lines = read_bounded(path, 1024 * 1024).decode("utf-8").splitlines()
    entries = {line.split("#", 1)[0].strip().lower().rstrip(".") for line in lines}
    entries.discard("")
    encoded = json.dumps(sorted(entries), ensure_ascii=True).encode("utf-8")
    return sha256(encoded).hexdigest()
