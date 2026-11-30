"""Resolve local configuration and report on saved module artifacts."""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
import tomllib
from pathlib import Path

from dev3.scope import check_targets
from dev5.merge import MODULES, report

PATH_FIELDS = {"input", "scope", "out_dir", "artifacts", "exclude"}
REQUIRED = {"input", "scope", "out_dir", "mode"}
FIELDS = PATH_FIELDS | {"mode", "health_port", "collection"}
MAX_TARGETS = 1024
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
ROOT = Path(__file__).resolve().parents[1]


def settings_table(values, label, base):
    if not isinstance(values, dict):
        raise ValueError(f"{label} must be a table")
    result = {}
    for key, value in values.items():
        field = f"{label}.{key}"
        if key not in FIELDS:
            raise ValueError(f"unknown setting {field}")
        if key == "health_port":
            if type(value) is not int or not 1 <= value <= 65535:
                raise ValueError(f"{field} must be a port from 1 to 65535")
            result[key] = value
            continue
        if not isinstance(value, str) or not value.strip() or "\x00" in value:
            raise ValueError(f"{field} must be a nonempty string")
        if key == "mode" and value not in {"audit", "ctf"}:
            raise ValueError(f"{field} must be audit or ctf")
        if key == "collection" and value not in {"artifact", "loopback"}:
            raise ValueError(f"{field} must be artifact or loopback")
        result[key] = (base / value).resolve() if key in PATH_FIELDS else value
    return result


def resolve(args):
    path = (args.config or Path("recon.toml")).resolve()
    cli = {key: getattr(args, key) for key in FIELDS if getattr(args, key) is not None}
    if args.config is None and not path.exists():
        if args.profile:
            raise ValueError("--profile requires a config file")
        values = settings_table(cli, "CLI", Path.cwd())
    else:
        with path.open("rb") as stream:
            config = tomllib.load(stream)
        for key in config.keys() - {"default_profile", "defaults", "profiles"}:
            raise ValueError(f"unknown setting {key}")
        base = path.parent
        values = settings_table(
            {"input": "targets.txt", "scope": "scope.txt", "out_dir": "out", "mode": "audit"},
            "built-in defaults", base,
        )
        values.update(settings_table(config.get("defaults", {}), "defaults", base))
        profiles = config.get("profiles", {})
        if not isinstance(profiles, dict):
            raise ValueError("profiles must be a table")
        profiles = {
            name: settings_table(table, f"profiles.{name}", base)
            for name, table in profiles.items()
        }
        default_profile = config.get("default_profile")
        if default_profile is not None and (
            not isinstance(default_profile, str) or default_profile not in profiles
        ):
            raise ValueError("default_profile must name a defined profile")
        profile = args.profile if args.profile is not None else default_profile
        if profile is not None:
            if profile not in profiles:
                raise ValueError(f"unknown profile {profile!r}")
            values.update(profiles[profile])
        values.update(settings_table(cli, "CLI", Path.cwd()))
    missing = REQUIRED - values.keys()
    if missing:
        raise ValueError(f"missing settings: {', '.join(sorted(missing))}")
    return values


def preflight(input_path, scope_path, mode):
    targets = {}
    for line in input_path.read_text(encoding="utf-8").splitlines():
        target = line.split("#", 1)[0].strip().lower().rstrip(".")
        if not target:
            continue
        if "/" in target:
            network = ipaddress.IPv4Network(target, strict=False)
            if network.num_addresses > MAX_TARGETS:
                raise ValueError(f"input range exceeds {MAX_TARGETS} addresses")
            for address in network.hosts():
                targets[str(address)] = None
        else:
            if len(target) > 253 or not all(
                HOST_LABEL.fullmatch(label) for label in target.split(".")
            ):
                raise ValueError("input contains an invalid IPv4 address or hostname")
            targets[target] = None
        if len(targets) > MAX_TARGETS:
            raise ValueError(f"input exceeds {MAX_TARGETS} distinct targets")
    if not targets:
        raise ValueError("input contains no targets")
    scope = scope_path.read_bytes()
    kept, notes = check_targets(targets, scope_path, mode)
    if scope != scope_path.read_bytes():
        raise ValueError("scope changed during preflight")
    return kept, notes, hashlib.sha256(scope).hexdigest()


def check_exclusions(targets, path):
    """Reject excluded hosts and networks before any stage receives targets."""
    names = set()
    networks = []
    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = line.split("#", 1)[0].strip().lower().rstrip(".")
        if not entry:
            continue
        if "/" in entry:
            try:
                networks.append(ipaddress.IPv4Network(entry, strict=False))
            except ValueError as exc:
                raise ValueError(f"{path}:{index}: invalid IPv4 exclusion range") from exc
        elif len(entry) <= 253 and all(HOST_LABEL.fullmatch(label) for label in entry.split(".")):
            names.add(entry)
        else:
            raise ValueError(f"{path}:{index}: invalid exclusion host")
    for target in targets:
        try:
            address = ipaddress.IPv4Address(target)
        except ValueError:
            address = None
        labels = target.split(".")
        excluded = (target in names if address is not None else
                    any(".".join(labels[index:]) in names for index in range(len(labels))))
        if excluded or (address is not None and any(address in network for network in networks)):
            raise ValueError(f"scope exclusion matched {target}")


def prepare_run(values):
    targets, notes, scope_hash = preflight(values["input"], values["scope"], "audit")
    if "exclude" in values:
        check_exclusions(targets, values["exclude"])
    collection = values.get("collection")
    port = values.get("health_port")
    if collection == "artifact" and port is not None:
        raise ValueError("artifact collection cannot use health_port")
    if collection == "loopback" and port is None:
        raise ValueError("loopback collection requires health_port")
    for note in notes:
        print(f"note: {note}", file=sys.stderr)
    if values["out_dir"].exists() and not values["out_dir"].is_dir():
        raise ValueError("out_dir must be a directory")
    directory = values.get("artifacts")
    if directory is None:
        raise ValueError("set artifacts or pass --artifacts")
    if not directory.is_dir():
        raise ValueError(f"artifact directory does not exist or is not a directory: {directory}")
    for name in MODULES:
        path = directory / name
        if not path.is_file():
            raise ValueError(f"required artifact is missing or is not a regular file: {path}")
        with path.open("rb"):
            pass  # Check filesystem access without parsing or loading the artifact.
    if values.get("health_port") is not None and "127.0.0.1" not in targets:
        raise ValueError("health_port requires 127.0.0.1 in input and scope")
    return targets, scope_hash


def check(values):
    kept, _ = prepare_run(values)
    print(json.dumps({
        **{key: str(value) for key, value in values.items()},
        "target_count": len(kept),
        "module_sources": {
            "dev2": (ROOT / "dev2" / "dev2.py").is_file(),
            "dev3": (ROOT / "dev3" / "artifacts.py").is_file(),
            "dev4": (ROOT / "dev4" / "dev4.py").is_file(),
        },
        "saved_artifacts": {
            name: (values["artifacts"] / name).is_file() for name in MODULES
        },
    }, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=("check", "report", "run", "diff"), nargs="?", default="check",
        help="check prerequisites (default), build a report, process artifacts, or diff snapshots",
    )
    parser.add_argument("--config", type=Path, help="TOML configuration (default: ./recon.toml)")
    parser.add_argument("--profile", help="select a named TOML profile")
    parser.add_argument("--in", dest="input", help="target list")
    parser.add_argument("--scope", help="scope file")
    parser.add_argument("--out-dir", help="run or standalone report directory")
    parser.add_argument("--mode", choices=("audit", "ctf"), help="artifact validation profile")
    parser.add_argument("--artifacts", help="directory with dev2.json, dev3.json, and dev4.json")
    parser.add_argument("--health-port", type=int, help="add one HTTP check on 127.0.0.1")
    parser.add_argument("--exclude", help="file of disallowed hosts, domains, and IPv4 ranges")
    parser.add_argument("--collection", choices=("artifact", "loopback"), help="select the collection boundary")
    parser.add_argument("--resume", metavar="RUN_ID", help="continue a saved-artifact run in out_dir")
    parser.add_argument("--baseline", type=Path, help="snapshot.json from the earlier run (diff)")
    parser.add_argument("--candidate", type=Path, help="snapshot.json from the newer run (diff)")
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument("--quiet", action="store_true", help="suppress progress output")
    verbosity.add_argument("--verbose", action="store_true", help="show per-stage activity on stderr")
    args = parser.parse_args(argv)
    if args.resume and args.command != "run":
        parser.error("--resume requires run")
    if args.command != "diff" and (args.baseline is not None or args.candidate is not None):
        parser.error("--baseline and --candidate require diff")
    try:
        if args.command == "diff":
            from dev5.snapshot import compare, read_snapshot

            if args.baseline is None or args.candidate is None:
                raise ValueError("diff requires --baseline and --candidate snapshot files")
            print(json.dumps(compare(read_snapshot(args.baseline), read_snapshot(args.candidate)),
                             indent=2, sort_keys=True))
            return 0
        values = resolve(args)
        if args.command == "check":
            check(values)
        elif args.command == "report":
            report(values["out_dir"], values["out_dir"] / "report", quiet=args.quiet)
        else:
            from dev1.pipeline import execute

            targets, scope_hash = prepare_run(values)
            return execute(values, targets, scope_hash, resume=args.resume,
                           quiet=args.quiet, verbose=args.verbose)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
