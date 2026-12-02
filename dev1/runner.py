"""Turn saved DNS, service, URL, and script results into reports."""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
import tomllib
from pathlib import Path

from dev1.collectors import COLLECTORS, FORMATS, collector_for, read_bounded
from dev3.scope import _load_scope, check_targets, is_in_scope, normalized_name
from dev1.output_settings import REPORT_FILES, choose_format
from dev1.stages import STAGE_FILES
from dev5.merge import report
from dev5.render import markdown_cell, terminal_text

PATH_FIELDS = {"input", "scope", "out_dir", "artifacts", "exclude"}
REQUIRED = {"input", "scope", "out_dir", "mode"}
FIELDS = PATH_FIELDS | {"mode", "health_port", "health_retries", "collection", "max_targets", "import_workers",
                          "output_format", "tool_output_format"}
MAX_TARGETS = 100_000
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
ROOT = Path(__file__).resolve().parents[1]


def settings_table(values, label, base, *, tool=False):
    if not isinstance(values, dict):
        raise ValueError(f"{label} must be a table")
    result = {}
    for key, value in values.items():
        field = f"{label}.{key}"
        if key not in FIELDS and not (tool and key == "read_retries"):
            raise ValueError(f"unknown setting {field}")
        if key == "max_targets":
            if type(value) is not int or not 1 <= value <= 1_000_000:
                raise ValueError(f"{field} must be between 1 and 1000000")
            result[key] = value
            continue
        if key == "import_workers":
            if type(value) is not int or not 1 <= value <= 8:
                raise ValueError(f"{field} must be between 1 and 8")
            result[key] = value
            continue
        if key in ("health_retries", "read_retries"):
            if type(value) is not int or not 0 <= value <= 2:
                raise ValueError(f"{field} must be 0, 1, or 2")
            result[key] = value
            continue
        if key == "health_port":
            if type(value) is not int or not 1 <= value <= 65535:
                raise ValueError(f"{field} must be a port from 1 to 65535")
            result[key] = value
            continue
        if not isinstance(value, str) or not value.strip() or "\x00" in value:
            raise ValueError(f"{field} must be a nonempty string")
        if key == "mode" and value not in {"audit", "ctf"}:
            raise ValueError(f"{field} must be audit or ctf")
        if key == "collection" and value not in COLLECTORS:
            raise ValueError(f"{field} must be artifact or loopback")
        result[key] = (base / value).resolve() if key in PATH_FIELDS else value
    return result


def stage_settings(raw, base):
    if not isinstance(raw, dict):
        raise ValueError("stages must be a table")
    stages = {}
    for name, stage in raw.items():
        label = f"stages.{name}"
        if name not in STAGE_FILES:
            raise ValueError(f"unknown stage {label}")
        if not isinstance(stage, dict):
            raise ValueError(f"{label} must be a table")
        for key in stage.keys() - {"import_workers", "output_format", "tools"}:
            raise ValueError(f"unknown setting {label}.{key}")
        settings = settings_table(
            {key: value for key, value in stage.items() if key != "tools"}, label, base
        )
        tools = stage.get("tools", {})
        if not isinstance(tools, dict):
            raise ValueError(f"{label}.tools must be a table")
        tool_names = {Path(STAGE_FILES[name]).stem, *(Path(file).stem for file in FORMATS.get(name, ()))}
        settings["tools"] = {}
        for tool, tool_config in tools.items():
            section = f"{label}.tools.{tool}"
            if tool not in tool_names:
                raise ValueError(f"unknown tool {section}")
            if not isinstance(tool_config, dict):
                raise ValueError(f"{section} must be a table")
            for key in tool_config.keys() - {"output_format", "read_retries"}:
                raise ValueError(f"unknown setting {section}.{key}")
            settings["tools"][tool] = settings_table(tool_config, section, base, tool=True)
        stages[name] = settings
    return stages


def resolve(args):
    path = (args.config or Path("recon.toml")).resolve()
    cli = {key: value for key in FIELDS if (value := getattr(args, key, None)) is not None}
    stages = {}
    format_layers = []
    if args.config is None and not path.exists():
        if args.profile:
            raise ValueError("--profile requires a config file")
        values = settings_table(cli, "CLI", Path.cwd())
        format_layers.append(("CLI", values.copy()))
    else:
        with path.open("rb") as stream:
            config = tomllib.load(stream)
        for key in config.keys() - {"default_profile", "defaults", "profiles", "stages"}:
            raise ValueError(f"unknown setting {key}")
        base = path.parent
        stages = stage_settings(config.get("stages", {}), base)
        values = settings_table(
            {"input": "targets.txt", "scope": "scope.txt", "out_dir": "out", "mode": "audit"},
            "built-in defaults", base,
        )
        defaults = settings_table(config.get("defaults", {}), "defaults", base)
        values.update(defaults)
        format_layers.append(("defaults", defaults))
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
            format_layers.append((f"profiles.{profile}", profiles[profile]))
        overrides = settings_table(cli, "CLI", Path.cwd())
        values.update(overrides)
        format_layers.append(("CLI", overrides))
    missing = REQUIRED - values.keys()
    if missing:
        raise ValueError(f"missing settings: {', '.join(sorted(missing))}")
    values.setdefault("import_workers", 4 if values["mode"] == "ctf" else 2)
    values["stages"] = stages
    values["format_candidates"] = {
        key: [(f"{label}.{key}", layer[key]) for label, layer in reversed(format_layers) if key in layer]
        for key in ("output_format", "tool_output_format")
    }
    values["stage_import_workers"] = {
        stage: cli.get("import_workers", stages.get(stage, {}).get("import_workers", values["import_workers"]))
        for stage in STAGE_FILES
    }
    return values


def iter_targets(input_path, *, max_range):
    with input_path.open("rb") as stream:
        while raw := stream.readline(4097):
            if len(raw) > 4096:
                raise ValueError(f"{input_path}: target line exceeds 4096 bytes")
            target = raw.decode("utf-8").split("#", 1)[0].strip()
            if not target:
                continue
            if "/" in target:
                network = ipaddress.ip_network(target, strict=False)
                if network.num_addresses > max_range:
                    raise ValueError(f"input range exceeds {max_range} addresses")
                yield from map(str, network.hosts())
            else:
                target = normalized_name(target)
                if ":" not in target and (len(target) > 253 or not all(
                    HOST_LABEL.fullmatch(label) for label in target.split(".")
                )):
                    raise ValueError("input contains an invalid IP address or hostname")
                yield target


def preflight(input_path, scope_path, mode, *, max_targets=MAX_TARGETS):
    targets = {}
    for target in iter_targets(input_path, max_range=max_targets):
        targets[target] = None
        if len(targets) > max_targets:
            raise ValueError(f"input exceeds {max_targets} distinct targets")
    if not targets:
        raise ValueError("input contains no targets")
    scope = read_bounded(scope_path, 1024 * 1024)
    kept, notes = check_targets(targets, scope_path, mode)
    if scope != read_bounded(scope_path, 1024 * 1024):
        raise ValueError("scope changed during preflight")
    return kept, notes, hashlib.sha256(scope).hexdigest()


def exclusion_rules(path):
    """Load a bounded exclusion policy for scope enforcement."""
    names = set()
    networks = []
    for index, line in enumerate(read_bounded(path, 1024 * 1024).decode("utf-8").splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        if "/" in entry:
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError as exc:
                raise ValueError(f"{path}:{index}: invalid IP exclusion range") from exc
            continue
        entry = normalized_name(entry)
        try:
            ipaddress.ip_address(entry)
        except ValueError:
            is_address = False
        else:
            is_address = True
        if is_address or (len(entry) <= 253 and all(HOST_LABEL.fullmatch(label) for label in entry.removeprefix("*.").split("."))):
            names.add(entry)
        else:
            raise ValueError(f"{path}:{index}: invalid exclusion host")
    return names, networks


def check_exclusions(targets, rules):
    names, networks = rules
    for target in targets:
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            address = None
        labels = target.split(".")
        excluded = (target in names if address is not None else
                    any(
                        ".".join(labels[index:]) in names
                        or (index > 0 and "*." + ".".join(labels[index:]) in names)
                        for index in range(len(labels))
                    ))
        if excluded or (address is not None and any(address in network for network in networks)):
            raise ValueError(f"scope exclusion matched {target}")


def prepare_run(values, *, check_readable=False):
    targets, notes, scope_hash = preflight(values["input"], values["scope"], "audit",
                                           max_targets=values.get("max_targets", MAX_TARGETS))
    if "exclude" in values:
        check_exclusions(targets, exclusion_rules(values["exclude"]))
    collector = collector_for(values)
    port = collector.health_port(values)
    for note in notes:
        print(f"note: {note}", file=sys.stderr)
    if values["out_dir"].exists() and not values["out_dir"].is_dir():
        raise ValueError("out_dir must be a directory")
    directory = values.get("artifacts")
    if directory is None:
        raise ValueError("set artifacts or pass --artifacts")
    if not directory.is_dir():
        raise ValueError(f"artifact directory does not exist or is not a directory: {directory}")
    available = {}
    for stage in STAGE_FILES:
        sources = collector.sources(directory, stage)
        available[stage] = bool(sources)
        if check_readable:
            for path in sources:
                with path.open("rb"):
                    pass
    if port is not None and "127.0.0.1" not in targets:
        raise ValueError("health_port requires 127.0.0.1 in input and scope")
    return targets, scope_hash, available


def stream_check(values):
    scope = values["scope"]
    initial = read_bounded(scope, 1024 * 1024)
    entries, notes = _load_scope(scope)
    rules = exclusion_rules(values["exclude"]) if "exclude" in values else (set(), [])
    count = 0
    for target in iter_targets(values["input"], max_range=65536):
        if not is_in_scope(target, entries):
            raise ValueError(f"target out of scope in streaming check: {target}")
        check_exclusions((target,), rules)
        count += 1
    if count == 0 or initial != read_bounded(scope, 1024 * 1024):
        raise ValueError("no targets or scope changed during streaming check")
    for note in notes:
        print(f"note: {note}", file=sys.stderr)
    print(json.dumps({"targets_checked": count, "network_requests": 0}))


def check(values):
    kept, _, available = prepare_run(values, check_readable=True)
    print(json.dumps({
        **{key: str(value) if not isinstance(value, dict) else value
           for key, value in values.items() if key != "format_candidates"},
        "target_count": len(kept),
        "module_sources": {
            "passive_recon": (ROOT / "dev2" / "dev2.py").is_file(),
            "active_recon": (ROOT / "dev3" / "artifacts.py").is_file(),
            "api_analysis": (ROOT / "dev4" / "dev4.py").is_file(),
        },
        "saved_artifacts": available,
    }, indent=2))


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(
        prog=prog, description=__doc__,
        epilog=("More commands: recon dns --help, recon analyze --help, recon merge --help."
                if prog == "recon" else None),
    )
    parser.add_argument(
        "command", choices=("check", "report", "run", "diff"), nargs="?",
        help="check inputs (default), run imports, rebuild a report, or compare snapshots",
    )
    parser.add_argument("--config", type=Path, help="read TOML from this file (default: ./recon.toml)")
    parser.add_argument("--profile", help="use this named TOML profile")
    parser.add_argument("--in", dest="input", help="read targets from this file")
    parser.add_argument("--scope", help="read allowed hosts, IPs, and ranges from this file")
    parser.add_argument("--out-dir", help="save new runs here or read processed files here with report")
    preset = parser.add_mutually_exclusive_group()
    preset.add_argument("--ctf", metavar="SCOPE_FILE", help="run in ctf mode with this scope file")
    preset.add_argument("--audit", metavar="SCOPE_FILE", help="run in audit mode with this scope file")
    parser.add_argument("--mode", choices=("audit", "ctf"), help="choose audit or ctf rules for saved results")
    parser.add_argument("--artifacts", help="read saved DNS, service, URL, and script files from this folder")
    parser.add_argument("--health-retries", type=int, help="retry local timeouts or HTTP 429/503 0 to 2 times (default: 2)")
    parser.add_argument("--health-port", type=int, help="check HTTP on this port at 127.0.0.1")
    parser.add_argument("--exclude", help="block hosts, domains, and IP ranges from this file")
    parser.add_argument("--collection", choices=tuple(COLLECTORS), help="read saved files only or add a local HTTP check")
    parser.add_argument("--import-workers", type=int, help="read up to this many saved exports at once per stage")
    parser.add_argument("--overwrite", action="store_true", help="replace an existing report bundle with report")
    parser.add_argument("--output-format", choices=tuple(REPORT_FILES),
                        help="choose what run or report prints (default: text)")
    parser.add_argument("--max-targets", type=int, help="limit distinct targets per run (default: 100000)")
    parser.add_argument("--stream-targets", action="store_true", help="check scope line by line without running imports")
    parser.add_argument("--strict-hash", action="store_true", help="check parser source hashes when saving or resuming a run")
    parser.add_argument("--resume", metavar="RUN_ID", help="resume an unfinished artifact run in out_dir")
    parser.add_argument("--baseline", type=Path, help="compare against this earlier snapshot.json")
    parser.add_argument("--diff-format", choices=("json", "markdown", "text"), default="json",
                        help="choose the format for diff output (default: json)")
    parser.add_argument("--expiry-days", type=int, default=30, help="flag certificates expiring within this many days (default: 30)")
    parser.add_argument("--candidate", type=Path, help="compare this newer snapshot.json with the baseline")
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument("--quiet", action="store_true", help="hide progress messages")
    verbosity.add_argument("--verbose", action="store_true", help="show what each run stage does on stderr")
    args = parser.parse_args(argv)
    for mode in ("ctf", "audit"):
        scope = getattr(args, mode)
        if scope is None:
            continue
        if args.command not in (None, "run") or args.mode is not None or args.scope is not None:
            parser.error(f"--{mode} can be used with run and already sets --mode and --scope")
        args.command, args.mode, args.scope = "run", mode, scope
    if args.command is None:
        args.command = "check"
    if args.overwrite and args.command != "report":
        parser.error("--overwrite requires report")
    if args.output_format and args.command not in ("run", "report"):
        parser.error("--output-format requires run or report")
    if args.stream_targets and args.command != "check":
        parser.error("--stream-targets requires check")
    if args.resume and args.command != "run":
        parser.error("--resume requires run")
    if args.command != "diff" and (args.baseline is not None or args.candidate is not None):
        parser.error("--baseline and --candidate require diff")
    try:
        if args.command == "diff":
            from dev5.snapshot import classify, compare, read_snapshot

            if args.baseline is None or args.candidate is None:
                raise ValueError("diff requires --baseline and --candidate snapshot files")
            if not 0 <= args.expiry_days <= 3650:
                raise ValueError("--expiry-days must be between 0 and 3650")
            before, after = read_snapshot(args.baseline), read_snapshot(args.candidate)
            result = classify(compare(before, after), after, expiry_days=args.expiry_days)
            if args.diff_format == "json":
                print(json.dumps(result, indent=2, sort_keys=True))
            elif args.diff_format == "markdown":
                print("# Snapshot diff\n\n| Category | Count |\n| --- | ---: |")
                for name, count in result["summary"].items():
                    print(f"| {markdown_cell(name)} | {count} |")
                print("\n| Attention | Category | Finding |\n| --- | --- | --- |")
                for event in result["events"]:
                    print("| " + " | ".join(markdown_cell(event[key]) for key in
                                              ("attention", "category", "id")) + " |")
            else:
                print("Snapshot diff")
                for name, count in result["summary"].items():
                    print(f"{name}: {count}")
                for event in result["events"]:
                    print(terminal_text(f"{event['attention']}: {event['category']}: {event['id']}"))
            return 0
        values = resolve(args)
        if args.command == "check":
            if args.stream_targets:
                stream_check(values)
            else:
                check(values)
        else:
            format_warnings = []
            output_format = choose_format(
                values["format_candidates"]["output_format"], REPORT_FILES, warnings=format_warnings
            )
            if args.command == "report":
                report(values["out_dir"], values["out_dir"] / "report", quiet=args.quiet,
                       output_format=output_format, overwrite=args.overwrite, format_warnings=format_warnings)
                return 0

            from dev1.pipeline import execute
            from dev1.shutdown import shutdown_signal

            with shutdown_signal() as interrupted:
                targets, scope_hash, _ = prepare_run(values)
                return execute(values, targets, scope_hash, resume=args.resume, quiet=args.quiet,
                               verbose=args.verbose, strict_hash=args.strict_hash,
                               output_format=output_format, format_warnings=format_warnings,
                               interrupted=interrupted)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(terminal_text(str(exc)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
