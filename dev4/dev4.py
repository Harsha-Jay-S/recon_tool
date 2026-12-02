"""Read saved URLs and scripts and extract endpoint references."""
import argparse
import json
from pathlib import Path
import sys


def run(targets, mode, scope_file, out, *, rows, directory, hashes=None, errors=None):
    """Analyze artifacts for the caller's preflight-approved targets."""
    try:
        from dev4.analysis import analyze

        records = analyze(rows, Path(directory).resolve(), set(targets), hashes)
        Path(out).write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        if errors is None:
            print(f"API analysis: {exc}", file=sys.stderr)
        else:
            errors.append(str(exc))
        return 1
    return 0


def main(argv=None, *, prog=None):
    from dev1.runner import preflight
    from dev1.pipeline import load_rows

    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    parser.add_argument("--in", dest="input", required=True, type=Path, help="read targets from this file")
    parser.add_argument("--scope", required=True, type=Path, help="read allowed hosts, IPs, and ranges from this file")
    parser.add_argument("--out", required=True, type=Path, help="write results to this JSON file")
    parser.add_argument("--mode", choices=("audit", "ctf"), required=True, help="choose audit or ctf rules")
    parser.add_argument("--artifact", required=True, type=Path, help="read the saved URL and script list from this file")
    args = parser.parse_args(argv)
    try:
        targets, _, _ = preflight(args.input, args.scope, args.mode)
        rows, _ = load_rows(args.artifact)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return run(targets, args.mode, args.scope, args.out,
               rows=rows, directory=args.artifact.resolve().parent)


if __name__ == "__main__":
    if not __package__:
        sys.path[0] = str(Path(__file__).resolve().parents[1])
    sys.exit(main())
