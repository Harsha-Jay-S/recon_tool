"""Clean up saved DNS results and write clean DNS records."""
import argparse
import ipaddress
import json
from pathlib import Path
import sys


# Based on origin/dev2 at 8ab5676. The artifact path supports both its CLI
# array and its Python entry point's {"results": [...]} representation.
def normalize(rows, targets):
    from dev3.scope import normalized_name

    records = {}
    aliases = {}
    discovered = set()
    dns = {}
    notes = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"Passive recon row {index} must be an object")
        host, ips = row.get("host"), row.get("ips")
        if not isinstance(host, str) or not host.rstrip(".") or not isinstance(ips, list):
            raise ValueError(f"Passive recon row {index} requires host and ips")
        host = normalized_name(host)
        if host not in targets:
            raise ValueError(f"Passive recon row {index} host is outside the approved inputs")
        try:
            if not all(isinstance(ip, str) for ip in ips):
                raise ValueError
            addresses = {str(ipaddress.ip_address(ip)) for ip in ips}
            if any("%" in ip for ip in addresses):
                raise ValueError
        except ValueError as exc:
            raise ValueError(f"Passive recon row {index} contains an invalid IP address") from exc
        records.setdefault(host, set()).update(addresses)
        if row.get("discovered") is True:
            discovered.add(host)
        observations = row.get("dns", [])
        if not isinstance(observations, list):
            raise ValueError(f"Passive recon row {index} DNS observations must be an array")
        for observation in observations:
            if not isinstance(observation, dict) or not all(
                isinstance(observation.get(key), str) for key in ("type", "value")
            ):
                raise ValueError(f"Passive recon row {index} has invalid DNS observations")
            dns.setdefault(host, set()).add((observation["type"], observation["value"]))
        host_aliases = row.get("aliases", [])
        if not isinstance(host_aliases, list) or not all(isinstance(alias, str) for alias in host_aliases):
            raise ValueError(f"Passive recon row {index} aliases must be an array of hostnames")
        for alias in host_aliases:
            alias = normalized_name(alias)
            if alias not in targets:
                raise ValueError(f"Passive recon row {index} alias is outside the approved inputs")
            if alias != host and aliases.setdefault(alias, host) != host:
                raise ValueError(f"Passive recon row {index} alias has multiple canonical hosts")
    grouped = {}
    for alias, host in aliases.items():
        if host in aliases:
            raise ValueError("Passive recon aliases must point directly to a canonical host")
        grouped.setdefault(host, []).append(alias)
        records[host].update(records.pop(alias, ()))
        if alias in discovered:
            discovered.add(host)
        if alias in dns:
            dns.setdefault(host, set()).update(dns.pop(alias))
    result = []
    for host, addresses in sorted(records.items()):
        if addresses or host in discovered or host in dns:
            record = {"host": host, "ips": sorted(addresses), "source_tool": "saved DNS results"}
            if host in discovered:
                record["discovered"] = True
            if host in dns:
                record["dns"] = [{"type": kind, "value": value} for kind, value in sorted(dns[host])]
            if host in grouped:
                record["aliases"] = sorted(grouped[host])
            result.append(record)
        else:
            notes.append(f"{host}: unresolved")
    return result, notes


def run(targets, mode, scope_file, out, *, rows, notes=None, errors=None):
    """Write DNS records for the caller's preflight-approved targets."""
    try:
        records, unresolved = normalize(rows, set(targets))
        Path(out).write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        if errors is None:
            print(f"Passive recon: {exc}", file=sys.stderr)
        else:
            errors.append(str(exc))
        return 1
    for note in unresolved:
        print(f"Passive recon: {note}", file=sys.stderr)
    if notes is not None:
        notes.extend(unresolved)
    return 0


def main(argv=None, *, prog=None):
    from dev1.runner import preflight
    from dev1.pipeline import load_rows

    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    parser.add_argument("--in", dest="input", required=True, type=Path, help="read targets from this file")
    parser.add_argument("--scope", required=True, type=Path, help="read allowed hosts, IPs, and ranges from this file")
    parser.add_argument("--out", required=True, type=Path, help="write results to this JSON file")
    parser.add_argument("--mode", choices=("audit", "ctf"), required=True, help="choose audit or ctf rules")
    parser.add_argument("--artifact", required=True, type=Path, help="read the saved DNS results from this file")
    args = parser.parse_args(argv)
    try:
        targets, _, _ = preflight(args.input, args.scope, args.mode)
        rows, _ = load_rows(args.artifact, dev2=True)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    return run(targets, args.mode, args.scope, args.out, rows=rows)


if __name__ == "__main__":
    if not __package__:
        sys.path[0] = str(Path(__file__).resolve().parents[1])
    sys.exit(main())
