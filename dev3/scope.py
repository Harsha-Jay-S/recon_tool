"""Scope check for dev3. Mirror of main contracts.md scope rule.
Canonical source: main contracts.md. This copy lets dev3 run standalone.
Extension: '#' comments may be inline, and unusable entries are skipped
with a note instead of failing silently.
"""
import ipaddress
import sys


def normalized_name(value):
    try:
        address = ipaddress.ip_address(value)
        if getattr(address, "scope_id", None) is not None:
            raise ValueError("zone-scoped IP addresses are unsupported")
        return str(address)
    except ValueError:
        if ":" in value:
            raise
    return value.rstrip(".").encode("idna").decode("ascii").lower()


def _load_scope(scope_file):
    """Parse one host/domain/IP-CIDR per line; '#' starts a comment (inline ok).

    Unusable entries (bad CIDR, scheme URLs, stray whitespace) are
    skipped and reported as notes; they can never widen the allowlist.
    Returns (entries, notes).
    """
    entries = []
    notes = []
    with open(scope_file) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if "://" in line:
                notes.append(f"invalid scope entry ignored (scheme not allowed): {line}")
                continue
            if "/" in line:
                try:
                    net = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    notes.append(f"invalid scope entry ignored (bad CIDR): {line}")
                    continue
            elif any(c.isspace() for c in line):
                notes.append(f"invalid scope entry ignored (whitespace): {line}")
                continue
            entries.append(line)
    return entries, notes


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_in_scope(target, scope_entries):
    """Return True if target is in scope. IPv6 is supported."""
    target = target.strip()
    if not target:
        return False
    # Strip CIDR suffix if target itself is a range: only single hosts allowed as targets.
    if "/" in target:
        return False

    for entry in scope_entries:
        entry = entry.strip()
        if not entry:
            continue
        # CIDR entry
        if "/" in entry:
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if _is_ip(target):
                try:
                    ip = ipaddress.ip_address(target)
                except ValueError:
                    continue
                if ip in net:
                    # Skip network and broadcast addresses.
                    if net.version == 4 and net.prefixlen < 31 and ip in (net.network_address, net.broadcast_address):
                        continue
                    return True
            continue
        # Exact host or domain entry
        if _is_ip(target) and _is_ip(entry):
            if ipaddress.ip_address(target) == ipaddress.ip_address(entry):
                return True
            continue
        # Hostname: exact match or subdomain-of-domain counts.
        t = normalized_name(target)
        try:
            e = normalized_name(entry)
        except UnicodeError:
            continue
        if e.startswith("*."):
            if t.endswith(e[1:]):
                return True
            continue
        if t == e or t.endswith("." + e):
            return True
    return False


def check_targets(targets, scope_file, mode):
    """Audit: raise SystemExit on first out-of-scope target (before any packet).
    Ctf: warn-and-continue for IPv4/hostname out-of-scope (lenient for lab IPs),
    flag still required for shape. CIDR targets always exit 2 (Dev1 must expand).
    Returns (in_scope_targets, notes)."""
    entries, parse_notes = _load_scope(scope_file)
    notes = list(parse_notes)
    kept = []
    for t in targets:
        ts = t.strip()
        if "/" in ts:
            print(f"error: CIDR target not expanded in dev3, Dev1 must expand before us: {t}",
                  file=sys.stderr)
            raise SystemExit(2)
        if is_in_scope(t, entries):
            kept.append(t)
        else:
            if mode == "audit":
                print(f"error: target out of scope in audit mode: {t}", file=sys.stderr)
                raise SystemExit(2)
            notes.append(f"scope lenient in ctf mode, kept out-of-scope target with warning: {t}")
            kept.append(t)
    return kept, notes
