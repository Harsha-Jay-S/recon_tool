"""Scope check for dev3. Mirror of main contracts.md scope rule.
Canonical source: main contracts.md. This copy lets dev3 run standalone.
Extension: '#' comments may be inline, and unusable entries are skipped
with a note instead of failing silently.
"""
import ipaddress
import sys


def normalized_name(value):
    return value.rstrip(".").encode("idna").decode("ascii").lower()


def _load_scope(scope_file):
    """Parse one host/domain/IPv4-CIDR per line; '#' starts a comment (inline ok).

    Unusable entries (bad CIDR, IPv6, scheme URLs, stray whitespace) are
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
                if isinstance(net, ipaddress.IPv6Network):
                    notes.append(f"IPv6 scope entry ignored (out for v1): {line}")
                    continue
            elif any(c.isspace() for c in line):
                notes.append(f"invalid scope entry ignored (whitespace): {line}")
                continue
            else:
                try:
                    if isinstance(ipaddress.ip_address(line), ipaddress.IPv6Address):
                        notes.append(f"IPv6 scope entry ignored (out for v1): {line}")
                        continue
                except ValueError:
                    pass
            entries.append(line)
    return entries, notes


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_in_scope(target, scope_entries):
    """Return True if target is in scope. IPv6 is out for v1 (returns False)."""
    target = target.strip()
    if not target:
        return False
    # Reject IPv6 outright for v1.
    try:
        ip = ipaddress.ip_address(target)
        if isinstance(ip, ipaddress.IPv6Address):
            return False
    except ValueError:
        pass  # not an IP, treat as hostname below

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
            if isinstance(net, ipaddress.IPv6Network):
                continue
            if _is_ip(target):
                try:
                    ip = ipaddress.ip_address(target)
                except ValueError:
                    continue
                if ip in net:
                    # Skip network and broadcast addresses.
                    if ip == net.network_address or ip == net.broadcast_address:
                        continue
                    return True
            continue
        # Exact host or domain entry
        if _is_ip(target) and _is_ip(entry):
            if target == entry:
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


def _is_ipv6(s):
    try:
        return isinstance(ipaddress.ip_address(s.strip()), ipaddress.IPv6Address)
    except ValueError:
        return False


def check_targets(targets, scope_file, mode):
    """Audit: raise SystemExit on first out-of-scope target (before any packet).
    Ctf: warn-and-continue for IPv4/hostname out-of-scope (lenient for lab IPs),
    flag still required for shape. CIDR targets always exit 2 (Dev1 must expand).
    IPv6 always dropped (out for v1): audit exits 2, ctf drops with a note.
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
        if _is_ipv6(ts):
            if mode == "audit":
                print(f"error: IPv6 out for v1 in audit mode: {t}", file=sys.stderr)
                raise SystemExit(2)
            notes.append(f"IPv6 out for v1, dropped target: {t}")
            continue
        if is_in_scope(t, entries):
            kept.append(t)
        else:
            if mode == "audit":
                print(f"error: target out of scope in audit mode: {t}", file=sys.stderr)
                raise SystemExit(2)
            notes.append(f"scope lenient in ctf mode, kept out-of-scope target with warning: {t}")
            kept.append(t)
    return kept, notes
