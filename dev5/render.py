"""Escape text at report and terminal boundaries."""
from collections import defaultdict
import html
import json
import re
import unicodedata

ANSI = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-_])|\x9b[0-?]*[ -/]*[@-~]")


def terminal_text(value):
    return "".join(" " if unicodedata.category(char).startswith("C") else char
                   for char in ANSI.sub("", value))


def markdown_cell(value):
    value = html.escape(terminal_text(str(value)), quote=False)
    return value.replace("|", "&#124;").replace("!", "&#33;").replace("[", "&#91;").replace("]", "&#93;")


def csv_row(*fields):
    # Spreadsheets may evaluate imported strings beginning with these characters.
    fields = (ANSI.sub("", value) if isinstance(value, str) else value for value in fields)
    return tuple("'" + value if isinstance(value, str) and value.lstrip(" ").startswith(
        ("=", "+", "-", "@", "\t", "\r", "\n")
    ) else value for value in fields)


TERMINAL_HOST_LIMIT = 20


def host_report_blocks(records, entities, *, url_count):
    """Yield the report heading followed by a text block per host."""
    services = defaultdict(list)
    for key, observation in entities.items():
        kind, host, *identity = json.loads(key)
        if kind == "service":
            address, port, *transport = identity
            services[host].append((port, transport[0] if transport else "tcp", address, observation))

    def count_label(number, label):
        return f"{number} {label}{'' if number == 1 else 's'}"

    counts = (
        count_label(len(records), "host"),
        count_label(sum(map(len, services.values())), "service"),
        count_label(url_count, "URL"),
    )
    yield "Recon report — saved observations\n" + " · ".join(counts) + "\n"
    if not records:
        yield "\nNo saved host observations.\n"

    for record in records:
        host = record["host"]
        addresses = list(map(terminal_text, record["ips"]))
        heading = terminal_text(host)
        if addresses:
            heading += " (" + ", ".join(addresses) + ")"
        lines = ["", heading]
        observations = services.get(host, [])
        if observations:
            show_address = len(addresses) > 1
            table = []
            for port, transport, address, observation in sorted(observations, key=lambda item: item[:3]):
                service = ", ".join(map(terminal_text, observation["services"])).strip() or "—"
                if len(service) > 40:
                    service = service[:39] + "…"
                status = ", ".join(map(str, observation["http_status"])) or "—"
                table.append((f"{port}/{transport}", service, status, terminal_text(address) if address != host else "—"))
            columns = ("PORT", "SERVICE", "HTTP", "ADDRESS")
            visible = 4 if show_address else 3
            widths = [max(len(label), *(len(row[index]) for row in table))
                      for index, label in enumerate(columns[:visible - 1])]
            for row in (columns, *table):
                padded = [value.ljust(width) for value, width in zip(row, widths)]
                lines.append("  ".join([*padded, row[visible - 1]]))
        else:
            lines.append("No saved service observations.")
        if record["urls"]:
            lines.append("URLs")
            lines.extend("  " + terminal_text(url) for url in record["urls"])
        yield "\n".join(lines) + "\n"
