"""Readable previews of saved observations handed to a stage."""
from dev1.stages import STAGE_LABELS
from dev5.render import terminal_text


def _observations(stage, row):
    if stage == "passive_recon":
        return [*row["ips"], *(item["type"] for item in row.get("dns", []))]
    if stage == "active_recon":
        fields = [f'{row["port"]}/{row.get("protocol", "tcp")}', row["service"]]
        http = row["http"] or {}
        if type(http.get("status")) is int:
            fields.append(f'HTTP {http["status"]}')
        return fields
    return sorted(set(row.get("urls", [])) | set(row.get("js_endpoints", [])))


def write_tool_summary(destination, stage, source, rows):
    description = ("analyzed host record(s)" if stage == "api_analysis"
                   else "imported record(s) before stage deduplication")
    with destination.open("w", encoding="utf-8") as stream:
        stream.write(terminal_text(f"{STAGE_LABELS[stage]} — {source.name}") + "\n")
        stream.write(f"{len(rows)} {description}\n\n")
        for row in rows:
            fields = (row["host"], *_observations(stage, row))
            stream.write(" | ".join(terminal_text(field) for field in fields) + "\n")
