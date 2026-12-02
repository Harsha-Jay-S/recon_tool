"""Readable previews of saved observations handed to a stage."""
import csv
import json

from dev1.stages import STAGE_LABELS
from dev5.render import csv_row, terminal_text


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


def write_tool_summary(destination, stage, source, rows, *, output_format="text"):
    description = ("analyzed host record(s)" if stage == "api_analysis"
                   else "imported record(s) before stage deduplication")
    observations = (
        {"host": terminal_text(row["host"]),
         "observations": [terminal_text(field) for field in _observations(stage, row)]}
        for row in rows
    )
    with destination.open("w", encoding="utf-8", newline="") as stream:
        if output_format == "json":
            json.dump({"stage": stage, "source": source.name, "count": len(rows),
                       "records": list(observations)}, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        elif output_format == "csv":
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(("source", "stage", "host", "observations"))
            for item in observations:
                writer.writerow(csv_row(source.name, stage, item["host"], " | ".join(item["observations"])))
        else:
            stream.write(terminal_text(f"{STAGE_LABELS[stage]} — {source.name}") + "\n")
            stream.write(f"{len(rows)} {description}\n\n")
            for item in observations:
                stream.write(" | ".join([item["host"], *item["observations"]]) + "\n")
