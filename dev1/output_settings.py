"""Resolve display formats while keeping unsupported choices nonfatal."""

REPORT_FILES = {
    "text": "report.txt",
    "json": "report.json",
    "markdown": "report.md",
    "csv": "report.csv",
}
TOOL_EXTENSIONS = {"text": "txt", "json": "json", "csv": "csv"}


def choose_format(candidates, supported, *, warnings):
    rejected = []
    chosen = "text"
    for label, value in candidates:
        if value is None:
            continue
        if value in supported:
            chosen = value
            break
        rejected.append((label, value))
    for label, value in rejected:
        message = f"{label}: unsupported output format {value!r}; using {chosen}"
        if message not in warnings:
            warnings.append(message)
    return chosen
