"""Escape text at report and terminal boundaries."""
import html
import re
import unicodedata

ANSI = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-_])|\x9b[0-?]*[ -/]*[@-~]")


def terminal_text(value):
    return "".join(" " if unicodedata.category(char).startswith("C") else char
                   for char in ANSI.sub("", value))


def markdown_cell(value):
    value = html.escape(terminal_text(str(value)), quote=False)
    return value.replace("|", "&#124;").replace("!", "&#33;").replace("[", "&#91;").replace("]", "&#93;")
