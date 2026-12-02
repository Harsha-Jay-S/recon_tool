"""Public command names for the installed recon CLI."""
import sys

from dev1.runner import main as run_command
from dev2.dev2 import main as dns_command
from dev4.dev4 import main as analyze_command
from dev5.merge import main as merge_command


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    helpers = {"dns": dns_command, "analyze": analyze_command, "merge": merge_command}
    if args and args[0] in helpers:
        command, *options = args
        return helpers[command](options, prog=f"recon {command}")
    return run_command(args or ["--help"], prog="recon")
