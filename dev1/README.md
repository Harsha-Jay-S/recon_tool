# Dev1 runner

The integrated checkout runs on Linux with Python 3.11 or newer.
Use `python3 -m dev1.runner --help` for CLI usage and
`man -l man/recon-tool.1` for configuration, artifact formats, and troubleshooting.

The runner preflights the configured artifact workflow and processes Dev2,
Dev3 and Dev4 before calling Dev5. The integrated checkout contains all four
module dependencies.
