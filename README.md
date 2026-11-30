# recon_tool

Generate reports from saved DNS, service, URL, and JavaScript artifacts. Use the `main` branch for the complete workflow. The `dev1` through `dev5` branches show each module's review changes.

## Local artifact workflow

On Linux with Python 3.11 or later, copy `recon.example.toml` to `recon.toml`.
Fill in `targets.txt` and `scope.txt` with one entry per line, set an artifacts directory as described below, then run:

```sh
python3 -m dev1.runner check
python3 -m dev1.runner run
```

`check` validates scope, required artifact paths, and loopback eligibility. Both profiles enforce scope in the integrated runner. `report` reads saved
`dev2.json`, `dev3.json`, and `dev4.json` from `out_dir` and writes the
bundle under `out_dir/report/`. Both commands operate offline. To try the
report with example data, copy the three module JSON files from `schemas/`
into a new output directory and pass it as `--out-dir`.

Settings layer in order from built-in defaults to `[defaults]`, the selected
profile, and explicit CLI flags. Select a profile with `--profile NAME` or
set `default_profile` in TOML. Use `--config PATH` to select another file.
Paths in TOML are relative to that file. CLI paths are relative to the working
directory. From another working directory, add the checkout to `PYTHONPATH`
before using `python3 -m dev1.runner`. A flag-only preflight takes
`--in`, `--scope`, `--mode`, `--out-dir`, and `--artifacts`.

To merge existing artifacts directly, run
`python3 -m dev5.merge --in ./out --out ./report`. Invalid rows are skipped
and listed in `run-meta.json`. Missing or malformed input files fail the
command before publication. A prior bundle stays visible after that failure
with its original timestamps and input hashes. The manifest is published
last and includes hashes of both report files. Share `report.md` for
aggregate counts and keep the detailed JSON local.

### Run all stages from supplied artifacts

Add `artifacts = "artifacts"` under your selected TOML profile, or pass
`--artifacts PATH`. Include every artifact host in both `targets.txt` and
`scope.txt`. Save these inputs in the artifacts directory.

| File | Content |
| --- | --- |
| `dev2.json` | Saved DNS records with `host` and `ips`. The array and Dev2's `{"results": [...]}` form are accepted. Unresolved hosts are listed in metadata. |
| `dev3.json` | Saved service records in the format shown in `schemas/dev3.json`. |
| `dev4.json` | Records with `host`, optional `urls` strings, and optional `scripts` paths relative to the artifact folder. For example, `[{"host":"app.example.test","urls":["/health"],"scripts":["app.js"]}]`. |

Use an empty array for a stage with zero findings. The JavaScript analysis
recognizes quoted local path references and possible secret assignments.
It removes query values and emits generic secret hints. Supply service
artifacts suitable for local review, since the detailed report retains
their source fields.

```sh
python3 -m dev1.runner run --config recon.toml --profile local
```

Each run prints its unique output directory. A successful run writes three
module JSON files and a `report/` bundle with `report.json`, `report.md`,
and `run-meta.json`. To add a real loopback HTTP health check, explicitly
include `127.0.0.1` in input and scope and pass `--health-port PORT`. The
check requests `/` once and requires a successful HTTP response.
Exit code 0 indicates completion, 2 indicates invalid preflight settings
or targets, and 1 indicates a required stage failed. Stage failures
leave a `failure.json` in the printed run directory.

Verify from the checkout with a real Python 3.11 or 3.14 interpreter:

```sh
python3 -m unittest discover -s tests -v
```

The suite creates all input artifacts and starts its own loopback HTTP
service on an available port. It checks report contents and hashes,
scope rejection, redaction, failed runs, and independent concurrent runs.

Read the [manual](man/recon-tool.1) with `man -l man/recon-tool.1`.

### Collection boundary, exclusions, and saved runs

Use `--collection artifact` for offline processing or `--collection loopback`
with `--health-port PORT` for the local HTTP check. The equivalent TOML
keys are `collection` and `health_port`. Existing invocations with only
`--health-port` still select loopback. Hostnames and addresses in artifacts
are inventory data. The HTTP check uses the literal address 127.0.0.1.

Point `exclude` in TOML or `--exclude` on the CLI at a newline-separated
file of hosts, domains, and IPv4 ranges to reject explicitly. Exclusions
take precedence over the allowlist. Dev2 records may include a direct
`aliases` array. Include each alias in input and scope. Conflicting or
chained alias mappings fail validation. A shared IP only joins to a host
when that match is unambiguous.

Every report contains deterministic `report.csv` and versioned
`snapshot.json` alongside the JSON and Markdown reports. Compare snapshots
on standard output without a config file:

```sh
python3 -m dev1.runner diff --baseline OLD/report/snapshot.json \
  --candidate NEW/report/snapshot.json
```

For an interrupted or failed artifact run, correct the input and use
`python3 -m dev1.runner run --resume RUN_ID` with the original settings.
`RUN_ID` is the printed directory name under `out_dir`. A checkpoint
reuses stages only when input, output, and referenced script hashes match.
Completed reports stay immutable to resume. Start a new run to compare them.
Use `--quiet` to suppress progress or `--verbose` to show stage activity
on stderr. Machine-readable `check` and `diff` output stays on stdout.

### Roadmap and release checks

- **Short term:** Validate explicit collection settings and exclusion
  precedence, keep artifact readers separate from normalizers and renderers,
  and verify both config profiles and CLI output modes.
- **Local scale and recovery:** Verify canonical identities, alias and
  service deduplication, snapshot diffs, deterministic exports, and
  checkpoint recovery. Stress independent runs and measure stage timings
  before introducing parallelism inside an artifact run.
- **Network boundary:** Keep loopback fault tests isolated and check
  that timeouts and HTTP 429/503 produce actionable diagnostics.
  External collectors, shared external connection pools, and adaptive
  network rate control remain outside this workflow.
