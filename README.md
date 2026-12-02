# recon_tool

Turn saved DNS, service, URL, and JavaScript results into reports you can compare.
The tool runs offline by default. Its only network option checks an HTTP service on `127.0.0.1`.

## Try it in a minute

On Linux, use Git and Python 3.11 or newer. Clone the repo and run this sample.

```sh
git clone https://github.com/Harsha-Jay-S/recon_tool.git
cd recon_tool
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
demo=$(mktemp -d)
mkdir "$demo/artifacts"
printf 'app.example.test\n' > "$demo/targets.txt"
cp "$demo/targets.txt" "$demo/scope.txt"
printf '[{"host":"app.example.test","ips":["192.0.2.8"]}]\n' > "$demo/artifacts/passive-results.json"
printf '[]\n' > "$demo/artifacts/active-results.json"
printf '[{"host":"app.example.test","urls":["/health"]}]\n' > "$demo/artifacts/api-findings.json"

recon run --in "$demo/targets.txt" --scope "$demo/scope.txt" \
  --mode audit --artifacts "$demo/artifacts" --out-dir "$demo/out"
cat "$demo"/out/run-*/report/report.txt
```

Expect one host, zero ports, and one URL. The command prints the path to the new run.

## Choose audit or CTF mode

Set up your config and saved exports as shown below. Use audit for routine reviews and CTF for saved lab findings.

```sh
recon --audit scope.txt
recon --ctf scope.txt --profile ctf
```

| Mode | When to use it |
| --- | --- |
| `audit` | Review saved inventory and service results. Imported service records must have empty `dirs` arrays. |
| `ctf` | Review saved lab results that include directory findings. A record with `dirs` still needs an HTTP observation. |

Both modes read your targets, scope, and exclusions first. They then import DNS and service records and analyze saved URLs and scripts. The tool joins the findings and writes reports and a snapshot under `out_dir`.

Both shortcuts process saved data. Neither starts a live scan.
The `ctf` profile defaults to text reports and tool summaries. Stage and tool overrides still apply.
`--ctf` sets mode and scope for one run. `--profile ctf` loads the named settings.
Use `--overwrite` with `report` or `merge` to replace report files. None of these commands edits the config. Use `recon check` to validate inputs or `recon diff` to compare finished runs.

## Run your own exports

Copy the sample config into your project folder. Put your exports in `artifacts/`, then check and run it.

```sh
cp recon.example.toml recon.toml
# Create targets.txt and scope.txt, and update the paths in recon.toml if needed.
recon check --config recon.toml --profile local
recon run --config recon.toml --profile local
```

| Stage | Files it reads |
| --- | --- |
| Passive recon | `passive-results.json` or `passive-results.jsonl`, `subfinder.txt`, `subfinder.jsonl`, `amass.txt`, `amass.jsonl`, `dns.json`, `dns.jsonl` |
| Active recon results | `active-results.json` or `active-results.jsonl`, `nmap.xml`, `httpx.jsonl` |
| API and JavaScript analysis | `api-findings.json` or `api-findings.jsonl` |

Supply at least one passive and one active results file. Use an empty JSON array for a required stage with no results.
The API export is optional. Supply URLs or scripts whenever you have them.
Without an API export, recon checks the saved service results.
It marks API coverage unavailable if HTTP was observed, and not applicable to the supplied data otherwise.
The reason appears in the run manifest. Invalid or out-of-scope API exports still fail.
You can combine tool exports with the stage file. Choose one JSON or JSONL file per stage.
Older input names still work, including `dns-results.json`, `services.json`, and `endpoints.json`.
The numbered `dev2.json` through `dev4.json` names still work too.

- **DNS and discovery:** Use `host` and `ips`. A JSON array or `{"results": [...]}` works. Unresolved hosts appear in the manifest.
  Discovery JSONL uses `host` or `name`. DNS exports use `name`, `type`, and `value`.
  Supported DNS types are A, AAAA, CNAME, MX, TXT, and NS.
  Explicit `aliases` must be in scope and in the target list. The tool rejects conflicting or chained aliases.
- **Services and HTTP:** See the [service records](schemas/dev3.json). Use empty `dirs` in audit mode.
  Nmap imports open ports and accepts the plain `<!DOCTYPE nmaprun>` declaration.
  It rejects external DTDs and entity declarations.
  The httpx reader keeps paths, status, TLS metadata when present, and selected headers.
  Query values are dropped. The tool does not visit imported URLs.
  Use `banner_base64` for binary banners. The decoder replaces invalid UTF-8 and control characters.
- **URLs and scripts:** Use `host` and optional `urls` or `scripts` arrays.
  Script paths must stay inside the artifact folder. The tool reads quoted paths and parameter names.
  It drops query values and records generic secret hints.

The cap is 16 MiB per stage, 2 MiB per script, and 4,096 bytes per banner.
IPv4 and IPv6 addresses are normalized. IP-only services join a named host only when the match is clear.
TCP IDs match older snapshots. Other service IDs include the transport.

## Set scope and limits

List targets and allowed hosts, domains, IP addresses, or CIDRs in separate files.
Pass `--exclude` to block entries from an extra file.

```sh
recon check --config recon.toml --exclude exclude.txt
recon check --config recon.toml --stream-targets
```

Exclusions win in both `audit` and `ctf`. Each artifact host must be in the target list and in scope.
Both files support `#` comments. The scope and exclusion files accept IDNs and wildcards.
For example, `*.example.test` matches subdomains of `example.test`.

`--stream-targets` counts target entries, including duplicates. It reads no artifacts and makes no network requests.
Normal runs default to 100,000 distinct targets. Change that with `--max-targets` or TOML `max_targets`.
Ordinary runs have been tested with 10,000 host observations. Merge, diff, and export still hold findings in memory.
The target limit does not set a RAM budget.

## Check a local HTTP service

Add `127.0.0.1` to your target and scope files. Then point the check at a running local service.

```sh
recon run --config recon.toml --collection loopback --health-port 8080
```

The check requests `/`, requires HTTP 2xx, and rejects redirects. It retries timeouts and HTTP 429 or 503 twice by default.
Retry delays have jitter and a five-second ceiling. Use `--health-retries 0` for one request.
`--health-port` alone also selects loopback. Set `--collection artifact` for offline processing.

## Read saved exports in parallel

Stages still finish in order. Within a stage, recon can read several saved exports at once.
Audit uses two workers and CTF uses four by default. Set `import_workers` in TOML or override it once:

```sh
recon --ctf scope.txt --import-workers 1
```

Use 1 to 8 workers. A worker reads a saved file. It does not start a tool or send network requests.
The run's `tools/` folder has one summary per imported file. The default is text, such as `nmap.txt`.
The manifest lists each original filename and hash.

## Set formats for a project

Keep `recon.toml`, `targets.txt`, `scope.txt`, and `artifacts/` in the same folder.
Each run gets a fresh `out/run-…/` folder with its own stage files, tools, and reports.

```toml
[defaults]
artifacts = "artifacts"
out_dir = "out"
output_format = "text"       # What the final report prints
tool_output_format = "text"  # What saved tool summaries use

# Active recon results
[stages.active_recon]
import_workers = 4
output_format = "text"

[stages.active_recon.tools.nmap]
output_format = "csv"        # Save tools/nmap.csv
```

Tool summaries support `text`, `json`, and `csv`. The tool setting wins over the
stage setting, then the project default. An unsupported format gives a warning
and falls back to the next supported setting, or text. The run still finishes,
and the warning appears in `run-meta.json`. XML can be an input even though
the tool cannot write XML summaries.

Use the same sections under `stages.passive_recon` or `stages.api_analysis`.
Use the tool's name as the final section, such as `httpx`, `subfinder`, or
`api-findings` for the combined API input. Stage worker counts override the
mode default. An explicit `--import-workers N` sets the count for every stage.

Set `read_retries = 1` in a tool section to retry one temporary export read error.
The default is 0, and the maximum is 2. Recon records the number of attempts by filename.
It does not retry missing files, permission errors, or invalid data.
Loopback HTTP retries use `--health-retries` instead.

## Read reports and compare runs

The run contains `passive-results.json`, `active-results.json`, and `api-findings.json`.
The terminal shows up to 20 hosts after a run. Open `report/report.txt` for the full host list.
Use the file to see each host's addresses, saved services, HTTP statuses, and URLs.
Compare two saved snapshots with `diff`. No config file is needed for the comparison.

```sh
recon diff --baseline OLD/report/snapshot.json \
  --candidate NEW/report/snapshot.json --diff-format markdown --expiry-days 30
```

Replace `OLD` and `NEW` with run paths. JSON is the default. Use `--diff-format text` for the terminal.
Diffs show added, removed, and changed findings. They flag new services, DNS or IP changes, and certificate expiry.
Expiry checks use supplied dates with time zones.

Choose what `run` or `report` prints with `--output-format text|json|markdown|csv`. Text is the default.

```sh
recon --audit scope.txt --output-format json > findings.json
```

JSON, CSV, and Markdown print just the report to stdout. Run paths and notes go to stderr.
The full report bundle is written in every format. Use `--quiet` to skip printing it.

| File | What it contains |
| --- | --- |
| `report.txt` | Full host-by-host report for the terminal |
| `report.md` | Counts you can share |
| `report.json` | Findings and original source records |
| `report.csv` | Finding rows with spreadsheet formula prefixes escaped |
| `snapshot.json` | Versioned finding IDs for comparisons |
| `run-meta.json` | File hashes, stage status, counts, and diagnostics |

Keep detailed reports local when source fields contain private data. Share the summary when counts are enough.

Rebuild a report from the processed stage files in a run directory:

```sh
recon report --config recon.toml --out-dir out/run-EXAMPLE --overwrite
# Omit --overwrite if the destination has no report files yet.
recon merge --in ./out/run-EXAMPLE --out ./report --overwrite
```

The merger lists invalid rows in the manifest. Missing files or malformed JSON stop the merge and preserve the previous report.
It writes the manifest last. Use the hashes there to check the exported files.
Both report commands also read older run folders. The new processed filename wins if both names exist.
`--overwrite` only replaces report files. It leaves stage files, tool summaries,
checkpoints, and any other documents in the report folder alone.

New manifests use `report_format_version: 2`. JSON stage keys use
`passive_recon`, `active_recon`, `api_analysis`, and `report` where applicable.
Input hashes keep the original filenames.

## Resume a failed run

Fix the input that failed. Use the same config and the run directory name shown on stdout.

```sh
recon run --config recon.toml --resume run-EXAMPLE --verbose
```

Resume reuses completed artifact stages when their contract, scope, settings, and file hashes match.
Use `--strict-hash` to include parser source hashes. Referenced script hashes always apply.
Completed runs and loopback runs cannot be resumed. Start a fresh run if you have a version-1 checkpoint.
Version-2 checkpoints reuse verified output under the new filenames. Stages with changed hashes run again.
Existing snapshots still work with `diff`.

Use `--quiet` to hide progress and the terminal preview. It still writes `report.txt`. Use `--verbose` to see stage activity on stderr.
`check` and JSON `diff` keep their results on stdout.

| Exit code | Meaning |
| --- | --- |
| `0` | Command succeeded |
| `1` | A run stage failed. Check stderr and `failure.json`. |
| `2` | Invalid arguments, config, scope, or required files |
| `130` / `143` | SIGINT / SIGTERM. The current stage finishes and saves its checkpoint. |

## Look up flags and config keys

Run `recon --help` or open the [man page](man/recon-tool.1) with `man -l man/recon-tool.1`.
The installed command works from any folder with your inputs and config.

The tool reads `./recon.toml` by default. Use `--config PATH` for another file.
Settings apply in this order: built-in defaults, `[defaults]`, the selected profile, then CLI flags.
Set `default_profile` or pass `--profile NAME`. A flag changes just the current run.
For example, `recon --ctf scope.txt --max-targets 500` overrides the target limit. TOML paths are relative to the file. CLI paths are relative to your shell.

| TOML key | CLI flag |
| --- | --- |
| `input`, `scope`, `out_dir` | `--in`, `--scope`, `--out-dir` |
| `mode`, `artifacts`, `exclude` | `--mode`, `--artifacts`, `--exclude` |
| `collection`, `health_port`, `health_retries` | `--collection`, `--health-port`, `--health-retries` |
| `max_targets`, `import_workers` | `--max-targets`, `--import-workers` |
| `output_format` | `--output-format` |
| `tool_output_format` | Set it in TOML for saved tool summaries |

For a flag-only `check` or `run`, pass `--in`, `--scope`, `--mode`, `--out-dir`, and `--artifacts`.
For the standalone DNS and script commands, run the help below. Both take `--in`, `--scope`, `--mode`, `--artifact`, and `--out`.

```sh
recon dns --help
recon analyze --help
recon merge --help
```

## File structure

Start with `recon --help` to use the tool. Use this map when you need to change it.

```text
recon_tool/
├── .github/                   GitHub settings
│   └── workflows/             Automated checks
│       └── ci.yml             Tests Python 3.11–3.14 and checks the man page
├── .gitignore                 Keeps local config, builds, and reports out of Git
├── README.md                  Setup, commands, and project map
├── pyproject.toml             Builds the package and installs the recon command
├── recon.example.toml         Starter config with input, scope, and output paths
├── scope.example.txt          Sample allowlist
├── dev1/                      Wires the workflow together
│   ├── cli.py                 Routes public recon commands
│   ├── runner.py              Reads config and checks targets and scope
│   ├── collectors.py          Finds and reads saved input files
│   ├── importers.py           Reads Nmap, httpx, discovery, and DNS exports
│   ├── pipeline.py            Runs stages and hands results to reporting
│   ├── loopback.py            Checks a local HTTP service and handles retries
│   ├── checkpoint.py          Saves progress and checks hashes before resume
│   ├── shutdown.py            Handles SIGINT and SIGTERM at stage boundaries
│   └── stages.py              Defines the public stage and file names
├── dev2/                      Cleans saved DNS and discovery results
│   └── dev2.py                Normalizes hosts, addresses, and aliases
├── dev3/                      Validates scope and saved service results
│   ├── artifacts.py           Checks service fields and cleans banners
│   ├── parsers.py             Reads saved text and JSON tool output
│   └── scope.py               Matches hosts and IPs against scope entries
├── dev4/                      Analyzes saved URLs and JavaScript
│   ├── dev4.py                Connects script analysis to the CLI
│   └── analysis.py            Extracts paths, parameter names, and secret hints
├── dev5/                      Builds reports and compares runs
│   ├── merge.py               Joins findings and writes report files
│   ├── render.py              Cleans text for terminal and Markdown output
│   └── snapshot.py            Builds stable finding IDs and classifies changes
├── man/                       Command reference
│   └── recon-tool.1           Shows flags, config, formats, and exit codes
├── schemas/                   Example JSON for each stage, the report, and the manifest
└── tests/                     Checks stage rules, imports, full runs, and recovery
```

The `dev1` through `dev5` README files explain each module's role. Users run `recon` for every command.

## What's Different from the CSC Repo

This table uses the CSC Dev3 checkout we reviewed at `f464d5b`. Use it to compare that baseline with this release.

| Area | Reviewed CSC Dev3 baseline | This repo |
| --- | --- | --- |
| Modes | Dev3 had separate audit and CTF scan settings | Both modes process saved results. Audit rejects directory findings. An optional HTTP check stays on loopback. |
| Multi-tool imports | Dev3 parsed output from its own tool chain | One run can combine saved Nmap XML, httpx JSONL, subfinder, amass, DNS, URLs, and scripts |
| IPv4 and IPv6 | The v1 scope and output rules used IPv4 | Targets, CIDRs, DNS records, and service addresses support both |
| Scope guardrails | Audit stopped on out-of-scope targets. CTF could warn and continue. | Both modes enforce the allowlist. Exclusions win, and each imported host must be in the target list. |
| Snapshot diffs | The reporting plan described a combined report | `recon diff` compares versioned snapshots and flags new services, address changes, removals, and certificate expiry |
| Output sanitization | Dev3 produced service JSON | CSV escapes formula prefixes. Text and Markdown diff views clean control characters and table delimiters. |
| Checkpoint recovery | The reviewed tree had no run-level resume command | Artifact runs can resume from verified stage checkpoints after a failure or signal |
| Tests | The reviewed tree had no tracked automated suite | Tests cover imports, scope, IPv6, output, recovery, and loopback. CI targets Python 3.11–3.14. |

## Run the tests

Run the suite from the checkout. It uses saved samples and starts a temporary loopback HTTP server.

```sh
python3 -m unittest discover -s tests -v
```
