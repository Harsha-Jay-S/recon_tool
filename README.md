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
printf '[{"host":"app.example.test","ips":["192.0.2.8"]}]\n' > "$demo/artifacts/dns-results.json"
printf '[]\n' > "$demo/artifacts/services.json"
printf '[{"host":"app.example.test","urls":["/health"]}]\n' > "$demo/artifacts/endpoints.json"

recon run --in "$demo/targets.txt" --scope "$demo/scope.txt" \
  --mode audit --artifacts "$demo/artifacts" --out-dir "$demo/out"
cat "$demo"/out/run-*/report/report.md
```

Expect one host, zero ports, and one URL. The command prints the path to the new run.

## Use a mode shortcut

Set up your config and saved exports as shown below. Then run:

```sh
recon --ctf scope.txt
recon --audit scope.txt
```

Each shortcut starts a run and sets its mode and scope file. Other paths come from `recon.toml` or CLI flags.
These shortcuts process saved data. They do not launch a live scan.
Use `recon check`, `recon run`, `recon report`, or `recon diff` for the full commands.

## Run your own exports

Copy the sample config and set `artifacts = "artifacts"` under `[profiles.local]`.
Put your exports in that folder. Then check the input and run it.

```sh
cp recon.example.toml recon.toml
# Edit recon.toml and create your targets.txt and scope.txt files.
recon check --config recon.toml --profile local
recon run --config recon.toml --profile local
```

| Stage | Files it reads |
| --- | --- |
| DNS and discovery | `dns-results.json` or `dns-results.jsonl`, `subfinder.txt`, `subfinder.jsonl`, `amass.txt`, `amass.jsonl`, `dns.json`, `dns.jsonl` |
| Services and HTTP | `services.json` or `services.jsonl`, `nmap.xml`, `httpx.jsonl` |
| URLs and scripts | `endpoints.json` or `endpoints.jsonl` |

Supply at least one file per stage. Use an empty JSON array when a stage has no results.
You can combine tool exports with the stage file. Choose one JSON or JSONL file per stage.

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

## Read reports and compare runs

Open the run's `report/` folder. Compare two saved snapshots with `diff`. No config file is needed for the comparison.

```sh
recon diff --baseline OLD/report/snapshot.json \
  --candidate NEW/report/snapshot.json --diff-format markdown --expiry-days 30
```

Replace `OLD` and `NEW` with run paths. JSON is the default. Use `--diff-format text` for the terminal.
Diffs show added, removed, and changed findings. They flag new services, DNS or IP changes, and certificate expiry.
Expiry checks use supplied dates with time zones.

| File | What it contains |
| --- | --- |
| `report.md` | Counts you can share |
| `report.json` | Findings and original source records |
| `report.csv` | Finding rows with spreadsheet formula prefixes escaped |
| `snapshot.json` | Versioned finding IDs for comparisons |
| `run-meta.json` | File hashes, stage status, counts, and diagnostics |

Keep detailed reports local when source fields contain private data. Share the summary when counts are enough.

Rebuild a report from the processed stage files in a run directory:

```sh
recon report --config recon.toml --out-dir out/run-EXAMPLE
# Or call the merger directly with any processed stage directory.
recon merge --in ./out/run-EXAMPLE --out ./report
```

The merger lists invalid rows in the manifest. Missing files or malformed JSON stop the merge and preserve the previous report.
It writes the manifest last. Use the hashes there to check the exported files.

## Resume a failed run

Fix the input that failed. Use the same config and the run directory name shown on stdout.

```sh
recon run --config recon.toml --resume run-EXAMPLE --verbose
```

Resume reuses completed artifact stages when their contract, scope, settings, and file hashes match.
Use `--strict-hash` to include parser source hashes. Referenced script hashes always apply.
Completed runs and loopback runs cannot be resumed. Start a fresh run if you have a version-1 checkpoint.
Existing snapshots still work with `diff`.

Use `--quiet` to hide progress or `--verbose` to see stage activity on stderr.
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
Set `default_profile` or pass `--profile NAME`. TOML paths are relative to the file. CLI paths are relative to your shell.

| TOML key | CLI flag |
| --- | --- |
| `input`, `scope`, `out_dir` | `--in`, `--scope`, `--out-dir` |
| `mode`, `artifacts`, `exclude` | `--mode`, `--artifacts`, `--exclude` |
| `collection`, `health_port`, `health_retries` | `--collection`, `--health-port`, `--health-retries` |
| `max_targets` | `--max-targets` |

For a flag-only `check` or `run`, pass `--in`, `--scope`, `--mode`, `--out-dir`, and `--artifacts`.
For the standalone DNS and script commands, run the help below. Both take `--in`, `--scope`, `--mode`, `--artifact`, and `--out`.

```sh
recon dns --help
recon analyze --help
recon merge --help
```

## Run the tests

Run the suite from the checkout. It uses saved samples and starts a temporary loopback HTTP server.

```sh
python3 -m unittest discover -s tests -v
```
