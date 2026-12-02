# Try the shared config

Run this from an installed checkout. The sample reads saved exports.

```sh
recon check --config examples/team-handoff/recon.example.toml
recon run --config examples/team-handoff/recon.example.toml --profile audit
```

Expect one host, no saved services, and one URL. The API summary also lists
the script's `/api/items` path. The run is written under this example's `out/`.

| Owner | Handoff |
| --- | --- |
| Dev2 | Write `passive-results.json` or `passive-results.jsonl`. Each record has `host` and an `ips` array. The old `dev2.json` and `dns-results.json` names still work. |
| Dev4 | Write `api-findings.json` or `api-findings.jsonl`. Records have `host` and optional `urls` and `scripts` arrays. Script paths are relative to the artifacts directory. The old `dev4.json` and `endpoints.json` names still work. |

Every reported host must be in the target list and scope. Use one naming form per stage.
The runner validates scope before reading the exports. Mode and scope flags can override TOML for a single run.
Use `--import-workers 1` to read one source at a time while debugging.
