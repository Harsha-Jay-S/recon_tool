# Dev5 reporting

In the integrated checkout, run
`python3 -m dev5.merge --in ./out --out ./report` to combine saved module
outputs. The merger validates records, joins hosts and unambiguous IPv4
matches, and publishes `report.json`, `report.md`, and `run-meta.json`.
It uses Dev3's shared service schema validation from the integration tree.

Review manifest diagnostics for rejected rows or ambiguous joins. Markdown
shows aggregate counts, and detailed records stay in the JSON report.
