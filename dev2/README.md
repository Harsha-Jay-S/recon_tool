# Dev2 DNS artifact adapter

The integrated runner accepts saved results from the upstream Dev2 CLI
array and the Python results wrapper at `origin/dev2` revision `8ab5676`.
Each input record contains a host and an array of IPv4 addresses. The
adapter consolidates repeated hosts, deduplicates addresses, and reports
hosts for which no addresses were supplied.

For standalone normalization from the integration checkout, see
`python3 -m dev2.dev2 --help`. The command uses Dev1's scope validation
and reads from the file specified by `--artifact`. The owning Dev2 branch
also contains its existing collection source at the repository root.
