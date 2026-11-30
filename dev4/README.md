# Dev4 URL and JavaScript artifact analyzer

The integrated runner accepts a JSON array of records with a host and
optional `urls` and `scripts` arrays. Script paths are relative to the
artifact file's directory and must resolve inside it. Scripts are read as
UTF-8 and analyzed without executing them.

The output contains URL paths, quoted JavaScript endpoint references,
query parameter names, and generic hints for possible secret assignments.
For standalone analysis from the integration checkout, see
`python3 -m dev4.dev4 --help`. The command uses Dev1's scope validation.
