PackWitness 0.1.2 can reject undeclared files in a release staging directory.
Enable the check with `packwitness check --strict-inventory release.tsv dist/`
or set `strict-inventory: 'true'` on the composite GitHub Action.

Use `--companion=SHA256SUMS.txt` (or the Action's newline-separated
`companions` input) to require a companion file without inspecting it.
The inventory check does not verify checksum contents, signatures, or
provenance. Existing CLI and Action calls retain their default behavior.

Prebuilt packages are available for Linux x64, Windows x64, and macOS ARM64.
