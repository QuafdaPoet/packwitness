PackWitness is a release artifact verification CLI. It helps stop a release
when the expected archive member is missing or contains a binary for the
wrong CPU or format.

- Check x86_64 and aarch64 PE32+, ELF64 and thin Mach-O headers.
- Check a raw file, an ordinary ZIP member or a TAR.GZ member by exact path.
- Use a trusted TSV release contract in your CI; the command exits nonzero on failure.
- Use versioned JSON output or the optional composite GitHub Action in your CI.

Download the ZIP for Linux x64, Windows x64 or macOS arm64. Compare it against
`SHA256SUMS.txt`, then see the README for a sample release contract. PackWitness
does not validate signatures, provenance, ABI or the safety of extracting
the archive. It does not run your artifact.
