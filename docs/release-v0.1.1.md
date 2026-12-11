PackWitness 0.1.1 verifies macOS universal binaries. Use `mach-o` and
`x86_64+aarch64` in your release contract to require both architectures.
PackWitness checks each inner header rather than trusting the universal
table; a thin substitute fails. Single-architecture contracts and JSON
schema version 1 remain supported.

Prebuilt packages are available for Linux x64, Windows x64, and macOS ARM64.
The new check is not code-signing, provenance, or runtime verification.
