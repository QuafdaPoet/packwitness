# Changelog

## Unreleased

## 0.1.2

- Opt in to exact top-level staging inventory checks in the CLI and composite Action, including explicit presence-only companion files.

## 0.1.1

- Check two-slice x86_64 + aarch64 universal Mach-O, including exact slice ranges and inner headers.

## 0.1.0

- Add a composite GitHub Action that checks staged assets.
- Check an explicit list of raw binary files or exact members of ZIP and tar.gz archives.
- Compare executable image header format and CPU for ELF64, PE32+ and thin Mach-O.
- Report missing, unsupported and mismatched inputs without extracting or executing assets.
- Emit a single versioned report with `check --json`, without changing exit codes.
