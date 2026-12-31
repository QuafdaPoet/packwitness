# PackWitness

**Release artifact verification: catch the wrong binary before publishing the right-looking archive.** PackWitness checks the CPU architecture and executable format of the exact file inside your finished ZIP or tar.gz. It reads local bytes; it never extracts a file, runs a payload or contacts an API.

From the [recorded demo](docs/demo.cast):

```text
PASS ("tool-x86_64.zip", Some("tool")): elf x86_64
FAIL ("tool-aarch64.zip", Some("tool")): expected elf aarch64, detected elf ["x86_64"]
```

A checksum can faithfully identify an ARM64-labelled ZIP containing an x64 executable. PackWitness rejects it if you ask for ARM64. See the [OpenCode incident](https://github.com/anomalyco/opencode/issues/16813) for a real example of an architecture mismatch inside a distribution package; PackWitness does not currently inspect AppImage containers.

## Quick start

[Download a prebuilt ZIP](https://github.com/QuafdaPoet/packwitness/releases/latest) for Windows x64, Linux x64, or macOS ARM64. Verify it against `SHA256SUMS.txt` from the same release, then unpack it. Use the executable by path if it isn't on your `PATH` (for example, `./packwitness` or `.\packwitness.exe` on Windows).

To build from source instead, clone the repository and run with current stable Rust:

```sh
cargo install --locked --path .
```

Write a UTF-8, tab-separated `release.tsv`:

```tsv
asset	member	format	architecture
tool-linux-x64.tar.gz	tool	elf	x86_64
tool-windows-arm64.zip	tool.exe	pe	aarch64
tool-macos-arm64.tar.gz	tool	mach-o	aarch64
tool-macos-universal.zip	tool	mach-o	x86_64+aarch64
```

Place finished archives in `dist/`. Run this in the collecting job, after uploading and downloading all the matrix artifacts but **before** publishing:

```sh
packwitness check release.tsv dist/
```

A row may select a raw file with `-` in the member column. Archive names are basenames; member paths match exact case and bytes. Create tarballs with named paths, e.g. `tar -C staging -czf dist/tool.tar.gz tool`, not `tar -C staging -czf dist/tool.tar.gz .` (the latter creates `./tool`). For Python’s `tarfile`, choose `USTAR_FORMAT` explicitly; its default may emit PAX headers. Exit codes: **0** all declared rows matched; **1** a row is missing, unsupported or mismatched; **2** invalid invocation or manifest.

## Strict staging inventory

Use this opt-in check before uploading a whole staging directory:

```sh
packwitness check --strict-inventory --companion=SHA256SUMS.txt release.tsv dist/
```

The top level must contain exactly the declared asset basenames plus any
required `--companion=NAME` files (repeat for additional names). Multiple
member rules for one archive count once. Names are compared exactly, and
directories, symlinks, missing entries and extras fail. Files are not followed
or read by the inventory scan; it does not verify the contents of companions.
Keep the trusted TSV outside the staging directory. The scan is limited to
1,024 entries and fails closed if it cannot complete.

The example below enables strict inventory in the composite Action.

Strict JSON reports add an `inventory` object with `status`, `expected` (the
number of unique expected names), and `errors` (each with `code`, `message`
and `name`, or a null name for scan-wide errors). Row counts remain binary
checks only; an inventory failure gives overall `fail` and exit 1 even if
every binary row passed. A declaration with duplicate companion names or
inconsistent asset casing is an `invalid_inventory` invocation error (exit 2).

## GitHub Actions

The optional composite action builds PackWitness from its pinned source and
checks staged assets. Use it in the collector job after acquiring the assets,
before publishing. Your runner needs Bash (Git Bash on Windows), a trusted
`rustup` with current stable already installed, a native linker, and access to
the locked Cargo dependencies. The action does not download your release
assets, require a GitHub token, or execute an inspected binary.

```yaml
permissions:
  contents: read

# In the collecting job's steps, after staging the finished archives:
steps:
  - name: Check finished artifacts
    uses: QuafdaPoet/packwitness@c18e5d226c3f06771f345cc04e8d81e5bafc8805 # v0.1.2
    with:
      manifest: release.tsv
      asset-directory: dist
      strict-inventory: 'true'
```

If you seal the staging directory before this step, list required non-binary
files in the newline-separated `companions` input, such as
`companions: SHA256SUMS.txt`. That checks their presence, not their contents.
Omit `strict-inventory` to check declared binaries without rejecting extras.

When upgrading the action, pin the full commit SHA you reviewed. Use a
trusted manifest, not one copied from the archive. Both paths may be absolute
or relative to the caller workspace. The action builds in a fresh directory
under the separate runner temp area, with a fresh Cargo home. It rejects
Cargo config files in the build directory and its ancestors rather than
silently loading those settings. It is not a sandbox for untrusted runners,
toolchains, job environment variables, or workflows.

### Using a Rust release packager

The [interoperability smoke workflow](.github/workflows/rust-packager-smoke.yml)
shows a no-upload trial with [taiki-e/upload-rust-binary-action](https://github.com/taiki-e/upload-rust-binary-action):
build one Linux x64 CLI using `dry-run: 'true'`, stage the produced TAR.GZ,
and verify its expected member and architecture. The workflow also checks
that changing only the expected CPU to ARM64 rejects the unchanged archive.

For a production gate, separate packaging from publishing. Verify the exact
staged bytes and upload those same bytes only on success. Do not put a
pre-publish check after an action that has already uploaded its assets, or
rebuild the package after verification.

### Checking native npm packages

A native Node.js addon (`.node`) is also a binary. PackWitness can inspect
ordinary gzip TAR packages (including `.tgz` files from `npm pack`) without
installing the package or loading its addon. In a release job, stage the
finished tarballs, declare the exact addon member for each intended CPU, and
gate publication on a successful check.

For example, the following manifest matches the published Linux packages
of [SWC 1.16.32](https://www.npmjs.com/package/@swc/core/v/1.16.32):

```tsv
asset	member	format	architecture
core-linux-x64-gnu-1.16.32.tgz	package/swc.linux-x64-gnu.node	elf	x86_64
core-linux-arm64-gnu-1.16.32.tgz	package/swc.linux-arm64-gnu.node	elf	aarch64
```

```sh
packwitness check --strict-inventory --json release.tsv dist/
```

Both official tarballs passed with PackWitness v0.1.2; changing only the
first expected CPU to ARM64 failed with `header_mismatch`. This was an
independent read-only test, not a SWC defect or integration. For your own
packages, publish the same checked tarball, not a subsequent repack of the
source directory. Keep the manifest outside `dist/`.

This checks the selected ELF header, not Node ABI, libc compatibility,
`package.json` platform declarations, or registry provenance. Packages
using unsupported TAR extensions or exceeding the archive budgets fail
closed; large native packages may exceed the 256 MiB expanded TAR limit.

## Machine-readable output

```sh
packwitness check --json release.tsv dist/
```

For a check in JSON mode, stdout contains one JSON document (with a trailing
newline), including when a rule fails or the manifest cannot be read. The exit
codes stay the same. In schema version 1:

- `outcome` is `"pass"` (0), `"fail"` (1), or `"error"` (2). An `"error"`
  means no rules were checked.
- `summary` contains integer counts `total`, `passed`, and `failed`.
- `results` follows manifest order. Each row has `asset`, `member` (null for a
  raw file), `status` (`"pass"` or `"fail"`), and `expected` with `format`
  and `architecture`. `actual` contains `format` and `architectures` if a
  header was recognized, including mismatches, or null otherwise.
- Each row's `error` and the document's top-level `error` are null or an
  object with `code` and `message`. Branch on `code`, not diagnostic text.
  Row codes are `header_mismatch`, `inspection_failed`, `asset_not_found`,
  `asset_not_regular_file`, and `asset_unreadable`. Top-level codes are
  `invalid_invocation`, `invalid_manifest`, `invalid_asset_directory`, and `invalid_inventory` (strict mode only).

If stdout itself fails (for example a closed pipe), PackWitness cannot promise
a complete JSON document. Human output is unchanged when neither option is enabled.

## What this checks, and what it doesn't

For an [Apple universal binary](https://developer.apple.com/documentation/apple-silicon/building-a-universal-macos-binary), use `mach-o` and `x86_64+aarch64`. The check requires exactly these two CPU families and inspects both inner headers. A thin binary fails that contract, and a universal binary fails a single-architecture contract. The declared slice ranges must fit within the first 32 MiB of the member. This does not validate code signing, loader compatibility or behavior.

- Formats supported: 64-bit ELF, PE32+ and Mach-O, each on x86_64 and aarch64. The check recognizes supported headers. It cannot tell Linux ELF from another OS in general, glibc from musl, minimum OS version, library compatibility, or whether a binary runs.
- Archives supported: ordinary single-disk ZIP with stored or deflated members, and gzip-compressed TAR with ordinary canonical relative member names. ZIP64, split archives, GNU/PAX extension records and nested archives are not supported.
- Missing declared rows, ambiguous selected members, non-regular selected files, unsupported inputs and budget overruns fail. Unlisted files are not checked unless you opt into [strict inventory](#strict-staging-inventory). This is not archive-integrity verification: it does not checksum all payload bytes or prove a package is safe to extract. Keep the manifest trusted and the staging directory immutable during a check.
- Build/release orchestrators like [DSR](https://github.com/Dicklesworthstone/doodlestein_self_releaser) validate binaries as part of a broader release flow. [ReleaseGuard](https://github.com/zhaoryder/releaseguard) is adjacent release linting. PackWitness focuses on a local explicit contract for **finished archive members**, without rebuilding or hosting credentials. Use [release attestations](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity) separately for provenance and a native smoke test for runtime checks.

## Reproduce the benchmark

```sh
cargo build --locked --release
python scripts/bench.py target/release/packwitness --runs 30
```

The script ZIPs the built checker and reports warmed wall-clock command latency, including process startup and compressed header read. It prints the tested executable checksum and archive size. It is not a cross-platform throughput benchmark.

## Project links

See [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md) and the [changelog](CHANGELOG.md).
