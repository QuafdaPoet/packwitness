# Candidate verification

2026-12-11, Rust stable 1.100.1 on Linux x86_64:

- `cargo fmt --all --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked --all-targets` passed (12 unit tests and eight CLI integration tests).
- The Linux release binary matched its own ZIP. A real PE x86_64 distribution ZIP also matched x86_64 and failed a deliberately wrong ARM64 contract, without executing its contents.
- `cargo check --locked --all-targets --target` passed for `x86_64-pc-windows-msvc` and `aarch64-apple-darwin`. This is compile checking, not link, execution, or hosted-CI evidence. The repository Actions page separately reports actual native jobs for Linux x64, Windows x64 and macOS arm64.
- One benchmark run of 30 warm calls: median 1.036 ms, p95 1.322 ms. The release binary was 946,296 bytes; the one-member benchmark archive was 401,818 bytes. The result includes process startup; it isn't a performance guarantee. Reproduce with `scripts/bench.py` as described in the README.
- `cargo audit --deny warnings` found no known findings in the lockfile against RustSec advisory snapshot b6bd079d7ce4e1ea314929f0f34728f9a4bef488. Gitleaks and actionlint reported no findings in the candidate sources and workflow respectively. These checks are not guarantees of safety.
