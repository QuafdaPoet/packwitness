# Contributing

Open an issue with the format, packaging tool, and a minimal reproducible fixture. Never attach a proprietary binary or credential. Do not add dependencies for convenience alone; justify their maintenance, resource limits and license.

Run `cargo fmt --all --check`, `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked --all-targets`. Tests should include a valid control and show that a missing or mislabeled asset cannot pass. Keep fixtures synthetic or generated from code in the repository. For releases use the platform jobs and inspect the actual packaged bytes, not just build outputs.
