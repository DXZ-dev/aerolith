# Contributing
- `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` must pass.
- One concern per change; tests accompany behaviour changes.
- Never add fake data to the UI or API. Unimplemented features must say so.
- Commits: imperative subject (`dns-engine: add TCP listener`).
- Update DEVELOPMENT_STATUS.md and CHANGELOG.md when a milestone lands.
