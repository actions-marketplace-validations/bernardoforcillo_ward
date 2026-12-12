# Contributing

Contributions are welcome. For substantial changes, open an issue first to
discuss the proposed approach.

## Development setup

Install Rust using [rustup](https://rustup.rs/). The repository's
`rust-toolchain.toml` selects the stable toolchain and the required components.

## Adding a new language or lockfile parser

Each language/ecosystem has its own atomic module under
`crates/core/src/sbom/native/`:

1. Create `crates/core/src/sbom/native/<language>.rs` implementing
   `LockfileParser` (`ecosystem`, `matches`, `parse`).
2. Register the parser in `crates/core/src/sbom/native/mod.rs` and (if relevant
   for monorepos) in `crates/core/src/workspace/discover.rs`.
3. Add a focused unit test in `crates/core/tests/core_tests.rs`.

## Checks

Run these commands from the workspace root:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Keep pull requests focused, describe user-visible changes, and add or update
tests when behavior changes. All contributions are distributed under the
project license, AGPL-3.0-or-later.
