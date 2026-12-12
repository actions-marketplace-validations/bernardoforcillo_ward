---
trigger: model_decision
description: Rust workspace structure, compatibility, and implementation conventions.
---

# Rust and workspace rules

- Use the root `Cargo.toml` as the source of truth for workspace metadata.
- Workspace members inherit version, edition, license, and Rust version from
  `[workspace.package]`.
- Put command-line parsing and terminal interaction in `crates/cli`; keep
  reusable application behavior in `crates/core`.
- Declare shared dependency versions in `[workspace.dependencies]` and inherit
  them in member crates where practical.
- Keep the declared minimum Rust version accurate; do not use APIs newer than
  that minimum without deliberately updating it and documenting the change.
- Prefer explicit `Result`-based error propagation for fallible operations.
  Avoid unnecessary `unwrap`, `expect`, panic-based control flow, and silent
  fallback behavior in production paths.
- Avoid `unsafe` unless a concrete requirement cannot be met safely; document
  its invariants and test the boundary.
- Document public APIs and keep names and module boundaries descriptive.
- Add dependencies only when they materially simplify or improve the requested
  behavior.
