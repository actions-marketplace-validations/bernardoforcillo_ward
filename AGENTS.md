# Instructions for coding agents

Read [`.agents/rename.md`](.agents/rename.md) before making project changes.
Select the relevant role playbook under `.agents/agents/` and follow the
applicable rules under `.agents/rules/`.

## Agent instruction loading

This root `AGENTS.md` is the canonical shared entry point for Claude Code,
GitHub Copilot, and Antigravity. All three support `AGENTS.md` directly, so
keep project-wide instructions here instead of maintaining duplicate
`CLAUDE.md`, `GEMINI.md`, or Copilot instruction files.

Role playbooks and shared rules live under `.agents/`. Antigravity also loads
`.agents/rules/*.md` directly; each rule must have valid YAML frontmatter with
a `trigger`. Use `model_decision` with a concise `description` for
task-specific rules. See the official [Claude Code](https://code.claude.com/docs/en/memory#agents-md),
[GitHub Copilot](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/add-custom-instructions/add-repository-instructions),
and [Antigravity](https://antigravity.google/docs/rules) documentation.

## Project facts

- This repository is a Rust Cargo workspace.
- `crates/cli` contains the `ward` executable and command-line parsing.
- `crates/core` contains reusable application logic.
- Workspace metadata, including version, edition, license, and minimum Rust
  version, is defined in the root `Cargo.toml`.
- The project is licensed under `AGPL-3.0-or-later`.
- Ward is a self-contained Rust SBOM generator and dependency vulnerability
  scanner (OSV, CISA KEV, optional NVD 2.0) supporting EU CRA security
  workflows across 30+ ecosystems, multi-language monorepos (automatic workspace detection, `--dir`/`--exclude`/`--project` scope),
  embedded/IoT/Arduino, compiled binaries, and OCI/Docker images.
- Keep filenames lowercase when practical. Preserve names required by Cargo or
  GitHub conventions, such as `Cargo.toml` and `AGENTS.md`.
- The source repository is `https://github.com/bernardoforcillo/ward`.
- Do not invent a maintainer identity or release destination.

## Change workflow

1. Inspect the relevant files and existing conventions before editing.
2. Make the smallest coherent change that addresses the request.
3. Update directly related documentation and tests.
4. Run the narrowest applicable checks; report any checks that could not run.
5. Summarize changed files and verification results.

Do not commit, push, create tags, publish packages, or publish releases unless
the user explicitly requests that action. Preserve unrelated work in the
workspace.

## Required checks

For Rust code changes, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

For changes affecting packaging or release builds, also run:

```sh
cargo build --locked --release -p ward
```
