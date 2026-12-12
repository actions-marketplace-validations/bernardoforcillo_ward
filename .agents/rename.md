# Agent playbooks

These files are portable instructions for people and coding agents working on
this repository. `AGENTS.md` is the project-wide entry point; the role files
below add task-specific guidance and are not executable automation by
themselves.

Claude Code, GitHub Copilot, and Antigravity all support the root `AGENTS.md`,
which is the single source of project-wide instructions. Antigravity also
discovers the shared rules below; each rule uses YAML frontmatter to select
when it is loaded. Keep provider-specific copies of the shared instructions
out of the repository.

## Roles

- [`agents/implementer.md`](agents/implementer.md): implement a requested
  change.
- [`agents/reviewer.md`](agents/reviewer.md): review a proposed change without
  editing it.
- [`agents/tester.md`](agents/tester.md): validate behavior and report test
  results.
- [`agents/release-manager.md`](agents/release-manager.md): prepare and verify
  a release without publishing it.

## Shared rules

- [`rules/rust.md`](rules/rust.md): workspace structure and Rust conventions.
- [`rules/testing.md`](rules/testing.md): validation and test expectations.
- [`rules/security.md`](rules/security.md): security and AGPL obligations.
- [`rules/docs-and-release.md`](rules/docs-and-release.md): documentation and
  release process.

For a task, read the matching role and only the shared rules relevant to that
task. The root `AGENTS.md` applies in every role.
