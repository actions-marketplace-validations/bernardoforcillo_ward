---
trigger: model_decision
description: Documentation, packaging, and release workflow requirements.
---

# Documentation and release rules

- Update `readme.md` when installation, user-visible CLI behavior, supported
  platforms, or release instructions change.
- Update `changelog.md` for user-visible changes intended for a release.
- Keep contributor, security, support, and code-of-conduct guidance consistent
  with the actual repository workflows.
- The release workflow builds host-native binaries for Linux, macOS, and
  Windows when a `v*` tag is pushed. Do not claim additional architectures are
  supported unless they are added and verified.
- Release archives must retain the executable, changelog, README, and license.
- Verify version metadata and the locked release build before recommending a
  release tag.
- A tag, package publication, or GitHub release is an external side effect:
  require explicit user authorization before performing it.
- Do not invent project URLs, maintainer contacts, release notes, or supported
  versions. Mark missing repository-specific information clearly.
