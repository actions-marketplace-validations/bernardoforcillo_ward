---
trigger: model_decision
description: Security, dependency, and AGPL licensing requirements for project changes.
---

# Security and licensing rules

- Never add credentials, private keys, tokens, personal data, or production
  secrets to source, fixtures, logs, or documentation.
- Validate untrusted command-line input at the boundary and pass it to
  subprocesses without shell interpolation.
- Use maintained dependencies, keep the lockfile checked in, and review
  dependency changes for necessity and platform impact.
- Surface security-sensitive failures explicitly; do not catch and ignore
  errors or weaken checks to make operations appear successful.
- Report suspected vulnerabilities through the private process in `security.md`,
  not through public issue templates.
- The project uses `AGPL-3.0-or-later`. Preserve the license and notices in
  source and release archives. Changes distributed to others must comply with
  the license; network use of a modified version has source-offer obligations.
- Do not copy third-party code or license text into the project without
  verifying its source and redistribution terms.
