---
trigger: model_decision
description: Focused testing and required Rust workspace validation commands.
---

# Testing and validation rules

- Add focused tests for new behavior and for bugs being fixed. Include relevant
  edge cases without duplicating implementation details in assertions.
- Keep unit tests near the code they exercise and use integration tests for
  externally observable CLI behavior.
- From the workspace root, run:

  ```sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo test --workspace --locked
  ```

- For release or packaging changes, also run:

  ```sh
  cargo build --locked --release -p ward
  ```

- Report exact commands and failures. Distinguish locally executed checks from
  checks configured only in CI.
- Do not suppress a failing test or lint to obtain a successful result.
