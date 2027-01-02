# Contributing to Alohomora Protocol (`alohomora-protocol`)

Thank you for your interest in contributing.

## Prerequisites

- [`uv`](https://docs.astral.sh/uv/) (for Python tooling and `ruff`)
- Stable Rust toolchain (`rustfmt` and `clippy`)
- JDK 17 (for Gradle / Kotlin)

## Changing the schema

Follow the compatibility rules in [`README.md`](README.md#changing-a-message):

- Add fields only; never change the number, type, unit, or format of an existing field (mark removed fields `reserved`).
- Release readers before writers when introducing new fields.
- Never put secret material in `ApprovalRequest` (it is compressed).
- Keep `kotlin/src/main/kotlin/com/alohomora/protocol/Load.kt` and `Shape.kt` in sync with schema options.
- Update `tools/generate.py` so every field and enum value is covered by fixtures and vectors.

## Checks

Run all CI checks before opening a PR:

```sh
uvx ruff@0.15.0 check tools && uvx ruff@0.15.0 format --check tools
tools/generate.py && git diff --exit-code
cargo fmt --manifest-path rust/Cargo.toml --check
cargo clippy --manifest-path rust/Cargo.toml --locked --all-targets
cargo test --manifest-path rust/Cargo.toml --locked
(cd kotlin && ./gradlew check)
```

Use `(cd kotlin && ./gradlew spotlessApply)` to fix Kotlin formatting.

## Pull requests

- Keep PRs focused and ensure all checks above pass in CI.
- Review any diff under `fixtures/` and `vectors/` carefully: modifying an existing fixture or vector indicates a breaking change for older peers.
- For security vulnerabilities, follow [`SECURITY.md`](SECURITY.md) instead of opening a public issue or PR.

## Licence

This repository is licensed under the **Apache License 2.0** (`Apache-2.0`), so that both the GPL-3.0 host daemon and the Apache-2.0 Android app can use it.
By contributing, you agree that your contributions will be licensed under Apache-2.0.
Do not copy GPL-3.0 code from `alohomora-service` into this repository.
[`words/generated.txt`](words/README.md) is licensed under CC BY 3.0 US.
See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
