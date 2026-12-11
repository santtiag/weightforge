# Contributing to WeightForge

Thank you for contributing to WeightForge!

## Licensing

All contributions to the core repository (everything outside `enterprise/`) are licensed under the **Apache License 2.0** (`LICENSE-APACHE`).

## Development Workflow

1. Follow Architecture Decision Records in `docs/adr/`.
2. Never break wire/cryptographic compatibility with `spec/schemas/` or `spec/vectors/` without a versioned schema bump and ADR.
3. Run the full verification suite before opening a PR:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
4. For security-sensitive changes (canonicalization, signing, path handling, archive extraction), include negative/tamper tests and golden vectors.
