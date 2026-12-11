# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities. Report vulnerabilities privately to `security@weightforge.org` with:
- Affected crate, schema, or protocol component
- Steps to reproduce or proof-of-concept
- Potential impact (e.g. signature bypass, canonicalization divergence, path traversal, arbitrary code execution)

We aim to acknowledge reports within 48 hours and provide a remediation timeline within 7 days.

## Cryptographic & Supply-Chain Guarantees

- All release manifests MUST be canonicalized via RFC 8785 (JCS) and signed inside a DSSE v1 envelope (`PAE` domain separation).
- Downloaded shards MUST pass chunk-level verification (where available) and full-file dual-hash verification (`BLAKE3` + `SHA-256`) before atomic promotion to the local CAS.
- Artifact paths are strictly validated against path traversal (`..`, absolute paths, backslashes, control characters).
- Legacy serialized Python pickle weight formats (`.bin`, `.pt`, `.pkl`) are explicitly flagged as `unsafe_pickle` due to arbitrary code execution risk; safe formats (`safetensors`, `gguf`) are strongly preferred.
