# ADR-001: Unified Rust Stack and Modular Monorepo

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

WeightForge requires high-throughput cryptographic hashing (4–10+ GB/s on multi-hundred-GB AI weights), deterministic RFC 8785 JCS canonicalization, Ed25519 DSSE signature verification, resumable multi-source downloads, a federated Registry API, a Mirror Node daemon, and SDKs for Python and TypeScript.

## Decision

1. Use **Rust** as the unified language for the core libraries (`wf-schema`, `wf-crypto`, `wf-core`, `wf-storage`, `wf-transport`), CLI (`wf-cli`), federated Registry (`wf-registry`), and Mirror Node (`wf-mirror`).
2. Organize the backend as a **modular monolith** deployable either as a single binary (for self-hosted / air-gapped environments) or split by `--role=registry|discovery|mirrors` in cloud production.
3. Expose native Python (`PyO3` + `maturin`) and TypeScript (`NAPI-RS`) SDK bindings directly over `wf-core` and `wf-crypto` in Stage 2.
4. Use **PostgreSQL 17+** for relational indexing & faceted search, **Valkey 8** (BSD-3-Clause) for caching & rate limiting, and **Next.js (App Router) + TypeScript + Tailwind CSS** for the Stage 3 Web Dashboard.

## Consequences

- **Positive**: Zero schema or cryptographic canonicalization drift between CLI, Registry, Mirrors, and SDKs; single-binary multiplatform CLI distribution; zero GC pauses on 70B–700B+ streaming I/O.
- **Trade-off**: Slightly longer compile times than Go for pure CRUD APIs, mitigated by clean workspace crate boundaries.
