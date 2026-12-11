# WeightForge — The Open-Weight Resilience Layer

WeightForge is an open, federated resilience and distribution layer for open-weight AI models. It decouples **what model weights are** (immutable, cryptographically signed, content-addressed manifests) from **where model weights live** (multi-source distribution across Hugging Face, ModelScope, BitTorrent + WebSeeds, IPFS, community/private mirrors, S3, and Git LFS).

## Core Principles

- **Resilience first**: Zero single point of failure; models remain discoverable and downloadable even if centralized hubs restrict or remove them.
- **Mandatory cryptographic verification**: RFC 8785 JCS canonicalization, BLAKE3 + SHA-256 dual hashing, streaming chunk verification (BLAKE3 Bao), and DSSE Ed25519 / Sigstore signatures.
- **License & compliance transparency**: Machine-readable license restrictions, unsafe weight format detection (`pickle` vs `safetensors`/`gguf`), and EU AI Act Art. 53 support.
- **Ecosystem compatible**: Built for Ollama, vLLM, llama.cpp, Hugging Face Transformers, and LM Studio.
- **Open-core**: Everything in the protocol, CLI, SDKs, federated Registry, community Mirror Node, and base Web Dashboard is **Apache-2.0**. Commercial enterprise features live strictly in `enterprise/`.

## Architecture Overview

```mermaid
flowchart LR
    CLI["weightforge CLI / SDKs"] <--> REG["Federated Registry + Transparency Log"]
    CLI <--> IPFS_M["IPFS Metadata Fallback"]
    CLI <--> DATA["Multi-Source Data Plane (BT / Mirrors / HF / IPFS / S3)"]
    CLI --> CAS[("Local Verified CAS")]
    CAS -. "Zero-Copy Export / Serve" .-> RT["Ollama / vLLM / llama.cpp / Transformers"]
```

See [docs/architecture/system-overview.md](docs/architecture/system-overview.md) and [docs/roadmap.md](docs/roadmap.md) for the full design.

## Repository Layout

- `crates/` — Unified Rust workspace (`wf-schema`, `wf-crypto`, `wf-core`, `wf-storage`, `wf-transport`, `wf-registry`, `wf-mirror`, `wf-cli`)
- `spec/` — Formal JSON Schemas (Draft 2020-12), `wf-sig/v1` cryptographic protocol spec, OpenAPI 3.1 contract, and deterministic golden test vectors
- `docs/` — Architecture Decision Records (`docs/adr/001`–`006`), system architecture, and Stages 0–6 roadmap
- `deploy/` — Local development infrastructure (`docker-compose.dev.yml`)
- `sdks/` — Reserved for Python (PyO3/maturin) and TypeScript (NAPI-RS) SDKs (Stage 2)
- `web/` — Reserved for Next.js Web Dashboard (Stage 3)
- `enterprise/` — Commercial enterprise extensions (Stage 5)

## Development & Verification

```bash
# Format, lint, and run all schema & cryptographic golden-vector tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Inspect a manifest locally with the CLI
cargo run -p wf-cli -- inspect-manifest spec/vectors/manifest_valid_safetensors.json

# Validate local dev stack (PostgreSQL 17, Valkey 8, IPFS Kubo, MinIO)
docker compose -f deploy/docker-compose.dev.yml config --quiet
```
